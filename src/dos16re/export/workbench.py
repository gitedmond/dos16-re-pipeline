"""Self-contained interactive HTML5 reverse-engineering workbench exporter."""

from __future__ import annotations

import html
import json
from bisect import bisect_right
from pathlib import Path
from typing import Any

from dos16re.abi.runtime_sigs import RuntimeSignatureMatcher
from dos16re.decompile import DecompiledFunction, decompile_function
from dos16re.decompile.emitter import _emit_struct_c, _format_expr_c
from dos16re.decompile.ir import CondJump, Jump, Stmt, SwitchJump
from dos16re.decompile.structuring import StmtNode
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import DisasmInsn, XRefDatabase
from dos16re.models import FlatRegion, FunctionInfo

MAX_ASM_INSNS_PER_FUNC = 400


def _format_ir_stmt(stmt: Stmt) -> str:
    """Format a single IR statement (including block terminators) for CFG block display."""
    if isinstance(stmt, CondJump):
        return (
            f"if ({_format_expr_c(stmt.cond)}) "
            f"goto L_{stmt.true_target:08X} else L_{stmt.false_target:08X}"
        )
    if isinstance(stmt, Jump):
        return f"goto L_{stmt.target:08X};"
    if isinstance(stmt, SwitchJump):
        return f"switch ({_format_expr_c(stmt.expr)}) [{len(stmt.cases)} cases]"
    lines = _emit_struct_c(StmtNode(stmt), indent=0)
    return lines[0].strip() if lines else str(stmt)


def _build_cfg_payload(dec: DecompiledFunction) -> dict[str, Any]:
    """Build CFG nodes and edges directly from DecompiledFunction.ir.blocks."""
    ir_func = dec.ir
    blocks = ir_func.blocks
    if not blocks:
        return {"nodes": [], "edges": []}

    ordered_addrs = [a for a in ir_func.ordered_addrs if a in blocks]
    seen_addrs = set(ordered_addrs)
    for extra in sorted(blocks.keys()):
        if extra not in seen_addrs:
            ordered_addrs.append(extra)

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    for b_addr in ordered_addrs:
        bb = blocks[b_addr]
        node_id = f"0x{b_addr:08X}"
        label = f"L_{b_addr:08X} (entry)" if b_addr == ir_func.entry_addr else f"L_{b_addr:08X}"
        stmts = [_format_ir_stmt(st) for st in bb.stmts]
        nodes.append(
            {
                "id": node_id,
                "label": label,
                "stmts": stmts,
                "is_return": bool(bb.is_return),
            }
        )

        # Derive typed CFG edges from the block terminator or fallthrough successors.
        terminator: Stmt | None = None
        for st in reversed(bb.stmts):
            if isinstance(st, (CondJump, Jump, SwitchJump)):
                terminator = st
                break

        if isinstance(terminator, CondJump):
            if terminator.true_target in blocks:
                edges.append(
                    {
                        "src": node_id,
                        "dst": f"0x{terminator.true_target:08X}",
                        "kind": "true",
                    }
                )
            if terminator.false_target in blocks:
                edges.append(
                    {
                        "src": node_id,
                        "dst": f"0x{terminator.false_target:08X}",
                        "kind": "false",
                    }
                )
        elif isinstance(terminator, SwitchJump):
            seen_switch_dsts: set[int] = set()
            for _val, tgt in terminator.cases:
                if tgt in blocks and tgt not in seen_switch_dsts:
                    seen_switch_dsts.add(tgt)
                    edges.append(
                        {
                            "src": node_id,
                            "dst": f"0x{tgt:08X}",
                            "kind": "switch",
                        }
                    )
            if (
                terminator.default_target is not None
                and terminator.default_target in blocks
                and terminator.default_target not in seen_switch_dsts
            ):
                edges.append(
                    {
                        "src": node_id,
                        "dst": f"0x{terminator.default_target:08X}",
                        "kind": "switch",
                    }
                )
        elif isinstance(terminator, Jump):
            if terminator.target in blocks:
                edges.append(
                    {
                        "src": node_id,
                        "dst": f"0x{terminator.target:08X}",
                        "kind": "jump",
                    }
                )
        elif not bb.is_return:
            for succ in bb.succs:
                if succ in blocks:
                    edges.append(
                        {
                            "src": node_id,
                            "dst": f"0x{succ:08X}",
                            "kind": "jump",
                        }
                    )

    return {"nodes": nodes, "edges": edges}


def _build_region_entry(program: FlattenedProgram, reg: FlatRegion) -> dict[str, Any]:
    """Serialize a FlatRegion along with per-dump residency mappings."""
    dump_entries: list[dict[str, Any]] = []
    for dm in program.dump_mappings:
        if reg.kind == "resident":
            dump_entries.append(
                {
                    "dump_id": dm.dump_id,
                    "resident": True,
                    "segment": f"0x{dm.cs:04X}",
                    "score": 1.0,
                }
            )
        elif reg.kind == "data":
            dump_entries.append(
                {
                    "dump_id": dm.dump_id,
                    "resident": True,
                    "segment": f"0x{dm.ds:04X}",
                    "ss": f"0x{dm.ss:04X}",
                    "score": 1.0,
                }
            )
        else:
            segs = [seg for seg, oid in sorted(dm.resident_overlays.items()) if oid == reg.overlay_id]
            res_rep = dm.overlay_residency_report.get(reg.overlay_id) if reg.overlay_id is not None else None
            best_score: float | None = None
            if segs:
                scores = [dm.match_scores.get(s) for s in segs if s in dm.match_scores]
                if scores:
                    best_score = round(max(float(sc) for sc in scores), 4)
                elif res_rep and res_rep.get("score") is not None:
                    best_score = round(float(res_rep["score"]), 4)
            elif res_rep and res_rep.get("score") is not None:
                best_score = round(float(res_rep["score"]), 4)
            dump_entries.append(
                {
                    "dump_id": dm.dump_id,
                    "resident": bool(segs),
                    "segments": [f"0x{s:04X}" for s in segs],
                    "segment": f"0x{segs[0]:04X}" if segs else None,
                    "score": best_score,
                }
            )

    ovl_desc = None
    if reg.overlay_id is not None:
        ovl_desc = next((o for o in program.image.overlays if o.overlay_id == reg.overlay_id), None)

    entry: dict[str, Any] = {
        "region_id": reg.region_id,
        "kind": reg.kind,
        "overlay_id": reg.overlay_id,
        "runtime_segment": f"0x{reg.runtime_segment:04X}",
        "pool_id": reg.pool_id,
        "size": reg.size,
        "flat_base": f"0x{reg.flat_base:08X}",
        "flat_end": f"0x{reg.flat_end:08X}",
        "dump_mappings": dump_entries,
    }
    if ovl_desc is not None:
        entry["source_file"] = ovl_desc.source_file
        entry["file_offset"] = f"0x{ovl_desc.file_offset:X}"
        entry["relocation_count"] = len(ovl_desc.relocations)
    return entry


def _resolve_type_report(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    type_report: Any | None,
) -> dict[str, Any] | None:
    """Extract serializable types & globals dict plus header_text, safely handling missing module."""
    rep = type_report
    tr_mod: Any = None
    if rep is None:
        try:
            from dos16re.decompile import type_recovery as _tr

            tr_mod = _tr
            recover_fn = (
                getattr(_tr, "recover_program_types", None)
                or getattr(_tr, "recover_types", None)
                or getattr(_tr, "recover_types_and_globals", None)
                or getattr(_tr, "analyze_types", None)
            )
            if callable(recover_fn):
                rep = recover_fn(program, xref_db, functions)
        except ImportError:
            return None
        except Exception:
            return None

    if rep is None:
        return None

    if hasattr(rep, "to_dict"):
        payload = dict(rep.to_dict())
    elif isinstance(rep, dict):
        payload = dict(rep)
    else:
        payload = {"summary": str(rep)}

    header_text = payload.get("header_text")
    if header_text is None:
        header_text = getattr(rep, "header_text", None) or getattr(rep, "c_header", None)
    if header_text is None:
        for method_name in ("to_c_header", "render_c_header", "render_header", "emit_header"):
            fn = getattr(rep, method_name, None)
            if callable(fn):
                try:
                    header_text = fn()
                    break
                except Exception:
                    pass
    if header_text is None:
        try:
            if tr_mod is None:
                from dos16re.decompile import type_recovery as _tr

                tr_mod = _tr
            for fn_name in ("render_c_header", "emit_c_header", "generate_c_header", "format_c_header"):
                fn = getattr(tr_mod, fn_name, None)
                if callable(fn):
                    header_text = fn(rep)
                    break
        except Exception:
            pass

    payload["header_text"] = header_text
    return payload


def _build_dgroup_symbols(program: FlattenedProgram) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for sym_name, sym_info in sorted(program.image.symbols.items()):
        if sym_info.get("kind") != "data":
            continue
        off_raw = sym_info.get("offset", 0)
        off_val = int(off_raw, 16) if isinstance(off_raw, str) else int(off_raw)
        items.append(
            {
                "name": sym_name,
                "offset": f"0x{off_val:04X}",
                "flat_addr": f"0x{program.data_region.flat_base + off_val:08X}",
                "struct": sym_info.get("struct"),
                "field": sym_info.get("field"),
                "type": sym_info.get("type"),
            }
        )
    return items


class _FunctionAddrIndex:
    """Fast O(log N) lookup from any instruction flat address to its containing FunctionInfo."""

    def __init__(self, functions: dict[int, FunctionInfo]) -> None:
        sorted_fns = sorted(functions.values(), key=lambda f: f.flat_addr)
        self._starts = [f.flat_addr for f in sorted_fns]
        self._funcs = sorted_fns

    def containing(self, flat_addr: int) -> FunctionInfo | None:
        idx = bisect_right(self._starts, flat_addr) - 1
        if idx >= 0:
            fn = self._funcs[idx]
            if fn.flat_addr <= flat_addr < fn.flat_addr + fn.size:
                return fn
        return None


def _resolve_target_name(
    ins: DisasmInsn,
    program: FlattenedProgram,
    functions: dict[int, FunctionInfo],
) -> str | None:
    tgt = ins.resolved_target
    if tgt is None:
        return None
    if tgt in functions:
        return functions[tgt].name
    if tgt in program.symbols_by_flat_addr:
        return program.symbols_by_flat_addr[tgt]
    if ins.mnemonic in ("call", "lcall", "int3f_call"):
        return f"sub_{tgt:08X}"
    return f"L_{tgt:08X}"


def _build_workbench_payload(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    *,
    title: str,
    include_pascal: bool,
    type_report: Any | None,
) -> dict[str, Any]:
    """Assemble the complete JSON payload embedded in the HTML5 workbench."""
    stop_decompilation = bool(program.image.metadata.get("stop_decompilation"))
    stop_reason = program.image.metadata.get("stop_reason")

    ep = program.image.entry_point
    ep_flat = program.overlay_flat_addr(None, ep.offset)
    entry_fn = functions.get(ep_flat) if ep_flat is not None else None
    entry_meta = ep.to_dict()
    entry_meta["flat_addr"] = f"0x{ep_flat:08X}" if ep_flat is not None else None
    entry_meta["function_name"] = entry_fn.name if entry_fn is not None else None

    metadata: dict[str, Any] = {
        "title": title,
        "source": program.image.source_path,
        "source_kind": program.image.source_kind,
        "target_kind": program.image.target_kind,
        "packer_detected": program.image.packer_detected,
        "packer_status": program.image.packer_status,
        "stop_decompilation": stop_decompilation,
        "stop_reason": stop_reason,
        "entry_point": entry_meta,
        "pcode_segments": list(program.image.metadata.get("pcode_segments", [])),
        "thunk_total": len(program.thunks),
        "thunk_resolved": sum(1 for t in program.thunks if t.resolved_flat_addr is not None),
        "thunk_unresolved": len(program.unresolved_thunks),
    }

    sorted_overlays = [
        _build_region_entry(program, program.overlay_regions[oid])
        for oid in sorted(program.overlay_regions.keys())
    ]
    memory_map: dict[str, Any] = {
        "resident": _build_region_entry(program, program.resident_region),
        "data": _build_region_entry(program, program.data_region),
        "overlays": sorted_overlays,
        "dumps": [dm.to_dict() for dm in program.dump_mappings],
    }

    fn_index = _FunctionAddrIndex(functions)

    # Pre-index XREFs by target and containing source function in O(N)
    incoming_calls_by_fn: dict[int, list[dict[str, Any]]] = {fa: [] for fa in functions}
    outgoing_calls_by_fn: dict[int, list[dict[str, Any]]] = {fa: [] for fa in functions}
    strings_by_fn: dict[int, list[dict[str, Any]]] = {fa: [] for fa in functions}
    sites_by_string: dict[int, list[dict[str, Any]]] = {sa: [] for sa in xref_db.strings}

    seen_in_edges: dict[int, set[tuple[int, str]]] = {fa: set() for fa in functions}
    seen_out_edges: dict[int, set[tuple[int, str]]] = {fa: set() for fa in functions}
    seen_fn_strings: dict[int, set[int]] = {fa: set() for fa in functions}

    for xr in xref_db.xrefs:
        src_fn = fn_index.containing(xr.from_addr)
        if xr.kind in ("call", "thunk_call", "jump"):
            dst_fn = functions.get(xr.to_addr)
            if src_fn is not None and dst_fn is not None:
                # Ignore intra-function branches
                if xr.kind == "jump" and (
                    dst_fn.flat_addr == src_fn.flat_addr
                    or src_fn.flat_addr <= xr.to_addr < src_fn.flat_addr + src_fn.size
                ):
                    continue
                in_key = (src_fn.flat_addr, xr.kind)
                if in_key not in seen_in_edges[dst_fn.flat_addr]:
                    seen_in_edges[dst_fn.flat_addr].add(in_key)
                    incoming_calls_by_fn[dst_fn.flat_addr].append(
                        {
                            "name": src_fn.name,
                            "flat_addr": f"0x{src_fn.flat_addr:08X}",
                            "provenance": src_fn.provenance(),
                            "kind": xr.kind,
                        }
                    )
                out_key = (dst_fn.flat_addr, xr.kind)
                if out_key not in seen_out_edges[src_fn.flat_addr]:
                    seen_out_edges[src_fn.flat_addr].add(out_key)
                    outgoing_calls_by_fn[src_fn.flat_addr].append(
                        {
                            "name": dst_fn.name,
                            "flat_addr": f"0x{dst_fn.flat_addr:08X}",
                            "provenance": dst_fn.provenance(),
                            "kind": xr.kind,
                        }
                    )
        elif xr.kind == "string" and xr.to_addr in xref_db.strings:
            s_obj = xref_db.strings[xr.to_addr]
            sites_by_string[xr.to_addr].append(
                {
                    "function": src_fn.name if src_fn else None,
                    "function_flat_addr": f"0x{src_fn.flat_addr:08X}" if src_fn else None,
                    "provenance": src_fn.provenance() if src_fn else None,
                    "site_addr": f"0x{xr.from_addr:08X}",
                    "kind": xr.kind,
                }
            )
            if src_fn is not None and xr.to_addr not in seen_fn_strings[src_fn.flat_addr]:
                seen_fn_strings[src_fn.flat_addr].add(xr.to_addr)
                strings_by_fn[src_fn.flat_addr].append(
                    {
                        "flat_addr": f"0x{s_obj.flat_addr:08X}",
                        "data_offset": f"0x{s_obj.data_offset:04X}",
                        "kind": s_obj.kind,
                        "value": s_obj.value,
                        "site_addr": f"0x{xr.from_addr:08X}",
                    }
                )

    # Pre-slice region instructions per function using bisect
    region_insns_cache: dict[str, tuple[list[int], list[DisasmInsn]]] = {}
    for rid, insns in xref_db.instructions_by_region.items():
        region_insns_cache[rid] = ([ins.flat_addr for ins in insns], insns)

    matcher = RuntimeSignatureMatcher()
    func_entries: list[dict[str, Any]] = []

    for faddr in sorted(functions.keys()):
        fn = functions[faddr]
        addrs_list, reg_insns = region_insns_cache.get(fn.region_id, ([], []))
        lo_i = bisect_right(addrs_list, fn.flat_addr - 1)
        hi_i = bisect_right(addrs_list, fn.flat_addr + fn.size - 1)
        fn_insns = reg_insns[lo_i:hi_i]

        asm_entries: list[dict[str, Any]] = []
        truncated = len(fn_insns) > MAX_ASM_INSNS_PER_FUNC
        display_insns = fn_insns[:MAX_ASM_INSNS_PER_FUNC] if truncated else fn_insns
        for ins in display_insns:
            asm_entries.append(
                {
                    "addr": f"0x{ins.flat_addr:08X}",
                    "off": f"0x{ins.offset:04X}",
                    "mnemonic": ins.mnemonic,
                    "op_str": ins.op_str,
                    "bytes_hex": ins.raw_bytes.hex(" "),
                    "resolved_target_name": _resolve_target_name(ins, program, functions),
                }
            )
        if truncated:
            omitted = len(fn_insns) - MAX_ASM_INSNS_PER_FUNC
            asm_entries.append(
                {
                    "truncated": True,
                    "omitted_count": omitted,
                    "addr": "",
                    "off": "",
                    "mnemonic": "...",
                    "op_str": f"truncated ({omitted} more instructions omitted; capped at {MAX_ASM_INSNS_PER_FUNC})",
                    "bytes_hex": "",
                    "resolved_target_name": None,
                }
            )

        c_code = ""
        pascal_code: str | None = None
        cfg: dict[str, Any] = {"nodes": [], "edges": []}
        rounding_idioms: list[dict[str, Any]] = []

        if stop_decompilation:
            msg = stop_reason or "Decompilation stopped cleanly for non-x86 VM/p-code target."
            c_code = f"/* Stopped: {msg} */"
            if include_pascal:
                pascal_code = f"{{ Stopped: {msg} }}"
        else:
            try:
                dec = decompile_function(
                    program,
                    xref_db,
                    functions,
                    fn,
                    style="pascal" if include_pascal else "c",
                    sig_matcher=matcher,
                )
                c_code = dec.c_code
                pascal_code = dec.pascal_code if include_pascal else None
                cfg = _build_cfg_payload(dec)
                rounding_idioms = list(dec.ir.extra_metadata.get("rounding_idioms", []))
            except Exception as exc:
                c_code = f"/* Decompilation unavailable for {fn.name}: {exc} */"
                pascal_code = None
                cfg = {"nodes": [], "edges": []}

        func_entries.append(
            {
                "id": fn.name,
                "name": fn.name,
                "flat_addr": f"0x{fn.flat_addr:08X}",
                "provenance": fn.provenance(),
                "region_id": fn.region_id,
                "overlay_id": fn.overlay_id,
                "orig_seg": f"0x{fn.orig_seg:04X}",
                "orig_off": f"0x{fn.orig_off:04X}",
                "size": fn.size,
                "is_far": fn.is_far,
                "is_nested": fn.is_nested,
                "has_bp_frame": fn.has_bp_frame,
                "stack_cleanup_bytes": fn.stack_cleanup_bytes,
                "calling_convention": fn.calling_convention,
                "return_type": fn.return_type,
                "runtime_helper": fn.runtime_helper,
                "runtime_category": fn.runtime_category,
                "observed_ds": f"0x{fn.observed_ds:04X}" if fn.observed_ds is not None else None,
                "params": [
                    {
                        "name": p.name,
                        "bp_offset": p.bp_offset,
                        "size": p.size,
                        "type_hint": p.type_hint,
                        "is_static_link": p.is_static_link,
                    }
                    for p in fn.params
                ],
                "locals": [
                    {
                        "name": lv.name,
                        "bp_offset": lv.bp_offset,
                        "size": lv.size,
                        "type_hint": lv.type_hint,
                    }
                    for lv in fn.locals
                ],
                "asm": asm_entries,
                "c_code": c_code,
                "pascal_code": pascal_code,
                "cfg": cfg,
                "callers": incoming_calls_by_fn[faddr],
                "callees": outgoing_calls_by_fn[faddr],
                "strings": strings_by_fn[faddr],
                "rounding_idioms": rounding_idioms,
                "indirect_accesses": list(fn.indirect_accesses),
            }
        )

    global_strings: list[dict[str, Any]] = []
    for s_addr, s_obj in sorted(xref_db.strings.items(), key=lambda kv: (kv[1].data_offset, kv[0])):
        global_strings.append(
            {
                "flat_addr": f"0x{s_obj.flat_addr:08X}",
                "data_offset": f"0x{s_obj.data_offset:04X}",
                "kind": s_obj.kind,
                "value": s_obj.value,
                "sites": sites_by_string.get(s_addr, []),
            }
        )

    types_payload = _resolve_type_report(program, xref_db, functions, type_report)
    dgroup_symbols = _build_dgroup_symbols(program)

    return {
        "schema_version": 1,
        "metadata": metadata,
        "memory_map": memory_map,
        "functions": func_entries,
        "strings": global_strings,
        "types": types_payload,
        "dgroup_symbols": dgroup_symbols,
    }


_WORKBENCH_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --bg-root: #0b101b;
  --bg-panel: #111827;
  --bg-elev: #192234;
  --bg-hover: #23304a;
  --bg-active: #1c3d66;
  --bg-code: #0d1320;
  --border: #263248;
  --text: #e5e7eb;
  --text-dim: #9ca3af;
  --text-muted: #6b7280;
  --accent: #38bdf8;
  --accent-bg: rgba(56, 189, 248, 0.14);
  --green: #22c55e;
  --red: #ef4444;
  --blue: #3b82f6;
  --amber: #f59e0b;
  --purple: #a855f7;
  --font-sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: "JetBrains Mono", "Fira Code", "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  height: 100%;
  background: var(--bg-root);
  color: var(--text);
  font-family: var(--font-sans);
  font-size: 13px;
  overflow: hidden;
}
.workbench-shell {
  display: grid;
  grid-template-rows: 48px minmax(0, 1fr);
  height: 100vh;
  width: 100vw;
}
.topbar {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 14px;
  background: var(--bg-panel);
  border-bottom: 1px solid var(--border);
  min-width: 0;
}
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 700;
  font-size: 14px;
  white-space: nowrap;
}
.brand-logo {
  background: linear-gradient(135deg, #0284c7, #2563eb);
  color: #fff;
  padding: 3px 8px;
  border-radius: 5px;
  font-family: var(--font-mono);
  font-size: 12px;
  letter-spacing: 0.4px;
}
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11px;
  font-family: var(--font-mono);
  background: var(--bg-elev);
  border: 1px solid var(--border);
  color: var(--text-dim);
  white-space: nowrap;
}
.badge-accent { color: var(--accent); border-color: rgba(56, 189, 248, 0.35); background: var(--accent-bg); }
.badge-green { color: #4ade80; border-color: rgba(34, 197, 94, 0.35); background: rgba(34, 197, 94, 0.12); }
.badge-amber { color: #fbbf24; border-color: rgba(245, 158, 11, 0.35); background: rgba(245, 158, 11, 0.12); }
.badge-red { color: #f87171; border-color: rgba(239, 68, 68, 0.4); background: rgba(239, 68, 68, 0.14); }
.badge-purple { color: #c084fc; border-color: rgba(168, 85, 247, 0.35); background: rgba(168, 85, 247, 0.12); }
.nav-controls {
  display: flex;
  align-items: center;
  gap: 4px;
}
.btn {
  background: var(--bg-elev);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 4px 10px;
  font-size: 12px;
  font-family: inherit;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
}
.btn:hover:not(:disabled) { background: var(--bg-hover); border-color: #3b4b6b; }
.btn:disabled { opacity: 0.4; cursor: not-allowed; }
.btn-sm { padding: 3px 8px; font-size: 11px; }
.search-wrap {
  flex: 1;
  max-width: 440px;
  min-width: 150px;
  position: relative;
}
.search-input {
  width: 100%;
  background: var(--bg-root);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 12px;
  font-family: var(--font-mono);
  outline: none;
}
.search-input:focus { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.15); }
.topbar-stats {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 6px;
}

.main-grid {
  display: grid;
  grid-template-columns: 300px minmax(0, 1fr) 320px;
  min-height: 0;
  overflow: hidden;
}
.panel {
  display: flex;
  flex-direction: column;
  min-height: 0;
  min-width: 0;
  background: var(--bg-panel);
}
.left-sidebar { border-right: 1px solid var(--border); }
.right-inspector { border-left: 1px solid var(--border); }
.center-pane { background: var(--bg-root); }

.tabs-bar {
  display: flex;
  border-bottom: 1px solid var(--border);
  background: var(--bg-panel);
  padding: 0 6px;
  gap: 2px;
  flex-shrink: 0;
}
.tab-btn {
  background: transparent;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--text-dim);
  padding: 9px 10px;
  font-size: 12px;
  font-weight: 600;
  font-family: inherit;
  cursor: pointer;
  white-space: nowrap;
}
.tab-btn:hover { color: var(--text); }
.tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }

.sidebar-body {
  flex: 1;
  min-height: 0;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.tab-pane {
  display: none;
  flex: 1;
  min-height: 0;
  flex-direction: column;
  overflow: hidden;
}
.tab-pane.active { display: flex; }
.filter-box {
  padding: 8px;
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex-shrink: 0;
}
.select-input {
  width: 100%;
  background: var(--bg-root);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 5px 8px;
  font-size: 12px;
  font-family: var(--font-mono);
}
.scroll-area {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 6px;
}

.fn-item {
  padding: 7px 9px;
  border-radius: 5px;
  cursor: pointer;
  border: 1px solid transparent;
  margin-bottom: 3px;
}
.fn-item:hover { background: var(--bg-hover); }
.fn-item.active {
  background: var(--bg-active);
  border-color: rgba(56, 189, 248, 0.45);
}
.fn-item-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.fn-item-name {
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.fn-item-sub {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-top: 3px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
}

.mem-bar-wrap {
  padding: 8px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.mem-bar-title {
  font-size: 11px;
  color: var(--text-dim);
  margin-bottom: 6px;
  font-weight: 600;
}
.mem-bar {
  display: flex;
  height: 22px;
  border-radius: 5px;
  overflow: hidden;
  border: 1px solid var(--border);
  background: var(--bg-root);
}
.mem-seg {
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 10px;
  font-family: var(--font-mono);
  color: #fff;
  cursor: pointer;
  overflow: hidden;
  white-space: nowrap;
  padding: 0 3px;
  border-right: 1px solid rgba(11, 16, 27, 0.7);
}
.mem-seg:hover { filter: brightness(1.15); }
.mem-seg-res { background: #2563eb; }
.mem-seg-data { background: #0d9488; }
.mem-seg-ovl { background: #7c3aed; }

.card {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  margin-bottom: 8px;
}
.card-title {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--text-dim);
  margin-bottom: 7px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.kv-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.kv-table th, .kv-table td {
  text-align: left;
  padding: 3px 4px;
  border-bottom: 1px solid rgba(38, 50, 72, 0.55);
  vertical-align: top;
}
.kv-table th {
  color: var(--text-muted);
  font-weight: 600;
  width: 42%;
  font-size: 11px;
}
.kv-table td {
  font-family: var(--font-mono);
  font-size: 11px;
  word-break: break-word;
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: 11px;
}
.data-table th, .data-table td {
  text-align: left;
  padding: 4px 6px;
  border-bottom: 1px solid var(--border);
}
.data-table th {
  color: var(--text-dim);
  font-weight: 600;
  background: rgba(11, 16, 27, 0.45);
}

.str-item {
  padding: 7px 9px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 5px;
  margin-bottom: 6px;
  cursor: pointer;
}
.str-item:hover { border-color: var(--accent); background: var(--bg-hover); }
.str-val {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: #fde68a;
  margin-top: 4px;
  word-break: break-word;
}
.str-sites {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin-top: 5px;
}
.site-chip {
  font-family: var(--font-mono);
  font-size: 10.5px;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--bg-root);
  border: 1px solid var(--border);
  color: var(--accent);
  cursor: pointer;
}
.site-chip:hover { border-color: var(--accent); background: var(--bg-active); }

.fn-header {
  padding: 10px 14px;
  background: var(--bg-panel);
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-shrink: 0;
}
.fn-header-title {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.fn-title-text {
  font-family: var(--font-mono);
  font-size: 15px;
  font-weight: 700;
  color: #fff;
}
.fn-sig-line {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--text-dim);
  margin-top: 3px;
}
.stop-banner {
  background: rgba(239, 68, 68, 0.14);
  border-bottom: 1px solid rgba(239, 68, 68, 0.4);
  color: #fca5a5;
  padding: 8px 14px;
  font-size: 12px;
  flex-shrink: 0;
}

.view-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 12px;
  background: var(--bg-panel);
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}
.view-tabs { display: flex; gap: 4px; }
.center-content {
  flex: 1;
  min-height: 0;
  position: relative;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.view-pane {
  display: none;
  flex: 1;
  min-height: 0;
  overflow: hidden;
}
.view-pane.active { display: flex; }

.split-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  width: 100%;
  height: 100%;
  min-height: 0;
}
.split-col {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  background: var(--bg-code);
}
.split-col:first-child { border-right: 1px solid var(--border); }
.pane-subhead {
  padding: 5px 10px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.4px;
  color: var(--text-dim);
  background: #101726;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
}
.code-scroll {
  flex: 1;
  min-height: 0;
  overflow: auto;
  background: var(--bg-code);
  padding: 8px 0;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.55;
}
.code-line {
  display: flex;
  padding: 0 12px;
  white-space: pre;
}
.code-line:hover { background: rgba(255, 255, 255, 0.03); }
.line-no {
  width: 38px;
  flex-shrink: 0;
  color: var(--text-muted);
  user-select: none;
  text-align: right;
  padding-right: 12px;
}
.line-text { flex: 1; }

.asm-table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: 12px;
}
.asm-table td {
  padding: 2px 8px;
  white-space: nowrap;
  vertical-align: top;
}
.asm-table tr:hover { background: rgba(255, 255, 255, 0.04); }
.asm-off { color: var(--text-muted); width: 64px; }
.asm-bytes { color: #64748b; width: 120px; font-size: 11px; }
.asm-mnem { color: #93c5fd; font-weight: 600; width: 90px; }
.asm-ops { color: var(--text); }
.asm-cmt { color: #6ee7b7; font-size: 11px; }
.asm-trunc-row td { color: var(--amber); font-style: italic; padding: 8px; background: rgba(245, 158, 11, 0.08); }

.tok-kw { color: #c084fc; font-weight: 600; }
.tok-type { color: #38bdf8; }
.tok-num { color: #fbbf24; }
.tok-cmt { color: #64748b; font-style: italic; }
.tok-str { color: #fde68a; }
.sym-link {
  color: #38bdf8;
  text-decoration: underline;
  text-decoration-style: dotted;
  text-underline-offset: 3px;
  cursor: pointer;
}
.sym-link:hover { color: #7dd3fc; background: rgba(56, 189, 248, 0.14); border-radius: 2px; }

.cfg-shell {
  display: flex;
  flex-direction: column;
  width: 100%;
  height: 100%;
  min-height: 0;
  background: var(--bg-code);
}
.cfg-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 12px;
  background: #101726;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
  flex-wrap: wrap;
}
.cfg-controls { display: flex; align-items: center; gap: 6px; }
.cfg-legend { display: flex; align-items: center; gap: 10px; font-size: 11px; color: var(--text-dim); }
.leg-item { display: inline-flex; align-items: center; gap: 4px; }
.leg-dot { width: 10px; height: 3px; border-radius: 2px; display: inline-block; }
.cfg-canvas-wrap {
  flex: 1;
  min-height: 0;
  position: relative;
  overflow: hidden;
  cursor: grab;
  user-select: none;
  background-image: radial-gradient(rgba(148, 163, 184, 0.12) 1px, transparent 1px);
  background-size: 20px 20px;
}
.cfg-canvas-wrap:active { cursor: grabbing; }
#cfg-svg { width: 100%; height: 100%; display: block; }

.xref-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  text-align: left;
  background: var(--bg-root);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 6px 8px;
  margin-bottom: 5px;
  color: var(--text);
  cursor: pointer;
  font-family: inherit;
}
.xref-btn:hover { border-color: var(--accent); background: var(--bg-hover); }
.xref-name { font-family: var(--font-mono); font-size: 11.5px; font-weight: 600; color: var(--accent); }
.xref-meta { font-family: var(--font-mono); font-size: 10.5px; color: var(--text-muted); margin-top: 2px; }
.empty-msg { color: var(--text-muted); font-size: 12px; padding: 8px 4px; }

.type-pre {
  background: var(--bg-code);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 8px;
  font-family: var(--font-mono);
  font-size: 11px;
  overflow: auto;
  max-height: 240px;
  margin: 0;
  white-space: pre;
}

@media (max-width: 1100px) {
  .main-grid { grid-template-columns: 240px minmax(0, 1fr) 260px; }
}
</style>
</head>
<body>
<div class="workbench-shell">
  <header class="topbar">
    <div class="brand">
      <span class="brand-logo">dos16re</span>
      <span id="top-source"></span>
      <span id="top-target-badge" class="badge badge-accent"></span>
      <span id="top-packer-badge" class="badge badge-amber" style="display:none"></span>
      <span id="top-stop-badge" class="badge badge-red" style="display:none">STOPPED</span>
    </div>
    <div class="nav-controls">
      <button id="btn-back" class="btn btn-sm" title="Back (Alt+Left)" disabled>&larr; Back</button>
      <button id="btn-fwd" class="btn btn-sm" title="Forward (Alt+Right)" disabled>Forward &rarr;</button>
    </div>
    <div class="search-wrap">
      <input id="global-search" class="search-input" type="search" placeholder="Search functions, addresses, strings... (/ or Ctrl+K)" autocomplete="off" spellcheck="false">
    </div>
    <div id="topbar-stats" class="topbar-stats"></div>
  </header>

  <div class="main-grid">
    <aside class="panel left-sidebar">
      <div class="tabs-bar" id="left-tabs">
        <button class="tab-btn active" data-tab="functions">Functions</button>
        <button class="tab-btn" data-tab="memory">Memory</button>
        <button class="tab-btn" data-tab="strings">Strings</button>
        <button class="tab-btn" data-tab="types">Types</button>
      </div>
      <div class="sidebar-body">
        <div id="tab-functions" class="tab-pane active">
          <div class="filter-box">
            <select id="overlay-filter" class="select-input"></select>
            <div id="fn-filter-count" style="font-size:11px;color:var(--text-muted)"></div>
          </div>
          <div id="function-list" class="scroll-area"></div>
        </div>
        <div id="tab-memory" class="tab-pane">
          <div id="memory-bar-wrap" class="mem-bar-wrap"></div>
          <div id="memory-details" class="scroll-area"></div>
        </div>
        <div id="tab-strings" class="tab-pane">
          <div class="filter-box">
            <input id="string-filter" class="search-input" type="search" placeholder="Filter strings..." autocomplete="off" spellcheck="false">
          </div>
          <div id="strings-list" class="scroll-area"></div>
        </div>
        <div id="tab-types" class="tab-pane">
          <div id="types-content" class="scroll-area"></div>
        </div>
      </div>
    </aside>

    <main class="panel center-pane">
      <div id="stop-banner" class="stop-banner" style="display:none"></div>
      <div class="fn-header">
        <div>
          <div class="fn-header-title">
            <span id="hdr-fn-name" class="fn-title-text">-</span>
            <span id="hdr-fn-prov" class="badge"></span>
            <span id="hdr-fn-addr" class="badge badge-accent"></span>
            <span id="hdr-fn-size" class="badge"></span>
          </div>
          <div id="hdr-fn-sig" class="fn-sig-line"></div>
        </div>
      </div>
      <div class="view-bar">
        <div class="view-tabs" id="view-tabs">
          <button class="tab-btn active" data-view="split">Split ASM / C</button>
          <button class="tab-btn" data-view="c">C99</button>
          <button class="tab-btn" data-view="pascal">Pascal</button>
          <button class="tab-btn" data-view="cfg">CFG Graph (SVG)</button>
        </div>
      </div>
      <div class="center-content">
        <div id="view-split" class="view-pane active">
          <div class="split-grid">
            <div class="split-col">
              <div class="pane-subhead"><span>16-bit Disassembly</span><span id="split-asm-count"></span></div>
              <div id="split-asm-scroll" class="code-scroll"></div>
            </div>
            <div class="split-col">
              <div class="pane-subhead">
                <span>Decompiled C99</span>
                <button id="btn-copy-split-c" class="btn btn-sm">Copy C</button>
              </div>
              <div id="split-c-scroll" class="code-scroll"></div>
            </div>
          </div>
        </div>
        <div id="view-c" class="view-pane">
          <div class="split-col" style="width:100%">
            <div class="pane-subhead">
              <span>Decompiled C99</span>
              <button id="btn-copy-c" class="btn btn-sm">Copy C</button>
            </div>
            <div id="full-c-scroll" class="code-scroll"></div>
          </div>
        </div>
        <div id="view-pascal" class="view-pane">
          <div class="split-col" style="width:100%">
            <div class="pane-subhead">
              <span>Pascal Pseudocode</span>
              <button id="btn-copy-pas" class="btn btn-sm">Copy Pascal</button>
            </div>
            <div id="full-pascal-scroll" class="code-scroll"></div>
          </div>
        </div>
        <div id="view-cfg" class="view-pane">
          <div class="cfg-shell">
            <div class="cfg-toolbar">
              <div class="cfg-controls">
                <button id="cfg-zoom-out" class="btn btn-sm">Zoom -</button>
                <button id="cfg-zoom-reset" class="btn btn-sm">Reset Zoom</button>
                <button id="cfg-zoom-in" class="btn btn-sm">Zoom +</button>
                <button id="cfg-fit" class="btn btn-sm">Fit View</button>
                <span id="cfg-stats" class="badge"></span>
              </div>
              <div class="cfg-legend">
                <span class="leg-item"><span class="leg-dot" style="background:var(--green)"></span>true</span>
                <span class="leg-item"><span class="leg-dot" style="background:var(--red)"></span>false</span>
                <span class="leg-item"><span class="leg-dot" style="background:var(--blue)"></span>switch</span>
                <span class="leg-item"><span class="leg-dot" style="background:#94a3b8"></span>jump</span>
              </div>
            </div>
            <div id="cfg-canvas-wrap" class="cfg-canvas-wrap">
              <svg id="cfg-svg">
                <defs>
                  <marker id="arrow-true" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#22c55e"></path>
                  </marker>
                  <marker id="arrow-false" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"></path>
                  </marker>
                  <marker id="arrow-switch" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#3b82f6"></path>
                  </marker>
                  <marker id="arrow-jump" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"></path>
                  </marker>
                </defs>
                <g id="cfg-viewport"></g>
              </svg>
            </div>
          </div>
        </div>
      </div>
    </main>

    <aside class="panel right-inspector">
      <div class="tabs-bar">
        <span class="tab-btn active" style="cursor:default">Function Inspector</span>
      </div>
      <div id="inspector-scroll" class="scroll-area"></div>
    </aside>
  </div>
</div>

<script id="dos16re-payload" type="application/json">__PAYLOAD_JSON__</script>
<script>
(function () {
  "use strict";

  var payloadEl = document.getElementById("dos16re-payload");
  var PAYLOAD = JSON.parse(payloadEl.textContent);

  var functions = PAYLOAD.functions || [];
  var fnById = Object.create(null);
  var fnByAddr = Object.create(null);
  for (var i = 0; i < functions.length; i++) {
    var fn = functions[i];
    fnById[fn.id] = fn;
    fnByAddr[fn.flat_addr.toLowerCase()] = fn;
  }

  var state = {
    activeFnId: null,
    activeLeftTab: "functions",
    activeView: "split",
    searchQuery: "",
    overlayFilter: "all",
    stringQuery: "",
    history: [],
    historyIdx: -1,
    suppressHash: false,
    cfgTransform: { x: 20, y: 20, scale: 1 },
    cfgBounds: { w: 400, h: 300 }
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function baseName(pathStr) {
    if (!pathStr) return "unknown";
    var normalized = String(pathStr).split("\\\\").join("/");
    var parts = normalized.split("/");
    return parts[parts.length - 1] || pathStr;
  }

  // --- Topbar & Metadata ---
  function renderTopbar() {
    var meta = PAYLOAD.metadata || {};
    document.getElementById("top-source").textContent = baseName(meta.source);
    document.getElementById("top-source").title = meta.source || "";
    document.getElementById("top-target-badge").textContent = meta.target_kind || "dos16";

    var pk = document.getElementById("top-packer-badge");
    if (meta.packer_detected) {
      pk.style.display = "inline-flex";
      pk.textContent = "packer: " + meta.packer_detected;
    }
    var stopBadge = document.getElementById("top-stop-badge");
    var stopBanner = document.getElementById("stop-banner");
    if (meta.stop_decompilation) {
      stopBadge.style.display = "inline-flex";
      stopBanner.style.display = "block";
      stopBanner.textContent = "Decompilation stopped cleanly: " + (meta.stop_reason || "Unsupported p-code/VM target");
    } else if (meta.stop_reason) {
      stopBanner.style.display = "block";
      stopBanner.style.background = "rgba(245, 158, 11, 0.12)";
      stopBanner.style.borderBottomColor = "rgba(245, 158, 11, 0.35)";
      stopBanner.style.color = "#fcd34d";
      stopBanner.textContent = "Notice: " + meta.stop_reason;
    }

    var stats = document.getElementById("topbar-stats");
    clearEl(stats);
    var ovlCount = ((PAYLOAD.memory_map || {}).overlays || []).length;
    var strCount = (PAYLOAD.strings || []).length;
    var thunkCount = meta.thunk_total || 0;
    stats.appendChild(el("span", "badge", functions.length + " funcs"));
    stats.appendChild(el("span", "badge badge-purple", ovlCount + " overlays"));
    stats.appendChild(el("span", "badge", strCount + " strings"));
    stats.appendChild(el("span", "badge", thunkCount + " thunks"));
  }

  // --- Left Sidebar: Functions ---
  function populateOverlayFilter() {
    var sel = document.getElementById("overlay-filter");
    clearEl(sel);
    var optAll = el("option", null, "All Regions (" + functions.length + ")");
    optAll.value = "all";
    sel.appendChild(optAll);

    var counts = Object.create(null);
    for (var i = 0; i < functions.length; i++) {
      var rid = functions[i].region_id || "resident";
      counts[rid] = (counts[rid] || 0) + 1;
    }
    var regionIds = Object.keys(counts).sort(function (a, b) {
      if (a === "resident") return -1;
      if (b === "resident") return 1;
      return a.localeCompare(b, undefined, { numeric: true });
    });
    for (var j = 0; j < regionIds.length; j++) {
      var r = regionIds[j];
      var opt = el("option", null, r + " (" + counts[r] + ")");
      opt.value = r;
      sel.appendChild(opt);
    }
  }

  function getFilteredFunctions() {
    var q = state.searchQuery.trim().toLowerCase();
    var ovl = state.overlayFilter;
    return functions.filter(function (fn) {
      if (ovl !== "all" && fn.region_id !== ovl) return false;
      if (!q) return true;
      return (
        fn.name.toLowerCase().indexOf(q) !== -1 ||
        fn.flat_addr.toLowerCase().indexOf(q) !== -1 ||
        fn.provenance.toLowerCase().indexOf(q) !== -1 ||
        (fn.runtime_helper && fn.runtime_helper.toLowerCase().indexOf(q) !== -1)
      );
    });
  }

  function renderFunctionList() {
    var listEl = document.getElementById("function-list");
    clearEl(listEl);
    var filtered = getFilteredFunctions();
    document.getElementById("fn-filter-count").textContent =
      "Showing " + filtered.length + " of " + functions.length + " functions";

    if (filtered.length === 0) {
      listEl.appendChild(el("div", "empty-msg", "No matching functions."));
      return;
    }

    var frag = document.createDocumentFragment();
    for (var i = 0; i < filtered.length; i++) {
      var fn = filtered[i];
      var item = el("div", "fn-item" + (fn.id === state.activeFnId ? " active" : ""));
      item.dataset.fnId = fn.id;

      var top = el("div", "fn-item-top");
      var nameSpan = el("span", "fn-item-name", fn.name);
      nameSpan.title = fn.name;
      top.appendChild(nameSpan);

      var regClass = fn.overlay_id === null ? "badge badge-accent" : "badge badge-purple";
      top.appendChild(el("span", regClass, fn.region_id));
      item.appendChild(top);

      var sub = el("div", "fn-item-sub");
      sub.appendChild(el("span", null, fn.flat_addr));
      sub.appendChild(el("span", null, fn.size + "B"));
      if (fn.runtime_helper) sub.appendChild(el("span", "badge badge-green", "RT"));
      if (fn.rounding_idioms && fn.rounding_idioms.length) sub.appendChild(el("span", "badge badge-amber", "RND"));
      if (fn.indirect_accesses && fn.indirect_accesses.length) sub.appendChild(el("span", "badge badge-accent", "TRC"));
      if (fn.is_nested) sub.appendChild(el("span", "badge", "NEST"));
      item.appendChild(sub);

      item.addEventListener("click", (function (fid) {
        return function () { selectFunction(fid, { pushHistory: true, updateHash: true }); };
      })(fn.id));
      frag.appendChild(item);
    }
    listEl.appendChild(frag);
  }

  // --- Left Sidebar: Memory Map ---
  function renderMemoryTab() {
    var mmap = PAYLOAD.memory_map || {};
    var regions = [];
    if (mmap.resident) regions.push(mmap.resident);
    if (mmap.data) regions.push(mmap.data);
    var ovls = mmap.overlays || [];
    for (var i = 0; i < ovls.length; i++) regions.push(ovls[i]);

    var barWrap = document.getElementById("memory-bar-wrap");
    clearEl(barWrap);
    barWrap.appendChild(el("div", "mem-bar-title", "Virtual Flat Address Map (" + regions.length + " regions)"));
    var bar = el("div", "mem-bar");
    var totalSize = 0;
    for (var j = 0; j < regions.length; j++) totalSize += Math.max(1, regions[j].size || 0);

    for (var k = 0; k < regions.length; k++) {
      var reg = regions[k];
      var cls = reg.kind === "resident" ? "mem-seg mem-seg-res" : (reg.kind === "data" ? "mem-seg mem-seg-data" : "mem-seg mem-seg-ovl");
      var seg = el("div", cls, reg.region_id);
      var weight = Math.max(reg.size || 1, Math.round(totalSize * 0.05));
      seg.style.flexGrow = String(weight);
      seg.title = reg.region_id + " | " + reg.flat_base + ".." + reg.flat_end + " (" + reg.size + "B, seg=" + reg.runtime_segment + ")";
      if (reg.kind !== "data") {
        seg.addEventListener("click", (function (rid) {
          return function () {
            state.overlayFilter = rid;
            document.getElementById("overlay-filter").value = rid;
            switchLeftTab("functions");
            renderFunctionList();
          };
        })(reg.region_id));
      }
      bar.appendChild(seg);
    }
    barWrap.appendChild(bar);

    var details = document.getElementById("memory-details");
    clearEl(details);

    for (var m = 0; m < regions.length; m++) {
      var r = regions[m];
      var card = el("div", "card");
      var title = el("div", "card-title");
      title.appendChild(el("span", null, r.region_id + " (" + r.kind + ")"));
      title.appendChild(el("span", "badge", r.size + " B"));
      card.appendChild(title);

      var tbl = el("table", "kv-table");
      var rows = [
        ["Flat Range", r.flat_base + " .. " + r.flat_end],
        ["Runtime Seg", r.runtime_segment + " (pool " + r.pool_id + ")"]
      ];
      if (r.file_offset) rows.push(["File Offset", r.file_offset + (r.source_file ? " (" + r.source_file + ")" : "")]);
      if (r.dump_mappings && r.dump_mappings.length) {
        var dmSummary = r.dump_mappings.map(function (dm) {
          if (dm.resident) {
            return dm.dump_id + "@" + (dm.segment || "?") + (dm.score !== null && dm.score !== undefined ? " (" + dm.score + ")" : "");
          }
          return dm.dump_id + ": not resident";
        }).join("; ");
        rows.push(["Dumps", dmSummary]);
      }
      for (var ri = 0; ri < rows.length; ri++) {
        var tr = el("tr");
        tr.appendChild(el("th", null, rows[ri][0]));
        tr.appendChild(el("td", null, rows[ri][1]));
        tbl.appendChild(tr);
      }
      card.appendChild(tbl);
      details.appendChild(card);
    }

    var dumps = mmap.dumps || [];
    var dumpCard = el("div", "card");
    dumpCard.appendChild(el("div", "card-title", "Dump Residency Table (" + dumps.length + ")"));
    if (!dumps.length) {
      dumpCard.appendChild(el("div", "empty-msg", "No live memory dumps attached."));
    } else {
      var dt = el("table", "data-table");
      var thead = el("thead");
      var htr = el("tr");
      htr.appendChild(el("th", null, "Dump"));
      htr.appendChild(el("th", null, "Regs"));
      htr.appendChild(el("th", null, "Resident Overlays"));
      thead.appendChild(htr);
      dt.appendChild(thead);
      var tbody = el("tbody");
      for (var di = 0; di < dumps.length; di++) {
        var dm = dumps[di];
        var dtr = el("tr");
        dtr.appendChild(el("td", null, dm.dump_id));
        dtr.appendChild(el("td", null, "CS=" + dm.cs + " DS=" + dm.ds));
        var resMap = dm.resident_overlays || {};
        var mappedParts = Object.keys(resMap).map(function (segHex) {
          return segHex + "->ovl" + resMap[segHex];
        });
        dtr.appendChild(el("td", null, mappedParts.length ? mappedParts.join(", ") : "none"));
        tbody.appendChild(dtr);
      }
      dt.appendChild(tbody);
      dumpCard.appendChild(dt);
    }
    details.appendChild(dumpCard);
  }

  // --- Left Sidebar: Strings ---
  function renderStringsTab() {
    var container = document.getElementById("strings-list");
    clearEl(container);
    var allStrings = PAYLOAD.strings || [];
    var q = state.stringQuery.trim().toLowerCase();
    var filtered = allStrings.filter(function (s) {
      if (!q) return true;
      return (
        s.value.toLowerCase().indexOf(q) !== -1 ||
        s.data_offset.toLowerCase().indexOf(q) !== -1 ||
        s.flat_addr.toLowerCase().indexOf(q) !== -1
      );
    });

    if (!filtered.length) {
      container.appendChild(el("div", "empty-msg", "No strings match current filter."));
      return;
    }

    var frag = document.createDocumentFragment();
    for (var i = 0; i < filtered.length; i++) {
      var s = filtered[i];
      var card = el("div", "str-item");
      var head = el("div", "fn-item-top");
      var leftMeta = el("span", null);
      leftMeta.appendChild(el("span", "badge badge-amber", s.kind));
      leftMeta.appendChild(document.createTextNode(" "));
      leftMeta.appendChild(el("span", "badge", "DS+" + s.data_offset));
      head.appendChild(leftMeta);
      head.appendChild(el("span", "badge", (s.sites || []).length + " site(s)"));
      card.appendChild(head);
      card.appendChild(el("div", "str-val", '"' + s.value + '"'));

      var sites = s.sites || [];
      if (sites.length) {
        var sitesRow = el("div", "str-sites");
        for (var j = 0; j < sites.length; j++) {
          var site = sites[j];
          if (!site.function) continue;
          var chip = el("button", "site-chip", site.function + " @ " + site.site_addr);
          chip.type = "button";
          chip.addEventListener("click", (function (targetFn) {
            return function (ev) {
              ev.stopPropagation();
              selectFunction(targetFn, { pushHistory: true, updateHash: true });
            };
          })(site.function));
          sitesRow.appendChild(chip);
        }
        card.appendChild(sitesRow);
        card.addEventListener("click", (function (firstSite) {
          return function () {
            if (firstSite && firstSite.function) {
              selectFunction(firstSite.function, { pushHistory: true, updateHash: true });
            }
          };
        })(sites[0]));
      }
      frag.appendChild(card);
    }
    container.appendChild(frag);
  }

  // --- Left Sidebar: Types ---
  function renderTypesTab() {
    var container = document.getElementById("types-content");
    clearEl(container);
    var types = PAYLOAD.types;
    var syms = PAYLOAD.dgroup_symbols || [];

    if (types) {
      if (types.header_text) {
        var hCard = el("div", "card");
        var hTitle = el("div", "card-title");
        hTitle.appendChild(el("span", null, "Recovered C Header"));
        var copyBtn = el("button", "btn btn-sm", "Copy");
        copyBtn.addEventListener("click", function () {
          copyText(types.header_text, copyBtn);
        });
        hTitle.appendChild(copyBtn);
        hCard.appendChild(hTitle);
        hCard.appendChild(el("pre", "type-pre", types.header_text));
        container.appendChild(hCard);
      }

      var rawGlobals = types.globals || types.dgroup_globals || types.dgroup || [];
      var globalsList = Array.isArray(rawGlobals)
        ? rawGlobals
        : (rawGlobals && typeof rawGlobals === "object"
            ? Object.keys(rawGlobals).map(function (k) {
                var v = rawGlobals[k] || {};
                return typeof v === "object" ? Object.assign({ offset: k }, v) : { offset: k, name: String(v), type: "-" };
              })
            : []);
      if (globalsList.length) {
        var gCard = el("div", "card");
        gCard.appendChild(el("div", "card-title", "DGROUP Globals (" + globalsList.length + ")"));
        var gt = el("table", "data-table");
        var gHead = el("thead");
        var ghr = el("tr");
        ghr.appendChild(el("th", null, "Offset"));
        ghr.appendChild(el("th", null, "Name"));
        ghr.appendChild(el("th", null, "Type"));
        gHead.appendChild(ghr);
        gt.appendChild(gHead);
        var gBody = el("tbody");
        for (var gi = 0; gi < globalsList.length; gi++) {
          var g = globalsList[gi];
          var gr = el("tr");
          gr.appendChild(el("td", null, g.offset || g.data_offset || "-"));
          gr.appendChild(el("td", null, g.name || g.symbol || "-"));
          gr.appendChild(el("td", null, g.type || g.c_type || "-"));
          gBody.appendChild(gr);
        }
        gt.appendChild(gBody);
        gCard.appendChild(gt);
        container.appendChild(gCard);
      }

      var rawStructs = types.structs || [];
      var structs = Array.isArray(rawStructs)
        ? rawStructs
        : (rawStructs && typeof rawStructs === "object"
            ? Object.keys(rawStructs).map(function (k) {
                var sv = rawStructs[k] || {};
                return typeof sv === "object" ? Object.assign({ name: k }, sv) : { name: k, fields: [] };
              })
            : []);
      if (structs.length) {
        for (var si = 0; si < structs.length; si++) {
          var st = structs[si];
          var sCard = el("div", "card");
          sCard.appendChild(el("div", "card-title", "struct " + (st.name || "anon")));
          var rawFields = st.fields || [];
          var fields = Array.isArray(rawFields)
            ? rawFields
            : (rawFields && typeof rawFields === "object"
                ? Object.keys(rawFields).map(function (fk) {
                    var fv = rawFields[fk] || {};
                    return typeof fv === "object" ? Object.assign({ offset: fk }, fv) : { offset: fk, name: String(fv), type: "-" };
                  })
                : []);
          var ft = el("table", "data-table");
          for (var fi = 0; fi < fields.length; fi++) {
            var fld = fields[fi];
            var fr = el("tr");
            fr.appendChild(el("td", null, "+" + (fld.offset !== undefined ? fld.offset : "?")));
            fr.appendChild(el("td", null, fld.name || "-"));
            fr.appendChild(el("td", null, fld.type || fld.c_type || "-"));
            ft.appendChild(fr);
          }
          sCard.appendChild(ft);
          container.appendChild(sCard);
        }
      }
    } else {
      var infoCard = el("div", "card");
      infoCard.appendChild(el("div", "card-title", "Type Recovery"));
      infoCard.appendChild(el("div", "empty-msg", "No type_report attached in this export."));
      container.appendChild(infoCard);
    }

    if (syms.length) {
      var dCard = el("div", "card");
      dCard.appendChild(el("div", "card-title", "DGROUP Symbols (" + syms.length + ")"));
      var dt = el("table", "data-table");
      var dHead = el("thead");
      var dhr = el("tr");
      dhr.appendChild(el("th", null, "Offset"));
      dhr.appendChild(el("th", null, "Symbol"));
      dhr.appendChild(el("th", null, "Struct.Field"));
      dHead.appendChild(dhr);
      dt.appendChild(dHead);
      var dBody = el("tbody");
      for (var k = 0; k < syms.length; k++) {
        var sym = syms[k];
        var sr = el("tr");
        sr.appendChild(el("td", null, sym.offset));
        sr.appendChild(el("td", null, sym.name));
        var sf = sym.struct && sym.field ? (sym.struct + "." + sym.field) : (sym.type || "-");
        sr.appendChild(el("td", null, sf));
        dBody.appendChild(sr);
      }
      dt.appendChild(dBody);
      dCard.appendChild(dt);
      container.appendChild(dCard);
    }
  }

  // --- Safe Tokenization & Clickable Symbol Rendering ---
  var C_KEYWORDS = {
    "if": 1, "else": 1, "while": 1, "do": 1, "switch": 1, "case": 1, "default": 1,
    "break": 1, "continue": 1, "return": 1, "goto": 1, "for": 1, "begin": 1,
    "end": 1, "function": 1, "procedure": 1, "var": 1
  };
  var C_TYPES = {
    "void": 1, "int16_t": 1, "uint16_t": 1, "int32_t": 1, "uint32_t": 1,
    "uint8_t": 1, "int8_t": 1, "float": 1, "double": 1, "Integer": 1,
    "Word": 1, "LongInt": 1, "Real4": 1, "Byte": 1, "Pointer": 1
  };

  function appendHighlightedSegment(parent, text, currentFnName) {
    var re = /("(?:\\\\.|[^"\\\\])*"|[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F]+|\\b\\d+(?:\\.\\d+)?f?\\b)/g;
    var last = 0;
    var m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, m.index)));
      }
      var tok = m[0];
      if (tok.charAt(0) === '"') {
        parent.appendChild(el("span", "tok-str", tok));
      } else if (fnById[tok] && tok !== currentFnName) {
        var link = el("span", "sym-link", tok);
        link.title = "Navigate to " + tok;
        link.addEventListener("click", (function (targetId) {
          return function () { selectFunction(targetId, { pushHistory: true, updateHash: true }); };
        })(tok));
        link.addEventListener("dblclick", (function (targetId) {
          return function () { selectFunction(targetId, { pushHistory: true, updateHash: true }); };
        })(tok));
        parent.appendChild(link);
      } else if (C_KEYWORDS[tok]) {
        parent.appendChild(el("span", "tok-kw", tok));
      } else if (C_TYPES[tok]) {
        parent.appendChild(el("span", "tok-type", tok));
      } else if (/^(0x[0-9a-fA-F]+|\\d)/.test(tok)) {
        parent.appendChild(el("span", "tok-num", tok));
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
      last = re.lastIndex;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function renderCodeLines(container, codeText, currentFnName) {
    clearEl(container);
    if (!codeText) {
      container.appendChild(el("div", "empty-msg", "No source output available."));
      return;
    }
    var lines = String(codeText).split("\\n");
    var frag = document.createDocumentFragment();
    var inBlockComment = false;
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      var row = el("div", "code-line");
      row.appendChild(el("span", "line-no", String(i + 1)));
      var span = el("span", "line-text");

      var trimmed = line.trim();
      if (inBlockComment || trimmed.indexOf("/*") === 0) {
        span.appendChild(el("span", "tok-cmt", line));
        if (line.indexOf("/*") !== -1) inBlockComment = true;
        if (line.indexOf("*/") !== -1) inBlockComment = false;
      } else {
        var cmtIdx = line.indexOf("/*");
        if (cmtIdx !== -1) {
          appendHighlightedSegment(span, line.slice(0, cmtIdx), currentFnName);
          span.appendChild(el("span", "tok-cmt", line.slice(cmtIdx)));
          if (line.indexOf("*/", cmtIdx) === -1) inBlockComment = true;
        } else {
          appendHighlightedSegment(span, line, currentFnName);
        }
      }
      row.appendChild(span);
      frag.appendChild(row);
    }
    container.appendChild(frag);
  }

  function renderAsmTable(container, fn) {
    clearEl(container);
    var insns = fn.asm || [];
    document.getElementById("split-asm-count").textContent = insns.length + " row(s)";
    if (!insns.length) {
      container.appendChild(el("div", "empty-msg", "No disassembled instructions in this function."));
      return;
    }

    var tbl = el("table", "asm-table");
    var tbody = el("tbody");
    for (var i = 0; i < insns.length; i++) {
      var ins = insns[i];
      if (ins.truncated) {
        var trT = el("tr", "asm-trunc-row");
        var tdT = el("td", null, ins.op_str || "truncated");
        tdT.colSpan = 5;
        trT.appendChild(tdT);
        tbody.appendChild(trT);
        continue;
      }
      var tr = el("tr");
      var tdOff = el("td", "asm-off", ins.off);
      tdOff.title = ins.addr;
      tr.appendChild(tdOff);
      tr.appendChild(el("td", "asm-bytes", ins.bytes_hex));
      tr.appendChild(el("td", "asm-mnem", ins.mnemonic));

      var tdOps = el("td", "asm-ops");
      appendHighlightedSegment(tdOps, ins.op_str || "", fn.name);
      tr.appendChild(tdOps);

      var tdCmt = el("td", "asm-cmt");
      if (ins.resolved_target_name) {
        tdCmt.appendChild(document.createTextNode("; -> "));
        if (fnById[ins.resolved_target_name]) {
          var tlink = el("span", "sym-link", ins.resolved_target_name);
          tlink.title = "Navigate to " + ins.resolved_target_name;
          tlink.addEventListener("click", (function (tid) {
            return function () { selectFunction(tid, { pushHistory: true, updateHash: true }); };
          })(ins.resolved_target_name));
          tlink.addEventListener("dblclick", (function (tid) {
            return function () { selectFunction(tid, { pushHistory: true, updateHash: true }); };
          })(ins.resolved_target_name));
          tdCmt.appendChild(tlink);
        } else {
          tdCmt.appendChild(document.createTextNode(ins.resolved_target_name));
        }
      }
      tr.appendChild(tdCmt);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    container.appendChild(tbl);
  }

  // --- Client-Side Layered SVG CFG Renderer ---
  function applyCfgTransform() {
    var vp = document.getElementById("cfg-viewport");
    var t = state.cfgTransform;
    vp.setAttribute("transform", "translate(" + t.x.toFixed(2) + "," + t.y.toFixed(2) + ") scale(" + t.scale.toFixed(4) + ")");
  }

  function fitCfgView() {
    var wrap = document.getElementById("cfg-canvas-wrap");
    var cw = wrap.clientWidth || 720;
    var ch = wrap.clientHeight || 480;
    var bw = Math.max(1, state.cfgBounds.w);
    var bh = Math.max(1, state.cfgBounds.h);
    var scale = Math.min(1.15, Math.max(0.2, Math.min((cw - 40) / bw, (ch - 40) / bh)));
    var tx = (cw - bw * scale) * 0.5;
    var ty = Math.max(16, (ch - bh * scale) * 0.5);
    state.cfgTransform = { x: tx, y: ty, scale: scale };
    applyCfgTransform();
  }

  function renderCfg(fn) {
    var svg = document.getElementById("cfg-svg");
    var vp = document.getElementById("cfg-viewport");
    var SVG_NS = svg.namespaceURI;
    clearEl(vp);

    var cfg = (fn && fn.cfg) ? fn.cfg : { nodes: [], edges: [] };
    var nodes = cfg.nodes || [];
    var edges = cfg.edges || [];
    document.getElementById("cfg-stats").textContent = nodes.length + " block(s), " + edges.length + " edge(s)";

    if (!nodes.length) {
      var msg = document.createElementNS(SVG_NS, "text");
      msg.setAttribute("x", "30");
      msg.setAttribute("y", "45");
      msg.setAttribute("fill", "#9ca3af");
      msg.setAttribute("font-size", "13");
      msg.textContent = "No CFG basic blocks available for this function.";
      vp.appendChild(msg);
      state.cfgBounds = { w: 340, h: 80 };
      state.cfgTransform = { x: 20, y: 20, scale: 1 };
      applyCfgTransform();
      return;
    }

    var nodeMap = Object.create(null);
    var adj = Object.create(null);
    for (var i = 0; i < nodes.length; i++) {
      nodeMap[nodes[i].id] = nodes[i];
      adj[nodes[i].id] = [];
    }
    for (var j = 0; j < edges.length; j++) {
      var e = edges[j];
      if (nodeMap[e.src] && nodeMap[e.dst]) {
        adj[e.src].push(e.dst);
      }
    }

    // 1. Identify back-edges via DFS so topological layering stays acyclic
    var dfsState = Object.create(null); // 0=unvisited, 1=visiting, 2=done
    var backEdgeKeys = Object.create(null);
    function dfsMark(u) {
      dfsState[u] = 1;
      var succs = adj[u] || [];
      for (var k = 0; k < succs.length; k++) {
        var v = succs[k];
        if (!dfsState[v]) {
          dfsMark(v);
        } else if (dfsState[v] === 1) {
          backEdgeKeys[u + "->" + v] = true;
        }
      }
      dfsState[u] = 2;
    }
    for (var ni = 0; ni < nodes.length; ni++) {
      if (!dfsState[nodes[ni].id]) dfsMark(nodes[ni].id);
    }

    // 2. BFS discovery + longest forward-edge relaxation for clean topological layers
    var layer = Object.create(null);
    var bfsVisited = Object.create(null);
    for (var s = 0; s < nodes.length; s++) {
      var rootId = nodes[s].id;
      if (bfsVisited[rootId]) continue;
      bfsVisited[rootId] = true;
      layer[rootId] = layer[rootId] || 0;
      var q = [rootId];
      while (q.length) {
        var cur = q.shift();
        var nexts = adj[cur] || [];
        for (var nx = 0; nx < nexts.length; nx++) {
          var dst = nexts[nx];
          if (!bfsVisited[dst]) {
            bfsVisited[dst] = true;
            layer[dst] = (layer[cur] || 0) + 1;
            q.push(dst);
          }
        }
      }
    }
    for (var pass = 0; pass < nodes.length; pass++) {
      var changed = false;
      for (var ei = 0; ei < edges.length; ei++) {
        var ed = edges[ei];
        if (!nodeMap[ed.src] || !nodeMap[ed.dst]) continue;
        if (backEdgeKeys[ed.src + "->" + ed.dst]) continue;
        if ((layer[ed.dst] || 0) < (layer[ed.src] || 0) + 1) {
          layer[ed.dst] = (layer[ed.src] || 0) + 1;
          changed = true;
        }
      }
      if (!changed) break;
    }

    // 3. Measure block boxes and group by layer
    var byLayer = Object.create(null);
    var maxLayer = 0;
    var boxInfo = Object.create(null);
    for (var bi = 0; bi < nodes.length; bi++) {
      var nd = nodes[bi];
      var stmts = nd.stmts || [];
      var shownStmts = stmts.slice(0, 12);
      if (stmts.length > 12) shownStmts.push("... (+" + (stmts.length - 12) + " more)");
      var maxChars = nd.label.length + 6;
      var clippedLines = [];
      for (var li = 0; li < shownStmts.length; li++) {
        var rawLine = String(shownStmts[li]);
        var disp = rawLine.length > 58 ? rawLine.slice(0, 55) + "..." : rawLine;
        clippedLines.push({ disp: disp, full: rawLine });
        if (disp.length > maxChars) maxChars = disp.length;
      }
      var bw = Math.max(200, Math.min(440, Math.round(maxChars * 6.8 + 24)));
      var bh = 32 + Math.max(1, clippedLines.length) * 15 + 8;
      var lyr = layer[nd.id] || 0;
      if (lyr > maxLayer) maxLayer = lyr;
      if (!byLayer[lyr]) byLayer[lyr] = [];
      byLayer[lyr].push(nd.id);
      boxInfo[nd.id] = {
        node: nd,
        lines: clippedLines,
        w: bw,
        h: bh,
        x: 0,
        y: 0,
        layer: lyr,
        isEntry: bi === 0
      };
    }

    // 4. Compute x/y coordinates per layer centered around max row width
    var gapX = 44;
    var gapY = 60;
    var layerMeta = [];
    var widestRow = 0;
    for (var ly = 0; ly <= maxLayer; ly++) {
      var ids = byLayer[ly] || [];
      var rowW = 0;
      var rowH = 0;
      for (var ri = 0; ri < ids.length; ri++) {
        var b = boxInfo[ids[ri]];
        rowW += b.w;
        if (b.h > rowH) rowH = b.h;
      }
      if (ids.length > 1) rowW += gapX * (ids.length - 1);
      if (rowW > widestRow) widestRow = rowW;
      layerMeta.push({ ids: ids, w: rowW, h: rowH });
    }

    var pad = 36;
    var curY = pad;
    var maxX = widestRow + pad * 2;
    for (var ly2 = 0; ly2 <= maxLayer; ly2++) {
      var meta = layerMeta[ly2];
      if (!meta.ids.length) continue;
      var startX = pad + (widestRow - meta.w) * 0.5;
      var curX = startX;
      for (var ri2 = 0; ri2 < meta.ids.length; ri2++) {
        var bx = boxInfo[meta.ids[ri2]];
        bx.x = curX;
        bx.y = curY;
        curX += bx.w + gapX;
        if (curX + pad > maxX) maxX = curX + pad;
      }
      curY += meta.h + gapY;
    }
    state.cfgBounds = { w: maxX, h: curY + pad };

    // 5. Render edges first (under boxes)
    var outCount = Object.create(null);
    var outSeen = Object.create(null);
    for (var ec = 0; ec < edges.length; ec++) {
      var edge0 = edges[ec];
      if (boxInfo[edge0.src] && boxInfo[edge0.dst]) {
        outCount[edge0.src] = (outCount[edge0.src] || 0) + 1;
      }
    }

    var edgeColors = {
      "true": "#22c55e",
      "false": "#ef4444",
      "switch": "#3b82f6",
      "jump": "#94a3b8"
    };

    var edgeGroup = document.createElementNS(SVG_NS, "g");
    for (var ei2 = 0; ei2 < edges.length; ei2++) {
      var edge = edges[ei2];
      var srcBox = boxInfo[edge.src];
      var dstBox = boxInfo[edge.dst];
      if (!srcBox || !dstBox) continue;

      var idxOut = outSeen[edge.src] || 0;
      outSeen[edge.src] = idxOut + 1;
      var totalOut = outCount[edge.src] || 1;
      var frac = totalOut === 1 ? 0.5 : (0.25 + (0.5 * idxOut) / (totalOut - 1));
      var x1 = srcBox.x + srcBox.w * frac;
      var y1 = srcBox.y + srcBox.h;
      var x2 = dstBox.x + dstBox.w * 0.5;
      var y2 = dstBox.y;

      var kind = edgeColors[edge.kind] ? edge.kind : "jump";
      var color = edgeColors[kind];
      var path = document.createElementNS(SVG_NS, "path");
      var dStr;
      var isBack = srcBox.layer >= dstBox.layer || edge.src === edge.dst;
      if (isBack) {
        var rightReach = Math.max(srcBox.x + srcBox.w, dstBox.x + dstBox.w) + 56 + idxOut * 16;
        if (rightReach + 30 > state.cfgBounds.w) state.cfgBounds.w = rightReach + 30;
        dStr = "M " + x1 + " " + y1 + " C " + rightReach + " " + (y1 + 25) + ", " + rightReach + " " + (y2 - 25) + ", " + x2 + " " + y2;
        path.setAttribute("stroke-dasharray", "5,3");
      } else {
        var dy = Math.max(24, (y2 - y1) * 0.52);
        dStr = "M " + x1 + " " + y1 + " C " + x1 + " " + (y1 + dy) + ", " + x2 + " " + (y2 - dy) + ", " + x2 + " " + y2;
      }
      path.setAttribute("d", dStr);
      path.setAttribute("fill", "none");
      path.setAttribute("stroke", color);
      path.setAttribute("stroke-width", "1.75");
      path.setAttribute("marker-end", "url(#arrow-" + kind + ")");
      edgeGroup.appendChild(path);
    }
    vp.appendChild(edgeGroup);

    // 6. Render basic block boxes
    var nodeGroup = document.createElementNS(SVG_NS, "g");
    for (var ni2 = 0; ni2 < nodes.length; ni2++) {
      var info = boxInfo[nodes[ni2].id];
      var g = document.createElementNS(SVG_NS, "g");

      var strokeCol = info.isEntry ? "#38bdf8" : (info.node.is_return ? "#a855f7" : "#334155");
      var rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("x", String(info.x));
      rect.setAttribute("y", String(info.y));
      rect.setAttribute("width", String(info.w));
      rect.setAttribute("height", String(info.h));
      rect.setAttribute("rx", "6");
      rect.setAttribute("ry", "6");
      rect.setAttribute("fill", "#111827");
      rect.setAttribute("stroke", strokeCol);
      rect.setAttribute("stroke-width", info.isEntry || info.node.is_return ? "1.8" : "1.2");
      g.appendChild(rect);

      var hdrBg = document.createElementNS(SVG_NS, "rect");
      hdrBg.setAttribute("x", String(info.x));
      hdrBg.setAttribute("y", String(info.y));
      hdrBg.setAttribute("width", String(info.w));
      hdrBg.setAttribute("height", "24");
      hdrBg.setAttribute("rx", "6");
      hdrBg.setAttribute("ry", "6");
      hdrBg.setAttribute("fill", "#1e293b");
      g.appendChild(hdrBg);

      var hdrText = document.createElementNS(SVG_NS, "text");
      hdrText.setAttribute("x", String(info.x + 10));
      hdrText.setAttribute("y", String(info.y + 16));
      hdrText.setAttribute("fill", info.isEntry ? "#38bdf8" : (info.node.is_return ? "#c084fc" : "#e5e7eb"));
      hdrText.setAttribute("font-family", "monospace");
      hdrText.setAttribute("font-size", "11.5");
      hdrText.setAttribute("font-weight", "700");
      hdrText.textContent = info.node.label + (info.node.is_return ? " [RET]" : "");
      g.appendChild(hdrText);

      if (info.lines.length) {
        for (var lidx = 0; lidx < info.lines.length; lidx++) {
          var lineObj = info.lines[lidx];
          var txt = document.createElementNS(SVG_NS, "text");
          txt.setAttribute("x", String(info.x + 10));
          txt.setAttribute("y", String(info.y + 40 + lidx * 15));
          txt.setAttribute("fill", "#cbd5e1");
          txt.setAttribute("font-family", "monospace");
          txt.setAttribute("font-size", "11");
          txt.textContent = lineObj.disp;
          if (lineObj.full !== lineObj.disp) {
            var ttl = document.createElementNS(SVG_NS, "title");
            ttl.textContent = lineObj.full;
            txt.appendChild(ttl);
          }
          g.appendChild(txt);
        }
      } else {
        var emptyTxt = document.createElementNS(SVG_NS, "text");
        emptyTxt.setAttribute("x", String(info.x + 10));
        emptyTxt.setAttribute("y", String(info.y + 40));
        emptyTxt.setAttribute("fill", "#6b7280");
        emptyTxt.setAttribute("font-family", "monospace");
        emptyTxt.setAttribute("font-size", "11");
        emptyTxt.textContent = "(empty block)";
        g.appendChild(emptyTxt);
      }

      nodeGroup.appendChild(g);
    }
    vp.appendChild(nodeGroup);

    fitCfgView();
  }

  // --- Right Inspector ---
  function renderInspector(fn) {
    var container = document.getElementById("inspector-scroll");
    clearEl(container);
    if (!fn) {
      container.appendChild(el("div", "empty-msg", "Select a function to inspect."));
      return;
    }

    // 1. Provenance
    var provCard = el("div", "card");
    provCard.appendChild(el("div", "card-title", "Provenance"));
    var ptbl = el("table", "kv-table");
    var provRows = [
      ["Name", fn.name],
      ["Flat Addr", fn.flat_addr],
      ["Region", fn.region_id + " (" + (fn.overlay_id === null ? "resident" : "overlay " + fn.overlay_id) + ")"],
      ["Orig Seg:Off", fn.orig_seg + ":" + fn.orig_off],
      ["Size", fn.size + " bytes"],
      ["Observed DS", fn.observed_ds || "none"],
      ["Runtime Helper", fn.runtime_helper ? (fn.runtime_helper + " (" + (fn.runtime_category || "-") + ")") : "none"]
    ];
    for (var i = 0; i < provRows.length; i++) {
      var tr = el("tr");
      tr.appendChild(el("th", null, provRows[i][0]));
      tr.appendChild(el("td", null, provRows[i][1]));
      ptbl.appendChild(tr);
    }
    provCard.appendChild(ptbl);
    container.appendChild(provCard);

    // 2. ABI & Frame
    var abiCard = el("div", "card");
    abiCard.appendChild(el("div", "card-title", "ABI & Stack Frame"));
    var atbl = el("table", "kv-table");
    var abiRows = [
      ["Convention", fn.calling_convention + " (" + (fn.is_far ? "far" : "near") + ")"],
      ["Cleanup", fn.stack_cleanup_bytes + " B"],
      ["BP Frame", fn.has_bp_frame ? "yes" : "no"],
      ["Nested", fn.is_nested ? "yes (static link)" : "no"],
      ["Return Type", fn.return_type]
    ];
    for (var j = 0; j < abiRows.length; j++) {
      var atr = el("tr");
      atr.appendChild(el("th", null, abiRows[j][0]));
      atr.appendChild(el("td", null, abiRows[j][1]));
      atbl.appendChild(atr);
    }
    abiCard.appendChild(atbl);

    if (fn.params && fn.params.length) {
      abiCard.appendChild(el("div", "mem-bar-title", "Parameters (" + fn.params.length + ")"));
      var pt = el("table", "data-table");
      for (var pi = 0; pi < fn.params.length; pi++) {
        var pm = fn.params[pi];
        var pr = el("tr");
        pr.appendChild(el("td", null, pm.name));
        pr.appendChild(el("td", null, pm.type_hint));
        pr.appendChild(el("td", null, "[bp+" + pm.bp_offset + "]"));
        pt.appendChild(pr);
      }
      abiCard.appendChild(pt);
    }
    if (fn.locals && fn.locals.length) {
      var lTitle = el("div", "mem-bar-title", "Locals (" + fn.locals.length + ")");
      lTitle.style.marginTop = "8px";
      abiCard.appendChild(lTitle);
      var lt = el("table", "data-table");
      for (var li = 0; li < fn.locals.length; li++) {
        var lv = fn.locals[li];
        var lr = el("tr");
        lr.appendChild(el("td", null, lv.name));
        lr.appendChild(el("td", null, lv.type_hint));
        lr.appendChild(el("td", null, "[bp" + lv.bp_offset + "]"));
        lt.appendChild(lr);
      }
      abiCard.appendChild(lt);
    }
    container.appendChild(abiCard);

    // 3. Rounding & Trace Notes
    var notesCard = el("div", "card");
    notesCard.appendChild(el("div", "card-title", "Rounding & Trace Notes"));
    var hasNotes = false;
    if (fn.rounding_idioms && fn.rounding_idioms.length) {
      hasNotes = true;
      for (var rni = 0; rni < fn.rounding_idioms.length; rni++) {
        var rn = fn.rounding_idioms[rni];
        var rRow = el("div", "str-item");
        rRow.style.cursor = "default";
        rRow.appendChild(el("span", "badge badge-amber", rn.idiom || "rounding"));
        rRow.appendChild(el("div", "xref-meta", rn.formula || ""));
        notesCard.appendChild(rRow);
      }
    }
    if (fn.indirect_accesses && fn.indirect_accesses.length) {
      hasNotes = true;
      for (var iai = 0; iai < fn.indirect_accesses.length; iai++) {
        var ia = fn.indirect_accesses[iai];
        var iRow = el("div", "str-item");
        iRow.style.cursor = "default";
        iRow.appendChild(el("span", "badge badge-green", ia.label || "trace"));
        var offHex = typeof ia.effective_offset === "number" ? ("0x" + ia.effective_offset.toString(16).toUpperCase()) : String(ia.effective_offset);
        iRow.appendChild(el("div", "xref-meta", (ia.expr || "") + " -> data+" + offHex + " (" + (ia.dump_id || "trace") + " seq=" + (ia.seq !== undefined && ia.seq !== null ? ia.seq : "-") + ")"));
        notesCard.appendChild(iRow);
      }
    }
    if (fn.strings && fn.strings.length) {
      hasNotes = true;
      for (var sti = 0; sti < fn.strings.length; sti++) {
        var st = fn.strings[sti];
        var sRow = el("div", "str-item");
        sRow.appendChild(el("span", "badge badge-amber", st.kind + " " + st.data_offset));
        sRow.appendChild(el("div", "str-val", '"' + st.value + '"'));
        sRow.addEventListener("click", (function (val) {
          return function () {
            state.stringQuery = val;
            document.getElementById("string-filter").value = val;
            switchLeftTab("strings");
            renderStringsTab();
          };
        })(st.value));
        notesCard.appendChild(sRow);
      }
    }
    if (!hasNotes) {
      notesCard.appendChild(el("div", "empty-msg", "No rounding idioms, trace accesses, or string refs."));
    }
    container.appendChild(notesCard);

    // 4. Callers
    var callersCard = el("div", "card");
    callersCard.appendChild(el("div", "card-title", "Callers (" + (fn.callers || []).length + ")"));
    if (!fn.callers || !fn.callers.length) {
      callersCard.appendChild(el("div", "empty-msg", "No static callers recorded."));
    } else {
      for (var ci = 0; ci < fn.callers.length; ci++) {
        callersCard.appendChild(buildXrefButton(fn.callers[ci]));
      }
    }
    container.appendChild(callersCard);

    // 5. Callees
    var calleesCard = el("div", "card");
    calleesCard.appendChild(el("div", "card-title", "Callees (" + (fn.callees || []).length + ")"));
    if (!fn.callees || !fn.callees.length) {
      calleesCard.appendChild(el("div", "empty-msg", "No static callees recorded."));
    } else {
      for (var cli = 0; cli < fn.callees.length; cli++) {
        calleesCard.appendChild(buildXrefButton(fn.callees[cli]));
      }
    }
    container.appendChild(calleesCard);
  }

  function buildXrefButton(xref) {
    var btn = el("button", "xref-btn");
    btn.type = "button";
    var left = el("div");
    left.appendChild(el("div", "xref-name", xref.name));
    left.appendChild(el("div", "xref-meta", xref.flat_addr + " " + xref.provenance));
    btn.appendChild(left);
    var kindCls = xref.kind === "thunk_call" ? "badge badge-purple" : "badge";
    btn.appendChild(el("span", kindCls, xref.kind));
    btn.addEventListener("click", function () {
      selectFunction(xref.name, { pushHistory: true, updateHash: true });
    });
    return btn;
  }

  // --- Center Workspace Update ---
  function renderActiveFunction() {
    var fn = state.activeFnId ? fnById[state.activeFnId] : null;
    if (!fn) {
      document.getElementById("hdr-fn-name").textContent = "No functions";
      document.getElementById("hdr-fn-prov").textContent = "-";
      document.getElementById("hdr-fn-addr").textContent = "-";
      document.getElementById("hdr-fn-size").textContent = "0 B";
      document.getElementById("hdr-fn-sig").textContent = "";
      renderInspector(null);
      renderCfg(null);
      return;
    }

    document.getElementById("hdr-fn-name").textContent = fn.name;
    document.getElementById("hdr-fn-prov").textContent = fn.provenance;
    document.getElementById("hdr-fn-addr").textContent = fn.flat_addr;
    document.getElementById("hdr-fn-size").textContent = fn.size + " B";
    var paramList = (fn.params || []).map(function (p) { return p.type_hint + " " + p.name; }).join(", ") || "void";
    document.getElementById("hdr-fn-sig").textContent = fn.return_type + " " + fn.name + "(" + paramList + ")";

    renderAsmTable(document.getElementById("split-asm-scroll"), fn);
    renderCodeLines(document.getElementById("split-c-scroll"), fn.c_code, fn.name);
    renderCodeLines(document.getElementById("full-c-scroll"), fn.c_code, fn.name);
    renderCodeLines(
      document.getElementById("full-pascal-scroll"),
      fn.pascal_code || "{ Pascal pseudocode not generated for this export. }",
      fn.name
    );
    renderCfg(fn);
    renderInspector(fn);
  }

  // --- Navigation & History ---
  function updateHistoryButtons() {
    document.getElementById("btn-back").disabled = state.historyIdx <= 0;
    document.getElementById("btn-fwd").disabled = state.historyIdx >= state.history.length - 1;
  }

  function selectFunction(selector, opts) {
    opts = opts || {};
    var fn = fnById[selector] || fnByAddr[String(selector).toLowerCase()];
    if (!fn) return;
    if (opts.pushHistory && state.history[state.historyIdx] !== fn.id) {
      state.history = state.history.slice(0, state.historyIdx + 1);
      state.history.push(fn.id);
      state.historyIdx = state.history.length - 1;
    }
    state.activeFnId = fn.id;
    updateHistoryButtons();

    if (opts.updateHash) {
      var targetHash = "#fn=" + encodeURIComponent(fn.id);
      if (window.location.hash !== targetHash) {
        state.suppressHash = true;
        window.location.hash = targetHash;
      }
    }

    renderFunctionList();
    renderActiveFunction();

    var activeItem = document.querySelector(".fn-item.active");
    if (activeItem && activeItem.scrollIntoView) {
      activeItem.scrollIntoView({ block: "nearest" });
    }
  }

  function goBack() {
    if (state.historyIdx > 0) {
      state.historyIdx -= 1;
      selectFunction(state.history[state.historyIdx], { pushHistory: false, updateHash: true });
    }
  }

  function goForward() {
    if (state.historyIdx < state.history.length - 1) {
      state.historyIdx += 1;
      selectFunction(state.history[state.historyIdx], { pushHistory: false, updateHash: true });
    }
  }

  function switchLeftTab(tabName) {
    state.activeLeftTab = tabName;
    var btns = document.querySelectorAll("#left-tabs .tab-btn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle("active", btns[i].dataset.tab === tabName);
    }
    var panes = document.querySelectorAll(".sidebar-body .tab-pane");
    for (var j = 0; j < panes.length; j++) {
      panes[j].classList.toggle("active", panes[j].id === "tab-" + tabName);
    }
  }

  function switchView(viewName) {
    state.activeView = viewName;
    var btns = document.querySelectorAll("#view-tabs .tab-btn");
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle("active", btns[i].dataset.view === viewName);
    }
    var panes = document.querySelectorAll(".center-content .view-pane");
    for (var j = 0; j < panes.length; j++) {
      panes[j].classList.toggle("active", panes[j].id === "view-" + viewName);
    }
    if (viewName === "cfg") {
      fitCfgView();
    }
  }

  function copyText(text, btn) {
    if (!text) return;
    var orig = btn.textContent;
    function markCopied() {
      btn.textContent = "Copied!";
      setTimeout(function () { btn.textContent = orig; }, 1200);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, function () {
        fallbackCopy(text, markCopied);
      });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function fallbackCopy(text, onDone) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      if (document.execCommand("copy")) onDone();
    } catch (e) {
      // ignore
    }
    document.body.removeChild(ta);
  }

  // --- Wire Events ---
  document.getElementById("btn-back").addEventListener("click", goBack);
  document.getElementById("btn-fwd").addEventListener("click", goForward);

  var leftTabBtns = document.querySelectorAll("#left-tabs .tab-btn");
  for (var lti = 0; lti < leftTabBtns.length; lti++) {
    leftTabBtns[lti].addEventListener("click", function () {
      switchLeftTab(this.dataset.tab);
    });
  }

  var viewTabBtns = document.querySelectorAll("#view-tabs .tab-btn");
  for (var vti = 0; vti < viewTabBtns.length; vti++) {
    viewTabBtns[vti].addEventListener("click", function () {
      switchView(this.dataset.view);
    });
  }

  document.getElementById("overlay-filter").addEventListener("change", function () {
    state.overlayFilter = this.value;
    renderFunctionList();
  });

  var searchInput = document.getElementById("global-search");
  searchInput.addEventListener("input", function () {
    state.searchQuery = this.value;
    if (state.activeLeftTab !== "functions") switchLeftTab("functions");
    renderFunctionList();
  });
  searchInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      var hits = getFilteredFunctions();
      if (hits.length) selectFunction(hits[0].id, { pushHistory: true, updateHash: true });
    } else if (ev.key === "Escape") {
      searchInput.blur();
    }
  });

  document.getElementById("string-filter").addEventListener("input", function () {
    state.stringQuery = this.value;
    renderStringsTab();
  });

  document.getElementById("btn-copy-split-c").addEventListener("click", function () {
    var fn = state.activeFnId ? fnById[state.activeFnId] : null;
    if (fn) copyText(fn.c_code, this);
  });
  document.getElementById("btn-copy-c").addEventListener("click", function () {
    var fn = state.activeFnId ? fnById[state.activeFnId] : null;
    if (fn) copyText(fn.c_code, this);
  });
  document.getElementById("btn-copy-pas").addEventListener("click", function () {
    var fn = state.activeFnId ? fnById[state.activeFnId] : null;
    if (fn && fn.pascal_code) copyText(fn.pascal_code, this);
  });

  // CFG Pan & Zoom
  var cfgWrap = document.getElementById("cfg-canvas-wrap");
  var dragging = false;
  var dragStart = { x: 0, y: 0, tx: 0, ty: 0 };

  cfgWrap.addEventListener("mousedown", function (ev) {
    if (ev.button !== 0) return;
    dragging = true;
    dragStart = { x: ev.clientX, y: ev.clientY, tx: state.cfgTransform.x, ty: state.cfgTransform.y };
  });
  window.addEventListener("mousemove", function (ev) {
    if (!dragging) return;
    state.cfgTransform.x = dragStart.tx + (ev.clientX - dragStart.x);
    state.cfgTransform.y = dragStart.ty + (ev.clientY - dragStart.y);
    applyCfgTransform();
  });
  window.addEventListener("mouseup", function () {
    dragging = false;
  });
  cfgWrap.addEventListener("wheel", function (ev) {
    ev.preventDefault();
    var rect = cfgWrap.getBoundingClientRect();
    var cx = ev.clientX - rect.left;
    var cy = ev.clientY - rect.top;
    var factor = ev.deltaY < 0 ? 1.12 : 0.89;
    var oldScale = state.cfgTransform.scale;
    var newScale = Math.max(0.15, Math.min(3.5, oldScale * factor));
    var ratio = newScale / oldScale;
    state.cfgTransform.x = cx - (cx - state.cfgTransform.x) * ratio;
    state.cfgTransform.y = cy - (cy - state.cfgTransform.y) * ratio;
    state.cfgTransform.scale = newScale;
    applyCfgTransform();
  }, { passive: false });

  document.getElementById("cfg-zoom-in").addEventListener("click", function () {
    state.cfgTransform.scale = Math.min(3.5, state.cfgTransform.scale * 1.2);
    applyCfgTransform();
  });
  document.getElementById("cfg-zoom-out").addEventListener("click", function () {
    state.cfgTransform.scale = Math.max(0.15, state.cfgTransform.scale * 0.82);
    applyCfgTransform();
  });
  document.getElementById("cfg-zoom-reset").addEventListener("click", function () {
    state.cfgTransform = { x: 24, y: 24, scale: 1 };
    applyCfgTransform();
  });
  document.getElementById("cfg-fit").addEventListener("click", fitCfgView);

  // Keyboard shortcuts
  window.addEventListener("keydown", function (ev) {
    var tag = document.activeElement ? document.activeElement.tagName : "";
    var isInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (!isInput && ev.key === "/") {
      ev.preventDefault();
      searchInput.focus();
      searchInput.select();
    } else if (ev.altKey && ev.key === "ArrowLeft") {
      ev.preventDefault();
      goBack();
    } else if (ev.altKey && ev.key === "ArrowRight") {
      ev.preventDefault();
      goForward();
    }
  });

  window.addEventListener("hashchange", function () {
    if (state.suppressHash) {
      state.suppressHash = false;
      return;
    }
    var h = window.location.hash || "";
    var m = h.match(/^#fn=(.+)$/);
    if (m) {
      var target = decodeURIComponent(m[1]);
      if (fnById[target] || fnByAddr[target.toLowerCase()]) {
        selectFunction(target, { pushHistory: true, updateHash: false });
      }
    }
  });

  // --- Initial Render ---
  renderTopbar();
  populateOverlayFilter();
  renderMemoryTab();
  renderStringsTab();
  renderTypesTab();

  var initialFn = null;
  var hashMatch = (window.location.hash || "").match(/^#fn=(.+)$/);
  if (hashMatch) {
    var cand = decodeURIComponent(hashMatch[1]);
    if (fnById[cand] || fnByAddr[cand.toLowerCase()]) initialFn = cand;
  }
  if (!initialFn && PAYLOAD.metadata && PAYLOAD.metadata.entry_point) {
    var epName = PAYLOAD.metadata.entry_point.function_name;
    if (epName && fnById[epName]) initialFn = epName;
  }
  if (!initialFn && functions.length) {
    initialFn = functions[0].id;
  }

  if (initialFn) {
    selectFunction(initialFn, { pushHistory: true, updateHash: false });
  } else {
    renderFunctionList();
    renderActiveFunction();
  }
})();
</script>
</body>
</html>
"""


def export_html_workbench(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    out_path: str | Path,
    *,
    title: str | None = None,
    include_pascal: bool = True,
    type_report: Any | None = None,
) -> dict[str, Any]:
    """Export a self-contained single-file HTML5 reverse-engineering workbench."""
    out_file = Path(out_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    source_name = Path(program.image.source_path).name if program.image.source_path else "dos16re"
    resolved_title = title or f"dos16re Workbench - {source_name}"

    payload = _build_workbench_payload(
        program,
        xref_db,
        functions,
        title=resolved_title,
        include_pascal=include_pascal,
        type_report=type_report,
    )

    payload_json = (
        json.dumps(payload)
        .replace("</", "<\\/")
        .replace("<!--", "\\u003c!--")
    )

    html_doc = (
        _WORKBENCH_HTML_TEMPLATE
        .replace("__TITLE__", html.escape(resolved_title, quote=True))
        .replace("__PAYLOAD_JSON__", payload_json)
    )
    out_file.write_text(html_doc, encoding="utf-8")

    return {
        "out_path": str(out_file),
        "size_bytes": out_file.stat().st_size,
        "function_count": len(payload["functions"]),
        "overlay_count": len(payload["memory_map"]["overlays"]),
        "string_count": len(payload["strings"]),
    }


__all__ = ["export_html_workbench"]
