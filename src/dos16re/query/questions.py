"""Behavioural query engine: who-writes, reachable, gate, strings --show-sites, and watch-run."""

from __future__ import annotations

import struct
from collections import deque
from typing import Any

from dos16re.abi.runtime_sigs import RuntimeSignatureMatcher
from dos16re.decompile.ir import (
    Assign,
    BinOp,
    CallExpr,
    CallStmt,
    CondJump,
    Const,
    Expr,
    IRFunction,
    MemLoad,
    MemStore,
    Var,
)
from dos16re.decompile.lifter import lift_function
from dos16re.decompile.optimize import optimize_ir
from dos16re.decompile.structuring import negate_cond
from dos16re.disasm16 import disasm_one_16
from dos16re.emu.oracle import Dos16Oracle
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo


def _field_map(program: FlattenedProgram) -> dict[int, str]:
    """Map data_offset -> human-readable `Struct.field` (or symbol name)."""
    out: dict[int, str] = {}
    for sym_name, sym_info in program.image.symbols.items():
        if sym_info.get("kind") == "data":
            off_r = sym_info.get("offset", 0)
            off = int(off_r, 16) if isinstance(off_r, str) else int(off_r)
            if sym_info.get("struct") and sym_info.get("field"):
                out[off] = f"{sym_info['struct']}.{sym_info['field']}"
            else:
                out[off] = sym_name
    return out


def _containing_function(flat_addr: int, functions: dict[int, FunctionInfo]) -> FunctionInfo | None:
    for f in functions.values():
        if f.flat_addr <= flat_addr < f.flat_addr + f.size:
            return f
    return None


def parse_seg_off(spec: str, default_ds: int) -> tuple[int, int]:
    """Parse `DS:3B58`, `2000:3B58`, or `0x3B58` into `(seg, off)`."""
    s = spec.strip()
    if ":" in s:
        seg_s, off_s = s.split(":", 1)
        seg_u = seg_s.strip().upper()
        seg = default_ds if seg_u == "DS" else int(seg_s.strip(), 16)
        off = int(off_s.strip(), 16)
        return seg, off
    off = int(s, 16) if s.lower().startswith("0x") else int(s, 16)
    return default_ds, off


# ---------------------------------------------------------------------------
# 1. `who-writes <seg:off | DS:off>`
# ---------------------------------------------------------------------------

def _expected_struct_displacements(program: FlattenedProgram, off: int) -> set[int]:
    """Return any known struct field displacement(s) for data offset `off` from symbol metadata."""
    disps: set[int] = set()
    for _sym_name, sym_info in program.image.symbols.items():
        if sym_info.get("kind") != "data":
            continue
        off_r = sym_info.get("offset", 0)
        s_off = int(off_r, 16) if isinstance(off_r, str) else int(off_r)
        if s_off != off:
            continue
        base_r = sym_info.get("struct_base")
        if base_r is not None:
            s_base = int(base_r, 16) if isinstance(base_r, str) else int(base_r)
            disps.add((off - s_base) & 0xFFFF)
    return disps


def _rank_indirect_write_candidate(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    fn: FunctionInfo | None,
    insn_addr: int,
    target_off: int,
    field_label: str,
    expected_disps: set[int],
    reader_overlays: dict[int | None, list[str]],
    reader_funcs: set[int],
) -> tuple[int, list[str], str | None, int | None]:
    """Score and explain a static unresolved indirect write candidate against `DS:target_off`."""
    score = 0
    reasons: list[str] = []
    base_reg: str | None = None
    disp: int | None = None

    insn = xref_db.insn_by_flat_addr.get(insn_addr)
    if insn is not None:
        dec = disasm_one_16(insn.raw_bytes, 0, detail=True)
        for op in dec.operands:
            if op.kind == "mem" and (op.mem_base or op.mem_index):
                base_reg = (op.mem_base or op.mem_index).lower()
                disp = op.mem_disp
                break

    # 1. Check backwards within the same function/region for `mov <base_reg>, imm16` near/exact to target_off
    if insn is not None and base_reg:
        reg_insns = xref_db.instructions_by_region.get(insn.region_id, [])
        idx_cur = -1
        for i, ri in enumerate(reg_insns):
            if ri.flat_addr == insn_addr:
                idx_cur = i
                break
        if idx_cur > 0:
            min_addr = fn.flat_addr if fn else 0
            for back in range(idx_cur - 1, max(-1, idx_cur - 16), -1):
                prev = reg_insns[back]
                if prev.flat_addr < min_addr:
                    break
                pdec = disasm_one_16(prev.raw_bytes, 0, detail=True)
                if len(pdec.operands) >= 2 and pdec.operands[0].kind == "reg" and pdec.operands[0].text.lower() == base_reg:
                    if prev.mnemonic == "mov" and pdec.operands[1].kind == "imm" and pdec.operands[1].imm is not None:
                        imm = pdec.operands[1].imm & 0xFFFF
                        d_val = disp or 0
                        eff = (imm + d_val) & 0xFFFF
                        if eff == target_off:
                            score += 100
                            reasons.append(
                                f"exact base+disp match: {base_reg}=0x{imm:04X} + 0x{d_val & 0xFFFF:X} == 0x{target_off:04X}"
                            )
                        elif abs(eff - target_off) <= 0x100 or abs(imm - target_off) <= 0x100:
                            score += 50
                            reasons.append(
                                f"base register {base_reg} loaded near target (0x{imm:04X} vs 0x{target_off:04X})"
                            )
                    break

    # 2. Matching register-relative displacement
    if disp is not None:
        if disp in expected_disps:
            score += 35
            reasons.append(f"matching displacement +0x{disp:02X} for {field_label}")
        elif disp > 0 and ((target_off - disp) & 0xF) == 0:
            score += 15
            reasons.append(f"paragraph-aligned displacement +0x{disp:02X} for 0x{target_off:04X}")

    # 3. Same function / same overlay as known readers of `DS:target_off`
    cand_ovl = fn.overlay_id if fn is not None else program.provenance_for_flat_addr(insn_addr)[0]
    if fn is not None and fn.flat_addr in reader_funcs:
        score += 40
        reasons.append(f"same function as known reader ({fn.name})")
    elif cand_ovl in reader_overlays:
        rnames = ", ".join(sorted(set(reader_overlays[cand_ovl]))[:3])
        score += 25
        reasons.append(f"same overlay as known reader ({rnames})")

    return score, reasons, base_reg, disp


_PROP_REGS = {"ax", "bx", "cx", "dx", "si", "di"}


def _propagate_regs_in_function(
    fn: FunctionInfo,
    xref_db: XRefDatabase,
    *,
    init_regs: dict[str, int] | None = None,
    param_vals: dict[int, int] | None = None,
) -> dict[int, dict[str, int]]:
    """Lightweight intra-procedural constant propagation for 16-bit base/index registers (DI, SI, BX, AX..DX)."""
    reg_insns = xref_db.instructions_by_region.get(fn.region_id, [])
    fn_end = fn.flat_addr + fn.size
    fn_insns = [i for i in reg_insns if fn.flat_addr <= i.flat_addr < fn_end]
    state: dict[str, int] = {k: v & 0xFFFF for k, v in (init_regs or {}).items() if k in _PROP_REGS}
    pvals = param_vals or {}
    before_map: dict[int, dict[str, int]] = {}

    for insn in fn_insns:
        before_map[insn.flat_addr] = dict(state)
        mn = insn.mnemonic.lower()
        dec = disasm_one_16(insn.raw_bytes, 0, detail=True)
        ops = dec.operands

        if mn == "mov" and len(ops) == 2 and ops[0].kind == "reg":
            dst = ops[0].text.lower()
            if dst in _PROP_REGS:
                if ops[1].kind == "imm" and ops[1].imm is not None:
                    state[dst] = ops[1].imm & 0xFFFF
                elif ops[1].kind == "reg" and ops[1].text.lower() in state:
                    state[dst] = state[ops[1].text.lower()]
                elif (
                    ops[1].kind == "mem"
                    and ops[1].mem_base.lower() == "bp"
                    and not ops[1].mem_index
                    and ops[1].mem_disp in pvals
                ):
                    state[dst] = pvals[ops[1].mem_disp] & 0xFFFF
                else:
                    state.pop(dst, None)
        elif mn == "lea" and len(ops) == 2 and ops[0].kind == "reg" and ops[1].kind == "mem":
            dst = ops[0].text.lower()
            if dst in _PROP_REGS:
                b = ops[1].mem_base.lower()
                if not b and not ops[1].mem_index:
                    state[dst] = ops[1].mem_disp & 0xFFFF
                elif b in state and not ops[1].mem_index:
                    state[dst] = (state[b] + ops[1].mem_disp) & 0xFFFF
                else:
                    state.pop(dst, None)
        elif mn == "add" and len(ops) == 2 and ops[0].kind == "reg":
            dst = ops[0].text.lower()
            if dst in state:
                if ops[1].kind == "imm" and ops[1].imm is not None:
                    state[dst] = (state[dst] + ops[1].imm) & 0xFFFF
                elif ops[1].kind == "reg" and ops[1].text.lower() in state:
                    state[dst] = (state[dst] + state[ops[1].text.lower()]) & 0xFFFF
                else:
                    state.pop(dst, None)
        elif mn == "sub" and len(ops) == 2 and ops[0].kind == "reg":
            dst = ops[0].text.lower()
            if ops[1].kind == "reg" and ops[1].text.lower() == dst:
                state[dst] = 0
            elif dst in state:
                if ops[1].kind == "imm" and ops[1].imm is not None:
                    state[dst] = (state[dst] - ops[1].imm) & 0xFFFF
                elif ops[1].kind == "reg" and ops[1].text.lower() in state:
                    state[dst] = (state[dst] - state[ops[1].text.lower()]) & 0xFFFF
                else:
                    state.pop(dst, None)
        elif mn == "xor" and len(ops) == 2 and ops[0].kind == "reg":
            dst = ops[0].text.lower()
            if ops[1].kind == "reg" and ops[1].text.lower() == dst:
                state[dst] = 0
            elif dst in _PROP_REGS:
                state.pop(dst, None)
        elif mn == "inc" and len(ops) == 1 and ops[0].kind == "reg":
            dst = ops[0].text.lower()
            if dst in state:
                state[dst] = (state[dst] + 1) & 0xFFFF
        elif mn == "dec" and len(ops) == 1 and ops[0].kind == "reg":
            dst = ops[0].text.lower()
            if dst in state:
                state[dst] = (state[dst] - 1) & 0xFFFF
        elif mn in ("pop", "xchg", "and", "or", "shl", "shr", "sar", "imul", "mul", "div", "idiv"):
            if ops and ops[0].kind == "reg":
                state.pop(ops[0].text.lower(), None)

    return before_map


def _extract_caller_push_params(
    caller_fn: FunctionInfo,
    call_insn_addr: int,
    callee_is_far: bool,
    xref_db: XRefDatabase,
) -> dict[int, int]:
    """Extract constant `push imm16` arguments right before `call_insn_addr` mapped to `[bp + off]`."""
    reg_insns = xref_db.instructions_by_region.get(caller_fn.region_id, [])
    idx_c = -1
    for i, ri in enumerate(reg_insns):
        if ri.flat_addr == call_insn_addr:
            idx_c = i
            break
    if idx_c <= 0:
        return {}
    pushed: list[int] = []
    for back in range(idx_c - 1, max(-1, idx_c - 8), -1):
        prev = reg_insns[back]
        if prev.flat_addr < caller_fn.flat_addr:
            break
        if prev.mnemonic.lower() == "push":
            dec = disasm_one_16(prev.raw_bytes, 0, detail=True)
            if dec.operands and dec.operands[0].kind == "imm" and dec.operands[0].imm is not None:
                pushed.append(dec.operands[0].imm & 0xFFFF)
            else:
                break
        elif prev.mnemonic.lower() in ("call", "lcall", "jmp", "ljmp", "ret", "retf"):
            break
    # Last pushed value sits at lowest `[bp + base_off]` (`+6` for far, `+4` for near)
    base_off = 6 if callee_is_far else 4
    return {base_off + idx * 2: val for idx, val in enumerate(pushed)}


def _resolve_static_const_prop_accesses(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    target_off: int,
    *,
    width: int = 1,
    access_kind: str = "write",
) -> dict[int, dict[str, Any]]:
    """Resolve indirect `[di/si/bx+disp]` accesses via intra- and inter-procedural constant propagation."""
    wanted_xref = "indirect_write" if access_kind == "write" else "indirect_read"
    lo_off = target_off & 0xFFFF
    hi_off = (target_off + max(1, width)) & 0xFFFF

    def _in_range(eff: int) -> bool:
        return lo_off <= eff < hi_off

    # Group unresolved indirect xrefs by containing function
    indirects_by_fn: dict[int, list[tuple[int, str, int]]] = {}
    for xr in xref_db.xrefs:
        if xr.kind == wanted_xref and xr.to_addr == 0:
            fn = _containing_function(xr.from_addr, functions)
            if fn is None:
                continue
            insn = xref_db.insn_by_flat_addr.get(xr.from_addr)
            if insn is None:
                continue
            dec = disasm_one_16(insn.raw_bytes, 0, detail=True)
            for op in dec.operands:
                if op.kind == "mem" and (op.mem_base or op.mem_index):
                    breg = (op.mem_base or op.mem_index).lower()
                    if breg in ("di", "si", "bx"):
                        indirects_by_fn.setdefault(fn.flat_addr, []).append((xr.from_addr, breg, op.mem_disp))
                    break

    if not indirects_by_fn:
        return {}

    # Intra-procedural propagation cache
    intra_cache: dict[int, dict[int, dict[str, int]]] = {}
    resolved: dict[int, dict[str, Any]] = {}

    for fn_addr, items in indirects_by_fn.items():
        fn = functions[fn_addr]
        bmap = _propagate_regs_in_function(fn, xref_db)
        intra_cache[fn_addr] = bmap
        for insn_addr, breg, disp in items:
            regs_here = bmap.get(insn_addr, {})
            if breg in regs_here:
                bval = regs_here[breg]
                eff = (bval + disp) & 0xFFFF
                if _in_range(eff):
                    resolved[insn_addr] = {
                        "base_reg": breg,
                        "base_value": bval,
                        "displacement": disp,
                        "effective_offset": eff,
                        "proof": f"intra-procedural const-prop: {breg}=0x{bval:04X} + 0x{disp & 0xFFFF:X} == DS:0x{eff:04X}",
                    }

    # Inter-procedural propagation from visible callers for any still-unresolved indirects
    for fn_addr, items in indirects_by_fn.items():
        pending = [it for it in items if it[0] not in resolved]
        if not pending:
            continue
        fn = functions[fn_addr]
        for xr in xref_db.xrefs_to(fn_addr):
            if xr.kind not in ("call", "thunk_call"):
                continue
            caller = _containing_function(xr.from_addr, functions)
            if caller is None:
                continue
            if caller.flat_addr not in intra_cache:
                intra_cache[caller.flat_addr] = _propagate_regs_in_function(caller, xref_db)
            caller_regs = intra_cache[caller.flat_addr].get(xr.from_addr, {})
            caller_params = _extract_caller_push_params(caller, xr.from_addr, fn.is_far, xref_db)
            if not caller_regs and not caller_params:
                continue
            inter_map = _propagate_regs_in_function(fn, xref_db, init_regs=caller_regs, param_vals=caller_params)
            for insn_addr, breg, disp in pending:
                if insn_addr in resolved:
                    continue
                regs_here = inter_map.get(insn_addr, {})
                if breg in regs_here:
                    bval = regs_here[breg]
                    eff = (bval + disp) & 0xFFFF
                    if _in_range(eff):
                        resolved[insn_addr] = {
                            "base_reg": breg,
                            "base_value": bval,
                            "displacement": disp,
                            "effective_offset": eff,
                            "proof": (
                                f"inter-procedural const-prop via caller {caller.name}: "
                                f"{breg}=0x{bval:04X} + 0x{disp & 0xFFFF:X} == DS:0x{eff:04X}"
                            ),
                        }

    return resolved


def query_who_writes(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    target_spec: str,
    *,
    width: int = 1,
    top: int | None = None,
) -> dict[str, Any]:
    """Find every instruction that can write to `target_spec` (trace + static direct + const-prop + ranked/grouped candidates)."""
    seg, off = parse_seg_off(target_spec, program.data_region.runtime_segment)
    w_len = max(1, int(width))
    target_flat = program.data_flat_addr(off)
    if target_flat is None:
        target_flat = program.data_region.flat_base + off
    target_flats = {program.data_region.flat_base + ((off + d) & 0xFFFF) for d in range(w_len)}
    target_offs = {(off + d) & 0xFFFF for d in range(w_len)}

    fmap = _field_map(program)
    field_label = fmap.get(off, f"DS:0x{off:04X}")
    expected_disps = _expected_struct_displacements(program, off)

    # Identify known readers of `target_flats` so static indirect write candidates can be ranked by co-locality
    reader_overlays: dict[int | None, list[str]] = {}
    reader_funcs: set[int] = set()
    for xr in xref_db.xrefs:
        if xr.kind in ("data_read", "indirect_read") and xr.to_addr in target_flats:
            rfn = _containing_function(xr.from_addr, functions)
            rovl = rfn.overlay_id if rfn is not None else program.provenance_for_flat_addr(xr.from_addr)[0]
            reader_overlays.setdefault(rovl, []).append(rfn.name if rfn else f"0x{xr.from_addr:08X}")
            if rfn is not None:
                reader_funcs.add(rfn.flat_addr)

    confirmed_writers: list[dict[str, Any]] = []
    static_indirect_candidates: list[dict[str, Any]] = []
    seen_pcs: set[int] = set()

    # 1. Trace-confirmed writes from FunctionInfo.indirect_accesses (carries runtime trace CS:IP, dump_id, seq)
    for fn in functions.values():
        for ia in fn.indirect_accesses:
            if ia.get("access_kind") == "write" and ia.get("effective_offset") in target_offs:
                pc_flat = int(ia["pc_flat_addr"], 16)
                seen_pcs.add(pc_flat)
                insn = xref_db.insn_by_flat_addr.get(pc_flat)
                ovl_id, flatten_seg, ooff = program.provenance_for_flat_addr(pc_flat)
                # Prefer the actual runtime executing segment from the trace over the overlay's flatten-time segment!
                trace_cs = ia.get("trace_cs")
                trace_ip = ia.get("trace_ip")
                disp_seg = int(trace_cs) if trace_cs else flatten_seg
                disp_off = int(trace_ip) if trace_ip is not None else ooff
                ovl_tag = f"ovl{ovl_id}" if ovl_id is not None else "resident"
                confirmed_writers.append(
                    {
                        "evidence": "trace_confirmed_indirect",
                        "function": fn.name,
                        "flat_addr": f"0x{pc_flat:08X}",
                        "provenance": f"({ovl_tag}, {disp_seg:04X}:{disp_off:04X})",
                        "runtime_seg": f"0x{disp_seg:04X}",
                        "flatten_seg": f"0x{flatten_seg:04X}",
                        "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else ia.get("expr", ""),
                        "expr": ia.get("expr"),
                        "base_reg": ia.get("base_reg"),
                        "base_value": f"0x{ia['base_value']:04X}" if ia.get("base_value") is not None else None,
                        "displacement": ia.get("displacement"),
                        "value": ia.get("value"),
                        "dump_id": ia.get("dump_id"),
                        "trace_seq": ia.get("seq"),
                    }
                )

    # 2. Static intra- and inter-procedural constant propagation for DI/SI/BX indirect writes!
    const_prop_hits = _resolve_static_const_prop_accesses(
        program, xref_db, functions, off, width=w_len, access_kind="write"
    )
    for pc_flat, cp in sorted(const_prop_hits.items()):
        if pc_flat in seen_pcs:
            continue
        seen_pcs.add(pc_flat)
        fn = _containing_function(pc_flat, functions)
        insn = xref_db.insn_by_flat_addr.get(pc_flat)
        ovl_id, oseg, ooff = program.provenance_for_flat_addr(pc_flat)
        confirmed_writers.append(
            {
                "evidence": "static_const_prop_indirect",
                "function": fn.name if fn else "unknown",
                "flat_addr": f"0x{pc_flat:08X}",
                "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else "",
                "base_reg": cp["base_reg"],
                "base_value": f"0x{cp['base_value']:04X}",
                "displacement": cp["displacement"],
                "note": cp["proof"],
            }
        )

    # 3. Static direct writes and trace-upgraded indirect XREFs targeting `target_flats`
    for xr in xref_db.xrefs:
        if xr.kind in ("data_write", "indirect_write") and xr.to_addr in target_flats:
            if xr.from_addr in seen_pcs:
                continue
            seen_pcs.add(xr.from_addr)
            fn = _containing_function(xr.from_addr, functions)
            insn = xref_db.insn_by_flat_addr.get(xr.from_addr)
            ovl_id, oseg, ooff = program.provenance_for_flat_addr(xr.from_addr)
            confirmed_writers.append(
                {
                    "evidence": "static_direct" if xr.kind == "data_write" else "trace_confirmed_indirect",
                    "function": fn.name if fn else "unknown",
                    "flat_addr": f"0x{xr.from_addr:08X}",
                    "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                    "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else xr.note,
                    "note": xr.note,
                }
            )
        elif xr.kind == "indirect_write" and xr.to_addr == 0 and xr.from_addr not in seen_pcs:
            fn = _containing_function(xr.from_addr, functions)
            insn = xref_db.insn_by_flat_addr.get(xr.from_addr)
            ovl_id, oseg, ooff = program.provenance_for_flat_addr(xr.from_addr)
            score, reasons, base_reg, disp = _rank_indirect_write_candidate(
                program,
                xref_db,
                fn,
                xr.from_addr,
                off,
                field_label,
                expected_disps,
                reader_overlays,
                reader_funcs,
            )
            static_indirect_candidates.append(
                {
                    "evidence": "static_unresolved_indirect_candidate",
                    "function": fn.name if fn else "unknown",
                    "flat_addr": f"0x{xr.from_addr:08X}",
                    "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                    "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else xr.note,
                    "base_reg": base_reg,
                    "displacement": disp,
                    "score": score,
                    "reasons": reasons,
                    "note": xr.note,
                }
            )

    static_indirect_candidates.sort(key=lambda c: (-c["score"], c["flat_addr"]))
    total_cands = len(static_indirect_candidates)

    # Group candidates by confidence tier and by function so callers aren't drowned in raw noise
    high_c = [c for c in static_indirect_candidates if c["score"] >= 50]
    med_c = [c for c in static_indirect_candidates if 20 <= c["score"] < 50]
    low_c = [c for c in static_indirect_candidates if c["score"] < 20]
    by_fn: dict[str, dict[str, Any]] = {}
    for c in static_indirect_candidates:
        fn_n = c["function"]
        grp = by_fn.setdefault(fn_n, {"function": fn_n, "count": 0, "top_score": c["score"], "top_instruction": c["instruction"]})
        grp["count"] += 1
        if c["score"] > grp["top_score"]:
            grp["top_score"] = c["score"]
            grp["top_instruction"] = c["instruction"]

    capped_cands = static_indirect_candidates[:top] if (top is not None and top >= 0) else static_indirect_candidates

    return {
        "target": f"{seg:04X}:{off:04X}",
        "target_offset": f"0x{off:04X}",
        "width": w_len,
        "target_flat_addr": f"0x{target_flat:08X}",
        "field": field_label,
        "confirmed_writer_count": len(confirmed_writers),
        "writers": confirmed_writers,
        "total_candidate_count": total_cands,
        "capped_at": top,
        "unresolved_indirect_candidates": capped_cands,
        "grouped_candidates": {
            "high_confidence_count": len(high_c),
            "medium_confidence_count": len(med_c),
            "low_confidence_count": len(low_c),
            "by_function": sorted(by_fn.values(), key=lambda g: (-g["top_score"], -g["count"], g["function"]))[:20],
        },
    }


def query_trace_field(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    target_spec: str,
    *,
    width: int = 1,
    top: int = 20,
) -> dict[str, Any]:
    """Full field-tracing workflow: clearly separated trace-confirmed and static writers & readers for `DS:off..+width`."""
    seg, off = parse_seg_off(target_spec, program.data_region.runtime_segment)
    w_len = max(1, int(width))
    target_offs = {(off + d) & 0xFFFF for d in range(w_len)}
    target_flats = {program.data_region.flat_base + o for o in target_offs}
    fmap = _field_map(program)
    field_label = fmap.get(off, f"DS:0x{off:04X}")

    ww = query_who_writes(program, xref_db, functions, target_spec, width=w_len, top=top)
    trace_writers = [w for w in ww["writers"] if w["evidence"] == "trace_confirmed_indirect"]
    static_writers = [w for w in ww["writers"] if w["evidence"] != "trace_confirmed_indirect"]

    # Now gather readers with independent trace vs static evidence channels!
    trace_readers: list[dict[str, Any]] = []
    static_readers: list[dict[str, Any]] = []
    seen_trace_read_pcs: set[int] = set()
    seen_static_read_pcs: set[int] = set()

    for fn in functions.values():
        for ia in fn.indirect_accesses:
            if ia.get("access_kind") == "read" and ia.get("effective_offset") in target_offs:
                pc_flat = int(ia["pc_flat_addr"], 16)
                if pc_flat in seen_trace_read_pcs:
                    continue
                seen_trace_read_pcs.add(pc_flat)
                insn = xref_db.insn_by_flat_addr.get(pc_flat)
                ovl_id, flatten_seg, ooff = program.provenance_for_flat_addr(pc_flat)
                trace_cs = ia.get("trace_cs")
                trace_ip = ia.get("trace_ip")
                disp_seg = int(trace_cs) if trace_cs else flatten_seg
                disp_off = int(trace_ip) if trace_ip is not None else ooff
                ovl_tag = f"ovl{ovl_id}" if ovl_id is not None else "resident"
                trace_readers.append(
                    {
                        "evidence": "trace_confirmed_read",
                        "function": fn.name,
                        "flat_addr": f"0x{pc_flat:08X}",
                        "provenance": f"({ovl_tag}, {disp_seg:04X}:{disp_off:04X})",
                        "runtime_seg": f"0x{disp_seg:04X}",
                        "flatten_seg": f"0x{flatten_seg:04X}",
                        "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else ia.get("expr", ""),
                        "value": ia.get("value"),
                        "dump_id": ia.get("dump_id"),
                        "trace_seq": ia.get("seq"),
                    }
                )

    cp_reads = _resolve_static_const_prop_accesses(
        program, xref_db, functions, off, width=w_len, access_kind="read"
    )
    for pc_flat, cp in sorted(cp_reads.items()):
        if pc_flat in seen_static_read_pcs:
            continue
        seen_static_read_pcs.add(pc_flat)
        fn = _containing_function(pc_flat, functions)
        insn = xref_db.insn_by_flat_addr.get(pc_flat)
        ovl_id, oseg, ooff = program.provenance_for_flat_addr(pc_flat)
        static_readers.append(
            {
                "evidence": "static_const_prop_indirect",
                "function": fn.name if fn else "unknown",
                "flat_addr": f"0x{pc_flat:08X}",
                "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else "",
                "note": cp["proof"],
            }
        )

    for xr in xref_db.xrefs:
        if xr.kind == "data_read" and xr.to_addr in target_flats:
            if xr.from_addr in seen_static_read_pcs:
                continue
            seen_static_read_pcs.add(xr.from_addr)
            fn = _containing_function(xr.from_addr, functions)
            insn = xref_db.insn_by_flat_addr.get(xr.from_addr)
            ovl_id, oseg, ooff = program.provenance_for_flat_addr(xr.from_addr)
            static_readers.append(
                {
                    "evidence": "static_direct",
                    "function": fn.name if fn else "unknown",
                    "flat_addr": f"0x{xr.from_addr:08X}",
                    "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                    "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else xr.note,
                    "note": xr.note,
                }
            )
        elif xr.kind == "indirect_read" and xr.to_addr in target_flats:
            if xr.from_addr in seen_trace_read_pcs:
                continue
            seen_trace_read_pcs.add(xr.from_addr)
            fn = _containing_function(xr.from_addr, functions)
            insn = xref_db.insn_by_flat_addr.get(xr.from_addr)
            ovl_id, oseg, ooff = program.provenance_for_flat_addr(xr.from_addr)
            trace_readers.append(
                {
                    "evidence": "trace_confirmed_read",
                    "function": fn.name if fn else "unknown",
                    "flat_addr": f"0x{xr.from_addr:08X}",
                    "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                    "instruction": f"{insn.mnemonic} {insn.op_str}".strip() if insn else xr.note,
                    "note": xr.note,
                }
            )

    return {
        "target": f"{seg:04X}:{off:04X}",
        "target_offset": f"0x{off:04X}",
        "width": w_len,
        "field": field_label,
        "trace_confirmed_writers": trace_writers,
        "trace_confirmed_readers": trace_readers,
        "static_confirmed_writers": static_writers,
        "static_confirmed_readers": static_readers,
        "total_static_candidate_count": ww["total_candidate_count"],
        "static_indirect_candidates": ww["unresolved_indirect_candidates"],
        "grouped_candidates": ww["grouped_candidates"],
    }


# ---------------------------------------------------------------------------
# 2. `reachable <function> --from <entry>`
# ---------------------------------------------------------------------------

def _discover_stored_function_pointers(
    program: FlattenedProgram,
    functions: dict[int, FunctionInfo],
) -> list[dict[str, Any]]:
    """Scan data segment for stored 32-bit far pointers (across all dump-resident segments) & thunk pointers."""
    found: list[dict[str, Any]] = []
    dbuf = program.data_region.data
    if len(dbuf) < 4:
        return found

    # Map every known runtime segment for each overlay (from flatten-time AND every dump mapping!)
    segs_by_ovl: dict[int | None, set[int]] = {}
    for ovl_id, reg in program.overlay_regions.items():
        segs_by_ovl.setdefault(ovl_id, set()).add(reg.runtime_segment)
    segs_by_ovl.setdefault(None, set()).add(program.resident_region.runtime_segment)
    for dm in program.dump_mappings:
        for r_seg, oid in dm.resident_overlays.items():
            segs_by_ovl.setdefault(oid, set()).add(r_seg)

    func_by_seg_off: dict[tuple[int, int], FunctionInfo] = {}
    for fn in functions.values():
        for seg in segs_by_ovl.get(fn.overlay_id, {fn.orig_seg}):
            func_by_seg_off[(seg & 0xFFFF, fn.orig_off & 0xFFFF)] = fn

    thunk_by_seg_off: dict[tuple[int, int], int] = {}
    for t in program.thunks:
        if t.resolved_flat_addr is not None:
            thunk_by_seg_off[(t.resident_segment & 0xFFFF, t.resident_offset & 0xFFFF)] = t.resolved_flat_addr

    for off in range(0, len(dbuf) - 3, 2):
        w_off, w_seg = struct.unpack_from("<HH", dbuf, off)
        if w_seg == 0:
            continue
        if (w_seg, w_off) in thunk_by_seg_off:
            tgt = thunk_by_seg_off[(w_seg, w_off)]
            found.append(
                {
                    "data_offset": f"0x{off:04X}",
                    "pointer": f"{w_seg:04X}:{w_off:04X}",
                    "target_flat_addr": tgt,
                    "kind": "stored_thunk_far_ptr",
                }
            )
        elif (w_seg, w_off) in func_by_seg_off:
            fn = func_by_seg_off[(w_seg, w_off)]
            found.append(
                {
                    "data_offset": f"0x{off:04X}",
                    "pointer": f"{w_seg:04X}:{w_off:04X}",
                    "target_flat_addr": fn.flat_addr,
                    "kind": "stored_far_fn_ptr",
                }
            )
    return found


def _find_unresolved_indirect_call_sites(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
) -> list[dict[str, Any]]:
    """Collect every unresolved indirect call / jump-table / far-pointer dispatch instruction."""
    reg_names = {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"}
    sites: list[dict[str, Any]] = []
    for insn in xref_db.insn_by_flat_addr.values():
        if insn.mnemonic not in ("call", "lcall", "jmp", "ljmp"):
            continue
        if insn.resolved_target is not None:
            continue
        op = insn.op_str.strip().lower()
        if "[" in op or op in reg_names:
            fn = _containing_function(insn.flat_addr, functions)
            ovl_id, oseg, ooff = program.provenance_for_flat_addr(insn.flat_addr)
            sites.append(
                {
                    "function": fn.name if fn else "unknown",
                    "flat_addr": f"0x{insn.flat_addr:08X}",
                    "provenance": f"({'ovl' + str(ovl_id) if ovl_id is not None else 'resident'}, {oseg:04X}:{ooff:04X})",
                    "instruction": f"{insn.mnemonic} {insn.op_str}".strip(),
                    "kind": "indirect_jump_or_table" if "jmp" in insn.mnemonic else "indirect_call",
                }
            )
    return sites


def query_reachable(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    target_addr: int,
    from_addr: int,
) -> dict[str, Any]:
    """Prove whether `target_addr` is reachable from `from_addr` across near/far/thunk/tail-jump/indirect edges."""
    # Build function-level directed adjacency list: caller_fn_addr -> [(callee_fn_addr, edge_meta)]
    adj: dict[int, list[tuple[int, dict[str, Any]]]] = {fa: [] for fa in functions}
    reverse_callers: dict[int, list[dict[str, Any]]] = {fa: [] for fa in functions}

    for xr in xref_db.xrefs:
        if xr.kind in ("call", "thunk_call", "jump") and xr.to_addr in functions:
            caller_fn = _containing_function(xr.from_addr, functions)
            if caller_fn is None:
                continue
            # Only follow inter-function jumps (e.g. startup trampolines / tail-calls), never intra-function branches
            if xr.kind == "jump" and xr.to_addr == caller_fn.flat_addr:
                continue
            edge_note = (
                f"reached via thunk idx {xr.via_thunk_id}"
                if xr.via_thunk_id is not None
                else (xr.note or "")
            )
            edge = {
                "from_function": caller_fn.name,
                "from_insn": f"0x{xr.from_addr:08X}",
                "to_function": functions[xr.to_addr].name,
                "to_addr": f"0x{xr.to_addr:08X}",
                "edge_kind": xr.kind,
                "via_thunk_id": xr.via_thunk_id,
                "note": edge_note,
            }
            adj[caller_fn.flat_addr].append((xr.to_addr, edge))
            reverse_callers[xr.to_addr].append(edge)

    # Thunk table entries targeting `target_addr` are themselves incoming callers (runtime dispatch/indirect thunk calls)
    thunk_table_callers: list[dict[str, Any]] = [
        {
            "thunk_id": t.thunk_id,
            "resident_addr": str(t.resident_addr),
            "pattern_name": t.pattern_name,
            "note": f"reached via thunk idx {t.thunk_id}",
        }
        for t in program.thunks
        if t.resolved_flat_addr == target_addr
    ]

    stored_ptrs = _discover_stored_function_pointers(program, functions)
    stored_for_target = [p for p in stored_ptrs if p["target_flat_addr"] == target_addr]
    unresolved_indirect_sites = _find_unresolved_indirect_call_sites(program, xref_db, functions)

    # If any function directly references a stored function-pointer table entry in data via data_read, add edge
    for ptr in stored_ptrs:
        ptr_off = int(ptr["data_offset"], 16)
        ptr_flat = program.data_flat_addr(ptr_off)
        if ptr_flat is None:
            continue
        for xr in xref_db.xrefs_to(ptr_flat):
            caller_fn = _containing_function(xr.from_addr, functions)
            if caller_fn is not None and ptr["target_flat_addr"] in functions:
                edge = {
                    "from_function": caller_fn.name,
                    "from_insn": f"0x{xr.from_addr:08X}",
                    "to_function": functions[ptr["target_flat_addr"]].name,
                    "to_addr": f"0x{ptr['target_flat_addr']:08X}",
                    "edge_kind": ptr["kind"],
                    "via_thunk_id": None,
                    "note": f"via stored far pointer @ DS:{ptr['data_offset']}",
                }
                adj[caller_fn.flat_addr].append((ptr["target_flat_addr"], edge))
                reverse_callers[ptr["target_flat_addr"]].append(edge)

    # BFS from `from_addr`
    queue: deque[int] = deque([from_addr])
    parent: dict[int, tuple[int | None, dict[str, Any] | None]] = {from_addr: (None, None)}
    visited_order: list[str] = []

    while queue:
        cur = queue.popleft()
        visited_order.append(functions[cur].name if cur in functions else f"0x{cur:08X}")
        if cur == target_addr:
            break
        for nxt, edge in adj.get(cur, []):
            if nxt not in parent:
                parent[nxt] = (cur, edge)
                queue.append(nxt)

    target_fn = functions[target_addr]
    from_fn = functions[from_addr]

    if target_addr in parent:
        edges: list[dict[str, Any]] = []
        nodes: list[str] = []
        cur_n: int | None = target_addr
        while cur_n is not None:
            nodes.append(functions[cur_n].name)
            prev_n, edge = parent[cur_n]
            if edge is not None:
                edges.append(edge)
            cur_n = prev_n
        nodes.reverse()
        edges.reverse()
        return {
            "reachable": True,
            "verdict": "reachable",
            "is_dead": False,
            "nodes_explored": len(visited_order),
            "from": from_fn.name,
            "target": target_fn.name,
            "target_flat_addr": f"0x{target_addr:08X}",
            "proof_nodes": nodes,
            "proof_edges": edges,
            "thunk_table_callers": thunk_table_callers,
            "unresolved_indirect_call_sites": unresolved_indirect_sites,
        }

    all_callers = reverse_callers.get(target_addr, [])
    direct_callers = [c for c in all_callers if c["edge_kind"] in ("call", "jump")]
    thunk_callers = [c for c in all_callers if c["edge_kind"] == "thunk_call"]
    total_thunk_callers = len(thunk_callers) + len(thunk_table_callers)
    is_dead = len(all_callers) == 0 and len(stored_for_target) == 0 and len(thunk_table_callers) == 0

    if is_dead:
        verdict = "no caller anywhere (dead)"
    elif thunk_table_callers:
        verdict = (
            f"reached via thunk idx {thunk_table_callers[0]['thunk_id']} "
            f"(thunk table entry; no static call path from {from_fn.name})"
        )
    elif stored_for_target:
        verdict = "reachable only indirectly (unresolved)"
    else:
        verdict = f"unreachable from {from_fn.name}"

    return {
        "reachable": False,
        "verdict": verdict,
        "is_dead": is_dead,
        "nodes_explored": len(visited_order),
        "from": from_fn.name,
        "target": target_fn.name,
        "target_flat_addr": f"0x{target_addr:08X}",
        "thunk_table_callers": thunk_table_callers,
        "stored_fn_ptrs": stored_for_target,
        "unresolved_indirect_call_sites": unresolved_indirect_sites,
        "search_evidence": {
            "nodes_explored_from_entry": len(visited_order),
            "total_functions_scanned": len(functions),
            "direct_callers": len(direct_callers),
            "thunk_callers": total_thunk_callers,
            "thunk_table_entries": len(thunk_table_callers),
            "stored_fn_ptr_refs": len(stored_for_target),
            "unresolved_indirect_call_sites_count": len(unresolved_indirect_sites),
            "callers_elsewhere": all_callers,
            "thunk_table_callers": thunk_table_callers,
        },
    }


# ---------------------------------------------------------------------------
# 3. `gate <function>` (and helper for `strings --show-sites`)
# ---------------------------------------------------------------------------

def _substitute_data_expr(
    expr: Expr,
    var_defs: dict[str, Expr],
    fmap: dict[int, str],
    strings_by_off: dict[int, str],
    depth: int = 0,
) -> str:
    """Format an IR predicate in high-level data terms (field names + string literals)."""
    if depth > 6:
        return "..."

    if isinstance(expr, Var):
        if expr.name in var_defs:
            return _substitute_data_expr(var_defs[expr.name], var_defs, fmap, strings_by_off, depth + 1)
        return expr.name

    if isinstance(expr, Const):
        off = expr.value & 0xFFFF
        if off in strings_by_off:
            return f'"{strings_by_off[off]}"'
        if off in fmap:
            return f"{fmap[off]} (DS:0x{off:04X})"
        return str(expr.value)

    if isinstance(expr, MemLoad):
        if isinstance(expr.addr, Const):
            off = expr.addr.value & 0xFFFF
            if off in fmap:
                return f"{fmap[off]} (DS:0x{off:04X})"
            return f"DS:0x{off:04X}"
        return f"mem[{_substitute_data_expr(expr.addr, var_defs, fmap, strings_by_off, depth + 1)}]"

    if isinstance(expr, CallExpr):
        if expr.semantic_op == "lstr_eq" and len(expr.args) == 2:
            a0 = _substitute_data_expr(expr.args[0], var_defs, fmap, strings_by_off, depth + 1)
            a1 = _substitute_data_expr(expr.args[1], var_defs, fmap, strings_by_off, depth + 1)
            return f"{a0} == {a1}"
        if expr.semantic_op == "lstr_len" and len(expr.args) == 1:
            a0 = _substitute_data_expr(expr.args[0], var_defs, fmap, strings_by_off, depth + 1)
            return f"len({a0})"
        args_s = ", ".join(_substitute_data_expr(a, var_defs, fmap, strings_by_off, depth + 1) for a in expr.args)
        return f"{expr.target_name}({args_s})"

    if isinstance(expr, BinOp):
        # Simplify `lstr_eq(a, b) == 1` -> `a == b` and `lstr_eq(a, b) != 1` -> `a != b`
        if isinstance(expr.left, Var) and expr.left.name in var_defs:
            resolved_l = var_defs[expr.left.name]
            if isinstance(resolved_l, CallExpr) and resolved_l.semantic_op == "lstr_eq" and isinstance(expr.right, Const) and expr.right.value == 1:
                a0 = _substitute_data_expr(resolved_l.args[0], var_defs, fmap, strings_by_off, depth + 1)
                a1 = _substitute_data_expr(resolved_l.args[1], var_defs, fmap, strings_by_off, depth + 1)
                if expr.op == "==":
                    return f"{a0} == {a1}"
                if expr.op == "!=":
                    return f"{a0} != {a1}"

        op_str = expr.op[1:] if expr.op.startswith("u") and len(expr.op) > 1 else expr.op
        l_s = _substitute_data_expr(expr.left, var_defs, fmap, strings_by_off, depth + 1)
        r_s = _substitute_data_expr(expr.right, var_defs, fmap, strings_by_off, depth + 1)
        return f"{l_s} {op_str} {r_s}"

    return str(expr)


def _extract_block_guards(
    ir_func: IRFunction,
    target_block_addr: int,
    fmap: dict[int, str],
    strings_by_off: dict[int, str],
) -> list[list[str]]:
    """Collect all simple path guard clauses (DNF: list of AND-conjunctions) reaching `target_block_addr`."""
    all_paths: list[list[str]] = []

    def _dfs(cur: int, visited: set[int], env: dict[str, Expr], guards: list[str]) -> None:
        if cur == target_block_addr:
            all_paths.append(list(guards))
            return
        if cur in visited or cur not in ir_func.blocks or len(all_paths) >= 16:
            return
        visited = visited | {cur}
        bb = ir_func.blocks[cur]
        local_env = dict(env)
        for st in bb.stmts:
            if isinstance(st, Assign):
                local_env[st.target] = st.expr
            elif isinstance(st, CondJump):
                t_pred = _substitute_data_expr(st.cond, local_env, fmap, strings_by_off)
                f_pred = _substitute_data_expr(negate_cond(st.cond), local_env, fmap, strings_by_off)
                _dfs(st.true_target, visited, local_env, guards + [t_pred])
                _dfs(st.false_target, visited, local_env, guards + [f_pred])
                return
        for s in bb.succs:
            _dfs(s, visited, local_env, guards)

    _dfs(ir_func.entry_addr, set(), {}, [])
    return all_paths


def _format_dnf_summary(paths: list[list[str]]) -> str:
    if not paths:
        return "unreachable inside caller"
    if all(len(p) == 0 for p in paths):
        return "unconditional"
    if len(paths) == 1:
        return " AND ".join(paths[0])

    # Factor out shared leading conditions (e.g. `state_option == 1` common across HOM and USF paths!)
    common = list(paths[0])
    for p in paths[1:]:
        common = [c for c in common if c in p]

    remainders: list[str] = []
    for p in paths:
        rem = [c for c in p if c not in common]
        # Drop redundant `!=` negations of an earlier OR branch when a positive `==` follows
        pos = [r for r in rem if " == " in r]
        clause = " AND ".join(pos if pos else rem)
        if clause and clause not in remainders:
            remainders.append(clause)

    parts: list[str] = list(common)
    if remainders:
        if len(remainders) == 1:
            parts.append(remainders[0])
        else:
            parts.append("(" + " OR ".join(remainders) + ")")
    return " AND ".join(parts) if parts else "unconditional"


def query_gate(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    target_addr: int,
    sig_matcher: RuntimeSignatureMatcher | None = None,
) -> dict[str, Any]:
    """Compute the branch conditions guarding every call site of `target_addr`, in data terms."""
    fmap = _field_map(program)
    strings_by_off = {s.data_offset: s.value for s in xref_db.strings.values()}
    matcher = sig_matcher or RuntimeSignatureMatcher()
    target_fn = functions[target_addr]

    call_sites: list[dict[str, Any]] = []
    for xr in xref_db.xrefs_to(target_addr):
        if xr.kind not in ("call", "thunk_call"):
            continue
        caller = _containing_function(xr.from_addr, functions)
        if caller is None:
            continue
        ir_fn = lift_function(program, xref_db, functions, caller, sig_matcher=matcher)
        optimize_ir(ir_fn)

        # Find which basic block contains the call to `target_addr`
        target_block: int | None = None
        for b_addr in ir_fn.ordered_addrs:
            bb = ir_fn.blocks[b_addr]
            for st in bb.stmts:
                if isinstance(st, CallStmt) and st.call.target_flat_addr == target_addr:
                    target_block = b_addr
                    break
                if isinstance(st, Assign) and isinstance(st.expr, CallExpr) and st.expr.target_flat_addr == target_addr:
                    target_block = b_addr
                    break
            if target_block is not None:
                break

        if target_block is None:
            # Fallback: find last block leader <= xr.from_addr
            cand_blocks = [b for b in ir_fn.ordered_addrs if b <= xr.from_addr]
            target_block = cand_blocks[-1] if cand_blocks else ir_fn.entry_addr

        paths = _extract_block_guards(ir_fn, target_block, fmap, strings_by_off)
        summary = _format_dnf_summary(paths)
        call_sites.append(
            {
                "caller": caller.name,
                "caller_flat_addr": f"0x{caller.flat_addr:08X}",
                "call_site_addr": f"0x{xr.from_addr:08X}",
                "call_kind": xr.kind,
                "via_thunk_id": xr.via_thunk_id,
                "guard_summary": summary,
                "guard_paths": paths,
            }
        )

    return {
        "target": target_fn.name,
        "target_flat_addr": f"0x{target_addr:08X}",
        "provenance": target_fn.provenance(),
        "call_site_count": len(call_sites),
        "call_sites": call_sites,
    }


# ---------------------------------------------------------------------------
# 4. `strings --show-sites`
# ---------------------------------------------------------------------------

def query_strings_with_sites(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    *,
    substring: str | None = None,
    func_filter_addr: int | None = None,
    sig_matcher: RuntimeSignatureMatcher | None = None,
) -> dict[str, Any]:
    """List UI strings (Pascal LSTRING & fixed/C strings) with displaying function and guard condition."""
    fmap = _field_map(program)
    strings_by_off = {s.data_offset: s.value for s in xref_db.strings.values()}
    matcher = sig_matcher or RuntimeSignatureMatcher()
    ir_cache: dict[int, IRFunction] = {}

    results: list[dict[str, Any]] = []
    for s_addr, s in sorted(xref_db.strings.items()):
        if substring and substring.lower() not in s.value.lower():
            continue
        sites: list[dict[str, Any]] = []
        for xr in xref_db.xrefs_to(s_addr):
            fn = _containing_function(xr.from_addr, functions)
            if fn is None:
                continue
            if func_filter_addr is not None and fn.flat_addr != func_filter_addr:
                continue
            if fn.flat_addr not in ir_cache:
                ir_f = lift_function(program, xref_db, functions, fn, sig_matcher=matcher)
                optimize_ir(ir_f)
                ir_cache[fn.flat_addr] = ir_f
            ir_f = ir_cache[fn.flat_addr]
            cand_blocks = [b for b in ir_f.ordered_addrs if b <= xr.from_addr]
            site_block = cand_blocks[-1] if cand_blocks else ir_f.entry_addr
            paths = _extract_block_guards(ir_f, site_block, fmap, strings_by_off)
            sites.append(
                {
                    "function": fn.name,
                    "function_provenance": fn.provenance(),
                    "site_addr": f"0x{xr.from_addr:08X}",
                    "condition": _format_dnf_summary(paths),
                    "guard_paths": paths,
                }
            )
        if func_filter_addr is not None and not sites:
            continue
        results.append(
            {
                "string": s.to_dict(),
                "site_count": len(sites),
                "sites": sites,
            }
        )

    return {"string_count": len(results), "strings": results}


# ---------------------------------------------------------------------------
# 5. `watch-run`
# ---------------------------------------------------------------------------

def parse_mem_override(spec: str) -> tuple[int, bytes]:
    """Parse `--mem 0x01C0=f64:12.5` or `--mem 0x0124=u8:1` or `--mem 0x01C0=hex:0100000000000000`."""
    off_s, val_s = spec.split("=", 1)
    off = int(off_s.strip(), 16) if off_s.strip().lower().startswith("0x") else int(off_s.strip(), 16)
    vs = val_s.strip()
    if vs.startswith("f64:"):
        return off, struct.pack("<d", float(vs[4:]))
    if vs.startswith("f32:"):
        return off, struct.pack("<f", float(vs[4:]))
    if vs.startswith("i16:"):
        return off, struct.pack("<h", int(vs[4:]))
    if vs.startswith("u16:"):
        return off, struct.pack("<H", int(vs[4:], 0))
    if vs.startswith("u8:"):
        return off, struct.pack("<B", int(vs[3:], 0))
    if vs.startswith("hex:"):
        return off, bytes.fromhex(vs[4:])
    return off, bytes.fromhex(vs)


def query_watch_run(
    program: FlattenedProgram,
    func: FunctionInfo,
    *,
    args: list[tuple[int, int]] | None = None,
    initial_regs: dict[str, int] | None = None,
    data_overrides: dict[int, bytes] | None = None,
) -> dict[str, Any]:
    """Run `func` in the Unicorn 16-bit emulator and return every memory read/write labeled with struct/field names."""
    oracle = Dos16Oracle(program)
    res = oracle.call_function(
        func.flat_addr,
        args=args or [],
        is_far=func.is_far,
        initial_regs=initial_regs or {},
        data_overrides=data_overrides or {},
        record_trace=True,
    )
    fmap = _field_map(program)
    annotated_events: list[dict[str, Any]] = []
    for ev in res.watch_events:
        off = int(ev["off"], 16)
        annotated = dict(ev)
        annotated["field"] = fmap.get(off, f"DS:0x{off:04X}")
        annotated_events.append(annotated)

    return {
        "function": func.name,
        "flat_addr": f"0x{func.flat_addr:08X}",
        "provenance": func.provenance(),
        "ax": res.ax,
        "ax_i16": res.ax_i16,
        "dx": res.dx,
        "dx_ax_i32": res.dx_ax_i32,
        "overlays_loaded": res.overlays_loaded,
        "instructions_executed": res.instructions_executed,
        "dos_output": res.dos_output,
        "trapped": res.trapped,
        "trap_kind": res.trap_kind,
        "trap_vector": f"0x{res.trap_vector:02X}" if res.trap_vector is not None else None,
        "trap_pc": res.trap_pc,
        "trap_message": res.trap_message,
        "watch_count": len(annotated_events),
        "watch_events": annotated_events,
    }
