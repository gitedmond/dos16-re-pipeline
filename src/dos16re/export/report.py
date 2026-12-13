"""Auditable Markdown report generator: writes one Markdown page per question with addresses, dump IDs & trace seqs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from dos16re.abi.runtime_sigs import RuntimeSignatureMatcher
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo
from dos16re.query import query_gate, query_reachable, query_who_writes


def _slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", s).strip("_").lower()


def _resolve_fn(selector: str, functions: dict[int, FunctionInfo], program: FlattenedProgram | None = None) -> FunctionInfo:
    s = selector.strip()
    if ":" in s and program is not None:
        lhs, rhs = s.split(":", 1)
        if lhs.strip().upper() != "DS":
            try:
                seg = int(lhs.strip(), 16)
                off = int(rhs.strip(), 16)
                fa, _ = program.resolve_seg_off_to_flat(seg, off)
                if fa is not None:
                    if fa in functions:
                        return functions[fa]
                    for fn in functions.values():
                        if fn.flat_addr <= fa < fn.flat_addr + fn.size:
                            return fn
            except ValueError:
                pass
    try:
        addr = int(s, 16) if s.lower().startswith("0x") else int(s)
        if addr in functions:
            return functions[addr]
    except ValueError:
        pass
    for fn in functions.values():
        if fn.name.lower() == s.lower():
            return fn
    raise ValueError(f"Function {selector!r} not found")


def _render_who_writes_md(res: dict[str, Any], program: FlattenedProgram) -> str:
    lines = [
        f"# Audit Report: `who-writes {res['target']}` ({res['field']})",
        "",
        f"- **Target location:** `{res['target']}` (`{res['target_flat_addr']}`)",
        f"- **Field label:** `{res['field']}`",
        f"- **Source:** `{program.image.source_path}`",
        f"- **Confirmed writers:** {res['confirmed_writer_count']}",
        "",
        "## Confirmed Writers (Evidence)",
        "",
    ]
    if res["writers"]:
        lines.append("| Function | Flat Addr | Provenance | Instruction | Evidence | Dump ID | Trace Seq |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for w in res["writers"]:
            lines.append(
                f"| `{w['function']}` | `{w['flat_addr']}` | `{w['provenance']}` | "
                f"`{w['instruction']}` | `{w['evidence']}` | `{w.get('dump_id') or '-'}` | `{w.get('trace_seq') or '-'}` |"
            )
    else:
        lines.append("_No confirmed writers found._")

    if res["unresolved_indirect_candidates"]:
        cands = res["unresolved_indirect_candidates"]
        lines.extend(
            [
                "",
                f"## Ranked Static Indirect Write Candidates (Top {min(15, len(cands))} of {len(cands)})",
                "",
                "| Score | Function | Provenance | Instruction | Ranking Reasons |",
                "| :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for c in cands[:15]:
            why = "; ".join(c.get("reasons", [])) or c.get("note", "-")
            lines.append(
                f"| `{c.get('score', 0)}` | `{c['function']}` | `{c.get('provenance', '-')}` | "
                f"`{c['instruction']}` | {why} |"
            )

    if program.dump_mappings:
        lines.extend(["", "## Dump Resident Map", ""])
        for dm in program.dump_mappings:
            lines.append(f"- `{dm.dump_id}` (`{dm.dump_path}`): CS=`0x{dm.cs:04X}` DS=`0x{dm.ds:04X}` residents=`{dm.to_dict()['resident_overlays']}`")

    return "\n".join(lines) + "\n"


def _render_reachable_md(res: dict[str, Any], program: FlattenedProgram) -> str:
    lines = [
        f"# Audit Report: `reachable {res['target']}` from `{res['from']}`",
        "",
        f"- **Target function:** `{res['target']}` (`{res['target_flat_addr']}`)",
        f"- **Entry function:** `{res['from']}`",
        f"- **Verdict:** **{res['verdict']}**",
        f"- **Source:** `{program.image.source_path}`",
        "",
    ]
    if res["reachable"]:
        lines.extend(
            [
                "## Proof Path",
                "",
                " -> ".join(f"`{n}`" for n in res["proof_nodes"]),
                "",
                "| Step | Caller | Call Site | Edge Kind | Thunk ID | Note | Callee | Target Addr |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for idx, e in enumerate(res["proof_edges"], start=1):
            tid = str(e["via_thunk_id"]) if e["via_thunk_id"] is not None else "-"
            note = e.get("note") or "-"
            lines.append(
                f"| {idx} | `{e['from_function']}` | `{e['from_insn']}` | `{e['edge_kind']}` | `{tid}` | {note} | `{e['to_function']}` | `{e['to_addr']}` |"
            )
    else:
        ev = res["search_evidence"]
        lines.extend(
            [
                "## Dead / Unreachable Search Evidence",
                "",
                f"- Functions explored from `{res['from']}`: `{ev['nodes_explored_from_entry']}` / `{ev['total_functions_scanned']}`",
                f"- Direct callers anywhere: `{ev['direct_callers']}`",
                f"- Thunk callers anywhere: `{ev['thunk_callers']}`",
                f"- Thunk table entries targeting function: `{ev.get('thunk_table_entries', 0)}`",
                f"- Stored function-pointer references in data segment: `{ev['stored_fn_ptr_refs']}`",
            ]
        )
        for tc in res.get("thunk_table_callers", [])[:10]:
            lines.append(f"  - Thunk table entry `{tc['resident_addr']}`: {tc['note']}")
    return "\n".join(lines) + "\n"


def _render_gate_md(res: dict[str, Any], program: FlattenedProgram) -> str:
    lines = [
        f"# Audit Report: `gate {res['target']}`",
        "",
        f"- **Target function:** `{res['target']}` (`{res['target_flat_addr']}`, `{res['provenance']}`)",
        f"- **Call sites analyzed:** {res['call_site_count']}",
        f"- **Source:** `{program.image.source_path}`",
        "",
        "## Call-Site Guard Predicates",
        "",
    ]
    if not res["call_sites"]:
        lines.append("_No call sites found._")
    else:
        for cs in res["call_sites"]:
            lines.append(f"### Caller `{cs['caller']}` @ `{cs['call_site_addr']}` (`{cs['call_kind']}`)")
            lines.append("")
            lines.append(f"- **Summary condition:** `{cs['guard_summary']}`")
            for idx, path in enumerate(cs["guard_paths"], start=1):
                lines.append(f"  - Path {idx}: `" + (" AND ".join(path) if path else "unconditional") + "`")
            lines.append("")
    return "\n".join(lines) + "\n"


def generate_audit_reports(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    out_dir: str | Path,
    *,
    who_writes_targets: list[str] | None = None,
    reachable_targets: list[str] | None = None,
    reachable_from: str | None = None,
    gate_targets: list[str] | None = None,
    sig_matcher: RuntimeSignatureMatcher | None = None,
) -> dict[str, Any]:
    """Generate one auditable Markdown page per question plus an index.md manifest."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pages: list[dict[str, str]] = []

    for loc in who_writes_targets or []:
        res = query_who_writes(program, xref_db, functions, loc)
        fname = f"who-writes-{_slug(loc)}.md"
        (out / fname).write_text(_render_who_writes_md(res, program), encoding="utf-8")
        pages.append({"question": f"who-writes {loc}", "file": fname, "path": str(out / fname)})

    if reachable_targets:
        if reachable_from:
            from_fn = _resolve_fn(reachable_from, functions, program)
        else:
            ep_flat = program.overlay_flat_addr(None, program.image.entry_point.offset)
            from_fn = functions.get(ep_flat) if ep_flat is not None else next(iter(functions.values()))
            assert from_fn is not None
        for tgt in reachable_targets:
            tgt_fn = _resolve_fn(tgt, functions, program)
            res = query_reachable(program, xref_db, functions, tgt_fn.flat_addr, from_fn.flat_addr)
            fname = f"reachable-{_slug(tgt_fn.name)}.md"
            (out / fname).write_text(_render_reachable_md(res, program), encoding="utf-8")
            pages.append({"question": f"reachable {tgt_fn.name} --from {from_fn.name}", "file": fname, "path": str(out / fname)})

    for gt in gate_targets or []:
        tgt_fn = _resolve_fn(gt, functions, program)
        res = query_gate(program, xref_db, functions, tgt_fn.flat_addr, sig_matcher=sig_matcher)
        fname = f"gate-{_slug(tgt_fn.name)}.md"
        (out / fname).write_text(_render_gate_md(res, program), encoding="utf-8")
        pages.append({"question": f"gate {tgt_fn.name}", "file": fname, "path": str(out / fname)})

    idx_lines = [
        "# `dos16re` Behavioural Audit Report Index",
        "",
        f"Source: `{program.image.source_path}`",
        "",
        "| Question | Report Page |",
        "| :--- | :--- |",
    ]
    for p in pages:
        idx_lines.append(f"| `{p['question']}` | [{p['file']}]({p['file']}) |")
    index_path = out / "index.md"
    index_path.write_text("\n".join(idx_lines) + "\n", encoding="utf-8")

    return {
        "out_dir": str(out),
        "index_md": str(index_path),
        "pages_written": len(pages),
        "pages": pages,
    }
