"""Clean-room specification & golden-test pack generator (`dos16re export-spec`).

Bundles a subsystem's recovered business rules, gating conditions, rounding &
legacy numeric idioms, DS data dictionary, binary file schemas, screen-to-code
maps, golden test vectors, and a compilable C99 reference unit into one
self-contained directory for modern re-implementation.
"""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any

from dos16re.abi.legacy_numeric import detect_legacy_numeric_idioms
from dos16re.decompile import decompile_function
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo
from dos16re.query.questions import query_gate
from dos16re.query.schema_recovery import (
    export_recovered_schemas,
    infer_file_record_schemas,
    parse_fileio_log,
)
from dos16re.query.screen_map import (
    map_screen_to_code,
    parse_capture_screen_and_map,
    render_screen_map_markdown,
)
from dos16re.verify.native_c_backend import build_native_c_unit


def _collect_reachable_funcs(
    entry_names: list[str],
    functions: dict[int, FunctionInfo],
) -> list[FunctionInfo]:
    by_name = {f.name: f for f in functions.values()}
    seeds: list[FunctionInfo] = []
    for name in entry_names:
        if name in by_name:
            seeds.append(by_name[name])
    if not seeds:
        seeds = sorted(functions.values(), key=lambda f: f.flat_addr)

    visited: dict[int, FunctionInfo] = {}
    q: deque[FunctionInfo] = deque(seeds)
    while q:
        fn = q.popleft()
        if fn.flat_addr in visited:
            continue
        visited[fn.flat_addr] = fn
        for callee_addr in fn.callees:
            if callee_addr in functions and callee_addr not in visited:
                q.append(functions[callee_addr])
    return sorted(visited.values(), key=lambda f: f.flat_addr)


def export_clean_room_spec_pack(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    *,
    entry_funcs: list[str],
    out_dir: str | Path,
    fileio_log: str | Path | None = None,
    data_dir: str | Path | None = None,
    screen_snaps: list[str | Path] | None = None,
    oracle_cases_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a self-contained clean-room specification and golden test pack."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ref_dir = out / "reference"
    golden_dir = out / "golden"
    ref_dir.mkdir(exist_ok=True)
    golden_dir.mkdir(exist_ok=True)

    subsystem_funcs = _collect_reachable_funcs(entry_funcs, functions)
    decompiled_c: list[str] = []
    rounding_notes: list[dict[str, Any]] = []
    bcd_notes: list[dict[str, Any]] = []
    gate_notes: list[dict[str, Any]] = []

    for fn in subsystem_funcs:
        dec = decompile_function(program, xref_db, functions, fn)
        decompiled_c.append(dec.c_code)
        for ri in dec.ir.extra_metadata.get("rounding_idioms", []):
            rounding_notes.append({"function": fn.name, **ri})
        reg = program.region_for_flat_addr(fn.flat_addr)
        if reg is not None:
            rel_off = fn.flat_addr - reg.flat_base
            fn_bytes = reg.data[rel_off : rel_off + fn.size]
            for bcd in detect_legacy_numeric_idioms(fn_bytes):
                bcd_notes.append({"function": fn.name, **bcd})
        try:
            g = query_gate(program, xref_db, functions, fn.flat_addr)
            if g.get("call_sites"):
                gate_notes.append({"function": fn.name, "call_sites": g["call_sites"]})
        except Exception:
            pass

    # Reference compilable C99 translation unit & recovered C99 types header
    unit_src, _sigs = build_native_c_unit(decompiled_c)
    ref_c_path = ref_dir / "lifted_subsystem.c"
    ref_c_path.write_text(unit_src, encoding="utf-8")

    from dos16re.decompile.type_recovery import emit_c_header, recover_program_types

    type_report = recover_program_types(program, xref_db, functions)
    ref_h_path = ref_dir / "recovered_types.h"
    ref_h_path.write_text(emit_c_header(type_report), encoding="utf-8")

    # Optional recovered binary file schemas
    schemas_summary: dict[str, Any] = {"schema_count": 0, "files_written": [], "schemas": []}
    if fileio_log is not None and Path(fileio_log).exists():
        events = parse_fileio_log(fileio_log)
        schemas = infer_file_record_schemas(program, xref_db, functions, events, data_dir=data_dir)
        schemas_summary = export_recovered_schemas(schemas, out / "schemas", fmt="all")

    # Optional screen-to-code mappings
    screens_written: list[str] = []
    if screen_snaps:
        scr_dir = out / "screens"
        scr_dir.mkdir(exist_ok=True)
        for sp in screen_snaps:
            sp_p = Path(sp)
            if not sp_p.exists():
                continue
            map_cand = sp_p.with_suffix(".map.txt")
            ctx = parse_capture_screen_and_map(sp_p, map_path=map_cand if map_cand.exists() else None)
            mp = map_screen_to_code(program, xref_db, functions, ctx)
            md_p = scr_dir / f"{sp_p.stem}.md"
            js_p = scr_dir / f"{sp_p.stem}.json"
            md_p.write_text(render_screen_map_markdown(mp), encoding="utf-8")
            js_p.write_text(json.dumps(mp, indent=2), encoding="utf-8")
            screens_written.extend([str(md_p), str(js_p)])

    # Golden test vectors (copy provided oracle cases or emit starter boundary vectors)
    if oracle_cases_path is not None and Path(oracle_cases_path).exists():
        golden_vectors = json.loads(Path(oracle_cases_path).read_text(encoding="utf-8"))
    else:
        golden_vectors = {
            "source": "auto_boundary_template",
            "entries": [f.name for f in subsystem_funcs[:5]],
            "cases": [
                {"id": "zero_boundary", "input": {"val": 0}, "notes": "Populate expected from legacy capture"},
                {"id": "half_up_boundary", "input": {"val": 10.4995}, "notes": "Verify 0.5001 / 0.501 rounding bias"},
                {"id": "denormal_trap", "input": {"raw_f64_hex": "0000000000000001"}, "notes": "Expect INT 75h trap"},
            ],
        }
    vectors_path = golden_dir / "vectors.json"
    vectors_path.write_text(json.dumps(golden_vectors, indent=2), encoding="utf-8")

    # Data dictionary from known symbols
    data_dict: list[dict[str, Any]] = []
    for sname, sinfo in sorted(program.image.symbols.items()):
        if sinfo.get("kind") == "data":
            data_dict.append({"name": sname, "offset": sinfo.get("offset"), "type": sinfo.get("type", "unknown")})

    # Write SPEC.md
    spec_lines = [
        f"# Clean-Room Specification Pack: `{Path(program.image.source_path).name}`",
        "",
        f"- **Entry function(s):** `{', '.join(entry_funcs) or 'all'}`",
        f"- **Subsystem functions included:** `{len(subsystem_funcs)}`",
        f"- **Recovered file schemas:** `{schemas_summary['schema_count']}`",
        f"- **Screen maps included:** `{len(screens_written) // 2}`",
        f"- **Reference C99 unit:** `reference/lifted_subsystem.c`",
        f"- **Recovered C99 types header:** `reference/recovered_types.h`",
        f"- **Golden vectors:** `golden/vectors.json`",
        "",
        "## Functions in Subsystem",
        "",
    ]
    for fn in subsystem_funcs:
        spec_lines.append(f"- `{fn.name}` (`{fn.provenance()}`, ABI=`{fn.calling_convention}`, ret=`{fn.return_type}`)")

    spec_lines.extend(["", "## Gating Conditions & Business Rules", ""])
    if gate_notes:
        for gn in gate_notes:
            for cs in gn["call_sites"]:
                spec_lines.append(
                    f"- `{gn['function']}` called from `{cs.get('caller')}` under: `{cs.get('condition')}`"
                )
    else:
        spec_lines.append("- No gated call sites detected.")

    spec_lines.extend(["", "## Rounding & Legacy Numeric Idioms", ""])
    if rounding_notes:
        for rn in rounding_notes:
            spec_lines.append(f"- `{rn['function']}`: `{rn.get('formula')}` (`{rn.get('idiom')}`)")
    if bcd_notes:
        for bn in bcd_notes:
            spec_lines.append(f"- `{bn['function']}` +0x{bn['offset']:04X}: `{bn['mnemonic']}` ({bn['format']})")
    if not rounding_notes and not bcd_notes:
        spec_lines.append("- None detected.")

    spec_lines.extend(["", "## Data Dictionary (DS Symbols)", ""])
    if data_dict:
        for dd in data_dict:
            spec_lines.append(f"- `{dd['name']}` @ `DS:{dd['offset']}` ({dd['type']})")
    else:
        spec_lines.append("- No named DS symbols.")

    spec_md_path = out / "SPEC.md"
    spec_md_path.write_text("\n".join(spec_lines) + "\n", encoding="utf-8")

    summary = {
        "out_dir": str(out),
        "spec_md": str(spec_md_path),
        "reference_c": str(ref_c_path),
        "recovered_types_h": str(ref_h_path),
        "golden_vectors": str(vectors_path),
        "function_count": len(subsystem_funcs),
        "functions": [f.name for f in subsystem_funcs],
        "schema_count": schemas_summary["schema_count"],
        "screen_files": screens_written,
        "rounding_idiom_count": len(rounding_notes),
        "gate_count": len(gate_notes),
        "recovered_type_summary": type_report.summary,
    }
    (out / "manifest_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
