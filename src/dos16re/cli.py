"""Unified `dos16re` CLI: inspect, flatten, xrefs, decompile, verify, and export-ghidra."""

from __future__ import annotations

import argparse
import json
import random
import struct
import sys
from pathlib import Path
from typing import Any

from dos16re.abi import (
    RuntimeSignatureMatcher,
    discover_and_analyze_functions,
    learn_signatures_from_examples,
)
from dos16re.decompile import decompile_function, decompile_program
from dos16re.emu import Dos16Oracle, enrich_with_traces
from dos16re.export import export_ghidra_bundle, generate_audit_reports
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import (
    build_manifest_from_dumps,
    import_dosbox_x_log,
    load_target,
    map_overlays,
    parse_dump_cli_arg,
)
from dos16re.models import FunctionInfo
from dos16re.query import (
    parse_mem_override,
    query_gate,
    query_reachable,
    query_strings_with_sites,
    query_trace_field,
    query_watch_run,
    query_who_writes,
)
from dos16re.runtime_cfg import EmulationUnavailableError, set_no_emu
from dos16re.verify import (
    TestVector,
    fuzz_function_against_oracle,
    load_external_oracle_cases,
    load_harness_callable,
    verify_external_oracle,
    verify_function_differential,
)


def _load_pipeline(
    target: str,
    *,
    trace_path: str | None = None,
    sigs_path: str | None = None,
    thunk_patterns_path: str | None = None,
    overlay_file: str | None = None,
):
    image, traces = load_target(
        target,
        overlay_file=overlay_file,
        thunk_patterns_path=thunk_patterns_path,
        trace_path=trace_path,
    )
    program = flatten_program(image)
    xref_db = build_xref_database(program)
    extra_sigs = [sigs_path] if sigs_path else None
    functions = discover_and_analyze_functions(program, xref_db, extra_sig_paths=extra_sigs)
    enrichment = enrich_with_traces(program, xref_db, functions, traces) if traces else None
    matcher = RuntimeSignatureMatcher(extra_sig_paths=extra_sigs)
    return image, program, xref_db, functions, enrichment, matcher


def _parse_seg_off_selector(s: str) -> tuple[int, int] | None:
    """Parse `560F:038C` or `0x560F:0x038C` into `(seg, off)` or return None."""
    st = s.strip()
    if ":" not in st:
        return None
    lhs, rhs = st.split(":", 1)
    lhs = lhs.strip()
    rhs = rhs.strip()
    if not lhs or not rhs or lhs.upper() == "DS":
        return None
    try:
        seg = int(lhs, 16)
        off = int(rhs, 16)
        return seg & 0xFFFF, off & 0xFFFF
    except ValueError:
        return None


def _resolve_func_selector(
    selector: str,
    functions: dict[int, FunctionInfo],
    program: Any = None,
) -> FunctionInfo | None:
    s = selector.strip()

    # 1. Support `SEG:OFF` addressing into ANY resident overlay, resident code, or thunk!
    segoff = _parse_seg_off_selector(s)
    if segoff is not None and program is not None:
        seg, off = segoff
        faddr, _kind = program.resolve_seg_off_to_flat(seg, off)
        if faddr is not None:
            if faddr in functions:
                return functions[faddr]
            for f in functions.values():
                if f.flat_addr <= faddr < f.flat_addr + f.size:
                    return f
            # Synthesize a FunctionInfo on demand if `faddr` points into valid code inside a resident overlay
            reg = program.region_for_flat_addr(faddr)
            if reg is not None and reg.kind in ("resident", "overlay"):
                rel_off = faddr - reg.flat_base
                synth = FunctionInfo(
                    name=f"{reg.region_id}_sub_{rel_off:04X}",
                    flat_addr=faddr,
                    size=max(1, reg.size - rel_off),
                    region_id=reg.region_id,
                    overlay_id=reg.overlay_id,
                    orig_seg=seg,
                    orig_off=rel_off,
                )
                functions[faddr] = synth
                return synth

    # 2. Flat address (hex or decimal)
    try:
        addr = int(s, 16) if s.lower().startswith("0x") else int(s)
        if addr in functions:
            return functions[addr]
        for f in functions.values():
            if f.flat_addr <= addr < f.flat_addr + f.size:
                return f
    except ValueError:
        pass

    # 3. Function / symbol name (case-insensitive)
    for f in functions.values():
        if f.name.lower() == s.lower():
            return f
    return None


def _cmd_inspect(args: argparse.Namespace) -> int:
    image, program, xref_db, functions, enrichment, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    payload: dict[str, Any] = {
        "source": image.source_path,
        "source_kind": image.source_kind,
        "target_kind": image.target_kind,
        "target_detection": image.metadata.get("target_detection"),
        "pcode_segments": image.metadata.get("pcode_segments", []),
        "packer_detected": image.packer_detected,
        "packer_status": image.packer_status,
        "packer_advice": image.metadata.get("packer_advice"),
        "unpacked": image.unpacked,
        "mz_header": image.mz_header.to_dict() if image.mz_header else None,
        "entry_point": image.entry_point.to_dict(),
        "flatten": program.summary(),
        "xrefs_summary": xref_db.summary(),
        "enrichment": enrichment.to_dict() if enrichment else None,
        "functions": [functions[a].to_dict() for a in sorted(functions.keys())],
        "strings": [s.to_dict() for s in xref_db.strings.values()],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Target:   {image.source_path} ({image.source_kind}, kind={image.target_kind})")
    td = image.metadata.get("target_detection") or {}
    if td.get("selected_reason"):
        print(f"Reason:   {td['selected_reason']}")
    for rj in td.get("rejected_kinds", []):
        print(f"  rejected {rj['target_kind']}: {rj['reason']}")
    print(f"Packer:   {image.packer_detected or 'none'} (status={image.packer_status}, unpacked={image.unpacked})")
    if image.metadata.get("packer_advice"):
        print(f"Advice:   {image.metadata['packer_advice']}")
    print(f"Entry:    {image.entry_point}")
    print(f"Overlays: {len(program.overlay_regions)} | Thunks: {len(program.thunks)} (unresolved={len(program.unresolved_thunks)})")
    print(f"Strings:  {len(xref_db.strings)} | XRefs: {len(xref_db.xrefs)} (unresolved indirect={len(xref_db.unresolved_indirects())})")
    if enrichment:
        print(f"Trace:    {enrichment.trace_events_processed} events, {enrichment.indirect_xrefs_resolved} indirect XREFs resolved")
    print("\nDiscovered Functions:")
    for a in sorted(functions.keys()):
        f = functions[a]
        rt = f" [RT: {f.runtime_helper}]" if f.runtime_helper else ""
        nest = " [NESTED]" if f.is_nested else ""
        print(f"  0x{f.flat_addr:08X}  {f.name:30s}  {f.provenance():22s}  {f.calling_convention} cleanup={f.stack_cleanup_bytes}B{nest}{rt}")
    return 0


def _cmd_flatten(args: argparse.Namespace) -> int:
    _, program, _, _, _, _ = _load_pipeline(
        args.target,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    summary = program.summary()
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for reg in program.all_regions:
            (out / f"{reg.region_id}.bin").write_bytes(reg.data)
        (out / "flattened_map.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        if not args.json:
            print(f"Wrote flattened map & {len(program.all_regions)} region binaries to {out}")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Resident: {summary['resident_region']['flat_base']}..{summary['resident_region']['flat_end']} ({summary['resident_region']['size']}B)")
        print(f"Data:     {summary['data_region']['flat_base']}..{summary['data_region']['flat_end']} ({summary['data_region']['size']}B)")
        for ovl in summary["overlays"]:
            print(f"Overlay:  {ovl['region_id']:6s} {ovl['flat_base']}..{ovl['flat_end']} (orig seg={ovl['runtime_segment']}, pool={ovl['pool_id']}, {ovl['size']}B)")
        print(f"Thunks:   {summary['thunk_resolved']}/{summary['thunk_total']} resolved")
    return 0


def _cmd_xrefs(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, enrichment, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    if args.string:
        matches = xref_db.find_string_xrefs(args.string)
        if args.json:
            print(json.dumps(matches, indent=2))
        else:
            for item in matches:
                s = item["string"]
                print(f"{s['flat_addr']} ({s['kind']} @ data+{s['data_offset']}): \"{s['value']}\"")
                for xr in item["xrefs"]:
                    print(f"  <- {xr['from_addr']} [{xr['kind']}] {xr['note']}")
        return 0

    if args.to:
        fn = _resolve_func_selector(args.to, functions, program)
        if fn is not None:
            target_addr = fn.flat_addr
        else:
            segoff = _parse_seg_off_selector(args.to)
            if segoff is not None:
                resolved_fa, _ = program.resolve_seg_off_to_flat(segoff[0], segoff[1])
                if resolved_fa is None:
                    raise ValueError(f"Address {args.to!r} not found in any resident segment or overlay")
                target_addr = resolved_fa
            else:
                target_addr = int(args.to, 16) if args.to.lower().startswith("0x") else int(args.to)
        refs = xref_db.xrefs_to(target_addr)
    elif args.unresolved:
        refs = xref_db.unresolved_indirects()
    else:
        refs = xref_db.xrefs

    if args.json:
        print(
            json.dumps(
                {
                    "summary": xref_db.summary(),
                    "enrichment": enrichment.to_dict() if enrichment else None,
                    "xrefs": [r.to_dict() for r in refs],
                },
                indent=2,
            )
        )
    else:
        print(f"Showing {len(refs)} XREFs (total={len(xref_db.xrefs)}, unresolved_indirect={len(xref_db.unresolved_indirects())}):")
        for r in refs:
            print(f"  {r.from_addr:08X} ({r.from_region:8s}) -> {r.to_addr:08X} ({r.to_region:10s}) [{r.kind:14s}] {r.note}")
    return 0


def _cmd_decompile(args: argparse.Namespace) -> int:
    image, program, xref_db, functions, _, matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    if image.metadata.get("stop_decompilation"):
        reason = image.metadata.get("stop_reason", "Unsupported non-x86 VM/p-code target")
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "ok": False,
                        "command": "decompile",
                        "error": {"code": image.target_kind, "message": reason},
                    },
                    indent=2,
                )
            )
        else:
            print(f"[STOPPED CLEANLY: {image.target_kind}] {reason}")
        return 0
    style = args.style

    if args.func:
        fn = _resolve_func_selector(args.func, functions, program)
        if fn is None:
            raise ValueError(f"Function {args.func!r} not found")
        df = decompile_function(program, xref_db, functions, fn, style=style, sig_matcher=matcher)
        code = df.pascal_code if style == "pascal" and df.pascal_code else df.c_code
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(code + "\n", encoding="utf-8")
            if not args.json:
                print(f"Wrote {fn.name} to {out_p}")
        if args.json:
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "ok": True,
                        "command": "decompile",
                        "data": {
                            "function": fn.to_dict(),
                            "style": style,
                            "code": code,
                            "rounding_idioms": df.ir.extra_metadata.get("rounding_idioms", []),
                        },
                    },
                    indent=2,
                )
            )
        elif not args.out:
            print(code)
        return 0

    decompiled = decompile_program(
        program,
        xref_db,
        functions,
        style=style,
        overlay_filter=args.overlay,
        sig_matcher=matcher,
    )

    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        ext = ".pas" if style == "pascal" else ".c"
        by_region: dict[str, list[str]] = {}
        for fa in sorted(decompiled.keys()):
            df = decompiled[fa]
            code = df.pascal_code if style == "pascal" and df.pascal_code else df.c_code
            by_region.setdefault(df.info.region_id, []).append(code)
        for rid, blocks in by_region.items():
            (out_dir / f"{rid}{ext}").write_text("\n\n".join(blocks) + "\n", encoding="utf-8")
        if args.json:
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "ok": True,
                        "command": "decompile",
                        "data": {"out_dir": str(out_dir), "functions_decompiled": len(decompiled), "style": style},
                    },
                    indent=2,
                )
            )
        else:
            print(f"Decompiled {len(decompiled)} functions into {out_dir}")
    elif args.json:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "ok": True,
                    "command": "decompile",
                    "data": {
                        "style": style,
                        "functions": [
                            {
                                "name": decompiled[fa].info.name,
                                "flat_addr": f"0x{fa:08X}",
                                "provenance": decompiled[fa].info.provenance(),
                                "code": (
                                    decompiled[fa].pascal_code
                                    if style == "pascal" and decompiled[fa].pascal_code
                                    else decompiled[fa].c_code
                                ),
                            }
                            for fa in sorted(decompiled.keys())
                        ],
                    },
                },
                indent=2,
            )
        )
    else:
        for fa in sorted(decompiled.keys()):
            df = decompiled[fa]
            code = df.pascal_code if style == "pascal" and df.pascal_code else df.c_code
            print(code)
            print()
    return 0


def _auto_generate_vectors(fn: FunctionInfo, count: int, seed: int) -> list[TestVector]:
    rng = random.Random(seed)
    n_words = fn.stack_cleanup_bytes // 2 if fn.stack_cleanup_bytes > 0 else len(fn.params)
    vectors: list[TestVector] = []

    # Check if this function takes 4-byte REAL4 float args
    is_real4 = "real4" in fn.name.lower() and n_words == 4

    for idx in range(count):
        if is_real4:
            a = rng.choice([0.0, 1.5, 100.0, 250.5, rng.uniform(-50.0, 500.0)])
            b = rng.choice([0.5, 1.0, 1.15, 0.8, rng.uniform(0.1, 5.0)])
            fa = struct.unpack("<I", struct.pack("<f", a))[0]
            fb = struct.unpack("<I", struct.pack("<f", b))[0]
            vectors.append(TestVector(args=[(fa, 4), (fb, 4)], label=f"auto_r4_{idx}"))
        else:
            args_list: list[tuple[int, int]] = []
            for _ in range(n_words):
                v = rng.choice([0, 1, 2, 3, 4, 5, 10, 50, 100, 200, 1000, rng.randint(-50, 2000)])
                args_list.append((v & 0xFFFF, 2))
            init_regs: dict[str, int] = {}
            watch: list[tuple[int, int]] = []
            if fn.indirect_accesses:
                for ia in fn.indirect_accesses:
                    init_regs[ia["base_reg"]] = ia["base_value"]
                    watch.append((ia["effective_offset"], ia["size"]))
            elif "flag" in fn.name.lower():
                init_regs["di"] = 0x0100
                watch.append((0x0120, 1))
            vectors.append(
                TestVector(
                    args=args_list,
                    initial_regs=init_regs,
                    watch_data_offsets=watch,
                    label=f"auto_{idx}",
                )
            )
    return vectors


def _load_vectors_json(path: str) -> dict[str, list[TestVector]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    out: dict[str, list[TestVector]] = {}
    for fname, vec_list in raw.items():
        out[fname] = []
        for item in vec_list:
            args = [(int(v), int(sz)) for v, sz in item.get("args", [])]
            init_regs = {k: (int(v, 16) if isinstance(v, str) else int(v)) for k, v in item.get("initial_regs", {}).items()}
            watch = [(int(o, 16) if isinstance(o, str) else int(o), int(sz)) for o, sz in item.get("watch_data_offsets", [])]
            out[fname].append(
                TestVector(
                    args=args,
                    initial_regs=init_regs,
                    watch_data_offsets=watch,
                    label=str(item.get("label", "")),
                )
            )
    return out


def _cmd_verify(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    decompiled = decompile_program(program, xref_db, functions, style="c", sig_matcher=matcher)

    if args.mode == "external-oracle":
        if not args.oracle_cases or not args.harness:
            raise ValueError("--mode external-oracle requires both --oracle-cases <cases.json> and --harness <harness.py>")
        cases = load_external_oracle_cases(args.oracle_cases)
        harness_fn = load_harness_callable(args.harness)
        rep = verify_external_oracle(
            program,
            decompiled,
            cases,
            harness_fn,
            backend=getattr(args, "backend", "python"),
            compiler=getattr(args, "compiler", None),
        )
        if args.json:
            print(json.dumps({"schema_version": 1, "ok": True, "command": "verify", "data": rep.to_dict()}, indent=2))
        else:
            print(f"External oracle verification: {rep.passed_cases}/{rep.total_cases} cases passed (passed={rep.passed})")
            for m in rep.mismatches[:5]:
                print(f"  [MISMATCH] {m['case_id']}: {m['diffs']}")
        return 0 if rep.passed else 1

    custom_vectors = _load_vectors_json(args.vectors) if args.vectors else {}

    targets: list[FunctionInfo] = []
    if args.func:
        fn = _resolve_func_selector(args.func, functions, program)
        if fn is None:
            print(f"Error: function {args.func!r} not found", file=sys.stderr)
            return 1
        targets = [fn]
    else:
        targets = [
            functions[a]
            for a in sorted(functions.keys())
            if not functions[a].runtime_helper and not functions[a].is_nested
        ]

    reports = []
    all_passed = True
    for fn in targets:
        vecs = custom_vectors.get(fn.name) or _auto_generate_vectors(fn, count=args.cases, seed=args.seed)
        rep = verify_function_differential(program, decompiled, fn.flat_addr, vecs)
        reports.append(rep)
        if not rep.passed:
            all_passed = False

    if args.json:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "ok": True,
                    "command": "verify",
                    "verification_kind": "decompiler_fidelity",
                    "all_passed": all_passed,
                    "functions_verified": len(reports),
                    "reports": [r.to_dict() for r in reports],
                },
                indent=2,
            )
        )
    else:
        print("Decompiler fidelity check (emitted C vs. Unicorn 16-bit execution; proves lifting fidelity, not business correctness):")
        for r in reports:
            tag = "PASS" if r.passed else "FAIL"
            trap_note = f", {r.trapped_cases} trapped" if r.trapped_cases else ""
            print(f"[{tag}] {r.func_name:30s} ({r.passed_cases}/{r.total_cases} cases{trap_note})")
            if not r.passed:
                for m in r.mismatches[:3]:
                    print(f"       mismatch: {m}")
        total_p = sum(r.passed_cases for r in reports)
        total_c = sum(r.total_cases for r in reports)
        print(f"\nDecompiler fidelity verified {len(reports)} functions: {total_p}/{total_c} cases passed (all_passed={all_passed})")

    return 0 if all_passed else 1


def _cmd_fuzz(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    decompiled = decompile_program(program, xref_db, functions, style="c", sig_matcher=matcher)
    fn = _resolve_func_selector(args.func, functions, program)
    if fn is None:
        raise ValueError(f"Function {args.func!r} not found")
    rep = fuzz_function_against_oracle(
        program,
        decompiled,
        fn.flat_addr,
        trials=args.trials,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "fuzz", "data": rep.to_dict()}, indent=2))
    else:
        status = "FAIL" if rep.failed else "PASS"
        print(f"[{status}] fuzz {rep.func_name}: {rep.passed_trials}/{rep.trials_run} trials passed ({rep.trapped_trials} INT 75h traps matched)")
        if rep.failed:
            print(f"  Original counterexample: {rep.original_counterexample}")
            print(f"  Shrunk counterexample ({rep.shrink_steps} steps): {rep.shrunk_counterexample}")
    return 1 if rep.failed else 0


def _parse_overlay_seg_args(raw_list: list[str] | None) -> tuple[list[int], dict[int, int]]:
    """Parse `--overlay-seg 560F` (seeded) and `--overlay-seg 560F=12` (forced assignment)."""
    seeded: list[int] = []
    forced: dict[int, int] = {}
    for item in raw_list or []:
        s = item.strip()
        if "=" in s:
            seg_s, ovl_s = s.split("=", 1)
            seg_val = int(seg_s.strip(), 16)
            ovl_val = int(ovl_s.strip(), 0)
            seeded.append(seg_val)
            forced[seg_val] = ovl_val
        else:
            seeded.append(int(s, 16))
    return seeded, forced


def _cmd_build_manifest(args: argparse.Namespace) -> int:
    dump_specs = [parse_dump_cli_arg(d, idx) for idx, d in enumerate(args.dump)]
    cand_segs, forced_map = _parse_overlay_seg_args(args.overlay_seg)
    res = build_manifest_from_dumps(
        dumps=dump_specs,
        exe_path=args.exe,
        rtl_paths=args.rtl or [],
        out_dir=args.out,
        candidate_overlay_segments=cand_segs or None,
        forced_overlay_assignments=forced_map or None,
        reloc_spec_path=args.relocs,
        symbols_path=args.symbols,
        trace_file=args.trace,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "build-manifest", "data": res}, indent=2))
    else:
        print(f"Generated manifest: {res['manifest_path']}")
        print(f"Packer detected:    {res['packer_detected'] or 'none'}")
        print(f"Thunks detected:    {res['thunks_detected']} across {len(res.get('thunk_tables', []))} candidate table(s)")
        for tbl in res.get("thunk_tables", []):
            print(f"  table [{tbl['source']}] @ {tbl['segment']}:{tbl['offset']} (phys {tbl['phys_addr']}): {tbl['entry_count']} entries ({tbl['pattern_name']}, mgr={tbl['manager_offset']})")
        print(f"Overlays solved:    {res['overlays_solved']}")
        for oid, sr in res["solve_reports"].items():
            print(f"  ovl{oid}: {sr['source_file']} @ {sr['solved_file_offset']} ({sr['agreed_count']}/{sr['total_targets']}, conf={sr['confidence']})")
        for dm in res["dumps"]:
            print(f"  {dm['dump_id']}: residents={dm['resident_overlays']} scores={dm['match_scores']} per_overlay={dm.get('per_overlay_scores', {})}")
    return 0


def _cmd_map_overlays(args: argparse.Namespace) -> int:
    dump_specs = [parse_dump_cli_arg(d, idx) for idx, d in enumerate(args.dump or [])]
    cand_segs, forced_map = _parse_overlay_seg_args(args.overlay_seg)
    res = map_overlays(
        exe_path=args.exe,
        rtl_paths=args.rtl or [],
        dumps=dump_specs,
        candidate_overlay_segments=cand_segs or None,
        forced_overlay_assignments=forced_map or None,
        reloc_spec_path=args.relocs,
        out_md=args.out_md,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "map-overlays", "data": res}, indent=2))
    else:
        print(f"Overlay map for {res['source_name']} ({res['overlay_count']} overlays, {res['thunks_detected']} thunks):")
        for o in res["overlays"]:
            sc = f"{o['match_score']:.2f}" if o["match_score"] is not None else "-"
            print(
                f"  ovl{o['overlay_id']:3d}  {o['file_offset']:8s}  {o['size']:6d}B  "
                f"residents={o['resident_segments']}  score={sc}  method={o['discovery_method']}  conf={o['confidence']:.2f}"
            )
        if res.get("markdown_path"):
            print(f"Wrote Markdown report: {res['markdown_path']}")
    return 0


def _cmd_trace_field(args: argparse.Namespace) -> int:
    import tempfile

    trace_path = args.trace
    tmp_jsonl: Path | None = None
    try:
        if args.dosbox_log:
            fd_dir = Path(tempfile.mkdtemp(prefix="dos16re_tf_"))
            tmp_jsonl = fd_dir / "imported_watch.jsonl"
            import_dosbox_x_log(args.dosbox_log, tmp_jsonl, dump_id=args.dump_id)
            trace_path = str(tmp_jsonl)

        _, program, xref_db, functions, _, _ = _load_pipeline(
            args.target,
            trace_path=trace_path,
            sigs_path=args.sigs,
            thunk_patterns_path=args.thunk_patterns,
            overlay_file=args.overlay_file,
        )
        res = query_trace_field(
            program,
            xref_db,
            functions,
            args.location,
            width=args.width,
            top=args.top,
        )
        if args.json:
            print(json.dumps({"schema_version": 1, "ok": True, "command": "trace-field", "data": res}, indent=2))
        else:
            print(f"Field Trace: {res['target']} +{res['width']}B ({res['field']})")
            print(f"  Trace-confirmed writers:  {len(res['trace_confirmed_writers'])}")
            for w in res["trace_confirmed_writers"]:
                print(f"    [TRACE W] {w['function']} {w['provenance']}: {w['instruction']} (val={w.get('value')} seq={w.get('trace_seq')})")
            print(f"  Trace-confirmed readers:  {len(res['trace_confirmed_readers'])}")
            for r in res["trace_confirmed_readers"]:
                print(f"    [TRACE R] {r['function']} {r['provenance']}: {r['instruction']}")
            print(f"  Static-confirmed writers: {len(res['static_confirmed_writers'])}")
            for w in res["static_confirmed_writers"]:
                print(f"    [STATIC W] {w['function']} {w['provenance']}: {w['instruction']} ({w.get('note', '')})")
            print(f"  Static-confirmed readers: {len(res['static_confirmed_readers'])}")
            for r in res["static_confirmed_readers"]:
                print(f"    [STATIC R] {r['function']} {r['provenance']}: {r['instruction']}")
            print(f"  Static indirect write candidates: showing {len(res['static_indirect_candidates'])} of {res['total_static_candidate_count']}")
        return 0
    finally:
        if tmp_jsonl and tmp_jsonl.exists():
            try:
                tmp_jsonl.unlink()
                tmp_jsonl.parent.rmdir()
            except OSError:
                pass


def _cmd_import_dosbox_log(args: argparse.Namespace) -> int:
    count = import_dosbox_x_log(args.log_file, args.out, dump_id=args.dump_id)
    if args.json:
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "ok": True,
                    "command": "import-dosbox-log",
                    "data": {"log_file": args.log_file, "out_jsonl": args.out, "records_written": count},
                },
                indent=2,
            )
        )
    else:
        print(f"Imported {count} watch records from {args.log_file} -> {args.out}")
    return 0


def _cmd_learn_sigs(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    examples: list[tuple[int, str, str]] = []
    for raw_ex in args.example:
        # Format: `<addr_or_name>=<SIG_NAME>[:<category>]`
        lhs, rhs = raw_ex.split("=", 1)
        fn = _resolve_func_selector(lhs, functions)
        if fn is None:
            raise ValueError(f"Function selector {lhs!r} not found")
        if ":" in rhs:
            sname, cat = rhs.split(":", 1)
        else:
            sname, cat = rhs, "learned_runtime"
        examples.append((fn.flat_addr, sname.strip(), cat.strip()))

    learned = learn_signatures_from_examples(program, xref_db, functions, examples, out_yaml_path=args.out)
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "learn-sigs", "data": {"out": args.out, "signatures": learned}}, indent=2))
    else:
        print(f"Learned {len(learned)} signature(s)" + (f" -> {args.out}" if args.out else ""))
        for s in learned:
            print(f"  {s['name']} ({s['category']}): {s['pattern_hex']}")
    return 0


def _cmd_who_writes(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    res = query_who_writes(
        program,
        xref_db,
        functions,
        args.location,
        width=getattr(args, "width", 1),
        top=getattr(args, "top", 20),
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "who-writes", "data": res}, indent=2))
    else:
        print(f"Target: {res['target']} ({res['field']}) | Confirmed writers: {res['confirmed_writer_count']}")
        for w in res["writers"]:
            extra = f" [dump={w.get('dump_id')} seq={w.get('trace_seq')}]" if w.get("dump_id") or w.get("trace_seq") else ""
            print(f"  [{w['evidence']}] {w['function']} @ {w['flat_addr']} {w['provenance']}: {w['instruction']}{extra}")
        if res["unresolved_indirect_candidates"]:
            cands = res["unresolved_indirect_candidates"]
            top_n = getattr(args, "top", 10)
            print(f"Ranked static indirect write candidates (showing top {min(top_n, len(cands))} of {len(cands)}):")
            for c in cands[:top_n]:
                why = "; ".join(c.get("reasons", [])) or "unranked indirect store"
                print(f"  [score={c.get('score', 0):3d}] {c['function']} @ {c['flat_addr']} {c.get('provenance', '')}: {c['instruction']}  ({why})")
    return 0


def _cmd_reachable(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    tgt_fn = _resolve_func_selector(args.function, functions, program)
    if tgt_fn is None:
        raise ValueError(f"Target function {args.function!r} not found")
    if args.entry:
        from_fn = _resolve_func_selector(args.entry, functions, program)
        if from_fn is None:
            raise ValueError(f"Entry function {args.entry!r} not found")
    else:
        ep_flat = program.overlay_flat_addr(None, program.image.entry_point.offset)
        from_fn = functions.get(ep_flat) if ep_flat is not None else next(iter(functions.values()))
        if from_fn is None:
            raise ValueError("Could not determine entry function; pass --from <entry>")

    res = query_reachable(program, xref_db, functions, tgt_fn.flat_addr, from_fn.flat_addr)
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "reachable", "data": res}, indent=2))
    else:
        print(f"{res['target']} from {res['from']}: {res['verdict']}")
        if res["reachable"]:
            print("  Proof path: " + " -> ".join(res["proof_nodes"]))
            for e in res["proof_edges"]:
                note = f" ({e['note']})" if e.get("note") else ""
                print(f"    {e['from_function']} @ {e['from_insn']} -> {e['to_function']} [{e['edge_kind']}]{note}")
        else:
            ev = res["search_evidence"]
            print(
                f"  Search evidence: explored={ev['nodes_explored_from_entry']}, "
                f"direct_callers={ev['direct_callers']}, thunk_callers={ev['thunk_callers']}, "
                f"thunk_table_entries={ev.get('thunk_table_entries', 0)}, "
                f"stored_fn_ptrs={ev['stored_fn_ptr_refs']}"
            )
            for tc in res.get("thunk_table_callers", [])[:5]:
                print(f"    thunk table caller: {tc['resident_addr']} ({tc['note']})")
    return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    tgt_fn = _resolve_func_selector(args.function, functions, program)
    if tgt_fn is None:
        raise ValueError(f"Function {args.function!r} not found")
    res = query_gate(program, xref_db, functions, tgt_fn.flat_addr, sig_matcher=matcher)
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "gate", "data": res}, indent=2))
    else:
        print(f"Gate conditions for {res['target']} ({res['provenance']}):")
        for cs in res["call_sites"]:
            print(f"  Caller {cs['caller']} @ {cs['call_site_addr']} [{cs['call_kind']}]: {cs['guard_summary']}")
    return 0


def _cmd_strings(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    func_filter_addr = None
    if getattr(args, "func", None):
        f_sel = _resolve_func_selector(args.func, functions, program)
        if f_sel is None:
            raise ValueError(f"Function {args.func!r} not found")
        func_filter_addr = f_sel.flat_addr
    res = query_strings_with_sites(
        program,
        xref_db,
        functions,
        substring=args.filter,
        func_filter_addr=func_filter_addr,
        sig_matcher=matcher,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "strings", "data": res}, indent=2))
    else:
        for item in res["strings"]:
            s = item["string"]
            print(f"{s['flat_addr']} ({s['kind']} @ DS+{s['data_offset']}): \"{s['value']}\"")
            if args.show_sites:
                for site in item["sites"]:
                    print(f"  -> {site['function']} @ {site['site_addr']} | when: {site['condition']}")
    return 0


def _cmd_watch_run(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    fn = _resolve_func_selector(args.function, functions, program)
    if fn is None:
        raise ValueError(f"Function {args.function!r} not found")

    call_args: list[tuple[int, int]] = []
    for a in args.arg or []:
        if ":" in a:
            sz_s, val_s = a.split(":", 1)
            if sz_s == "f32":
                call_args.append((struct.unpack("<I", struct.pack("<f", float(val_s)))[0], 4))
            else:
                call_args.append((int(val_s, 0), int(sz_s)))
        else:
            call_args.append((int(a, 0), 2))

    init_regs: dict[str, int] = {}
    for r in args.reg or []:
        rk, rv = r.split("=", 1)
        init_regs[rk.strip().lower()] = int(rv.strip(), 0)

    mem_ov: dict[int, bytes] = {}
    for m in args.mem or []:
        off, raw_b = parse_mem_override(m)
        mem_ov[off] = raw_b

    res = query_watch_run(program, fn, args=call_args, initial_regs=init_regs, data_overrides=mem_ov)
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "watch-run", "data": res}, indent=2))
    else:
        if res["trapped"]:
            print(f"[TRAP] {res['trap_message']}")
        else:
            print(f"{res['function']} -> AX={res['ax_i16']} (0x{res['ax']:04X}) | overlays={res['overlays_loaded']}")
        for ev in res["watch_events"]:
            print(f"  #{ev['seq']:3d} [{ev['op'].upper()}] {ev['seg']}:{ev['off']} ({ev['field']}) size={ev['size']} val={ev['value']} @ {ev['cs']}:{ev['ip']} ({ev['insn']})")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    res = generate_audit_reports(
        program,
        xref_db,
        functions,
        args.out,
        who_writes_targets=args.who_writes or [],
        reachable_targets=args.reachable or [],
        reachable_from=args.entry,
        gate_targets=args.gate or [],
        sig_matcher=matcher,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "report", "data": res}, indent=2))
    else:
        print(f"Generated {res['pages_written']} Markdown audit report page(s) in {res['out_dir']} (index: {res['index_md']})")
        for p in res["pages"]:
            print(f"  - {p['question']} -> {p['file']}")
    return 0


def _cmd_export_ghidra(args: argparse.Namespace) -> int:
    _, program, xref_db, functions, _, _ = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    res = export_ghidra_bundle(program, xref_db, functions, args.out)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Exported Ghidra bundle to {res['out_dir']}:")
        print(f"  JSON metadata: {res['bundle_json']}")
        print(f"  Import script: {res['ghidra_script']}")
        print(f"  Regions: {res['regions_exported']} | Functions: {res['functions_exported']} | XRefs: {res['xrefs_exported']}")
    return 0


def _cmd_recover_schema(args: argparse.Namespace) -> int:
    from dos16re.query.schema_recovery import (
        export_recovered_schemas,
        infer_file_record_schemas,
        parse_fileio_log,
    )

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=getattr(args, "trace", None),
        sigs_path=getattr(args, "sigs", None),
    )
    events = parse_fileio_log(args.fileio)
    schemas = infer_file_record_schemas(
        program,
        xrefs,
        functions,
        events,
        data_dir=args.data_dir,
    )
    if args.out:
        payload = export_recovered_schemas(schemas, args.out, fmt=args.format)
    else:
        payload = {"schema_count": len(schemas), "files_written": [], "schemas": [s.to_dict() for s in schemas]}

    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "recover-schema", "data": payload}, indent=2))
    else:
        print(f"Recovered {len(schemas)} binary file schema(s):")
        for s in schemas:
            print(f"  {s.filename}: header={s.header_size}B record={s.record_size}B fields={len(s.fields)}")
    return 0


def _cmd_map_screen(args: argparse.Namespace) -> int:
    from dos16re.query.screen_map import (
        map_screen_to_code,
        parse_capture_screen_and_map,
        render_screen_map_markdown,
    )

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=getattr(args, "trace", None),
        sigs_path=getattr(args, "sigs", None),
    )
    ctx = parse_capture_screen_and_map(args.snap, map_path=args.map)
    mapping = map_screen_to_code(program, xrefs, functions, ctx)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(render_screen_map_markdown(mapping), encoding="utf-8")

    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "map-screen", "data": mapping}, indent=2))
    else:
        print(render_screen_map_markdown(mapping))
    return 0


def _cmd_coverage(args: argparse.Namespace) -> int:
    from dos16re.ingest.dump_loader import load_trace_json
    from dos16re.query.coverage import compute_re_coverage, render_coverage_markdown

    _image, program, _xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=getattr(args, "trace", None),
        sigs_path=getattr(args, "sigs", None),
    )
    traces = load_trace_json(args.trace) if getattr(args, "trace", None) else []
    cov = compute_re_coverage(program, functions, traces=traces)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(render_coverage_markdown(cov), encoding="utf-8")

    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "coverage", "data": cov}, indent=2))
    else:
        print(render_coverage_markdown(cov))
    return 0


def _cmd_export_spec(args: argparse.Namespace) -> int:
    from dos16re.export.spec_pack import export_clean_room_spec_pack

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=getattr(args, "trace", None),
        sigs_path=getattr(args, "sigs", None),
    )
    summary = export_clean_room_spec_pack(
        program,
        xrefs,
        functions,
        entry_funcs=list(args.entry or []),
        out_dir=args.out,
        fileio_log=args.fileio,
        data_dir=args.data_dir,
        screen_snaps=list(args.snap or []),
        oracle_cases_path=args.oracle_cases,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "export-spec", "data": summary}, indent=2))
    else:
        print(f"Exported clean-room spec pack to {summary['out_dir']} ({summary['function_count']} functions)")
    return 0


def _cmd_unpack(args: argparse.Namespace) -> int:
    from dos16re.ingest.unpackers import unpack_mz_file

    res = unpack_mz_file(args.target, out_path=args.out)
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "unpack", "data": res}, indent=2))
    else:
        print(
            f"Target: {res['in_path']} | packer={res['packer_detected'] or 'none'} "
            f"| unpacked={res['unpacked']} | layers={res['layers']} | entry={res['entry_point']} "
            f"| relocs={res['relocation_count']} | trailing={res['trailing_bytes']}B"
        )
        if res["out_path"]:
            print(f"Wrote unpacked executable to {res['out_path']}")
    return 0


def _cmd_recover_types(args: argparse.Namespace) -> int:
    from dos16re.decompile.type_recovery import emit_c_header, recover_program_types

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    report = recover_program_types(program, xrefs, functions)
    header_text = emit_c_header(report)
    header_path: str | None = None
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(header_text, encoding="utf-8")
        header_path = str(out_p)

    data = {**report.to_dict(), "header_path": header_path, "header_text": header_text}
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "recover-types", "data": data}, indent=2))
    else:
        print(header_text)
    return 0


def _cmd_solve_path(args: argparse.Namespace) -> int:
    from dos16re.query.symbolic import solve_path_to_target

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    res = solve_path_to_target(
        program,
        xrefs,
        functions,
        args.goal,
        entry_selector=args.entry,
        max_paths=args.max_paths,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "solve-path", "data": res}, indent=2))
    else:
        print(
            f"Target: {res['target']} | entry={res['entry']} "
            f"| reachable_symbolically={res['reachable_symbolically']} "
            f"| feasible={res['feasible_count']} (pruned={res['infeasible_paths_pruned']})"
        )
        for idx, p in enumerate(res["feasible_paths"], 1):
            print(f"  Path {idx}: chain={' -> '.join(p['call_chain'])}")
            if p["conditions"]:
                print(f"    guards:  {' AND '.join(p['conditions'])}")
            print(f"    witness: {p['witness_inputs']}")
    return 0


def _cmd_extract_rules(args: argparse.Namespace) -> int:
    from dos16re.query.symbolic import (
        extract_decision_table,
        render_decision_table_csv,
        render_decision_table_markdown,
    )

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    report = extract_decision_table(
        program,
        xrefs,
        functions,
        args.func,
        max_paths=args.max_paths,
    )
    md_text = render_decision_table_markdown(report)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md_text, encoding="utf-8")
        report["markdown_path"] = str(out_p)
    if args.csv:
        csv_p = Path(args.csv)
        csv_p.parent.mkdir(parents=True, exist_ok=True)
        csv_p.write_text(render_decision_table_csv(report), encoding="utf-8")
        report["csv_path"] = str(csv_p)

    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "extract-rules", "data": report}, indent=2))
    else:
        print(md_text)
    return 0


def _cmd_diff_bins(args: argparse.Namespace) -> int:
    from dos16re.query.binary_diff import diff_targets, render_binary_diff_markdown

    report = diff_targets(
        args.old_target,
        args.new_target,
        overlay_a=args.overlay_a,
        overlay_b=args.overlay_b,
    )
    md_text = render_binary_diff_markdown(report)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md_text, encoding="utf-8")
        report["markdown_path"] = str(out_p)

    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "diff-bins", "data": report}, indent=2))
    else:
        print(md_text)
    return 0


def _cmd_workbench(args: argparse.Namespace) -> int:
    from dos16re.export.workbench import export_html_workbench

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    res = export_html_workbench(
        program,
        xrefs,
        functions,
        args.out,
        title=args.title,
        include_pascal=not args.no_pascal,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "workbench", "data": res}, indent=2))
    else:
        print(
            f"Wrote interactive HTML5 workbench to {res['out_path']} "
            f"({res['size_bytes']} bytes, {res['function_count']} functions, {res['overlay_count']} overlays)"
        )
    return 0


def _cmd_transpile(args: argparse.Namespace) -> int:
    from dos16re.export.transpiler import transpile_to_modern_package

    _image, program, xrefs, functions, _enrichment, _matcher = _load_pipeline(
        args.target,
        trace_path=args.trace,
        sigs_path=args.sigs,
        thunk_patterns_path=args.thunk_patterns,
        overlay_file=args.overlay_file,
    )
    res = transpile_to_modern_package(
        program,
        xrefs,
        functions,
        args.out,
        entry_funcs=list(args.entry or []) or None,
        compile_shared_lib=args.build,
        compiler=args.compiler,
    )
    if args.json:
        print(json.dumps({"schema_version": 1, "ok": True, "command": "transpile", "data": res}, indent=2))
    else:
        print(f"Transpiled {res['function_count']} functions to {res['out_dir']} (files={len(res['files_written'])})")
        if res.get("shared_lib"):
            print(f"Compiled shared library: {res['shared_lib']}")
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    from dos16re.mcp_server import run_mcp_stdio_server
    from dos16re.runtime_cfg import is_no_emu

    return run_mcp_stdio_server(
        default_target=args.target,
        no_emu=bool(getattr(args, "no_emu", False) or is_no_emu()),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dos16re",
        description="16-bit DOS + RTLink Overlay + 1988 Microsoft Pascal Reverse-Engineering & Decompilation Pipeline",
    )
    parser.add_argument(
        "--no-emu",
        action="store_true",
        help="Disable native emulation/disassembly wheels (Unicorn/Capstone); run pure-Python static stages only",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("target", help="Path to 16-bit DOS .EXE or live dump manifest .JSON")
        p.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS, help="Run pure-Python static stages without native wheels")
        p.add_argument("--overlay-file", default=None, help="Optional companion .OVL/.OVR/.RTL overlay file")
        p.add_argument("--thunk-patterns", default=None, help="Optional YAML/JSON custom RTLink thunk patterns")
        p.add_argument("--trace", default=None, help="Optional dynamic execution trace JSON/JSONL (DOSBox-X / Unicorn)")
        p.add_argument("--sigs", default=None, help="Optional extra MS Pascal runtime helper signature YAML/JSON")

    p_ins = sub.add_parser("inspect", help="Inspect DOS MZ/dump structure, overlays, thunks, and Pascal functions")
    _add_common(p_ins)
    p_ins.add_argument("--json", action="store_true", help="Output JSON")
    p_ins.set_defaults(func_handler=_cmd_inspect)

    p_flt = sub.add_parser("flatten", help="Flatten RTLink overlays into non-overlapping virtual regions and resolve thunks")
    _add_common(p_flt)
    p_flt.add_argument("--out", default=None, help="Optional output directory for flattened .bin files and map JSON")
    p_flt.add_argument("--json", action="store_true", help="Output JSON")
    p_flt.set_defaults(func_handler=_cmd_flatten)

    p_xr = sub.add_parser("xrefs", help="Query cross-references, strings, call graph, and indirect memory accesses")
    _add_common(p_xr)
    p_xr.add_argument("--string", default=None, help="Search discovered Pascal LSTRING/C strings by substring")
    p_xr.add_argument("--to", default=None, help="Filter XREFs targeting a specific function name or flat address")
    p_xr.add_argument("--unresolved", action="store_true", help="Show only unresolved indirect memory XREFs")
    p_xr.add_argument("--json", action="store_true", help="Output JSON")
    p_xr.set_defaults(func_handler=_cmd_xrefs)

    p_dec = sub.add_parser("decompile", help="Decompile 16-bit DOS/RTLink/MS Pascal code into readable C- or Pascal-like code")
    _add_common(p_dec)
    p_dec.add_argument("--func", default=None, help="Decompile a single function by name or flat address")
    p_dec.add_argument("--overlay", type=int, default=None, help="Filter decompilation to a specific overlay_id")
    p_dec.add_argument("--style", choices=["c", "pascal"], default="c", help="Output language style (default: c)")
    p_dec.add_argument("--out", default=None, help="Output file (with --func) or directory (batch mode)")
    p_dec.add_argument("--json", action="store_true", help="Output JSON")
    p_dec.set_defaults(func_handler=_cmd_decompile)

    p_ver = sub.add_parser("verify", help="Verify decompiler fidelity (vs Unicorn) or external oracle (real-app I/O captures)")
    _add_common(p_ver)
    p_ver.add_argument("--mode", choices=["fidelity", "external-oracle"], default="fidelity", help="Verification mode (default: fidelity)")
    p_ver.add_argument("--func", default=None, help="Verify a single function by name or flat address (fidelity mode)")
    p_ver.add_argument("--vectors", default=None, help="Optional JSON file of explicit test vectors (fidelity mode)")
    p_ver.add_argument("--cases", type=int, default=6, help="Number of auto-generated test cases per function (default: 6)")
    p_ver.add_argument("--seed", type=int, default=1988, help="PRNG seed for auto-generated test cases")
    p_ver.add_argument("--oracle-cases", default=None, help="JSON file of captured real-app (input, expected) pairs (external-oracle mode)")
    p_ver.add_argument("--harness", default=None, help="Python harness file defining run_case(evaluator, case_input) -> dict")
    p_ver.add_argument("--backend", choices=["python", "native"], default="python", help="External-oracle execution backend: python (CEvaluator) or native (gcc/clang)")
    p_ver.add_argument("--compiler", default="auto", help="Native C compiler for --backend native (auto, gcc, clang, or path)")
    p_ver.add_argument("--json", action="store_true", help="Output JSON")
    p_ver.set_defaults(func_handler=_cmd_verify)

    p_fz = sub.add_parser("fuzz", help="Property-based fuzz a lifted function against Unicorn (including denormals & shrinking)")
    _add_common(p_fz)
    p_fz.add_argument("--func", required=True, help="Function name or flat address to fuzz")
    p_fz.add_argument("--trials", type=int, default=30, help="Number of fuzz trials (default: 30)")
    p_fz.add_argument("--seed", type=int, default=1988, help="PRNG seed")
    p_fz.add_argument("--json", action="store_true", help="Output JSON")
    p_fz.set_defaults(func_handler=_cmd_fuzz)

    p_bm = sub.add_parser("build-manifest", help="Auto-generate manifest.json from raw 1 MB DOSBox-X memory dumps + .EXE/.RTL")
    p_bm.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS)
    p_bm.add_argument("--exe", required=True, help="Path to original 16-bit DOS .EXE (may have packed root + raw overlays)")
    p_bm.add_argument("--rtl", action="append", default=[], help="Optional shared .RTL/.OVL runtime library file (repeatable)")
    p_bm.add_argument("--dump", action="append", required=True, help="Raw 1 MB memory dump spec: path.bin:cs=1000,ds=2000,ss=5000[,id=dump1]")
    p_bm.add_argument("--overlay-seg", action="append", default=[], help="Candidate 16-bit runtime overlay segment hex (repeatable)")
    p_bm.add_argument("--relocs", default=None, help="Optional per-overlay relocation index JSON")
    p_bm.add_argument("--symbols", default=None, help="Optional struct/symbol map JSON")
    p_bm.add_argument("--trace", default=None, help="Optional JSONL/JSON trace file to attach")
    p_bm.add_argument("--out", required=True, help="Output directory for manifest.json and extracted .bin segments")
    p_bm.add_argument("--json", action="store_true", help="Output JSON")
    p_bm.set_defaults(func_handler=_cmd_build_manifest)

    p_mo = sub.add_parser("map-overlays", help="Map every overlay in an EXE/RTL across zero or more dumps (JSON + Markdown)")
    p_mo.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS)
    p_mo.add_argument("--exe", required=True, help="Path to 16-bit DOS .EXE")
    p_mo.add_argument("--rtl", action="append", default=[], help="Optional shared .RTL/.OVL file (repeatable)")
    p_mo.add_argument("--dump", action="append", default=[], help="Optional 1 MB memory dump spec: path.bin:cs=...,ds=...,ss=...[,id=...]")
    p_mo.add_argument("--overlay-seg", action="append", default=[], help="Optional seeded/forced overlay segment hex (`560F` or `560F=12`)")
    p_mo.add_argument("--relocs", default=None, help="Optional per-overlay relocation index JSON")
    p_mo.add_argument("--out-md", default=None, help="Optional output path for auditable Markdown overlay map report")
    p_mo.add_argument("--json", action="store_true", help="Output JSON")
    p_mo.set_defaults(func_handler=_cmd_map_overlays)

    p_tf = sub.add_parser("trace-field", help="Trace all writers and readers of a DS field (offset + width) with optional DOSBox-X log")
    _add_common(p_tf)
    p_tf.add_argument("location", help="Target DS field location such as DS:3B58 or 3000:3B58")
    p_tf.add_argument("--width", type=int, default=1, help="Field width in bytes (default: 1)")
    p_tf.add_argument("--dosbox-log", default=None, help="Optional raw DOSBox-X memory-watch log to import and correlate")
    p_tf.add_argument("--dump-id", default=None, help="Optional dump_id tag for imported DOSBox-X log records")
    p_tf.add_argument("--top", type=int, default=20, help="Cap ranked static indirect candidates (default: 20)")
    p_tf.add_argument("--json", action="store_true", help="Output JSON")
    p_tf.set_defaults(func_handler=_cmd_trace_field)

    p_dbl = sub.add_parser("import-dosbox-log", help="Convert a DOSBox-X debugger trace/watch log into canonical JSONL trace format")
    p_dbl.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS)
    p_dbl.add_argument("log_file", help="Path to DOSBox-X debugger log")
    p_dbl.add_argument("--out", required=True, help="Output .jsonl path")
    p_dbl.add_argument("--dump-id", default=None, help="Optional dump_id tag for imported watch entries")
    p_dbl.add_argument("--json", action="store_true", help="Output JSON")
    p_dbl.set_defaults(func_handler=_cmd_import_dosbox_log)

    p_ls = sub.add_parser("learn-sigs", help="Learn reusable YAML runtime signatures from 1-2 named example functions")
    _add_common(p_ls)
    p_ls.add_argument("--example", action="append", required=True, help="Example mapping: <func_name_or_addr>=<SIG_NAME>[:<category>]")
    p_ls.add_argument("--out", default=None, help="Output YAML signature file path")
    p_ls.add_argument("--json", action="store_true", help="Output JSON")
    p_ls.set_defaults(func_handler=_cmd_learn_sigs)

    p_rs = sub.add_parser("recover-schema", help="Recover on-disk binary record schemas from INT 21h fileio.log + code analysis")
    _add_common(p_rs)
    p_rs.add_argument("--fileio", required=True, help="Path to fileio.log emitted by iw_automation.cpp")
    p_rs.add_argument("--data-dir", default=None, help="Optional directory containing sample binary data files for type refinement")
    p_rs.add_argument("--format", choices=["json", "python", "ksy", "c", "all"], default="all", help="Schema export format (default: all)")
    p_rs.add_argument("--out", default=None, help="Optional output directory for generated schema files")
    p_rs.add_argument("--json", action="store_true", help="Output JSON")
    p_rs.set_defaults(func_handler=_cmd_recover_schema)

    p_ms = sub.add_parser("map-screen", help="Map a captured TUI screen snapshot + dump to owning overlays, functions, and DS fields")
    _add_common(p_ms)
    p_ms.add_argument("--snap", required=True, help="Path to harness snapshot .txt file")
    p_ms.add_argument("--map", default=None, help="Optional paired dump .map.txt file with registers/stack")
    p_ms.add_argument("--out", default=None, help="Optional output Markdown report path")
    p_ms.add_argument("--json", action="store_true", help="Output JSON")
    p_ms.set_defaults(func_handler=_cmd_map_screen)

    p_cov = sub.add_parser("coverage", help="Report overlay residency and dynamic function execution coverage")
    _add_common(p_cov)
    p_cov.add_argument("--out", default=None, help="Optional output Markdown report path")
    p_cov.add_argument("--json", action="store_true", help="Output JSON")
    p_cov.set_defaults(func_handler=_cmd_coverage)

    p_es = sub.add_parser("export-spec", help="Export a clean-room specification & golden test pack for a subsystem")
    _add_common(p_es)
    p_es.add_argument("--entry", action="append", default=[], help="Entry function name (repeatable; defaults to all)")
    p_es.add_argument("--fileio", default=None, help="Optional fileio.log for binary schema recovery")
    p_es.add_argument("--data-dir", default=None, help="Optional directory of sample binary data files")
    p_es.add_argument("--snap", action="append", default=[], help="Optional harness screen snapshot .txt (repeatable)")
    p_es.add_argument("--oracle-cases", default=None, help="Optional captured golden oracle cases JSON")
    p_es.add_argument("--out", required=True, help="Output directory for clean-room spec pack")
    p_es.add_argument("--json", action="store_true", help="Output JSON")
    p_es.set_defaults(func_handler=_cmd_export_spec)

    p_ww = sub.add_parser("who-writes", help="Find all static and trace-confirmed instructions that write to <seg:off | DS:off>")
    _add_common(p_ww)
    p_ww.add_argument("location", help="Target address such as DS:3B58 or 2000:3B58")
    p_ww.add_argument("--width", type=int, default=1, help="Field width in bytes (default: 1)")
    p_ww.add_argument("--top", type=int, default=20, help="Cap ranked static indirect candidates returned (default: 20)")
    p_ww.add_argument("--json", action="store_true", help="Output JSON")
    p_ww.set_defaults(func_handler=_cmd_who_writes)

    p_rch = sub.add_parser("reachable", help="Check if <function> is reachable from --from <entry> across near/far/thunk/fn-ptr edges")
    _add_common(p_rch)
    p_rch.add_argument("function", help="Target function name or flat address")
    p_rch.add_argument("--from", dest="entry", default=None, help="Starting entry function name or flat address (defaults to program entry)")
    p_rch.add_argument("--json", action="store_true", help="Output JSON")
    p_rch.set_defaults(func_handler=_cmd_reachable)

    p_gate = sub.add_parser("gate", help="Show branch conditions guarding every call site of <function> in data terms")
    _add_common(p_gate)
    p_gate.add_argument("function", help="Target function name or flat address")
    p_gate.add_argument("--json", action="store_true", help="Output JSON")
    p_gate.set_defaults(func_handler=_cmd_gate)

    p_str = sub.add_parser("strings", help="List discovered UI strings (LSTRING / C string) and optionally their display sites & conditions")
    _add_common(p_str)
    p_str.add_argument("--show-sites", action="store_true", help="Include displaying function and branch guard condition per string")
    p_str.add_argument("--filter", default=None, help="Optional substring filter")
    p_str.add_argument("--func", default=None, help="Filter strings to sites inside a specific function name, flat addr, or SEG:OFF")
    p_str.add_argument("--json", action="store_true", help="Output JSON")
    p_str.set_defaults(func_handler=_cmd_strings)

    p_wr = sub.add_parser("watch-run", help="Run <function> in Unicorn with given inputs and log every memory read/write with struct field names")
    _add_common(p_wr)
    p_wr.add_argument("function", help="Function name or flat address")
    p_wr.add_argument("--arg", action="append", default=[], help="Pascal argument: <int> or <bytes>:<val> or f32:<val> (repeatable)")
    p_wr.add_argument("--reg", action="append", default=[], help="Initial register: di=0x3B38 (repeatable)")
    p_wr.add_argument("--mem", action="append", default=[], help="Data-segment override: 0x01C0=f64:12.5 or 0x0124=u8:1 or 0x01C0=hex:... (repeatable)")
    p_wr.add_argument("--json", action="store_true", help="Output JSON")
    p_wr.set_defaults(func_handler=_cmd_watch_run)

    p_rep = sub.add_parser("report", help="Write one auditable Markdown page per question (who-writes / reachable / gate)")
    _add_common(p_rep)
    p_rep.add_argument("--who-writes", action="append", default=[], help="Target location for who-writes page (repeatable)")
    p_rep.add_argument("--reachable", action="append", default=[], help="Target function for reachable page (repeatable)")
    p_rep.add_argument("--from", dest="entry", default=None, help="Starting entry function for reachable pages")
    p_rep.add_argument("--gate", action="append", default=[], help="Target function for gate page (repeatable)")
    p_rep.add_argument("--out", required=True, help="Output directory for Markdown audit pages")
    p_rep.add_argument("--json", action="store_true", help="Output JSON")
    p_rep.set_defaults(func_handler=_cmd_report)

    p_gh = sub.add_parser("export-ghidra", help="Export OVERLAY address-space map, resolved thunks, and Ghidra import script")
    _add_common(p_gh)
    p_gh.add_argument("--out", required=True, help="Output directory for Ghidra bundle & import script")
    p_gh.add_argument("--json", action="store_true", help="Output JSON summary")
    p_gh.set_defaults(func_handler=_cmd_export_ghidra)

    p_unp = sub.add_parser("unpack", help="Detect and statically unpack EXEPACK or LZEXE 0.90/0.91 packed DOS MZ files")
    p_unp.add_argument("target", help="Path to packed DOS .EXE file")
    p_unp.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS)
    p_unp.add_argument("--out", default=None, help="Optional output path for unpacked .EXE")
    p_unp.add_argument("--json", action="store_true", help="Output JSON")
    p_unp.set_defaults(func_handler=_cmd_unpack)

    p_rt = sub.add_parser("recover-types", help="Recover DGROUP globals, arrays, and pointer struct types as a C99 header")
    _add_common(p_rt)
    p_rt.add_argument("--out", default=None, help="Optional output .h file path")
    p_rt.add_argument("--json", action="store_true", help="Output JSON")
    p_rt.set_defaults(func_handler=_cmd_recover_types)

    p_sp = sub.add_parser("solve-path", help="Solve symbolic path constraints to reach a target function, address, or string")
    _add_common(p_sp)
    p_sp.add_argument("goal", help="Target function name, flat addr, SEG:OFF, or 'string:<substr>'")
    p_sp.add_argument("--from", dest="entry", default=None, help="Optional entry function or address")
    p_sp.add_argument("--max-paths", type=int, default=64, help="Maximum paths to explore (default: 64)")
    p_sp.add_argument("--json", action="store_true", help="Output JSON")
    p_sp.set_defaults(func_handler=_cmd_solve_path)

    p_er = sub.add_parser("extract-rules", help="Extract complete actuarial/business decision table for a function")
    _add_common(p_er)
    p_er.add_argument("--func", required=True, help="Target function name, flat addr, or SEG:OFF")
    p_er.add_argument("--out", default=None, help="Optional Markdown decision table output path")
    p_er.add_argument("--csv", default=None, help="Optional CSV decision table output path")
    p_er.add_argument("--max-paths", type=int, default=64, help="Maximum paths to explore (default: 64)")
    p_er.add_argument("--json", action="store_true", help="Output JSON")
    p_er.set_defaults(func_handler=_cmd_extract_rules)

    p_db = sub.add_parser("diff-bins", help="Relocation- and overlay-invariant binary version diff across two DOS targets")
    p_db.add_argument("old_target", help="Baseline v1 .EXE or manifest .JSON")
    p_db.add_argument("new_target", help="Updated v2 .EXE or manifest .JSON")
    p_db.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS)
    p_db.add_argument("--overlay-a", default=None, help="Optional companion overlay file for old_target")
    p_db.add_argument("--overlay-b", default=None, help="Optional companion overlay file for new_target")
    p_db.add_argument("--out", default=None, help="Optional Markdown diff report output path")
    p_db.add_argument("--json", action="store_true", help="Output JSON")
    p_db.set_defaults(func_handler=_cmd_diff_bins)

    p_wb = sub.add_parser("workbench", help="Generate a standalone offline single-file HTML5 interactive RE workbench")
    _add_common(p_wb)
    p_wb.add_argument("--out", required=True, help="Output HTML file path")
    p_wb.add_argument("--title", default=None, help="Optional workbench page title")
    p_wb.add_argument("--no-pascal", action="store_true", help="Omit Pascal pseudocode view")
    p_wb.add_argument("--json", action="store_true", help="Output JSON")
    p_wb.set_defaults(func_handler=_cmd_workbench)

    p_tr = sub.add_parser("transpile", help="Transpile analyzed DOS subsystem into a buildable C99 + Python ctypes package")
    _add_common(p_tr)
    p_tr.add_argument("--out", required=True, help="Output package directory")
    p_tr.add_argument("--entry", action="append", default=[], help="Entry function name to include (repeatable; defaults to all)")
    p_tr.add_argument("--build", action="store_true", help="Compile shared library immediately using gcc/clang")
    p_tr.add_argument("--compiler", default="auto", help="C compiler for --build (auto, gcc, clang, or path)")
    p_tr.add_argument("--json", action="store_true", help="Output JSON")
    p_tr.set_defaults(func_handler=_cmd_transpile)

    p_mcp = sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP server for AI reverse-engineering agents")
    p_mcp.add_argument("--no-emu", action="store_true", default=argparse.SUPPRESS)
    p_mcp.add_argument("--target", default=None, help="Optional default DOS .EXE or manifest .JSON path")
    p_mcp.set_defaults(func_handler=_cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "no_emu", False):
        set_no_emu(True)
    try:
        return int(args.func_handler(args))
    except EmulationUnavailableError as exc:
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "ok": False,
                        "command": getattr(args, "command", None),
                        "error": {"code": "emulation_unavailable", "message": str(exc)},
                    },
                    indent=2,
                )
            )
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (
        ValueError,
        FileNotFoundError,
        KeyError,
        RuntimeError,
        OSError,
        struct.error,
        IndexError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "ok": False,
                        "command": getattr(args, "command", None),
                        "error": {"code": type(exc).__name__.lower(), "message": str(exc)},
                    },
                    indent=2,
                )
            )
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - defensive JSON safety net
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "ok": False,
                        "command": getattr(args, "command", None),
                        "error": {"code": type(exc).__name__.lower(), "message": str(exc)},
                    },
                    indent=2,
                )
            )
            return 1
        raise
    finally:
        if getattr(args, "no_emu", False):
            set_no_emu(False)


if __name__ == "__main__":
    raise SystemExit(main())
