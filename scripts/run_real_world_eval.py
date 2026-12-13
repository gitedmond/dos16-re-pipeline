#!/usr/bin/env python3
"""Reproducible real-world 16-bit DOS binary evaluation & hardening benchmark.

Downloads pinned GPL-2.0 FreeDOS releases from GitHub into `out/real_world_bins/`
(gitignored) if not already cached, then exercises the full `dos16re` pipeline
in both full and `--no-emu` modes, including 100% function decompilation and
`gcc -std=c99` compilation verification.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_function
from dos16re.export.ghidra_export import export_ghidra_bundle
from dos16re.export.spec_pack import export_clean_room_spec_pack
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.query.coverage import compute_re_coverage
from dos16re.query.questions import query_strings_with_sites
from dos16re.runtime_cfg import set_no_emu
from dos16re.verify.native_c_backend import build_native_c_unit

TARGETS = [
    {
        "id": "freedos_fdisk",
        "repo": "FDOS/fdisk",
        "tag": "v1.4.4",
        "asset": "FDISK.ZIP",
        "rel_bin": "BIN/FDISK.EXE",
    },
    {
        "id": "freedos_format",
        "repo": "FDOS/format",
        "tag": "v0.92a",
        "asset": "format-0.92a.zip",
        "rel_bin": "FORMAT/BIN/format.exe",
    },
    {
        "id": "freedos_xcopy",
        "repo": "FDOS/xcopy",
        "tag": "v1.9a",
        "asset": "xcopy19a.zip",
        "rel_bin": "xcopy/BIN/xcopy.exe",
    },
    {
        "id": "freedos_freecom",
        "repo": "FDOS/freecom",
        "tag": "com086",
        "asset": "command.zip",
        "rel_bin": "BIN/COMMAND.COM",
    },
]


def ensure_binaries(cache_root: Path) -> list[tuple[dict[str, str], Path]]:
    resolved: list[tuple[dict[str, str], Path]] = []
    for t in TARGETS:
        tdir = cache_root / t["id"].replace("freedos_", "")
        bin_path = tdir / t["rel_bin"]
        if not bin_path.exists():
            tdir.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    "gh",
                    "release",
                    "download",
                    t["tag"],
                    "-R",
                    t["repo"],
                    "-p",
                    t["asset"],
                    "-D",
                    str(tdir),
                    "--clobber",
                ],
                check=True,
            )
            with zipfile.ZipFile(tdir / t["asset"], "r") as zf:
                zf.extractall(tdir)
        resolved.append((t, bin_path))
    return resolved


def eval_one_binary(meta: dict[str, str], bin_path: Path, *, no_emu: bool) -> dict[str, Any]:
    set_no_emu(no_emu)
    t0 = time.perf_counter()
    res: dict[str, Any] = {
        "id": meta["id"],
        "repo": meta["repo"],
        "tag": meta["tag"],
        "binary": str(bin_path),
        "size_bytes": bin_path.stat().st_size,
        "mode": "no-emu" if no_emu else "full",
        "errors": [],
    }
    try:
        image, _traces = load_target(str(bin_path))
        res["target_kind"] = image.target_kind
        res["packer_detected"] = image.packer_detected
        res["packer_status"] = image.packer_status
        res["resident_size"] = len(image.resident_code)
        res["data_size"] = len(image.data_bytes)
        res["reloc_count"] = len(image.relocations)

        program = flatten_program(image)
        xrefs = build_xref_database(program)

        total_insns = sum(len(v) for v in xrefs.instructions_by_region.values())
        db_insns = sum(
            1
            for ins_list in xrefs.instructions_by_region.values()
            for ins in ins_list
            if ins.mnemonic == "db"
        )
        res["total_insns"] = total_insns
        res["unknown_db_insns"] = db_insns
        res["decode_pct"] = round(((total_insns - db_insns) / total_insns) * 100.0, 2) if total_insns else 0.0
        res["xref_count"] = len(xrefs.xrefs)
        res["string_count"] = len(xrefs.strings)

        functions = discover_and_analyze_functions(program, xrefs)
        res["function_count"] = len(functions)

        # Decompile 100% of discovered functions
        decompile_ok = 0
        decompile_errs: list[str] = []
        c_sources: list[str] = []
        jt_count = 0
        for fn in functions.values():
            try:
                dec = decompile_function(program, xrefs, functions, fn)
                decompile_ok += 1
                c_sources.append(dec.c_code)
                jt_count += len(dec.ir.extra_metadata.get("jump_tables", []))
            except Exception as exc:
                decompile_errs.append(f"{fn.name}: {type(exc).__name__}: {exc}")

        res["decompiled_ok"] = decompile_ok
        res["decompile_errors"] = decompile_errs[:10]
        res["decompile_error_count"] = len(decompile_errs)
        res["jump_tables_recovered"] = jt_count

        # Verify gcc -std=c99 compilation of the full decompiled C unit
        res["gcc_compile_ok"] = None
        if c_sources and shutil.which("gcc"):
            unit_src, _sigs = build_native_c_unit(c_sources)
            with tempfile.TemporaryDirectory() as td:
                c_file = Path(td) / f"{meta['id']}.c"
                o_file = Path(td) / f"{meta['id']}.o"
                c_file.write_text(unit_src, encoding="utf-8")
                proc = subprocess.run(
                    [
                        "gcc",
                        "-std=c99",
                        "-Wno-unused-variable",
                        "-Wno-unused-label",
                        "-c",
                        str(c_file),
                        "-o",
                        str(o_file),
                    ],
                    capture_output=True,
                    text=True,
                )
                res["gcc_compile_ok"] = proc.returncode == 0
                if proc.returncode != 0:
                    res["gcc_stderr_head"] = "\n".join(proc.stderr.splitlines()[:20])

        # Verify strings --show-sites, coverage, export-ghidra, and export-spec
        str_res = query_strings_with_sites(program, xrefs, functions)
        res["strings_with_sites"] = str_res["string_count"]
        cov = compute_re_coverage(program, functions)
        res["coverage_total_functions"] = cov["total_functions"]

        with tempfile.TemporaryDirectory() as td:
            g_res = export_ghidra_bundle(program, xrefs, functions, Path(td) / "ghidra")
            res["ghidra_regions"] = g_res["regions_exported"]
            top_entries = [f.name for f in list(functions.values())[:5]]
            s_res = export_clean_room_spec_pack(
                program,
                xrefs,
                functions,
                entry_funcs=top_entries,
                out_dir=Path(td) / "spec",
            )
            res["spec_functions"] = s_res["function_count"]

    except Exception as exc:
        res["errors"].append(f"{type(exc).__name__}: {exc}")
    finally:
        set_no_emu(False)
        res["elapsed_sec"] = round(time.perf_counter() - t0, 2)
    return res


def main() -> int:
    cache_root = Path("out/real_world_bins")
    bins = ensure_binaries(cache_root)
    results: list[dict[str, Any]] = []
    for meta, bpath in bins:
        for no_emu in (False, True):
            r = eval_one_binary(meta, bpath, no_emu=no_emu)
            results.append(r)
            print(
                f"[{r['mode']:6s}] {r['id']:16s} | kind={r.get('target_kind')} packer={r.get('packer_detected')} "
                f"| insns={r.get('total_insns')} decode={r.get('decode_pct')}% "
                f"| funcs={r.get('function_count')} decomp_ok={r.get('decompiled_ok')} errs={r.get('decompile_error_count')} "
                f"| gcc={r.get('gcc_compile_ok')} | {r['elapsed_sec']}s"
            )
            if r.get("errors"):
                print("   ERRORS:", r["errors"])
            if r.get("gcc_stderr_head"):
                print("   GCC ERR:\n" + "\n".join("     " + l for l in r["gcc_stderr_head"].splitlines()[:8]))

    sc_path = cache_root / "eval_scorecard.json"
    sc_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nScorecard written to {sc_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
