#!/usr/bin/env python3
"""Head-to-head benchmark: Stock Ghidra 11.2.1 vs. dos16re (and dos16re -> Ghidra).

Tests two real 16-bit DOS binaries that specifically exercise Ghidra's blind spots:
  1. `nomad.exe` (Borland VROOMM FBOV overlaid MZ EXE, from Ghidra issue #5543)
  2. `QB.EXE` (Microsoft QuickBASIC 4.5, 450+ `INT 34h-3Dh` x87 emulator ops)

Usage:
  GHIDRA_HOME=/path/to/ghidra_11.2.1_PUBLIC python3 scripts/run_ghidra_vs_dos16re.py
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_function
from dos16re.export.ghidra_export import export_ghidra_bundle
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target

CACHE_DIR = Path("out/real_world_bins/ghidra_vs_dos16re")

NOMAD_URL = "https://github.com/NationalSecurityAgency/ghidra/files/12003453/nomad.zip"
QB_URL = "https://raw.githubusercontent.com/davidly/dos_compilers/main/Microsoft%20QuickBASIC%20v45/QB.EXE"

X87_MNEMS = {
    "fld", "fst", "fstp", "fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp",
    "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp", "fcom", "fcomp", "fcompp",
    "fild", "fist", "fistp", "fchs", "fabs", "ftst", "fld1", "fldz", "frndint",
    "fsqrt", "fxch", "fwait", "fstsw", "fnstsw", "fstcw", "fldcw",
}

GHIDRA_INSPECT_SCRIPT = r"""# Headless Ghidra post-script to measure stock MZ loader coverage.
# @category dos16re
import json

out_path = getScriptArgs()[0]
mem = currentProgram.getMemory()
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()

blocks = list(mem.getBlocks())
ovl_blocks = [b for b in blocks if b.isOverlay()]
total_bytes = sum(b.getSize() for b in blocks if b.isInitialized())
ovl_bytes = sum(b.getSize() for b in ovl_blocks if b.isInitialized())

total_funcs = fm.getFunctionCount()
ovl_funcs = 0
f_iter = fm.getFunctions(True)
while f_iter.hasNext():
    fn = f_iter.next()
    ep = fn.getEntryPoint()
    if ep.getAddressSpace().isOverlaySpace():
        ovl_funcs += 1

int34_raw = 0
int3f_raw = 0
total_insns = 0
ins_iter = listing.getInstructions(True)
while ins_iter.hasNext():
    ins = ins_iter.next()
    total_insns += 1
    if ins.getMnemonicString().upper() == "INT":
        ops = ins.getDefaultOperandRepresentation(0).lower()
        if ops in ("0x34", "0x35", "0x36", "0x37", "0x38", "0x39", "0x3a", "0x3b", "0x3c", "0x3d"):
            int34_raw += 1
        elif ops == "0x3f":
            int3f_raw += 1

result = {
    "memory_blocks": len(blocks),
    "overlay_blocks": len(ovl_blocks),
    "loaded_bytes": total_bytes,
    "overlay_bytes": ovl_bytes,
    "total_functions": total_funcs,
    "overlay_functions": ovl_funcs,
    "total_instructions": total_insns,
    "raw_int34_3d_traps": int34_raw,
    "raw_int3f_traps": int3f_raw,
}
with open(out_path, "w") as fp:
    json.dump(result, fp, indent=2)
"""


def ensure_targets() -> dict[str, Path]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    nomad_exe = CACHE_DIR / "nomad" / "nomad.exe"
    if not nomad_exe.exists():
        zpath = CACHE_DIR / "nomad.zip"
        urllib.request.urlretrieve(NOMAD_URL, zpath)
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(CACHE_DIR / "nomad")
    qb_exe = CACHE_DIR / "QB.EXE"
    if not qb_exe.exists():
        urllib.request.urlretrieve(QB_URL, qb_exe)
    return {"nomad.exe": nomad_exe, "QB.EXE": qb_exe}


def find_analyze_headless() -> Path:
    candidates = []
    if os.environ.get("GHIDRA_HOME"):
        candidates.append(Path(os.environ["GHIDRA_HOME"]) / "support" / "analyzeHeadless")
    candidates.extend([
        Path("/tmp/ghidra_11.2.1/ghidra_11.2.1_PUBLIC/support/analyzeHeadless"),
        Path("/opt/ghidra/support/analyzeHeadless"),
    ])
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError("analyzeHeadless not found; set GHIDRA_HOME")


def run_stock_ghidra(headless: Path, bin_path: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        proj_dir = tdp / "proj"
        proj_dir.mkdir()
        script_dir = tdp / "scripts"
        script_dir.mkdir()
        (script_dir / "inspect_stock.py").write_text(GHIDRA_INSPECT_SCRIPT, encoding="utf-8")
        out_json = tdp / "stock.json"

        cmd = [
            str(headless),
            str(proj_dir),
            "stock_bench",
            "-import",
            str(bin_path),
            "-scriptPath",
            str(script_dir),
            "-postScript",
            "inspect_stock.py",
            str(out_json),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        elapsed = round(time.perf_counter() - t0, 2)
        if not out_json.exists():
            return {"error": proc.stderr[-1000:] or proc.stdout[-1000:], "elapsed_sec": elapsed}
        res = json.loads(out_json.read_text(encoding="utf-8"))
        res["elapsed_sec"] = elapsed
        # Check if Ghidra logged the dropped extra-bytes warning
        combined = proc.stdout + "\n" + proc.stderr
        for line in combined.splitlines():
            if "extra bytes" in line.lower():
                res["loader_warning"] = line.strip()
                break
        return res


def run_dos16re(bin_path: Path, *, headless: Path | None = None, verify_ghidra_import: bool = False) -> dict[str, Any]:
    t0 = time.perf_counter()
    image, _ = load_target(str(bin_path))
    program = flatten_program(image)
    xrefs = build_xref_database(program)
    funcs = discover_and_analyze_functions(program, xrefs)

    ovl_funcs = [f for f in funcs.values() if f.overlay_id is not None]
    ovl_bytes = sum(o.size for o in image.overlays)
    total_insns = sum(len(v) for v in xrefs.instructions_by_region.values())

    int34_lifted = 0
    for ins_list in xrefs.instructions_by_region.values():
        for ins in ins_list:
            if (
                ins.raw_bytes
                and ins.raw_bytes[0] == 0xCD
                and len(ins.raw_bytes) >= 2
                and 0x34 <= ins.raw_bytes[1] <= 0x3D
                and ins.mnemonic in X87_MNEMS
            ):
                int34_lifted += 1

    decomp_ok = 0
    decomp_errs = 0
    for fn in funcs.values():
        try:
            decompile_function(program, xrefs, funcs, fn)
            decomp_ok += 1
        except Exception:
            decomp_errs += 1

    res: dict[str, Any] = {
        "target_kind": image.target_kind,
        "overlays": len(image.overlays),
        "overlay_bytes": ovl_bytes,
        "thunks_resolved": len(image.thunks),
        "total_functions": len(funcs),
        "overlay_functions": len(ovl_funcs),
        "total_instructions": total_insns,
        "xrefs": len(xrefs.xrefs),
        "int34_3d_lifted_to_x87": int34_lifted,
        "decompiled_ok": decomp_ok,
        "decompile_errors": decomp_errs,
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }

    if verify_ghidra_import and headless is not None:
        from dos16re.export.ghidra_export import build_ghidra_headless_command

        t1 = time.perf_counter()
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bundle_dir = tdp / "bundle"
            export_ghidra_bundle(program, xrefs, funcs, bundle_dir)
            proj_dir = tdp / "proj"
            proj_dir.mkdir()
            verify_json = tdp / "verify.json"
            cmd = build_ghidra_headless_command(
                headless,
                proj_dir,
                bundle_dir,
                bundle_dir / "verify_dos16re_ghidra_import.py",
                verify_json,
            )
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if verify_json.exists():
                imp = json.loads(verify_json.read_text(encoding="utf-8"))
                res["ghidra_with_dos16re_import"] = {
                    "total_blocks": len(imp["blocks"]),
                    "overlay_blocks": len(imp["overlay_blocks"]),
                    "label_count": imp["label_count"],
                    "reference_count": imp["reference_count"],
                    "elapsed_sec": round(time.perf_counter() - t1, 2),
                }
            else:
                res["ghidra_with_dos16re_import"] = {"error": proc.stderr[-800:] or proc.stdout[-800:]}

    return res


def main() -> int:
    targets = ensure_targets()
    headless = find_analyze_headless()
    report: dict[str, Any] = {}

    for name, path in targets.items():
        print(f"\n=== Benchmarking {name} ({path.stat().st_size:,} bytes) ===", flush=True)
        stock = run_stock_ghidra(headless, path)
        print("  Stock Ghidra 11.2.1:", json.dumps(stock), flush=True)
        d16 = run_dos16re(path, headless=headless, verify_ghidra_import=(name == "nomad.exe"))
        print("  dos16re:            ", json.dumps(d16), flush=True)
        report[name] = {"file_size_bytes": path.stat().st_size, "stock_ghidra": stock, "dos16re": d16}

    out_path = CACHE_DIR / "head_to_head.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved head-to-head report to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
