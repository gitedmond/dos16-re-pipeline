"""Lightweight Ghidra export bundle (JSON + Ghidra import script) requiring no local Ghidra install."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo

_GHIDRA_IMPORT_SCRIPT = '''# Ghidra Script: Import flattened 16-bit DOS + RTLink + MS Pascal bundle from dos16re
# @category DOS16RE
# @author dos16re
#
# Usage inside Ghidra:
#   1. Open a new x86:LE:16:Real Mode program (or empty binary) in CodeBrowser.
#   2. Copy this script into your Ghidra script directory and run it from Script Manager.
#   3. Point it at the generated `ghidra_bundle.json` in the same directory.

import json
import os


def run():
    bundle_path = os.path.join(os.path.dirname(__file__), "ghidra_bundle.json")
    if not os.path.exists(bundle_path):
        bundle_path = askFile("Select dos16re ghidra_bundle.json", "Import").getAbsolutePath()

    with open(bundle_path, "r") as fp:
        bundle = json.load(fp)

    base_dir = os.path.dirname(bundle_path)
    mem = currentProgram.getMemory()
    sym_table = currentProgram.getSymbolTable()
    listing = currentProgram.getListing()
    ref_mgr = currentProgram.getReferenceManager()

    # 1. Create non-overlapping flattened memory blocks for resident, data, and each RTLink overlay
    for region in bundle["regions"]:
        addr = toAddr(int(region["flat_base"], 16))
        bin_path = os.path.join(base_dir, region["bin_file"])
        with open(bin_path, "rb") as bf:
            raw = bf.read()
        if mem.getBlock(region["region_id"]) is None and len(raw) > 0:
            blk = mem.createInitializedBlock(region["region_id"], addr, raw, False)
            blk.setRead(True)
            blk.setWrite(region["kind"] == "data")
            blk.setExecute(region["kind"] != "data")
            blk.setComment(
                "dos16re flattened %s (orig seg=%s, pool=%s)"
                % (region["kind"], region["runtime_segment"], region["pool_id"])
            )

    # 2. Label functions, provenance comments, and trace-resolved indirect accesses
    for func in bundle["functions"]:
        faddr = toAddr(int(func["flat_addr"], 16))
        createLabel(faddr, func["name"], True)
        try:
            createFunction(faddr, func["name"])
        except Exception:
            pass
        cmt = "dos16re %s | ABI=%s far=%s cleanup=%dB nested=%s" % (
            func["provenance"],
            func["calling_convention"],
            func["is_far"],
            func["stack_cleanup_bytes"],
            func["is_nested"],
        )
        if func.get("runtime_helper"):
            cmt += " | helper=%s" % func["runtime_helper"]
        listing.setComment(faddr, listing.PLATE_COMMENT, cmt)

        for ia in func.get("indirect_accesses", []):
            pc_addr = toAddr(int(ia["pc_flat_addr"], 16))
            listing.setComment(
                pc_addr,
                listing.EOL_COMMENT,
                "dos16re trace: %s -> %s (@ data+0x%04X)"
                % (ia["expr"], ia["label"], ia["effective_offset"]),
            )

    # 3. Label discovered Pascal LSTRINGs / C strings
    for s in bundle["strings"]:
        saddr = toAddr(int(s["flat_addr"], 16))
        listing.setComment(saddr, listing.EOL_COMMENT, 'dos16re %s "%s"' % (s["kind"], s["value"]))

    # 4. Add resolved RTLink thunk cross-references
    from ghidra.program.model.symbol import RefType, SourceType
    for xr in bundle["xrefs"]:
        if xr["kind"] in ("thunk_call", "indirect_read", "indirect_write") and int(xr["to_addr"], 16) != 0:
            src = toAddr(int(xr["from_addr"], 16))
            dst = toAddr(int(xr["to_addr"], 16))
            rtype = RefType.UNCONDITIONAL_CALL if xr["kind"] == "thunk_call" else RefType.DATA
            ref_mgr.addMemoryReference(src, dst, rtype, SourceType.USER_DEFINED, 0)

    println("dos16re Ghidra import complete: %d regions, %d functions, %d xrefs" % (
        len(bundle["regions"]), len(bundle["functions"]), len(bundle["xrefs"])
    ))


if __name__ == "__main__":
    run()
'''


def export_ghidra_bundle(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    out_dir: str | Path,
) -> dict[str, Any]:
    """Export flattened binary regions, JSON metadata bundle, and Ghidra import script."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    regions_meta: list[dict[str, Any]] = []
    for reg in program.all_regions:
        bin_name = f"{reg.region_id}.bin"
        (out / bin_name).write_bytes(reg.data)
        d = reg.to_dict()
        d["bin_file"] = bin_name
        regions_meta.append(d)

    bundle = {
        "schema_version": 1,
        "tool": "dos16re",
        "source_path": program.image.source_path,
        "regions": regions_meta,
        "thunks": [t.to_dict() for t in program.thunks],
        "functions": [functions[a].to_dict() for a in sorted(functions.keys())],
        "strings": [s.to_dict() for s in xref_db.strings.values()],
        "xrefs": [x.to_dict() for x in xref_db.xrefs],
    }

    bundle_path = out / "ghidra_bundle.json"
    script_path = out / "import_dos16re_to_ghidra.py"
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    script_path.write_text(_GHIDRA_IMPORT_SCRIPT, encoding="utf-8")

    return {
        "out_dir": str(out),
        "bundle_json": str(bundle_path),
        "ghidra_script": str(script_path),
        "regions_exported": len(regions_meta),
        "functions_exported": len(functions),
        "xrefs_exported": len(xref_db.xrefs),
    }
