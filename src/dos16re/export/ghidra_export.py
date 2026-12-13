"""Ghidra exporter creating true Ghidra OVERLAY address spaces per overlay + resolved thunk references."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo

_GHIDRA_IMPORT_SCRIPT = '''# Ghidra Script: Import 16-bit DOS + RTLink/Borland/MS overlays into true Ghidra OVERLAY address spaces
# @category DOS16RE
# @author dos16re
#
# Usage inside Ghidra:
#   1. Open a new x86:LE:16:Real Mode program in CodeBrowser.
#   2. Run this script from Script Manager in the directory containing `ghidra_bundle.json`.
#   3. Each overlay is created as a dedicated Ghidra OVERLAY block (`overlay=True`) at its real
#      16-bit runtime segment (`seg:0000`), and thunk call sites receive explicit Ghidra references
#      pointing into the target overlay's OVERLAY address space so Ghidra's own XREFs work natively.

import json
import os


def _seg_addr(seg, off):
    addr_factory = currentProgram.getAddressFactory()
    default_space = addr_factory.getDefaultAddressSpace()
    try:
        return default_space.getAddress("%04x:%04x" % (seg & 0xFFFF, off & 0xFFFF))
    except Exception:
        return toAddr(((seg & 0xFFFF) << 4) + (off & 0xFFFF))


def _resolve_region_addr(region_blocks, region_id, orig_seg, orig_off):
    blk = region_blocks.get(region_id)
    if blk is not None:
        return blk.getStart().add(orig_off & 0xFFFF)
    return _seg_addr(orig_seg, orig_off)


def run():
    bundle_path = os.path.join(os.path.dirname(__file__), "ghidra_bundle.json")
    if not os.path.exists(bundle_path):
        bundle_path = askFile("Select dos16re ghidra_bundle.json", "Import").getAbsolutePath()

    with open(bundle_path, "r") as fp:
        bundle = json.load(fp)

    base_dir = os.path.dirname(bundle_path)
    mem = currentProgram.getMemory()
    listing = currentProgram.getListing()
    ref_mgr = currentProgram.getReferenceManager()

    region_blocks = {}

    # 1. Create resident & data blocks in default segmented space, and ONE OVERLAY SPACE PER OVERLAY!
    for region in bundle["regions"]:
        rid = region["region_id"]
        is_overlay = bool(region.get("ghidra_overlay", region["kind"] == "overlay"))
        rt_seg = int(region["runtime_segment"], 16)
        start_addr = _seg_addr(rt_seg, 0)
        bin_path = os.path.join(base_dir, region["bin_file"])
        with open(bin_path, "rb") as bf:
            raw = bf.read()
        if len(raw) == 0:
            continue
        existing = mem.getBlock(rid)
        if existing is None:
            # overlay=True creates an authentic Ghidra OVERLAY address space at runtime_segment:0000
            blk = mem.createInitializedBlock(rid, start_addr, raw, is_overlay)
            blk.setRead(True)
            blk.setWrite(region["kind"] == "data")
            blk.setExecute(region["kind"] != "data")
            blk.setComment(
                "dos16re %s (overlay_space=%s, runtime_seg=%s, flat_base=%s)"
                % (region["kind"], is_overlay, region["runtime_segment"], region["flat_base"])
            )
            region_blocks[rid] = blk
        else:
            region_blocks[rid] = existing

    # Build flat_addr -> (region_id, seg, off) lookup for functions and xrefs
    region_meta = {}
    for region in bundle["regions"]:
        region_meta[region["region_id"]] = (
            int(region["flat_base"], 16),
            int(region["flat_end"], 16),
            int(region["runtime_segment"], 16),
        )

    def _flat_to_ghidra_addr(flat_int):
        for rid, (fb, fe, rseg) in region_meta.items():
            if fb <= flat_int < fe:
                return _resolve_region_addr(region_blocks, rid, rseg, flat_int - fb)
        return toAddr(flat_int)

    # 2. Label functions inside their respective OVERLAY or resident address spaces
    for func in bundle["functions"]:
        faddr = _flat_to_ghidra_addr(int(func["flat_addr"], 16))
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
            pc_addr = _flat_to_ghidra_addr(int(ia["pc_flat_addr"], 16))
            listing.setComment(
                pc_addr,
                listing.EOL_COMMENT,
                "dos16re trace [dump=%s seq=%s]: %s -> %s (@ data+0x%04X)"
                % (ia.get("dump_id"), ia.get("seq"), ia["expr"], ia["label"], ia["effective_offset"]),
            )

    # 3. Label discovered Pascal LSTRINGs / C strings in the data block
    for s in bundle["strings"]:
        saddr = _flat_to_ghidra_addr(int(s["flat_addr"], 16))
        listing.setComment(saddr, listing.EOL_COMMENT, 'dos16re %s "%s"' % (s["kind"], s["value"]))

    # 4. Rewrite thunk calls and trace-resolved indirect accesses into native Ghidra memory references
    from ghidra.program.model.symbol import RefType, SourceType
    for xr in bundle["xrefs"]:
        to_int = int(xr["to_addr"], 16)
        if to_int == 0:
            continue
        if xr["kind"] in ("thunk_call", "call", "indirect_read", "indirect_write"):
            src = _flat_to_ghidra_addr(int(xr["from_addr"], 16))
            dst = _flat_to_ghidra_addr(to_int)
            rtype = RefType.UNCONDITIONAL_CALL if xr["kind"] in ("thunk_call", "call") else RefType.DATA
            ref_mgr.addMemoryReference(src, dst, rtype, SourceType.USER_DEFINED, 0)

    println(
        "dos16re Ghidra OVERLAY import complete: %d regions (%d overlay spaces), %d functions, %d xrefs"
        % (
            len(bundle["regions"]),
            sum(1 for r in bundle["regions"] if r.get("ghidra_overlay")),
            len(bundle["functions"]),
            len(bundle["xrefs"]),
        )
    )


if __name__ == "__main__":
    run()
'''


def export_ghidra_bundle(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    out_dir: str | Path,
) -> dict[str, Any]:
    """Export per-overlay OVERLAY address-space metadata, region binaries, and Ghidra import script."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    regions_meta: list[dict[str, Any]] = []
    overlay_spaces_count = 0
    for reg in program.all_regions:
        bin_name = f"{reg.region_id}.bin"
        (out / bin_name).write_bytes(reg.data)
        is_ovl = reg.kind == "overlay"
        if is_ovl:
            overlay_spaces_count += 1
        d = reg.to_dict()
        d["bin_file"] = bin_name
        d["ghidra_overlay"] = is_ovl
        d["ghidra_address_space"] = reg.region_id if is_ovl else "ram"
        regions_meta.append(d)

    bundle = {
        "schema_version": 2,
        "tool": "dos16re",
        "source_path": program.image.source_path,
        "target_kind": program.image.target_kind,
        "uses_ghidra_overlay_spaces": True,
        "regions": regions_meta,
        "dumps": [dm.to_dict() for dm in program.dump_mappings],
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
        "uses_ghidra_overlay_spaces": True,
        "overlay_spaces_exported": overlay_spaces_count,
        "regions_exported": len(regions_meta),
        "functions_exported": len(functions),
        "xrefs_exported": len(xref_db.xrefs),
    }
