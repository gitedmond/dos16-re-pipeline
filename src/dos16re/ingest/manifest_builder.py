"""Automatic manifest.json generator from N raw 1 MB DOSBox-X memory dumps + original .EXE/.RTL files."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dos16re.ingest.mz import detect_known_packer_signature, parse_mz_header
from dos16re.ingest.rtlink import (
    discover_unreferenced_overlays,
    extract_solved_overlays,
    identify_dump_residents,
    parse_overlay_reloc_table,
    scan_linear_for_thunk_tables,
    scan_thunk_table,
    solve_overlay_file_offsets,
)
from dos16re.models import RelocationEntry


@dataclass
class DumpSpec:
    """One raw 1 MiB DOSBox-X linear memory dump plus its captured segment registers."""

    dump_id: str
    path: Path
    cs: int
    ds: int
    ss: int
    resident_size: int | None = None
    data_size: int | None = None


def parse_dump_cli_arg(spec_str: str, index: int) -> DumpSpec:
    """Parse `--dump path.bin:cs=1000,ds=2000,ss=5000[,id=dump1][,res_size=0x1000][,data_size=0x4000]`."""
    # Handle Windows drive letters like `C:\foo\dump.bin:cs=1000,ds=2000,ss=5000`
    if ":" in spec_str:
        # Split on the LAST colon only if the right side contains `=`
        head, tail = spec_str.rsplit(":", 1)
        if "=" in tail:
            path_part, kv_part = head, tail
        else:
            path_part, kv_part = spec_str, ""
    else:
        path_part, kv_part = spec_str, ""

    kv: dict[str, str] = {}
    for item in kv_part.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            kv[k.strip().lower()] = v.strip()

    def _hex(k: str, default: int) -> int:
        if k not in kv:
            return default
        s = kv[k]
        return int(s, 16)

    def _opt_int(k: str) -> int | None:
        if k not in kv:
            return None
        s = kv[k]
        return int(s, 16) if s.lower().startswith("0x") else int(s)

    p = Path(path_part)
    return DumpSpec(
        dump_id=kv.get("id", f"dump{index + 1}"),
        path=p,
        cs=_hex("cs", 0x1000),
        ds=_hex("ds", 0x2000),
        ss=_hex("ss", 0x5000),
        resident_size=_opt_int("res_size"),
        data_size=_opt_int("data_size"),
    )


def build_manifest_from_dumps(
    dumps: list[DumpSpec],
    exe_path: str | Path,
    *,
    rtl_paths: list[str | Path] | None = None,
    out_dir: str | Path,
    candidate_overlay_segments: list[int] | None = None,
    reloc_spec_path: str | Path | None = None,
    symbols_path: str | Path | None = None,
    trace_file: str | Path | None = None,
) -> dict[str, Any]:
    """Automatically generate `manifest.json` and extracted `.bin` segments from raw 1 MB DOSBox-X dumps + .EXE/.RTL."""
    if not dumps:
        raise ValueError("At least one raw memory dump is required to build a manifest")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    exe_p = Path(exe_path)
    exe_raw = exe_p.read_bytes()
    mz_hdr = parse_mz_header(exe_raw)
    packer = detect_known_packer_signature(exe_raw, mz_hdr)

    # Read primary dump to extract unpacked resident code and data segment
    primary = dumps[0]
    dump0_bytes = primary.path.read_bytes()
    res_phys = primary.cs << 4
    data_phys = primary.ds << 4

    if primary.resident_size is not None:
        res_size = primary.resident_size
    elif primary.ds > primary.cs:
        res_size = min((primary.ds - primary.cs) << 4, 0x10000)
    else:
        res_size = min(len(dump0_bytes) - res_phys, 0x8000)

    if primary.data_size is not None:
        data_size = primary.data_size
    else:
        # Take up to next segment or 16 KiB trimmed to non-zero tail
        next_segs = [s for s in [primary.ss, *(candidate_overlay_segments or [])] if s > primary.ds]
        cap = ((min(next_segs) - primary.ds) << 4) if next_segs else 0x8000
        data_size = min(cap, 0x8000, len(dump0_bytes) - data_phys)

    resident_bytes = dump0_bytes[res_phys : res_phys + res_size]
    # Trim trailing zero padding beyond the last non-zero byte (aligning to 16 bytes)
    last_nz = len(resident_bytes)
    while last_nz > 0x40 and resident_bytes[last_nz - 1] == 0:
        last_nz -= 1
    last_nz = ((last_nz + 15) // 16) * 16
    resident_bytes = resident_bytes[: min(len(resident_bytes), max(last_nz, 0x40))]

    data_bytes = dump0_bytes[data_phys : data_phys + data_size]
    last_dnz = len(data_bytes)
    while last_dnz > 0x200 and data_bytes[last_dnz - 1] == 0:
        last_dnz -= 1
    last_dnz = ((last_dnz + 15) // 16) * 16
    data_bytes = data_bytes[: min(len(data_bytes), max(last_dnz, 0x200))]

    # Detect RTLink thunks across the ENTIRE 1 MB dump (not just the 64 KB at entry CS) AND raw files!
    thunk_tables = scan_linear_for_thunk_tables(
        dump0_bytes,
        source_label=primary.dump_id,
        min_run=3,
        primary_cs=primary.cs,
        resident_size=len(resident_bytes),
        is_linear_ram=True,
    )
    thunks = [t for tbl in thunk_tables for t in tbl.thunks]

    # Also scan the primary resident segment for INT 3Fh / non-E8-EA thunk patterns not already covered
    seen_thunk_keys = {(t.resident_segment, t.resident_offset) for t in thunks}
    res_thunks = scan_thunk_table(resident_bytes, resident_segment=primary.cs)
    for rt in res_thunks:
        if (rt.resident_segment, rt.resident_offset) not in seen_thunk_keys:
            seen_thunk_keys.add((rt.resident_segment, rt.resident_offset))
            thunks.append(rt)

    # Also scan the raw EXE file for E8/EA/idx thunk tables if none were found in the dump
    file_tables = scan_linear_for_thunk_tables(
        exe_raw,
        source_label=exe_p.name,
        min_run=3,
        is_linear_ram=False,
        base_segment=primary.cs,
    )
    if file_tables and not thunk_tables:
        thunk_tables.extend(file_tables)
        for tbl in file_tables:
            for ft in tbl.thunks:
                if (ft.resident_segment, ft.resident_offset) not in seen_thunk_keys:
                    seen_thunk_keys.add((ft.resident_segment, ft.resident_offset))
                    thunks.append(ft)

    for idx, t in enumerate(thunks):
        t.thunk_id = idx

    # Assemble candidate raw file sources: `.EXE` tail after MZ image + every `.RTL`/`.OVL` library
    source_blobs: dict[str, bytes] = {exe_p.name: exe_raw}
    min_starts: dict[str, int] = {exe_p.name: mz_hdr.image_end_offset}

    resolved_rtl_paths: list[Path] = [Path(p) for p in (rtl_paths or [])]
    # Also auto-discover sibling .RTL files if none explicitly passed
    if not resolved_rtl_paths:
        for cand in sorted(exe_p.parent.glob("*.rtl")) + sorted(exe_p.parent.glob("*.RTL")):
            if cand not in resolved_rtl_paths:
                resolved_rtl_paths.append(cand)

    for rp in resolved_rtl_paths:
        source_blobs[rp.name] = rp.read_bytes()
        min_starts[rp.name] = 0

    # Optional per-overlay relocation table map (either JSON sidecar or `<exe>.relocs.json`)
    reloc_tables: dict[int, list[RelocationEntry]] = {}
    explicit_sizes: dict[int, int] = {}
    rel_src = Path(reloc_spec_path) if reloc_spec_path else exe_p.with_suffix(".relocs.json")
    if rel_src.exists():
        raw_rel = json.loads(rel_src.read_text(encoding="utf-8"))
        for k, entry in raw_rel.items():
            ovl_id = int(k)
            if isinstance(entry, dict) and "reloc_file_offset" in entry:
                src_name = entry.get("source_file", exe_p.name)
                reloc_tables[ovl_id] = parse_overlay_reloc_table(
                    source_blobs[src_name], int(str(entry["reloc_file_offset"]), 0)
                )
                if "code_size" in entry:
                    explicit_sizes[ovl_id] = int(str(entry["code_size"]), 0)
            elif isinstance(entry, dict) and "relocations" in entry:
                reloc_tables[ovl_id] = [
                    RelocationEntry(offset=int(str(r["offset"]), 0), segment=int(str(r.get("segment", 0)), 0))
                    for r in entry["relocations"]
                ]
                if "code_size" in entry:
                    explicit_sizes[ovl_id] = int(str(entry["code_size"]), 0)

    # Solve every overlay's raw file offset by aligning thunk targets to 16-bit function prologues!
    solve_reports = solve_overlay_file_offsets(
        source_blobs,
        thunks,
        align=16,
        min_start_by_source=min_starts,
    )
    overlays = extract_solved_overlays(
        source_blobs,
        solve_reports,
        thunks,
        reloc_tables=reloc_tables,
        explicit_sizes=explicit_sizes,
    )
    # Also discover overlays never referenced by the thunk table (e.g. contiguous form handlers after last thunked overlay)
    unreferenced_ovls = discover_unreferenced_overlays(
        source_blobs,
        overlays,
        min_start_by_source=min_starts,
    )
    if unreferenced_ovls:
        overlays.extend(unreferenced_ovls)
        overlays.sort(key=lambda o: o.overlay_id)

    # Candidate runtime overlay segments to inspect across ALL N dumps
    cand_segs = set(candidate_overlay_segments or [])
    for t in thunks:
        if t.target_seg is not None:
            cand_segs.add(t.target_seg)
    for ovl in overlays:
        cand_segs.add(ovl.runtime_segment)
    if not cand_segs:
        cand_segs.add(0x3000)

    # Identify which overlay is resident at each segment in EACH dump independently
    dump_mappings = []
    for ds in dumps:
        d_bytes = ds.path.read_bytes()
        dm = identify_dump_residents(
            d_bytes,
            ds.dump_id,
            overlays,
            sorted(cand_segs),
            cs=ds.cs,
            ds=ds.ds,
            ss=ds.ss,
            dump_path=str(ds.path),
        )
        dump_mappings.append(dm)

    # Write extracted resident, data, and overlay binaries into `out_dir`
    (out / "resident.bin").write_bytes(resident_bytes)
    (out / "data.bin").write_bytes(data_bytes)
    ovl_manifest_list: list[dict[str, Any]] = []
    for ovl in overlays:
        bin_name = f"ovl{ovl.overlay_id}.bin"
        (out / bin_name).write_bytes(ovl.code)
        ovl_manifest_list.append(
            {
                "overlay_id": ovl.overlay_id,
                "name": ovl.name,
                "pool_id": ovl.pool_id,
                "runtime_segment": f"0x{ovl.runtime_segment:04X}",
                "file_offset": f"0x{ovl.file_offset:X}",
                "source_file": ovl.source_file,
                "bin": bin_name,
                "entry_points": [f"0x{ep:04X}" for ep in ovl.entry_points],
                "relocations": [
                    {"offset": f"0x{r.offset:04X}", "segment": f"0x{r.segment:04X}"}
                    for r in ovl.relocations
                ],
                "solve_report": ovl.solve_report.to_dict() if ovl.solve_report else None,
                "metadata": ovl.metadata,
            }
        )

    symbols = {}
    if symbols_path and Path(symbols_path).exists():
        symbols = json.loads(Path(symbols_path).read_text(encoding="utf-8"))

    def _rel_posix(p: Path) -> str:
        try:
            return Path(os.path.relpath(p.resolve(), out.resolve())).as_posix()
        except ValueError:
            return p.as_posix()

    import os as _os
    os = _os

    manifest: dict[str, Any] = {
        "schema_version": 2,
        "source_name": exe_p.name,
        "source_exe": _rel_posix(exe_p),
        "rtl_files": [_rel_posix(p) for p in resolved_rtl_paths],
        "packer_detected": packer,
        "packer_status": "packed_use_dump" if packer else "unpacked",
        "load_segment": f"0x{primary.cs:04X}",
        "data_segment": f"0x{primary.ds:04X}",
        "entry_point": {"segment": f"0x{primary.cs:04X}", "offset": "0x0000"},
        "resident_bin": "resident.bin",
        "data_bin": "data.bin",
        "overlays": ovl_manifest_list,
        "thunk_tables": [tbl.to_dict() for tbl in thunk_tables],
        "thunks": [
            {
                "thunk_id": t.thunk_id,
                "resident_segment": f"0x{t.resident_segment:04X}",
                "resident_offset": f"0x{t.resident_offset:04X}",
                "stub_size": t.stub_size,
                "pattern_name": t.pattern_name,
                "target_overlay_id": t.target_overlay_id,
                "target_offset": f"0x{t.target_offset:04X}",
                "target_seg": f"0x{t.target_seg:04X}" if t.target_seg is not None else None,
                "manager_offset": f"0x{t.manager_offset:04X}" if t.manager_offset is not None else None,
            }
            for t in thunks
        ],
        "dumps": [
            {**dm.to_dict(), "dump_path": _rel_posix(Path(dm.dump_path)) if dm.dump_path else ""}
            for dm in dump_mappings
        ],
        "symbols": symbols,
    }
    if trace_file:
        manifest["trace_file"] = str(trace_file).replace("\\", "/")

    manifest_path = out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "manifest_path": str(manifest_path),
        "packer_detected": packer,
        "thunks_detected": len(thunks),
        "thunk_tables": [tbl.to_dict() for tbl in thunk_tables],
        "overlays_solved": len(overlays),
        "solve_reports": {str(k): v.to_dict() for k, v in solve_reports.items()},
        "dumps": [dm.to_dict() for dm in dump_mappings],
    }
