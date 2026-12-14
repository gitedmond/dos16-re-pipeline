"""Unified binary and live-dump ingestion entry points."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.ingest.borland import (
    BORLAND_FBOV_MAGIC,
    build_borland_ovr,
    build_vroomm_stub,
    parse_borland_ovr,
    parse_borland_vroomm_fbov,
    scan_vroomm_thunks,
)
from dos16re.ingest.dump_loader import (
    import_dosbox_x_log,
    load_live_dump,
    load_trace_json,
    save_trace_json,
    save_trace_jsonl,
)
from dos16re.ingest.manifest_builder import (
    DumpSpec,
    build_manifest_from_dumps,
    map_overlays,
    parse_dump_cli_arg,
    render_overlay_map_markdown,
)
from dos16re.ingest.mz import (
    DEFAULT_UNPACKER_REGISTRY,
    UnpackerRegistry,
    apply_relocations,
    packer_advice,
    parse_mz_header,
    parse_relocations,
)
from dos16re.ingest.rtlink import (
    CustomThunkPattern,
    ThunkTableCandidate,
    build_rtlink_e8_ea_thunk,
    discover_unreferenced_overlays,
    extract_solved_overlays,
    identify_dump_residents,
    load_custom_thunk_patterns,
    parse_rtlink_overlay_container,
    scan_linear_for_thunk_tables,
    scan_rtlink_e8_ea_thunks,
    scan_thunk_table,
    solve_overlay_file_offsets,
)
from dos16re.ingest.target_detect import TargetDetection, detect_target_family
from dos16re.models import BinaryImage, SegAddr, TraceEvent


def load_target(
    target_path: str | Path,
    load_segment: int = 0x1000,
    overlay_file: str | Path | None = None,
    thunk_patterns_path: str | Path | None = None,
    trace_path: str | Path | None = None,
    unpacker_registry: UnpackerRegistry | None = None,
) -> tuple[BinaryImage, list[TraceEvent]]:
    """Load either a 16-bit DOS MZ binary (with RTLink/Borland/MS overlays) or a live dump JSON manifest."""
    path = Path(target_path)
    patterns = load_custom_thunk_patterns(thunk_patterns_path) if thunk_patterns_path else None

    if path.suffix.lower() == ".json":
        image, traces = load_live_dump(path, custom_thunk_patterns=patterns)
        if trace_path:
            traces.extend(load_trace_json(trace_path))
        return image, traces

    raw = path.read_bytes()
    header = parse_mz_header(raw)
    registry = unpacker_registry or DEFAULT_UNPACKER_REGISTRY
    unpacked_raw, packer_name, was_unpacked = registry.try_unpack(raw, header)
    has_trailing_ovls = len(raw) > header.image_end_offset + 64
    p_status, p_msg = packer_advice(packer_name, was_unpacked, has_trailing_overlays=has_trailing_ovls)
    if was_unpacked:
        raw = unpacked_raw
        header = parse_mz_header(raw)

    relocs = parse_relocations(raw, header)
    raw_image = raw[header.header_size : header.image_end_offset]
    relocated_image = apply_relocations(raw_image, relocs, load_segment)

    # Check for appended overlays inside the EXE (Borland FBOV, RTLink RTLK, or chained MZ) or companion .OVR/.OVL/.RTL
    trailing = raw[header.image_end_offset :]
    is_borland = False
    vroomm_thunks: list[ThunkEntry] = []
    overlays, vroomm_thunks = parse_borland_vroomm_fbov(
        raw,
        mz_header_size=header.header_size,
        mz_image_end=header.image_end_offset,
        load_segment=load_segment,
        source_file=path.name,
    )
    if overlays:
        is_borland = True
    if not overlays:
        overlays = parse_borland_ovr(trailing, source_file=path.name)
        if overlays:
            is_borland = True
    if not overlays:
        overlays = parse_rtlink_overlay_container(
            trailing,
            base_file_offset=header.image_end_offset,
            source_file=path.name,
        )

    if not overlays:
        ovl_candidates: list[Path] = []
        if overlay_file:
            ovl_candidates.append(Path(overlay_file))
        else:
            seen_resolved: set[Path] = set()
            for ext in (".ovr", ".OVR", ".ovl", ".OVL", ".rtl", ".RTL"):
                cand = path.with_suffix(ext)
                if cand.exists():
                    rcand = cand.resolve()
                    if rcand not in seen_resolved:
                        seen_resolved.add(rcand)
                        ovl_candidates.append(cand)
        for cand in ovl_candidates:
            c_bytes = cand.read_bytes()
            borl = parse_borland_ovr(c_bytes, source_file=cand.name)
            if borl:
                overlays.extend(borl)
                is_borland = True
            else:
                overlays.extend(
                    parse_rtlink_overlay_container(c_bytes, base_file_offset=0, source_file=cand.name)
                )

    sidecar = path.with_suffix(".meta.json")
    meta = json.loads(sidecar.read_text(encoding="utf-8")) if sidecar.exists() else {}
    if p_status == "packed_use_dump":
        meta["packer_advice"] = p_msg

    data_offset = int(meta.get("data_offset", len(relocated_image)))
    resident_code = relocated_image[:data_offset]
    data_bytes = relocated_image[data_offset:]
    data_seg = load_segment + (data_offset // 16)
    if "data_segment" in meta:
        ds_val = meta["data_segment"]
        data_seg = int(ds_val, 16) if isinstance(ds_val, str) else int(ds_val)

    thunk_bounds = None
    if "thunk_region" in meta:
        tr = meta["thunk_region"]
        s = int(tr["start"], 16) if isinstance(tr["start"], str) else int(tr["start"])
        e = int(tr["end"], 16) if isinstance(tr["end"], str) else int(tr["end"])
        thunk_bounds = (s, e)

    valid_ovl_ids = {o.overlay_id for o in overlays} if overlays else None
    if vroomm_thunks:
        thunks = vroomm_thunks
    elif is_borland and valid_ovl_ids:
        thunks = scan_vroomm_thunks(resident_code, load_segment, valid_ovl_ids)
    else:
        thunks = scan_thunk_table(
            resident_code=resident_code,
            resident_segment=load_segment,
            valid_overlay_ids=valid_ovl_ids,
            patterns=patterns,
            thunk_region_bounds=thunk_bounds,
        )
        if not thunks and not thunk_bounds:
            # Also scan the full raw EXE file for E8/EA/idx thunk tables outside the initial CS slice
            file_tables = scan_linear_for_thunk_tables(
                raw,
                source_label=path.name,
                min_run=3,
                is_linear_ram=False,
                base_segment=load_segment,
            )
            if file_tables:
                meta["thunk_tables"] = [tbl.to_dict() for tbl in file_tables]
                thunks = [t for tbl in file_tables for t in tbl.thunks]
                if valid_ovl_ids is not None:
                    thunks = [t for t in thunks if t.target_overlay_id in valid_ovl_ids]

    # If thunks were found (e.g. real E8/EA/idx table) and raw overlays exist after MZ or in .RTL, solve them!
    if thunks and not overlays:
        src_blobs: dict[str, bytes] = {path.name: raw}
        min_starts: dict[str, int] = {path.name: header.image_end_offset}
        if overlay_file and Path(overlay_file).exists():
            of = Path(overlay_file)
            src_blobs[of.name] = of.read_bytes()
            min_starts[of.name] = 0
        for ext in (".rtl", ".RTL", ".ovl", ".OVL"):
            cand = path.with_suffix(ext)
            if cand.exists() and cand.name not in src_blobs:
                src_blobs[cand.name] = cand.read_bytes()
                min_starts[cand.name] = 0
        solve_reps = solve_overlay_file_offsets(src_blobs, thunks, align=16, min_start_by_source=min_starts)
        overlays = extract_solved_overlays(src_blobs, solve_reps, thunks)
        unref = discover_unreferenced_overlays(src_blobs, overlays, min_start_by_source=min_starts)
        if unref:
            overlays.extend(unref)
            overlays.sort(key=lambda o: o.overlay_id)

    # Detect target family (Clipper p-code VM, MS Pascal Illegal Pcode, Borland, MS C 5/6, RTLink/MSLINK)
    det = detect_target_family(
        raw,
        resident_code,
        data_bytes,
        has_overlays=bool(overlays),
        is_borland=is_borland,
        has_rtlink_e8_ea=any(t.pattern_name.startswith("rtlink_e8_ea") for t in thunks),
    )
    meta["target_detection"] = det.to_dict()
    if det.pcode_segments:
        meta["pcode_segments"] = det.pcode_segments
    if det.stop_decompilation:
        meta["stop_decompilation"] = True
        meta["stop_reason"] = det.stop_reason

    image = BinaryImage(
        source_path=str(path),
        source_kind="mz_binary",
        load_segment=load_segment,
        resident_code=resident_code,
        data_segment=data_seg,
        data_bytes=data_bytes,
        mz_header=header,
        relocations=relocs,
        overlays=overlays,
        thunks=thunks,
        entry_point=SegAddr(load_segment + header.initial_cs, header.initial_ip),
        packer_detected=packer_name,
        packer_status=p_status,
        unpacked=was_unpacked,
        target_kind=det.target_kind,
        symbols=dict(meta.get("symbols", {})),
        metadata=meta,
    )

    traces = load_trace_json(trace_path) if trace_path else []
    return image, traces


__all__ = [
    "load_target",
    "load_live_dump",
    "load_trace_json",
    "save_trace_json",
    "save_trace_jsonl",
    "import_dosbox_x_log",
    "DumpSpec",
    "build_manifest_from_dumps",
    "map_overlays",
    "render_overlay_map_markdown",
    "parse_dump_cli_arg",
    "CustomThunkPattern",
    "load_custom_thunk_patterns",
    "build_rtlink_e8_ea_thunk",
    "ThunkTableCandidate",
    "scan_linear_for_thunk_tables",
    "scan_rtlink_e8_ea_thunks",
    "solve_overlay_file_offsets",
    "extract_solved_overlays",
    "discover_unreferenced_overlays",
    "identify_dump_residents",
]
