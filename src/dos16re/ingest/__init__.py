"""Unified binary and live-dump ingestion entry points."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.ingest.dump_loader import load_live_dump, load_trace_json, save_trace_json
from dos16re.ingest.mz import (
    DEFAULT_UNPACKER_REGISTRY,
    UnpackerRegistry,
    apply_relocations,
    parse_mz_header,
    parse_relocations,
)
from dos16re.ingest.rtlink import (
    CustomThunkPattern,
    load_custom_thunk_patterns,
    parse_rtlink_overlay_container,
    scan_thunk_table,
)
from dos16re.models import BinaryImage, SegAddr, TraceEvent


def load_target(
    target_path: str | Path,
    load_segment: int = 0x1000,
    overlay_file: str | Path | None = None,
    thunk_patterns_path: str | Path | None = None,
    trace_path: str | Path | None = None,
    unpacker_registry: UnpackerRegistry | None = None,
) -> tuple[BinaryImage, list[TraceEvent]]:
    """Load either a 16-bit DOS MZ binary (with RTLink overlays) or a live dump JSON manifest."""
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
    if was_unpacked:
        raw = unpacked_raw
        header = parse_mz_header(raw)

    relocs = parse_relocations(raw, header)
    raw_image = raw[header.header_size : header.image_end_offset]
    relocated_image = apply_relocations(raw_image, relocs, load_segment)

    # Check for appended overlays inside the EXE or companion .OVL/.OVR file
    trailing = raw[header.image_end_offset :]
    overlays = parse_rtlink_overlay_container(trailing, base_file_offset=header.image_end_offset)

    if not overlays:
        ovl_candidates: list[Path] = []
        if overlay_file:
            ovl_candidates.append(Path(overlay_file))
        else:
            for ext in (".ovl", ".OVL", ".ovr", ".OVR"):
                cand = path.with_suffix(ext)
                if cand.exists():
                    ovl_candidates.append(cand)
        for cand in ovl_candidates:
            overlays.extend(parse_rtlink_overlay_container(cand.read_bytes(), base_file_offset=0))

    # Optional sidecar metadata JSON (e.g. for data_segment offset or known symbols)
    sidecar = path.with_suffix(".meta.json")
    meta = json.loads(sidecar.read_text(encoding="utf-8")) if sidecar.exists() else {}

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
    thunks = scan_thunk_table(
        resident_code=resident_code,
        resident_segment=load_segment,
        valid_overlay_ids=valid_ovl_ids,
        patterns=patterns,
        thunk_region_bounds=thunk_bounds,
    )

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
        unpacked=was_unpacked,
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
    "CustomThunkPattern",
    "load_custom_thunk_patterns",
]
