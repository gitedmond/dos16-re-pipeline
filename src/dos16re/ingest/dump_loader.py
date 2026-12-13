"""Live DOSBox-X memory dump & dynamic trace JSON ingestion adapter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dos16re.ingest.rtlink import CustomThunkPattern, scan_thunk_table
from dos16re.models import (
    BinaryImage,
    OverlayDescriptor,
    SegAddr,
    ThunkEntry,
    TraceEvent,
    TraceMemAccess,
)


def _parse_int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, int):
        return value
    s = str(value).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def load_live_dump(
    manifest_path: str | Path,
    custom_thunk_patterns: list[CustomThunkPattern] | None = None,
) -> tuple[BinaryImage, list[TraceEvent]]:
    """Load a standardized DOSBox-X / emulator live memory dump manifest (JSON).

    Expected manifest schema:
    {
      "schema_version": 1,
      "source_name": "LEGACY.EXE",
      "load_segment": "0x1000",
      "data_segment": "0x2000",
      "entry_point": {"segment": "0x1000", "offset": "0x0000"},
      "resident_bin": "resident.bin",
      "data_bin": "data.bin",
      "thunk_region": {"start": "0x0000", "end": "0x0100"},  // optional
      "overlays": [
        {
          "overlay_id": 1,
          "name": "ovl_rating",
          "pool_id": 0,
          "runtime_segment": "0x3000",
          "bin": "ovl1.bin",
          "entry_points": ["0x0000", "0x0040"]
        }
      ],
      "thunks": [ ... optional explicit thunk table overrides ... ],
      "symbols": { ... optional symbol hints ... },
      "trace_file": "trace.json"  // optional dynamic trace file
    }
    """
    mpath = Path(manifest_path)
    base_dir = mpath.parent
    manifest = json.loads(mpath.read_text(encoding="utf-8"))

    load_seg = _parse_int(manifest.get("load_segment"), 0x1000)
    data_seg = _parse_int(manifest.get("data_segment"), 0x2000)

    resident_bytes = (base_dir / manifest["resident_bin"]).read_bytes()
    data_bin = manifest.get("data_bin")
    data_bytes = (base_dir / data_bin).read_bytes() if data_bin else b""

    ep_raw = manifest.get("entry_point", {})
    entry_point = SegAddr(
        segment=_parse_int(ep_raw.get("segment"), load_seg),
        offset=_parse_int(ep_raw.get("offset"), 0),
    )

    overlays: list[OverlayDescriptor] = []
    for item in manifest.get("overlays", []):
        ovl_bytes = (base_dir / item["bin"]).read_bytes()
        ovl_id = _parse_int(item["overlay_id"])
        overlays.append(
            OverlayDescriptor(
                overlay_id=ovl_id,
                name=str(item.get("name", f"overlay_{ovl_id}")),
                pool_id=_parse_int(item.get("pool_id"), 0),
                runtime_segment=_parse_int(item.get("runtime_segment"), 0x3000),
                file_offset=_parse_int(item.get("file_offset"), 0),
                size=len(ovl_bytes),
                code=ovl_bytes,
                entry_points=[_parse_int(ep) for ep in item.get("entry_points", [])],
                metadata=dict(item.get("metadata", {})),
            )
        )

    valid_ovl_ids = {o.overlay_id for o in overlays} if overlays else None

    thunks: list[ThunkEntry] = []
    if manifest.get("thunks"):
        for idx, t in enumerate(manifest["thunks"]):
            thunks.append(
                ThunkEntry(
                    thunk_id=_parse_int(t.get("thunk_id"), idx),
                    resident_segment=_parse_int(t.get("resident_segment"), load_seg),
                    resident_offset=_parse_int(t["resident_offset"]),
                    stub_size=_parse_int(t.get("stub_size"), 5),
                    pattern_name=str(t.get("pattern_name", "manifest_explicit")),
                    target_overlay_id=_parse_int(t["target_overlay_id"]),
                    target_offset=_parse_int(t["target_offset"]),
                    target_name=t.get("target_name"),
                )
            )
    else:
        tr = manifest.get("thunk_region")
        bounds = (_parse_int(tr["start"]), _parse_int(tr["end"])) if tr else None
        thunks = scan_thunk_table(
            resident_code=resident_bytes,
            resident_segment=load_seg,
            valid_overlay_ids=valid_ovl_ids,
            patterns=custom_thunk_patterns,
            thunk_region_bounds=bounds,
        )

    traces: list[TraceEvent] = []
    trace_file = manifest.get("trace_file")
    if trace_file:
        traces = load_trace_json(base_dir / trace_file)

    image = BinaryImage(
        source_path=str(mpath),
        source_kind="live_dump",
        load_segment=load_seg,
        resident_code=resident_bytes,
        data_segment=data_seg,
        data_bytes=data_bytes,
        overlays=overlays,
        thunks=thunks,
        entry_point=entry_point,
        symbols=dict(manifest.get("symbols", {})),
        metadata=dict(manifest.get("metadata", {})),
    )
    return image, traces


def load_trace_json(trace_path: str | Path) -> list[TraceEvent]:
    """Load dynamic execution traces (DOSBox-X / fptrace / Unicorn exported JSON)."""
    raw = json.loads(Path(trace_path).read_text(encoding="utf-8"))
    events_raw = raw.get("events", raw) if isinstance(raw, dict) else raw
    events: list[TraceEvent] = []
    for ev in events_raw:
        mem_accesses: list[TraceMemAccess] = []
        for ma in ev.get("mem_accesses", []):
            mem_accesses.append(
                TraceMemAccess(
                    pc_overlay_id=ma.get("pc_overlay_id"),
                    pc_seg=_parse_int(ma.get("pc_seg"), _parse_int(ev.get("pc_seg"), 0)),
                    pc_off=_parse_int(ma.get("pc_off"), _parse_int(ev.get("pc_off"), 0)),
                    access_kind=str(ma["access_kind"]),
                    seg_reg=str(ma.get("seg_reg", "ds")),
                    seg_value=_parse_int(ma.get("seg_value"), _parse_int(ev.get("ds"), 0)),
                    base_reg=str(ma.get("base_reg", "")),
                    base_value=_parse_int(ma.get("base_value"), 0),
                    displacement=_parse_int(ma.get("displacement"), 0),
                    effective_offset=_parse_int(ma.get("effective_offset"), 0),
                    size=_parse_int(ma.get("size"), 2),
                    value=_parse_int(ma.get("value"), 0),
                    struct_name=ma.get("struct_name"),
                    field_name=ma.get("field_name"),
                )
            )
        events.append(
            TraceEvent(
                pc_overlay_id=ev.get("pc_overlay_id"),
                pc_seg=_parse_int(ev.get("pc_seg"), 0),
                pc_off=_parse_int(ev.get("pc_off"), 0),
                ds=_parse_int(ev.get("ds"), 0),
                es=_parse_int(ev.get("es"), 0),
                ss=_parse_int(ev.get("ss"), 0),
                sp=_parse_int(ev.get("sp"), 0),
                bp=_parse_int(ev.get("bp"), 0),
                regs={k: _parse_int(v) for k, v in ev.get("regs", {}).items()},
                mem_accesses=mem_accesses,
                target_overlay_id=ev.get("target_overlay_id"),
                target_off=_parse_int(ev["target_off"]) if ev.get("target_off") is not None else None,
            )
        )
    return events


def save_trace_json(events: list[TraceEvent], out_path: str | Path) -> None:
    """Serialize TraceEvents to the standard interchange JSON format."""
    payload = {
        "schema_version": 1,
        "events": [
            {
                "pc_overlay_id": ev.pc_overlay_id,
                "pc_seg": f"0x{ev.pc_seg:04X}",
                "pc_off": f"0x{ev.pc_off:04X}",
                "ds": f"0x{ev.ds:04X}",
                "es": f"0x{ev.es:04X}",
                "ss": f"0x{ev.ss:04X}",
                "sp": f"0x{ev.sp:04X}",
                "bp": f"0x{ev.bp:04X}",
                "regs": {k: f"0x{v:04X}" for k, v in ev.regs.items()},
                "target_overlay_id": ev.target_overlay_id,
                "target_off": f"0x{ev.target_off:04X}" if ev.target_off is not None else None,
                "mem_accesses": [
                    {
                        "pc_overlay_id": ma.pc_overlay_id,
                        "pc_seg": f"0x{ma.pc_seg:04X}",
                        "pc_off": f"0x{ma.pc_off:04X}",
                        "access_kind": ma.access_kind,
                        "seg_reg": ma.seg_reg,
                        "seg_value": f"0x{ma.seg_value:04X}",
                        "base_reg": ma.base_reg,
                        "base_value": f"0x{ma.base_value:04X}",
                        "displacement": ma.displacement,
                        "effective_offset": f"0x{ma.effective_offset:04X}",
                        "size": ma.size,
                        "value": ma.value,
                        "struct_name": ma.struct_name,
                        "field_name": ma.field_name,
                    }
                    for ma in ev.mem_accesses
                ],
            }
            for ev in events
        ],
    }
    Path(out_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
