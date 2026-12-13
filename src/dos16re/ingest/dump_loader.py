"""Live DOSBox-X memory dump manifest loader, JSONL watch-trace loader, and DOSBox-X log importer."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from dos16re.ingest.rtlink import CustomThunkPattern, scan_thunk_table
from dos16re.models import (
    BinaryImage,
    DumpMapping,
    OverlayDescriptor,
    RelocationEntry,
    SegAddr,
    ThunkEntry,
    TraceEvent,
    TraceMemAccess,
)

# Example DOSBox-X debugger log lines supported:
#   3000:0048  mov byte [di+20],al   DS:3B58=01  W  DI=3B38 DS=2000 ES=2000 SS=5000
#   [seq=12] 3000:0048 W 2000:3B58 size=1 val=0x01 di=3B38
_DOSBOX_LOG_RE = re.compile(
    r"(?:seq[=:]?\s*(\d+)\s+)?"
    r"([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s+"
    r"(?:(?P<op_short>[RWrw])\s+(?P<seg_s>[0-9a-fA-F]{4}):(?P<off_s>[0-9a-fA-F]{4})|"
    r".*?(?P<seg_reg>DS|ES|SS|CS):(?P<off_l>[0-9a-fA-F]{4})=(?P<val_l>[0-9a-fA-F]{2,4}))",
    re.IGNORECASE,
)
_REG_KV_RE = re.compile(r"\b(AX|BX|CX|DX|SI|DI|BP|SP|DS|ES|SS|CS)[=:]\s*(?:0x)?([0-9a-fA-F]{1,4})\b", re.IGNORECASE)
_SIZE_KV_RE = re.compile(r"\bsize[=:]\s*(\d+)\b", re.IGNORECASE)
_VAL_KV_RE = re.compile(r"\bval(?:ue)?[=:]\s*(?:0x)?([0-9a-fA-F]+)\b", re.IGNORECASE)
_DISP_HINT_RE = re.compile(r"\[(di|si|bx)\s*([+-])\s*(?:0x)?([0-9a-fA-F]+)h?\]", re.IGNORECASE)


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
    """Load a standardized DOSBox-X / emulator live memory dump manifest (schema v1 or v2)."""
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
        relocs = [
            RelocationEntry(
                offset=_parse_int(r["offset"]),
                segment=_parse_int(r.get("segment"), 0),
            )
            for r in item.get("relocations", [])
        ]
        overlays.append(
            OverlayDescriptor(
                overlay_id=ovl_id,
                name=str(item.get("name", f"overlay_{ovl_id}")),
                pool_id=_parse_int(item.get("pool_id"), 0),
                runtime_segment=_parse_int(item.get("runtime_segment"), 0x3000),
                file_offset=_parse_int(item.get("file_offset"), 0),
                size=len(ovl_bytes),
                code=ovl_bytes,
                relocations=relocs,
                entry_points=[_parse_int(ep) for ep in item.get("entry_points", [])],
                source_file=str(item.get("source_file", "")),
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
                    manager_offset=_parse_int(t["manager_offset"]) if t.get("manager_offset") is not None else None,
                    target_seg=_parse_int(t["target_seg"]) if t.get("target_seg") is not None else None,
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

    dumps: list[DumpMapping] = []
    for dm in manifest.get("dumps", []):
        res_map = {_parse_int(s): _parse_int(o) for s, o in dm.get("resident_overlays", {}).items()}
        score_map = {_parse_int(s): float(v) for s, v in dm.get("match_scores", {}).items()}
        per_ovl_map = {
            _parse_int(s): {_parse_int(oid): float(v) for oid, v in om.items()}
            for s, om in dm.get("per_overlay_scores", {}).items()
        }
        residency_rep = {
            _parse_int(oid): dict(info)
            for oid, info in dm.get("overlay_residency_report", {}).items()
        }
        dumps.append(
            DumpMapping(
                dump_id=str(dm["dump_id"]),
                dump_path=str(dm.get("dump_path", "")),
                cs=_parse_int(dm.get("cs"), load_seg),
                ds=_parse_int(dm.get("ds"), data_seg),
                ss=_parse_int(dm.get("ss"), 0x5000),
                resident_overlays=res_map,
                match_scores=score_map,
                per_overlay_scores=per_ovl_map,
                overlay_residency_report=residency_rep,
            )
        )

    traces: list[TraceEvent] = []
    trace_file = manifest.get("trace_file")
    if trace_file:
        tf = Path(str(trace_file).replace("\\", "/"))
        if not tf.is_absolute():
            tf = base_dir / tf
        if tf.exists():
            traces = load_trace_json(tf)

    metadata = dict(manifest.get("metadata", {}))
    if "thunk_tables" in manifest:
        metadata["thunk_tables"] = list(manifest["thunk_tables"])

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
        packer_detected=manifest.get("packer_detected"),
        packer_status=str(manifest.get("packer_status", "unpacked")),
        target_kind=str(manifest.get("target_kind", "dos16_rtlink")),
        dumps=dumps,
        rtl_paths=list(manifest.get("rtl_files", [])),
        symbols=dict(manifest.get("symbols", {})),
        metadata=metadata,
    )
    return image, traces


def load_trace_json(trace_path: str | Path) -> list[TraceEvent]:
    """Load dynamic traces from EITHER simple JSONL watch format OR structured JSON trace format.

    Simple JSONL format (one JSON object per line):
      {"seq": 1, "cs": "0x3000", "ip": "0x0048", "op": "w", "seg": "0x2000",
       "off": "0x3B58", "size": 1, "value": 1, "dump_id": "dump1", "regs": {"di": "0x3B38"}}
    """
    p = Path(trace_path)
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        return []

    # Detect JSONL (either .jsonl extension or multiple newline-separated JSON objects)
    if p.suffix.lower() == ".jsonl" or (not text.startswith("[") and "\n{" in text):
        return _parse_jsonl_watch_traces(text)

    raw = json.loads(text)
    # Single JSONL-shaped object in a .jsonl/.json file
    if isinstance(raw, dict) and "op" in raw and "seg" in raw and "off" in raw:
        return _parse_jsonl_watch_traces(text)

    events_raw = raw.get("events", raw) if isinstance(raw, dict) else raw
    events: list[TraceEvent] = []
    for idx, ev in enumerate(events_raw):
        seq = _parse_int(ev.get("seq"), idx + 1)
        dump_id = ev.get("dump_id")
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
                    seq=_parse_int(ma.get("seq"), seq),
                    dump_id=ma.get("dump_id", dump_id),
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
                seq=seq,
                dump_id=dump_id,
            )
        )
    return events


def _parse_jsonl_watch_traces(text: str) -> list[TraceEvent]:
    events: list[TraceEvent] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        rec = json.loads(line)
        seq = _parse_int(rec.get("seq"), line_no)
        cs = _parse_int(rec.get("cs"), 0)
        ip = _parse_int(rec.get("ip"), 0)
        op_raw = str(rec.get("op", "r")).strip().lower()
        acc_kind = "write" if op_raw in ("w", "write") else "read"
        seg = _parse_int(rec.get("seg"), 0)
        off = _parse_int(rec.get("off"), 0)
        size = _parse_int(rec.get("size"), 1)
        val = _parse_int(rec.get("value"), 0)
        dump_id = rec.get("dump_id")
        ovl_id = rec.get("overlay_id", rec.get("pc_overlay_id"))
        regs = {k.lower(): _parse_int(v) for k, v in rec.get("regs", {}).items()}

        # Infer base_reg / displacement if base_reg supplied OR from regs (e.g., di=0x3B38 -> disp=+0x20)
        base_reg = str(rec.get("base_reg", "")).lower()
        base_val = _parse_int(rec.get("base_value"), 0)
        disp = _parse_int(rec.get("displacement"), 0)
        if not base_reg and regs:
            for cand_r in ("di", "si", "bx"):
                if cand_r in regs:
                    diff = (off - regs[cand_r]) & 0xFFFF
                    if diff < 0x400:
                        base_reg = cand_r
                        base_val = regs[cand_r]
                        disp = diff
                        break

        ma = TraceMemAccess(
            pc_overlay_id=ovl_id,
            pc_seg=cs,
            pc_off=ip,
            access_kind=acc_kind,
            seg_reg=str(rec.get("seg_reg", "ds")).lower(),
            seg_value=seg,
            base_reg=base_reg,
            base_value=base_val,
            displacement=disp,
            effective_offset=off,
            size=size,
            value=val,
            struct_name=rec.get("struct_name"),
            field_name=rec.get("field_name"),
            seq=seq,
            dump_id=dump_id,
        )
        events.append(
            TraceEvent(
                pc_overlay_id=ovl_id,
                pc_seg=cs,
                pc_off=ip,
                ds=regs.get("ds", seg),
                es=regs.get("es", seg),
                ss=regs.get("ss", 0),
                sp=regs.get("sp", 0),
                bp=regs.get("bp", 0),
                regs=regs,
                mem_accesses=[ma],
                seq=seq,
                dump_id=dump_id,
            )
        )
    return events


def save_trace_jsonl(events: list[TraceEvent], out_path: str | Path) -> int:
    """Write TraceEvents with memory accesses into the canonical one-JSON-per-line watch trace format."""
    lines: list[str] = []
    seq = 1
    for ev in events:
        for ma in ev.mem_accesses:
            rec: dict[str, Any] = {
                "seq": ma.seq if ma.seq is not None else seq,
                "cs": f"0x{ma.pc_seg:04X}",
                "ip": f"0x{ma.pc_off:04X}",
                "op": "w" if ma.access_kind == "write" else "r",
                "seg": f"0x{ma.seg_value:04X}",
                "off": f"0x{ma.effective_offset:04X}",
                "size": ma.size,
                "value": ma.value,
            }
            if ma.dump_id or ev.dump_id:
                rec["dump_id"] = ma.dump_id or ev.dump_id
            if ma.pc_overlay_id is not None:
                rec["overlay_id"] = ma.pc_overlay_id
            if ma.base_reg:
                rec["base_reg"] = ma.base_reg
                rec["base_value"] = f"0x{ma.base_value:04X}"
                rec["displacement"] = ma.displacement
            if ev.regs:
                rec["regs"] = {k: f"0x{v:04X}" for k, v in ev.regs.items()}
            lines.append(json.dumps(rec))
            seq += 1
    Path(out_path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)


def import_dosbox_x_log(
    log_path: str | Path,
    out_jsonl_path: str | Path,
    *,
    dump_id: str | None = None,
) -> int:
    """Import a DOSBox-X debugger trace / memory-watch log into canonical JSONL watch traces."""
    lines_out: list[str] = []
    seq = 1
    for raw_line in Path(log_path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _DOSBOX_LOG_RE.search(line)
        if not m:
            continue

        parsed_seq = int(m.group(1)) if m.group(1) else seq
        cs = int(m.group(2), 16)
        ip = int(m.group(3), 16)

        regs = {rm.group(1).lower(): int(rm.group(2), 16) for rm in _REG_KV_RE.finditer(line)}

        if m.group("op_short"):
            op = m.group("op_short").lower()
            seg = int(m.group("seg_s"), 16)
            off = int(m.group("off_s"), 16)
            sz_m = _SIZE_KV_RE.search(line)
            val_m = _VAL_KV_RE.search(line)
            size = int(sz_m.group(1)) if sz_m else 1
            val = int(val_m.group(1), 16) if val_m else 0
        else:
            seg_reg = m.group("seg_reg").lower()
            seg = regs.get(seg_reg, 0x2000)
            off = int(m.group("off_l"), 16)
            val_hex = m.group("val_l")
            val = int(val_hex, 16)
            size = max(1, len(val_hex) // 2)
            # Determine read vs write from instruction text or explicit W/R marker
            low = line.lower()
            if " w " in f" {low} " or re.search(r"\bmov\s+(?:byte|word)?\s*(?:ptr\s+)?\[", low):
                op = "w"
            else:
                op = "r"

        rec: dict[str, Any] = {
            "seq": parsed_seq,
            "cs": f"0x{cs:04X}",
            "ip": f"0x{ip:04X}",
            "op": op,
            "seg": f"0x{seg:04X}",
            "off": f"0x{off:04X}",
            "size": size,
            "value": val,
        }
        if dump_id:
            rec["dump_id"] = dump_id
        dm = _DISP_HINT_RE.search(line)
        if dm:
            breg = dm.group(1).lower()
            disp = int(dm.group(3), 16)
            if dm.group(2) == "-":
                disp = -disp
            rec["base_reg"] = breg
            rec["displacement"] = disp
            if breg in regs:
                rec["base_value"] = f"0x{regs[breg]:04X}"
        if regs:
            rec["regs"] = {k: f"0x{v:04X}" for k, v in regs.items()}

        lines_out.append(json.dumps(rec))
        seq += 1

    Path(out_jsonl_path).write_text("\n".join(lines_out) + ("\n" if lines_out else ""), encoding="utf-8")
    return len(lines_out)


def save_trace_json(events: list[TraceEvent], out_path: str | Path) -> None:
    """Serialize TraceEvents to the structured JSON interchange format."""
    payload = {
        "schema_version": 1,
        "events": [
            {
                "seq": ev.seq,
                "dump_id": ev.dump_id,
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
                        "seq": ma.seq,
                        "dump_id": ma.dump_id,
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
