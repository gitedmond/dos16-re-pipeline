"""EMS (INT 67h) paged-memory log parser and FlatRegion loader for dos16re."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dos16re.flatten.flattener import FlattenedProgram
from dos16re.models import FlatRegion

EMS_FLAT_BASE_START = 0x50000000
EMS_FLAT_STRIDE = 0x00010000

_EMS_MAP_RE = re.compile(
    r"emu=(?P<emu>[\d.]+)\s+op=(?P<op>\S+)"
    r"(?:.*?\bhandle=(?P<handle>\d+))?"
    r"(?:.*?\blogical=(?P<logical>\d+))?"
    r"(?:.*?\bphys=(?P<phys>\d+))?"
    r"(?:.*?\bframe=0x(?P<frame>[0-9A-Fa-f]+))?"
)
_EMS_BIN_RE = re.compile(r"\.ems_h(\d+)_p(\d+)\.bin$", re.IGNORECASE)


@dataclass
class EmsPageRecord:
    """One captured 16 KiB EMS logical page."""

    handle: int
    logical_page: int
    frame_segment: int
    phys_slot: int
    data: bytes
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "logical_page": self.logical_page,
            "frame_segment": f"0x{self.frame_segment:04X}",
            "phys_slot": self.phys_slot,
            "size": len(self.data),
            "source_path": self.source_path,
        }


def parse_ems_log(path: str | Path) -> list[dict[str, Any]]:
    """Parse `ems.log` emitted by `iw_automation.cpp` into structured EMS events."""
    events: list[dict[str, Any]] = []
    for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = _EMS_MAP_RE.search(raw)
        if not m:
            continue
        ev: dict[str, Any] = {
            "emu_ms": float(m.group("emu")),
            "op": m.group("op"),
        }
        if m.group("handle") is not None:
            ev["handle"] = int(m.group("handle"))
        if m.group("logical") is not None:
            ev["logical_page"] = int(m.group("logical"))
        if m.group("phys") is not None:
            ev["phys_slot"] = int(m.group("phys"))
        if m.group("frame") is not None:
            ev["frame_segment"] = int(m.group("frame"), 16)
        events.append(ev)
    return events


def load_ems_pages(
    capture_dir: str | Path,
    ems_log: str | Path | None = None,
) -> list[EmsPageRecord]:
    """Load dumped EMS 16 KiB logical pages (`*.ems_h<H>_p<L>.bin`) with frame metadata from `ems.log`."""
    cdir = Path(capture_dir)
    frame_by_hl: dict[tuple[int, int], tuple[int, int]] = {}
    log_path = Path(ems_log) if ems_log else (cdir / "ems.log")
    if log_path.exists():
        for ev in parse_ems_log(log_path):
            if ev.get("op") == "map" and "handle" in ev and "logical_page" in ev:
                frame_by_hl[(ev["handle"], ev["logical_page"])] = (
                    ev.get("frame_segment", 0xE000),
                    ev.get("phys_slot", 0),
                )

    pages: list[EmsPageRecord] = []
    for bp in sorted(cdir.glob("*.bin")):
        m = _EMS_BIN_RE.search(bp.name)
        if not m:
            continue
        h = int(m.group(1))
        lp = int(m.group(2))
        frame_seg, slot = frame_by_hl.get((h, lp), (0xE000, 0))
        pages.append(
            EmsPageRecord(
                handle=h,
                logical_page=lp,
                frame_segment=frame_seg,
                phys_slot=slot,
                data=bp.read_bytes(),
                source_path=str(bp),
            )
        )
    return pages


def attach_ems_regions(
    program: FlattenedProgram,
    pages: list[EmsPageRecord],
) -> list[FlatRegion]:
    """Attach captured EMS logical pages to a FlattenedProgram as first-class flat regions."""
    added: list[FlatRegion] = []
    for idx, page in enumerate(pages):
        flat_base = EMS_FLAT_BASE_START + idx * EMS_FLAT_STRIDE
        rt_seg = page.frame_segment + page.phys_slot * 0x0400  # 16 KiB = 0x400 paragraphs
        reg = FlatRegion(
            region_id=f"ems_h{page.handle}_p{page.logical_page}",
            kind="ems_page",
            flat_base=flat_base,
            size=len(page.data),
            runtime_segment=rt_seg,
            data=page.data,
            overlay_id=None,
        )
        program.all_regions.append(reg)
        added.append(reg)
    return added
