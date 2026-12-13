"""Tests for Component 2: EMS INT 67h log parsing and FlatRegion attachment."""

from __future__ import annotations

from pathlib import Path

from dos16re.flatten import flatten_program
from dos16re.ingest.ems_loader import (
    EMS_FLAT_BASE_START,
    attach_ems_regions,
    load_ems_pages,
    parse_ems_log,
)
from dos16re.models import BinaryImage, SegAddr


def test_ems_log_parsing_and_flat_region_attachment(tmp_path: Path) -> None:
    (tmp_path / "ems.log").write_text(
        "emu=120.0 op=get_frame frame=0xE000\n"
        "emu=125.0 op=alloc pages=4\n"
        "emu=130.5 op=map handle=1 logical=2 phys=1 frame=0xE000\n"
        "emu=200.0 op=map handle=1 logical=3 phys=2 frame=0xE000\n",
        encoding="utf-8",
    )
    events = parse_ems_log(tmp_path / "ems.log")
    assert len(events) == 4
    assert events[2]["op"] == "map"
    assert events[2]["handle"] == 1
    assert events[2]["logical_page"] == 2
    assert events[2]["phys_slot"] == 1
    assert events[2]["frame_segment"] == 0xE000

    p2_bytes = b"RATE_TABLE_PAGE_2" + b"\x00" * (16384 - 17)
    p3_bytes = b"RATE_TABLE_PAGE_3" + b"\x00" * (16384 - 17)
    (tmp_path / "snap1.ems_h1_p2.bin").write_bytes(p2_bytes)
    (tmp_path / "snap1.ems_h1_p3.bin").write_bytes(p3_bytes)

    pages = load_ems_pages(tmp_path)
    assert len(pages) == 2
    assert pages[0].handle == 1 and pages[0].logical_page == 2 and pages[0].phys_slot == 1
    assert pages[1].handle == 1 and pages[1].logical_page == 3 and pages[1].phys_slot == 2

    img = BinaryImage(
        source_path="ems_app.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=b"\x90\xCB",
        data_segment=0x2000,
        data_bytes=b"\x00" * 64,
        entry_point=SegAddr(0x1000, 0),
    )
    prog = flatten_program(img)
    added = attach_ems_regions(prog, pages)
    assert len(added) == 2
    assert added[0].region_id == "ems_h1_p2"
    assert added[0].flat_base == EMS_FLAT_BASE_START
    assert added[0].runtime_segment == 0xE400  # 0xE000 + slot 1 * 0x400
    assert added[1].runtime_segment == 0xE800  # 0xE000 + slot 2 * 0x400
    assert prog.region_for_flat_addr(EMS_FLAT_BASE_START) is added[0]
