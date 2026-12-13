"""Tests for DOS MZ ingestion, unpacking, RTLink overlays, live dump loading, flattening, and XREFs."""

from __future__ import annotations

from pathlib import Path

import yaml

from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_custom_thunk_patterns, load_target
from dos16re.ingest.mz import build_mz_executable, parse_mz_header
from dos16re.ingest.rtlink import parse_rtlink_overlay_container, scan_thunk_table

CORPUS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def test_packed_and_unpacked_mz_ingest_match():
    img_unpacked, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    img_packed, _ = load_target(CORPUS_DIR / "legacy_rating_packed.exe")

    assert img_unpacked.source_kind == "mz_binary"
    assert img_unpacked.unpacked is False
    assert img_packed.packer_detected == "ZPK1"
    assert img_packed.unpacked is True

    assert img_packed.resident_code == img_unpacked.resident_code
    assert img_packed.data_bytes == img_unpacked.data_bytes
    assert len(img_packed.overlays) == 3
    assert len(img_packed.thunks) == 11


def test_all_three_overlays_overlap_at_runtime_and_flatten_cleanly():
    img, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    # Confirm all 3 overlays intentionally share the same 16-bit runtime segment 0x3000
    assert {o.runtime_segment for o in img.overlays} == {0x3000}

    prog = flatten_program(img)
    assert len(prog.overlay_regions) == 3
    assert len(prog.unresolved_thunks) == 0
    assert len(prog.thunks) == 11

    # Verify non-overlapping flattened virtual ranges
    regions = sorted(prog.all_regions, key=lambda r: r.flat_base)
    for a, b in zip(regions, regions[1:]):
        assert a.flat_end <= b.flat_base, f"Regions {a.region_id} and {b.region_id} overlap!"

    assert prog.overlay_regions[1].flat_base == 0x0011_0000
    assert prog.overlay_regions[2].flat_base == 0x0012_0000
    assert prog.overlay_regions[3].flat_base == 0x0013_0000


def test_xref_database_resolves_thunks_and_pascal_lstrings():
    img, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)

    summary = xref_db.summary()
    assert summary["call_edges"] >= 10
    assert summary["xrefs_by_kind"].get("thunk_call", 0) >= 4
    assert summary["strings_discovered"] >= 4

    tx_hits = xref_db.find_string_xrefs("TX")
    assert len(tx_hits) == 1
    assert tx_hits[0]["string"]["kind"] == "lstring"
    assert len(tx_hits[0]["xrefs"]) >= 1

    popup_hits = xref_db.find_string_xrefs("Experience Rating Plan")
    assert len(popup_hits) == 1
    assert popup_hits[0]["string"]["kind"] == "lstring"


def test_live_dump_manifest_and_trace_ingestion():
    img, traces = load_target(CORPUS_DIR / "live_dump" / "manifest.json")
    assert img.source_kind == "live_dump"
    assert len(img.overlays) == 3
    assert len(img.thunks) == 11
    assert len(traces) > 50

    prog = flatten_program(img)
    assert len(prog.unresolved_thunks) == 0


def test_custom_thunk_pattern_yaml_loader(tmp_path: Path):
    spec_path = tmp_path / "custom_thunks.yaml"
    spec_path.write_text(
        yaml.safe_dump(
            {
                "thunk_patterns": [
                    {
                        "name": "custom_rtlink_b8_ba",
                        "prefix_hex": "B8",
                        "stub_size": 6,
                        "overlay_id_offset": 1,
                        "overlay_id_size": 2,
                        "target_offset_offset": 4,
                        "target_offset_size": 2,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    patterns = load_custom_thunk_patterns(spec_path)
    # Stub: B8 02 00 BA 40 00  -> overlay 2, offset 0x0040
    stub_blob = b"\xB8\x02\x00\xBA\x40\x00"
    thunks = scan_thunk_table(stub_blob, resident_segment=0x1000, valid_overlay_ids={2}, patterns=patterns)
    assert len(thunks) == 1
    assert thunks[0].target_overlay_id == 2
    assert thunks[0].target_offset == 0x0040
    assert thunks[0].pattern_name == "custom_rtlink_b8_ba"


def test_chained_ms_link_mz_overlay_fallback():
    ovl_a = build_mz_executable(b"\x90\x90\xCB", initial_cs=0x3000, initial_ip=0, overlay_number=1)
    ovl_b = build_mz_executable(b"\x31\xC0\xCB", initial_cs=0x3000, initial_ip=0, overlay_number=2)
    parsed = parse_rtlink_overlay_container(ovl_a + ovl_b)
    assert len(parsed) == 2
    assert parsed[0].overlay_id == 1
    assert parsed[1].overlay_id == 2
    hdr = parse_mz_header(ovl_a)
    assert hdr.overlay_number == 1
