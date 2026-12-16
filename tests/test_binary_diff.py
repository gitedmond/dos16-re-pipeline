"""Tests for relocation- and overlay-invariant binary version diffing (`dos16re.query.binary_diff`)."""

from __future__ import annotations

import ast
import json
import os
import struct
from pathlib import Path

import pytest

from dos16re.abi import discover_and_analyze_functions
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest.borland import build_borland_ovr, build_vroomm_stub
from dos16re.ingest.mz import build_mz_executable
from dos16re.models import BinaryImage, OverlayDescriptor, SegAddr
from dos16re.query.binary_diff import (
    diff_programs,
    diff_targets,
    fingerprint_program,
    render_binary_diff_markdown,
)
from dos16re.runtime_cfg import set_no_emu

LOAD_SEG = 0x1000
OVL1_SEG = 0x3000
OVL2_SEG = 0x3000


def _encode_func_move(global_off: int, str_off: int) -> bytes:
    """Far function: reads DS:[global_off], checks [bp+6] <= 10, loads str_off into si, adds 15, retf 2."""
    return (
        b"\x55\x89\xE5"
        + b"\x8B\x16" + struct.pack("<H", global_off)
        + b"\x8B\x46\x06"
        + b"\x83\xF8\x0A"
        + b"\x7E\x05"
        + b"\xBE" + struct.pack("<H", str_off)
        + b"\xEB\x02"
        + b"\x31\xF6"
        + b"\x83\xC0\x0F"
        + b"\x01\xD0"
        + b"\x5D\xCA\x02\x00"
    )


def _encode_func_rate(threshold: int, str_off: int) -> bytes:
    """Far function: compares [bp+6] against threshold (e.g. 500 vs 650) and selects str_off."""
    return (
        b"\x55\x89\xE5"
        + b"\x8B\x46\x06"
        + b"\x3D" + struct.pack("<H", threshold)
        + b"\x7E\x08"
        + b"\xBE" + struct.pack("<H", str_off)
        + b"\x83\xC0\x19"
        + b"\xEB\x03"
        + b"\x31\xF6\x40"
        + b"\x5D\xCA\x02\x00"
    )


def _encode_func_same() -> bytes:
    """Simple unchanged far helper in ovl2."""
    return b"\x55\x89\xE5\x8B\x46\x06\xD1\xE0\x83\xC0\x07\x5D\xCA\x02\x00"


def _encode_func_old() -> bytes:
    """Removed function only in v1 (loop + xor mask)."""
    return b"\x55\x89\xE5\xB9\x04\x00\x8B\x46\x06\x35\x55\x00\x40\xE2\xFD\x5D\xCA\x02\x00"


def _encode_func_new() -> bytes:
    """Added function only in v2 (imul + sar + sub)."""
    return b"\x55\x89\xE5\x8B\x46\x06\x6B\xC0\x03\xD1\xF8\x83\xE8\x09\x5D\xCA\x02\x00"


def _build_borland_v1_v2(base_dir: Path) -> tuple[Path, Path]:
    v1_dir = base_dir / "v1"
    v2_dir = base_dir / "v2"
    v1_dir.mkdir(parents=True, exist_ok=True)
    v2_dir.mkdir(parents=True, exist_ok=True)

    # --- V1 Layout ---
    # Resident:
    #   0x0000..0x000F: VROOMM stub #0 -> ovl1:0x0000 (func_rate)
    #   0x0010..0x001F: VROOMM stub #1 -> ovl2:0x0000 (func_same)
    #   0x0020: func_main (calls func_move far, func_rate via stub #0)
    #   0x0050: func_move (in resident in v1!)
    #   0x0080: func_old  (only in v1!)
    # Overlays:
    #   ovl1 @ 0x0000: func_rate (threshold=500, str_off=0x0020 "RATE_V1_STD")
    #   ovl2 @ 0x0000: func_same
    # Data:
    #   0x0000..0x000F: globals (global_mult at 0x0004)
    #   0x0010: "STATUS_OK\x00"
    #   0x0020: "RATE_V1_STD\x00"
    v1_data = bytearray(0x40)
    v1_data[0x10 : 0x10 + 10] = b"STATUS_OK\x00"
    v1_data[0x20 : 0x20 + 12] = b"RATE_V1_STD\x00"

    v1_stubs = (
        build_vroomm_stub(1, 0x0000).ljust(0x10, b"\x00")
        + build_vroomm_stub(2, 0x0000).ljust(0x10, b"\x00")
    )
    v1_func_move = _encode_func_move(global_off=0x0004, str_off=0x0010)
    v1_func_old = _encode_func_old()

    # v1 func_main @ 0x0020: calls func_move (0x1000:0x0050) and func_rate (stub 0x1000:0x0000)
    v1_main = (
        b"\x55\x89\xE5"
        + b"\xB8\x64\x00\x50"
        + b"\x9A" + struct.pack("<HH", 0x0050, LOAD_SEG)
        + b"\x50\x9A" + struct.pack("<HH", 0x0000, LOAD_SEG)
        + b"\x5D\xCB"
    )
    v1_res = bytearray(0xA0)
    v1_res[0x00 : len(v1_stubs)] = v1_stubs
    v1_res[0x20 : 0x20 + len(v1_main)] = v1_main
    v1_res[0x50 : 0x50 + len(v1_func_move)] = v1_func_move
    v1_res[0x80 : 0x80 + len(v1_func_old)] = v1_func_old

    v1_ovl1_code = _encode_func_rate(threshold=500, str_off=0x0020)
    v1_ovl2_code = _encode_func_same()

    v1_exe = v1_dir / "app.exe"
    v1_ovr = v1_dir / "app.ovr"
    v1_exe.write_bytes(build_mz_executable(bytes(v1_res) + bytes(v1_data), initial_cs=0, initial_ip=0x0020))
    v1_ovr.write_bytes(
        build_borland_ovr(
            [
                OverlayDescriptor(1, "borland_ovl1", 0, OVL1_SEG, 0, len(v1_ovl1_code), v1_ovl1_code, entry_points=[0x0000]),
                OverlayDescriptor(2, "borland_ovl2", 0, OVL2_SEG, 0, len(v1_ovl2_code), v1_ovl2_code, entry_points=[0x0000]),
            ]
        )
    )
    v1_exe.with_suffix(".meta.json").write_text(
        json.dumps(
            {
                "data_offset": len(v1_res),
                "symbols": {
                    "func_main": {"kind": "code", "overlay_id": None, "offset": "0x0020"},
                    "func_move": {"kind": "code", "overlay_id": None, "offset": "0x0050"},
                    "func_old": {"kind": "code", "overlay_id": None, "offset": "0x0080"},
                    "func_rate": {"kind": "code", "overlay_id": 1, "offset": "0x0000"},
                    "func_same": {"kind": "code", "overlay_id": 2, "offset": "0x0000"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- V2 Layout ---
    # Shifted data offsets:
    #   global_mult shifted from 0x0004 -> 0x0008
    #   "STATUS_OK" shifted from 0x0010 -> 0x0024
    #   "RATE_V2_SUR" at 0x0034 (replaces "RATE_V1_STD")
    # Resident:
    #   0x0000..0x000F: VROOMM stub #0 -> ovl1:0x0010 (func_rate shifted from 0x0000 to 0x0010!)
    #   0x0010..0x001F: VROOMM stub #1 -> ovl2:0x0000 (func_same)
    #   0x0020..0x002F: VROOMM stub #2 -> ovl1:0x0040 (func_move moved from resident into ovl1!)
    #   0x0030..0x003F: VROOMM stub #3 -> ovl1:0x0070 (func_new added in ovl1!)
    #   0x0040: func_main (calls func_move via stub #2, func_rate via stub #0, plus func_new via stub #3)
    # Overlays:
    #   ovl1:
    #     0x0010: func_rate (threshold=650, str_off=0x0034 "RATE_V2_SUR")
    #     0x0040: func_move (global_off=0x0008, str_off=0x0024 "STATUS_OK")
    #     0x0070: func_new
    #   ovl2:
    #     0x0000: func_same (exact same offset & code)
    v2_data = bytearray(0x50)
    v2_data[0x24 : 0x24 + 10] = b"STATUS_OK\x00"
    v2_data[0x34 : 0x34 + 12] = b"RATE_V2_SUR\x00"

    v2_stubs = (
        build_vroomm_stub(1, 0x0010).ljust(0x10, b"\x00")
        + build_vroomm_stub(2, 0x0000).ljust(0x10, b"\x00")
        + build_vroomm_stub(1, 0x0040).ljust(0x10, b"\x00")
        + build_vroomm_stub(1, 0x0070).ljust(0x10, b"\x00")
    )
    v2_main = (
        b"\x55\x89\xE5"
        + b"\xB8\x64\x00\x50"
        + b"\x9A" + struct.pack("<HH", 0x0020, LOAD_SEG)
        + b"\x50\x9A" + struct.pack("<HH", 0x0000, LOAD_SEG)
        + b"\x50\x9A" + struct.pack("<HH", 0x0030, LOAD_SEG)
        + b"\x5D\xCB"
    )
    v2_res = bytearray(0x60)
    v2_res[0x00 : len(v2_stubs)] = v2_stubs
    v2_res[0x40 : 0x40 + len(v2_main)] = v2_main

    v2_func_rate = _encode_func_rate(threshold=650, str_off=0x0034)
    v2_func_move = _encode_func_move(global_off=0x0008, str_off=0x0024)
    v2_func_new = _encode_func_new()
    v2_ovl1_code = bytearray(0x90)
    v2_ovl1_code[0x10 : 0x10 + len(v2_func_rate)] = v2_func_rate
    v2_ovl1_code[0x40 : 0x40 + len(v2_func_move)] = v2_func_move
    v2_ovl1_code[0x70 : 0x70 + len(v2_func_new)] = v2_func_new
    v2_ovl2_code = _encode_func_same()

    v2_exe = v2_dir / "app.exe"
    v2_ovr = v2_dir / "app.ovr"
    v2_exe.write_bytes(build_mz_executable(bytes(v2_res) + bytes(v2_data), initial_cs=0, initial_ip=0x0040))
    v2_ovr.write_bytes(
        build_borland_ovr(
            [
                OverlayDescriptor(
                    1, "borland_ovl1", 0, OVL1_SEG, 0, len(v2_ovl1_code), bytes(v2_ovl1_code), entry_points=[0x0010, 0x0040, 0x0070]
                ),
                OverlayDescriptor(
                    2, "borland_ovl2", 0, OVL2_SEG, 0, len(v2_ovl2_code), v2_ovl2_code, entry_points=[0x0000]
                ),
            ]
        )
    )
    v2_exe.with_suffix(".meta.json").write_text(
        json.dumps(
            {
                "data_offset": len(v2_res),
                "symbols": {
                    "func_main": {"kind": "code", "overlay_id": None, "offset": "0x0040"},
                    "func_rate": {"kind": "code", "overlay_id": 1, "offset": "0x0010"},
                    "func_move": {"kind": "code", "overlay_id": 1, "offset": "0x0040"},
                    "func_new": {"kind": "code", "overlay_id": 1, "offset": "0x0070"},
                    "func_same": {"kind": "code", "overlay_id": 2, "offset": "0x0000"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return v1_exe, v2_exe


@pytest.mark.parametrize("no_emu_mode", [False, True])
def test_binary_diff_borland_ovr_v1_vs_v2(tmp_path: Path, no_emu_mode: bool) -> None:
    set_no_emu(no_emu_mode)
    try:
        v1_exe, v2_exe = _build_borland_v1_v2(tmp_path)
        report = diff_targets(v1_exe, v2_exe)

        summary = report["summary"]
        assert summary["total_a"] == 5
        assert summary["total_b"] == 5
        assert summary["identical"] == 2
        assert summary["relocated"] == 1
        assert summary["modified"] == 2
        assert summary["added"] == 1
        assert summary["removed"] == 1

        ident_by_a = {item["func_a"]["name"]: item for item in report["identical_functions"]}
        mod_by_a = {item["func_a"]["name"]: item for item in report["modified_functions"]}

        # 1. func_move moved from resident -> ovl1 AND shifted DS global + string offset -> identical + relocated=True!
        assert set(ident_by_a.keys()) == {"func_move", "func_same"}
        fm = ident_by_a["func_move"]
        assert fm["status"] == "identical"
        assert fm["relocated"] is True
        assert fm["overlay_moved"] is True
        assert fm["func_a"]["overlay_id"] is None
        assert fm["func_b"]["overlay_id"] == 1

        # 2. func_same stayed in ovl2 at 0x0000 -> identical + relocated=False!
        assert ident_by_a["func_same"]["relocated"] is False

        # 3. func_rate kept structure but changed 500 -> 650 and RATE_V1_STD -> RATE_V2_SUR -> Tier 2 modified!
        assert "func_rate" in mod_by_a
        fr = mod_by_a["func_rate"]
        assert fr["status"] == "modified"
        assert fr["tier"] == 2
        assert fr["similarity"] == 0.95
        assert any("500" in c for c in fr["changed_constants"]["removed"])
        assert any("650" in c for c in fr["changed_constants"]["added"])
        assert fr["changed_strings"]["removed"] == ["RATE_V1_STD"]
        assert fr["changed_strings"]["added"] == ["RATE_V2_SUR"]
        diff_txt = fr["unified_c_diff"]
        assert diff_txt.strip() != ""
        assert "/* Function:" not in diff_txt
        assert "0x1F4" in diff_txt and "0x28A" in diff_txt
        assert "RATE_V1_STD" in diff_txt and "RATE_V2_SUR" in diff_txt

        # 4. func_main added a call to func_new -> Tier 3 modified with changed_callees!
        assert "func_main" in mod_by_a
        fmain = mod_by_a["func_main"]
        assert fmain["tier"] == 3
        assert fmain["changed_callees"] == {"removed": [], "added": ["func_new"]}
        assert "+    ax = func_new(ax);" in fmain["unified_c_diff"]

        # 5. func_old -> removed, func_new -> added
        assert [item["func"]["name"] for item in report["removed_functions"]] == ["func_old"]
        assert [item["func"]["name"] for item in report["added_functions"]] == ["func_new"]

        # 6. Markdown rendering works cleanly and contains no em dashes
        md = render_binary_diff_markdown(report)
        assert "\u2014" not in md
        assert "# Binary Version Diff Report" in md
        assert "func_move" in md
        assert "func_rate" in md
        assert "func_old" in md
        assert "func_new" in md
    finally:
        set_no_emu(False)


def test_binary_diff_auto_named_relocated_callees_canonicalized_in_c_diff(tmp_path: Path) -> None:
    """Auto-generated sub_XXXX / ovlN_sub_XXXX symbols map to @matched_fn_K so relocated callees produce zero diff noise."""
    v1_dir = tmp_path / "auto_v1"
    v2_dir = tmp_path / "auto_v2"
    v1_dir.mkdir()
    v2_dir.mkdir()

    # Helper (far, retf 2): computes [bp+6] + 10
    helper_bytes = b"\x55\x89\xE5\x8B\x46\x06\x83\xC0\x0A\x5D\xCA\x02\x00"

    # Caller template (far, retf): pushes constant (100 in v1, 200 in v2), far-calls helper, adds 5, returns
    def _caller_bytes(val: int, call_seg: int, call_off: int) -> bytes:
        return (
            b"\x55\x89\xE5"
            + b"\x68" + struct.pack("<H", val)
            + b"\x9A" + struct.pack("<HH", call_off, call_seg)
            + b"\x83\xC0\x05"
            + b"\x5D\xCB"
        )

    # V1: no symbols in meta.json! Caller at 0x0010 (`sub_0010`), helper at 0x0040 (`sub_0040`)
    res1 = bytearray(0x60)
    c1 = _caller_bytes(100, LOAD_SEG, 0x0040)
    res1[0x10 : 0x10 + len(c1)] = c1
    res1[0x40 : 0x40 + len(helper_bytes)] = helper_bytes
    v1_exe = v1_dir / "auto.exe"
    v1_exe.write_bytes(build_mz_executable(bytes(res1), initial_cs=0, initial_ip=0x0010))
    v1_exe.with_suffix(".meta.json").write_text(json.dumps({"data_offset": len(res1)}), encoding="utf-8")

    # V2: no symbols in meta.json! Stub at 0x0000 -> ovl1:0x0020 (`ovl1_sub_0020`), caller shifted to 0x0020 (`sub_0020`)
    res2 = bytearray(0x50)
    stub = build_vroomm_stub(1, 0x0020)
    res2[0x00 : len(stub)] = stub
    c2 = _caller_bytes(200, LOAD_SEG, 0x0000)
    res2[0x20 : 0x20 + len(c2)] = c2
    ovl1 = bytearray(0x40)
    ovl1[0x20 : 0x20 + len(helper_bytes)] = helper_bytes
    v2_exe = v2_dir / "auto.exe"
    v2_ovr = v2_dir / "auto.ovr"
    v2_exe.write_bytes(build_mz_executable(bytes(res2), initial_cs=0, initial_ip=0x0020))
    v2_ovr.write_bytes(
        build_borland_ovr([OverlayDescriptor(1, "borland_ovl1", 0, OVL1_SEG, 0, len(ovl1), bytes(ovl1), entry_points=[0x0020])])
    )
    v2_exe.with_suffix(".meta.json").write_text(json.dumps({"data_offset": len(res2)}), encoding="utf-8")

    report = diff_targets(v1_exe, v2_exe)
    assert report["summary"]["identical"] == 1
    assert report["summary"]["relocated"] == 1
    assert report["summary"]["modified"] == 1
    assert report["summary"]["added"] == 0
    assert report["summary"]["removed"] == 0

    ident = report["identical_functions"][0]
    assert ident["func_a"]["name"] == "sub_0040"
    assert ident["func_b"]["name"] == "ovl1_sub_0020"
    assert ident["relocated"] is True

    mod = report["modified_functions"][0]
    assert mod["func_a"]["name"] == "sub_0010"
    assert mod["func_b"]["name"] == "sub_0020"
    assert mod["changed_callees"] == {"removed": [], "added": []}

    diff_body = "\n".join(mod["unified_c_diff"].splitlines()[2:])
    assert "sub_0040" not in diff_body
    assert "ovl1_sub_0020" not in diff_body
    assert "sub_0010" not in diff_body
    assert "sub_0020" not in diff_body
    assert "int16_t @matched_fn_0(void)" in diff_body
    assert "-    ax = @matched_fn_1(0x64);" in diff_body
    assert "+    ax = @matched_fn_1(0xC8);" in diff_body


def test_binary_diff_tier3_structural_match_with_and_without_strings() -> None:
    """Verify Tier 3 structural matching (both string-weighted and reweighted), 1-gram fallback, and DS_MEM."""
    stub_2insn = b"\x31\xC0\xC3"  # xor ax, ax; ret
    # struct_fn v1 (no strings -> reweighted Tier 3):
    struct_v1 = (
        b"\x55\x89\xE5\x8B\x46\x04"
        + b"\x03\x06\x10\x00"
        + b"\x83\xF8\x14\x7E\x03\x83\xC0\x05"
        + b"\x5D\xC2\x02\x00"
    )
    # struct_fn v2: shifted DS mem [0x0024] + extra `shl ax, 1; inc ax` (breaks norm_hash -> Tier 3)
    struct_v2 = (
        b"\x55\x89\xE5\x8B\x46\x04"
        + b"\x03\x06\x24\x00"
        + b"\xD1\xE0\x40"
        + b"\x83\xF8\x14\x7E\x03\x83\xC0\x05"
        + b"\x5D\xC2\x02\x00"
    )
    # str_struct_fn v1 (with string at DS:0x0020 "ALPHA_MSG" -> uses 0.45/0.25/0.15/0.15 formula):
    str_v1 = (
        b"\x55\x89\xE5\x8B\x46\x04"
        + b"\xBE\x20\x00"
        + b"\x83\xF8\x0A\x7E\x03\x83\xC0\x03"
        + b"\x5D\xC2\x02\x00"
    )
    # str_struct_fn v2 (same string at shifted DS:0x0020 + extra `inc ax; dec ax`? use `shl ax, 1`):
    str_v2 = (
        b"\x55\x89\xE5\x8B\x46\x04"
        + b"\xBE\x20\x00"
        + b"\xD1\xE0"
        + b"\x83\xF8\x0A\x7E\x03\x83\xC0\x03"
        + b"\x5D\xC2\x02\x00"
    )
    old_fn = _encode_func_old()
    new_fn = _encode_func_new()

    data_buf = bytearray(0x40)
    data_buf[0x20 : 0x20 + 10] = b"ALPHA_MSG\x00"

    code_a = stub_2insn + struct_v1 + str_v1 + old_fn
    code_b = stub_2insn + struct_v2 + str_v2 + new_fn

    off_struct_a = len(stub_2insn)
    off_str_a = off_struct_a + len(struct_v1)
    off_old = off_str_a + len(str_v1)

    off_struct_b = len(stub_2insn)
    off_str_b = off_struct_b + len(struct_v2)
    off_new = off_str_b + len(str_v2)

    img_a = BinaryImage(
        source_path="a.exe",
        source_kind="mz_binary",
        load_segment=LOAD_SEG,
        resident_code=code_a,
        data_segment=0x2000,
        data_bytes=bytes(data_buf),
        entry_point=SegAddr(LOAD_SEG, 0),
        symbols={
            "tiny_stub": {"kind": "code", "overlay_id": None, "offset": "0x0000"},
            "struct_fn": {"kind": "code", "overlay_id": None, "offset": f"0x{off_struct_a:04X}"},
            "str_struct_fn": {"kind": "code", "overlay_id": None, "offset": f"0x{off_str_a:04X}"},
            "only_old": {"kind": "code", "overlay_id": None, "offset": f"0x{off_old:04X}"},
        },
    )
    img_b = BinaryImage(
        source_path="b.exe",
        source_kind="mz_binary",
        load_segment=LOAD_SEG,
        resident_code=code_b,
        data_segment=0x2000,
        data_bytes=bytes(data_buf),
        entry_point=SegAddr(LOAD_SEG, 0),
        symbols={
            "tiny_stub": {"kind": "code", "overlay_id": None, "offset": "0x0000"},
            "struct_fn": {"kind": "code", "overlay_id": None, "offset": f"0x{off_struct_b:04X}"},
            "str_struct_fn": {"kind": "code", "overlay_id": None, "offset": f"0x{off_str_b:04X}"},
            "only_new": {"kind": "code", "overlay_id": None, "offset": f"0x{off_new:04X}"},
        },
    )

    prog_a, prog_b = flatten_program(img_a), flatten_program(img_b)
    xrefs_a, xrefs_b = build_xref_database(prog_a), build_xref_database(prog_b)
    funcs_a = discover_and_analyze_functions(prog_a, xrefs_a)
    funcs_b = discover_and_analyze_functions(prog_b, xrefs_b)

    sigs_a = fingerprint_program(prog_a, xrefs_a, funcs_a)
    tiny_sig = sigs_a[prog_a.flat_addr_by_symbol["tiny_stub"]]
    assert all(len(k) == 1 for k in tiny_sig.trigrams)  # 1-gram fallback for < 3 insns

    struct_sig = sigs_a[prog_a.flat_addr_by_symbol["struct_fn"]]
    assert any("[DS_MEM]" in tok for tok in struct_sig.norm_tokens)
    assert "16 (0x10)" not in struct_sig.constants
    assert "5" in struct_sig.constants
    assert struct_sig.cfg_stats[1] == 1  # 1 cond jump (jle)
    assert struct_sig.cfg_stats[3] == 2  # stack_cleanup_bytes = 2

    str_sig = sigs_a[prog_a.flat_addr_by_symbol["str_struct_fn"]]
    assert str_sig.referenced_strings == {"ALPHA_MSG"}
    assert "32 (0x20)" not in str_sig.constants  # string offset excluded from numeric constants

    rep = diff_programs(prog_a, xrefs_a, funcs_a, prog_b, xrefs_b, funcs_b)
    assert rep["summary"]["identical"] == 1
    assert rep["summary"]["modified"] == 2
    assert rep["summary"]["removed"] == 1
    assert rep["summary"]["added"] == 1

    mods = {m["func_a"]["name"]: m for m in rep["modified_functions"]}
    assert mods["struct_fn"]["tier"] == 3
    assert 0.55 <= mods["struct_fn"]["similarity"] < 1.0
    assert "+    ax = (ax << 1);" in mods["struct_fn"]["unified_c_diff"]

    assert mods["str_struct_fn"]["tier"] == 3
    assert mods["str_struct_fn"]["score_breakdown"]["string_jaccard"] == 1.0
    assert 0.55 <= mods["str_struct_fn"]["similarity"] < 1.0


def test_binary_diff_env_no_emu_and_hygiene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify DOS16RE_NO_EMU=1 parity, zero native wheel imports, and zero em dashes in binary_diff.py."""
    src_path = Path(__file__).resolve().parent.parent / "src" / "dos16re" / "query" / "binary_diff.py"
    src_text = src_path.read_text(encoding="utf-8")
    assert "\u2014" not in src_text

    tree = ast.parse(src_text)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported.isdisjoint({"unicorn", "capstone", "keystone"})

    v1_exe, v2_exe = _build_borland_v1_v2(tmp_path)

    set_no_emu(False)
    rep_full = diff_targets(v1_exe, v2_exe)

    set_no_emu(None)
    monkeypatch.setenv("DOS16RE_NO_EMU", "1")
    try:
        assert os.environ.get("DOS16RE_NO_EMU") == "1"
        rep_noemu = diff_targets(v1_exe, v2_exe)
    finally:
        set_no_emu(False)

    assert rep_noemu["summary"] == rep_full["summary"]
    assert [m["func_a"]["name"] for m in rep_noemu["modified_functions"]] == [
        m["func_a"]["name"] for m in rep_full["modified_functions"]
    ]
    for mf_full, mf_noemu in zip(rep_full["modified_functions"], rep_noemu["modified_functions"]):
        assert mf_noemu["changed_constants"] == mf_full["changed_constants"]
        assert mf_noemu["changed_strings"] == mf_full["changed_strings"]
        assert mf_noemu["changed_callees"] == mf_full["changed_callees"]
        assert mf_noemu["unified_c_diff"] == mf_full["unified_c_diff"]


def test_binary_diff_explicit_overlay_paths_and_runtime_helper_tokens(tmp_path: Path) -> None:
    """Verify explicit overlay_a/overlay_b parameters and CALL_RT_<helper> token normalization."""
    # Check this test file itself also contains zero em dashes
    assert "\u2014" not in Path(__file__).read_text(encoding="utf-8")

    # Runtime helper matching PAS_LSTR_LEN: mov al, byte ptr [si]; xor ah, ah; retf 2
    rt_lstr_len = b"\x55\x89\xE5\x8A\x04\x30\xE4\x5D\xCA\x02\x00"

    def _build_side(side_dir: Path, ovl_name: str, rt_off: int, ovl_fn_off: int) -> tuple[Path, Path]:
        side_dir.mkdir()
        # Caller in ovl1 calls rt_lstr_len in resident via far call
        caller_code = bytearray(ovl_fn_off + 16)
        caller = (
            b"\x55\x89\xE5"
            + b"\x68\x20\x00"
            + b"\x9A" + struct.pack("<HH", rt_off, LOAD_SEG)
            + b"\x5D\xCB"
        )
        caller_code[ovl_fn_off : ovl_fn_off + len(caller)] = caller

        res = bytearray(rt_off + len(rt_lstr_len) + 0x20)
        stub = build_vroomm_stub(1, ovl_fn_off)
        res[0x00 : len(stub)] = stub
        entry = b"\x55\x89\xE5\x9A" + struct.pack("<HH", 0x0000, LOAD_SEG) + b"\x5D\xCB"
        res[0x10 : 0x10 + len(entry)] = entry
        res[rt_off : rt_off + len(rt_lstr_len)] = rt_lstr_len

        exe_p = side_dir / "prog.exe"
        ovr_p = side_dir / ovl_name
        exe_p.write_bytes(build_mz_executable(bytes(res), initial_cs=0, initial_ip=0x0010))
        ovr_p.write_bytes(
            build_borland_ovr(
                [OverlayDescriptor(1, "borland_ovl1", 0, OVL1_SEG, 0, len(caller_code), bytes(caller_code), entry_points=[ovl_fn_off])]
            )
        )
        exe_p.with_suffix(".meta.json").write_text(json.dumps({"data_offset": len(res)}), encoding="utf-8")
        return exe_p, ovr_p

    exe_a, ovr_a = _build_side(tmp_path / "side_a", "custom_a.ovr", rt_off=0x0030, ovl_fn_off=0x0000)
    exe_b, ovr_b = _build_side(tmp_path / "side_b", "custom_b.ovr", rt_off=0x0050, ovl_fn_off=0x0010)

    rep = diff_targets(exe_a, exe_b, overlay_a=str(ovr_a), overlay_b=str(ovr_b))
    assert rep["summary"]["identical"] == 3
    assert rep["summary"]["relocated"] == 2  # rt_lstr_len shifted + ovl1 caller shifted
    assert rep["summary"]["modified"] == 0
    assert rep["summary"]["added"] == 0
    assert rep["summary"]["removed"] == 0

    # Verify CALL_RT_PAS_LSTR_LEN token was emitted in overlay caller's fingerprint
    from dos16re.ingest import load_target

    img_a, _ = load_target(exe_a, overlay_file=ovr_a)
    prog_a = flatten_program(img_a)
    xrefs_a = build_xref_database(prog_a)
    funcs_a = discover_and_analyze_functions(prog_a, xrefs_a)
    sigs_a = fingerprint_program(prog_a, xrefs_a, funcs_a)
    ovl_caller_sigs = [s for s in sigs_a.values() if s.overlay_id == 1]
    assert len(ovl_caller_sigs) == 1
    assert "CALL_RT_PAS_LSTR_LEN" in ovl_caller_sigs[0].norm_tokens

