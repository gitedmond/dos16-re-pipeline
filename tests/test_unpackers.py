"""Comprehensive tests for static Microsoft EXEPACK and Fabrice Bellard LZEXE 0.90/0.91 unpackers."""

from __future__ import annotations

import random
import struct
from pathlib import Path

import pytest

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_program
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.ingest.borland import build_borland_ovr, build_vroomm_stub
from dos16re.ingest.mz import (
    UnpackerRegistry,
    apply_relocations,
    build_mz_executable,
    pack_mz_with_zpk1,
    parse_mz_header,
    parse_relocations,
)
from dos16re.ingest.rtlink import build_rtlink_overlay_container
from dos16re.ingest.unpackers import (
    _LZBitWriter,
    detect_exepack,
    detect_lzexe,
    pack_mz_with_exepack,
    pack_mz_with_lzexe91,
    register_builtin_unpackers,
    unpack_exepack,
    unpack_lzexe,
    unpack_mz_file,
)
from dos16re.models import OverlayDescriptor, RelocationEntry
from dos16re.runtime_cfg import has_capstone, has_unicorn, is_no_emu


def _make_mixed_payload(seed: int, size: int) -> bytes:
    """Create a deterministic multi-KB payload with repeated runs, short matches, and literals."""
    rng = random.Random(seed)
    buf = bytearray()
    # Start with x86-like prologue bytes so offset 0 is realistic
    buf.extend(b"\x55\x8B\xEC\xB8\x00\x00\x8E\xD8\x5D\xCB")
    while len(buf) < size:
        kind = len(buf) % 5
        if kind == 0:
            buf.extend(b"\x00" * 320)
        elif kind == 1:
            buf.extend(b"\x90" * 180)
        elif kind == 2:
            # Literal incompressible chunk ending in 0xFF bytes to stress EXEPACK padding
            chunk = bytes(rng.randrange(0, 256) for _ in range(190)) + b"\xFF\xFF\xFF"
            buf.extend(chunk)
        elif kind == 3:
            # Repeating structured pattern for LZSS matches
            pat = bytes(rng.randrange(1, 255) for _ in range(17))
            buf.extend(pat * 14)
        else:
            buf.extend(bytes([0xCC]) * 75)
            buf.extend(bytes(rng.randrange(0, 256) for _ in range(43)))
    return bytes(buf[:size])


def test_exepack_roundtrip_multi_kb_relocs_runs_and_literals():
    # Paragraph-aligned 72 KB image (> 64KB to exercise multi-section reloc table)
    img_size = 73728
    code_image = _make_mixed_payload(seed=42, size=img_size)
    relocs = [
        RelocationEntry(offset=0x0004, segment=0x0000),
        RelocationEntry(offset=0x0020, segment=0x0100),  # linear 0x01020
        RelocationEntry(offset=0x0400, segment=0x0F00),  # linear 0x0F400
        RelocationEntry(offset=0x0250, segment=0x1000),  # section 1: linear 0x10250
        RelocationEntry(offset=0x0800, segment=0x1100),  # section 1: linear 0x11800
    ]
    unpacked_orig = build_mz_executable(
        code_image=code_image,
        initial_cs=0x0010,
        initial_ip=0x0000,
        initial_ss=0x0800,
        initial_sp=0xFFFE,
        relocations=relocs,
        overlay_number=0,
    )

    packed = pack_mz_with_exepack(unpacked_orig)
    assert len(packed) < len(unpacked_orig)

    p_hdr = parse_mz_header(packed)
    assert detect_exepack(packed, p_hdr) is True
    assert detect_lzexe(packed, p_hdr) is False
    assert p_hdr.initial_ip == 0x10

    unpacked = unpack_exepack(packed, p_hdr)
    u_hdr = parse_mz_header(unpacked)
    u_relocs = parse_relocations(unpacked, u_hdr)
    u_image = unpacked[u_hdr.header_size : u_hdr.image_end_offset]

    assert detect_exepack(unpacked, u_hdr) is False
    assert u_hdr.initial_cs == 0x0010
    assert u_hdr.initial_ip == 0x0000
    assert u_hdr.initial_ss == 0x0800
    assert u_hdr.initial_sp == 0xFFFE
    assert u_image == code_image
    assert [r.linear_offset() for r in u_relocs] == [r.linear_offset() for r in relocs]
    assert apply_relocations(u_image, u_relocs, 0x1234) == apply_relocations(
        code_image, relocs, 0x1234
    )


def test_exepack_large_runs_and_literals_exceeding_64kb():
    # Single run > 65535 bytes + single incompressible literal > 65535 bytes
    rng = random.Random(1337)
    big_run = b"\x5A" * 67000
    # Avoid runs >= 4 inside literal block by masking every 4th byte differently
    big_lit = bytearray(rng.randrange(0, 250) for _ in range(67000))
    for i in range(3, len(big_lit), 4):
        big_lit[i] = (big_lit[i - 1] ^ 0x55) & 0xFF
    code_image = big_run + bytes(big_lit)
    pad = (-len(code_image)) % 16
    code_image += b"\x00" * pad

    mz = build_mz_executable(
        code_image=code_image,
        initial_cs=0,
        initial_ip=0,
        relocations=[RelocationEntry(offset=0x0010, segment=0x2000)],
    )
    packed = pack_mz_with_exepack(mz)
    p_hdr = parse_mz_header(packed)
    assert detect_exepack(packed, p_hdr) is True

    unpacked = unpack_exepack(packed, p_hdr)
    u_hdr = parse_mz_header(unpacked)
    assert unpacked[u_hdr.header_size : u_hdr.image_end_offset] == code_image
    assert [r.linear_offset() for r in parse_relocations(unpacked, u_hdr)] == [0x20010]


def test_exepack_v406_ip12_skip_len_and_uncompressed_prefix_and_errors():
    # Construct EXEPACK v4.06 (initial_ip=0x12, skip_len=2) with uncompressed prefix [0..15]
    # and RLE fill for [16..47] plus 16 bytes skipped before stub.
    prefix = bytes(range(16))
    rle = b"\xAA" + struct.pack("<HB", 32, 0xB1)  # fill 32x 0xAA with stop bit | 1
    rle_padded = rle + b"\xFF" * ((-len(prefix + rle)) % 16)
    skipped_para = b"\x00" * 16
    packed_stream = prefix + rle_padded + skipped_para
    stub_cs = len(packed_stream) // 16

    reloc_table = (
        struct.pack("<HH", 1, 0x0008)
        + b"".join(struct.pack("<H", 0) for _ in range(15))
    )
    stub_body = b"\x90\x90" + b"Packed file is corrupt" + reloc_table
    exepack_size = 0x12 + len(stub_body)
    # Header: real_ip, real_cs, mem_start, exepack_size, real_sp, real_ss, dest_len, skip_len, b"RB"
    exepack_hdr = struct.pack(
        "<8H2s",
        0x0010,
        0x0002,
        0,
        exepack_size,
        0x0400,
        0x0030,
        3,  # dest_len = 3 paragraphs = 48 bytes
        2,  # skip_len = 2 (skips skipped_para)
        b"RB",
    )
    raw = build_mz_executable(
        code_image=packed_stream + exepack_hdr + stub_body,
        initial_cs=stub_cs,
        initial_ip=0x12,
    )
    hdr = parse_mz_header(raw)
    assert detect_exepack(raw, hdr) is True

    unpacked = unpack_exepack(raw, hdr)
    uhdr = parse_mz_header(unpacked)
    assert unpacked[uhdr.header_size : uhdr.image_end_offset] == prefix + (b"\xAA" * 32)
    assert uhdr.initial_cs == 0x0002
    assert uhdr.initial_ip == 0x0010
    assert uhdr.initial_ss == 0x0030
    assert uhdr.initial_sp == 0x0400
    assert [r.linear_offset() for r in parse_relocations(unpacked, uhdr)] == [0x0008]

    # Error handling: corrupt command byte
    bad = bytearray(raw)
    bad_cmd_off = hdr.header_size + len(prefix) + len(rle) - 1
    bad[bad_cmd_off] = 0xB4
    with pytest.raises(ValueError, match="Corrupt EXEPACK command byte"):
        unpack_exepack(bytes(bad), parse_mz_header(bytes(bad)))

    # Reject non-EXEPACK input
    plain = build_mz_executable(b"\x90" * 32)
    with pytest.raises(ValueError, match="Not a valid Microsoft EXEPACK"):
        unpack_exepack(plain, parse_mz_header(plain))


def test_lzexe91_roundtrip_multi_kb_relocs_runs_and_literals():
    # Intentionally non-paragraph-aligned 70,007 byte image to prove exact byte length recovery
    img_size = 70007
    code_image = _make_mixed_payload(seed=99, size=img_size)
    relocs = [
        RelocationEntry(offset=0x0005, segment=0x0000),  # delta = 5 (1B)
        RelocationEntry(offset=0x0015, segment=0x0000),  # delta = 16 (1B)
        RelocationEntry(offset=0x0500, segment=0x0000),  # delta = 0x4EB (2B)
        RelocationEntry(offset=0x0200, segment=0x0E00),  # linear 0x0E200
        RelocationEntry(offset=0x0100, segment=0x1000),  # linear 0x10100 (> 64KB -> w==0 seg+=0x0FFF)
        RelocationEntry(offset=0x0350, segment=0x1100),  # linear 0x11350
    ]
    unpacked_orig = build_mz_executable(
        code_image=code_image,
        initial_cs=0x0020,
        initial_ip=0x0003,
        initial_ss=0x0900,
        initial_sp=0xFFF0,
        relocations=relocs,
        overlay_number=2,
    )

    packed = pack_mz_with_lzexe91(unpacked_orig)
    assert len(packed) < len(unpacked_orig)
    assert packed[0x1C:0x20] == b"LZ91"

    p_hdr = parse_mz_header(packed)
    assert detect_lzexe(packed, p_hdr) is True
    assert detect_exepack(packed, p_hdr) is False

    unpacked = unpack_lzexe(packed, p_hdr)
    u_hdr = parse_mz_header(unpacked)
    u_relocs = parse_relocations(unpacked, u_hdr)
    u_image = unpacked[u_hdr.header_size : u_hdr.image_end_offset]

    assert detect_lzexe(unpacked, u_hdr) is False
    assert u_hdr.initial_cs == 0x0020
    assert u_hdr.initial_ip == 0x0003
    assert u_hdr.initial_ss == 0x0900
    assert u_hdr.initial_sp == 0xFFF0
    assert u_hdr.overlay_number == 2
    assert len(u_image) == img_size
    assert u_image == code_image
    assert [r.linear_offset() for r in u_relocs] == [r.linear_offset() for r in relocs]
    assert apply_relocations(u_image, u_relocs, 0x2000) == apply_relocations(
        code_image, relocs, 0x2000
    )


def test_lzexe_bit_reload_boundaries_empty_relocs_and_lz09_format():
    # 1. Exact 15, 16, 17, 31, 32, 33 unique non-matching literals (tests 16-bit flag reload boundary)
    for lit_len in (0, 1, 15, 16, 17, 31, 32, 33, 64):
        payload = bytes((i * 37 + 13) & 0xFF for i in range(lit_len))
        mz = build_mz_executable(payload, initial_cs=0, initial_ip=0, relocations=[])
        packed = pack_mz_with_lzexe91(mz)
        p_hdr = parse_mz_header(packed)
        assert detect_lzexe(packed, p_hdr) is True
        unpacked = unpack_lzexe(packed, p_hdr)
        u_hdr = parse_mz_header(unpacked)
        assert unpacked[u_hdr.header_size : u_hdr.image_end_offset] == payload
        assert parse_relocations(unpacked, u_hdr) == []

    # 2. Synthetic LZ09 ("LZ09" at 0x1C) with segment-normalize opcode (len_ext==1) and 16-section reloc table at +0x19D
    bw = _LZBitWriter()
    # Emit 3 literals: 'A', 'B', 'C'
    for ch in b"ABC":
        bw.put_bit(1)
        bw.put_byte(ch)
    # Emit segment-normalize control (0, 1, b0=0, b1=0, len_ext=1)
    bw.put_bit(0)
    bw.put_bit(1)
    bw.put_byte(0)
    bw.put_byte(0)
    bw.put_byte(1)
    # Emit short match (0, 0, len_hi=0, len_lo=1 -> length=3, disp=256-3=253 -> span=-3 -> "ABC")
    bw.put_bit(0)
    bw.put_bit(0)
    bw.put_bit(0)
    bw.put_bit(1)
    bw.put_byte(253)
    comp = bw.finish()
    comp_padded = comp + b"\x00" * ((-len(comp)) % 16)
    comp_paras = len(comp_padded) // 16

    info_tbl = struct.pack("<8H", 0x0002, 0x0001, 0xFFFE, 0x0100, comp_paras, 0x10, 0x200, 0)
    stub_pad = b"\x90" * (0x19D - 16)
    reloc_16sec = (
        struct.pack("<HH", 1, 0x0002)
        + struct.pack("<HH", 1, 0x0010)
        + b"".join(struct.pack("<H", 0) for _ in range(14))
    )
    raw_lz09 = bytearray(
        build_mz_executable(
            code_image=comp_padded + info_tbl + stub_pad + reloc_16sec,
            initial_cs=comp_paras,
            initial_ip=0x10,
        )
    )
    raw_lz09[0x1C:0x20] = b"LZ09"
    hdr09 = parse_mz_header(bytes(raw_lz09))
    assert detect_lzexe(bytes(raw_lz09), hdr09) is True

    unpacked09 = unpack_lzexe(bytes(raw_lz09), hdr09)
    uhdr09 = parse_mz_header(unpacked09)
    assert unpacked09[uhdr09.header_size : uhdr09.image_end_offset] == b"ABCABC"
    assert uhdr09.initial_cs == 0x0001
    assert uhdr09.initial_ip == 0x0002
    assert [r.linear_offset() for r in parse_relocations(unpacked09, uhdr09)] == [0x00002, 0x10010]

    # 3. Error handling: invalid LZEXE header / truncated stream / negative backreference
    with pytest.raises(ValueError, match="Not an LZEXE"):
        unpack_lzexe(build_mz_executable(b"\x90" * 32), parse_mz_header(build_mz_executable(b"\x90" * 32)))

    trunc_lz = bytearray(raw_lz09[: hdr09.header_size + 3])
    trunc_lz[0x1C:0x20] = b"LZ91"
    with pytest.raises(ValueError):
        unpack_lzexe(bytes(trunc_lz), parse_mz_header(bytes(trunc_lz)))

    # 4. Empty image EXEPACK roundtrip
    empty_mz = build_mz_executable(b"")
    packed_empty = pack_mz_with_exepack(empty_mz)
    ehdr = parse_mz_header(packed_empty)
    assert detect_exepack(packed_empty, ehdr) is True
    unpacked_empty = unpack_exepack(packed_empty, ehdr)
    uehdr = parse_mz_header(unpacked_empty)
    assert unpacked_empty[uehdr.header_size : uehdr.image_end_offset] == b"\x00" * 16


def _build_overlay_app_mz(trailing_kind: str) -> tuple[bytes, list[OverlayDescriptor]]:
    """Build a realistic multi-KB MZ executable with INT 3Fh thunks, relocs, runs, and RTLink/FBOV overlays."""
    # Resident entry function calling two INT 3Fh thunks and returning
    # Offset 0x0000: push bp; mov bp, sp; call 0x0020; call 0x0025; pop bp; ret
    entry_code = (
        b"\x55\x8B\xEC"
        b"\xE8\x1A\x00"  # call 0x0020 (next=0x0006, 0x20-0x06=0x1A)
        b"\xE8\x1C\x00"  # call 0x0025 (next=0x0009, 0x25-0x09=0x1C)
        b"\xB8\x00\x00"  # mov ax, 0x0000 (reloc target at +10)
        b"\x5D\xC3"
    )
    resident = bytearray(8192)
    resident[0 : len(entry_code)] = entry_code
    resident[0x0020 : 0x0025] = build_vroomm_stub(1, 0x0000)
    resident[0x0025 : 0x002A] = build_vroomm_stub(2, 0x0000)
    # Add mixed runs + literals + signature pattern in resident image
    resident[0x0200 : 0x0A00] = b"\x90" * 0x800
    resident[0x0A00 : 0x1400] = _make_mixed_payload(seed=7, size=0x0A00)

    ovl1 = OverlayDescriptor(
        overlay_id=1,
        name="ovl1_calc",
        pool_id=0,
        runtime_segment=0x3000,
        file_offset=0,
        size=10,
        code=b"\x55\x8B\xEC\xB8\x2A\x00\x5D\xCB\x90\x90",
        relocations=[],
        entry_points=[0x0000],
    )
    ovl2 = OverlayDescriptor(
        overlay_id=2,
        name="ovl2_report",
        pool_id=0,
        runtime_segment=0x3000,
        file_offset=0,
        size=10,
        code=b"\x55\x8B\xEC\xB8\x07\x00\x5D\xCB\x90\x90",
        relocations=[RelocationEntry(offset=4, segment=0)],
        entry_points=[0x0000],
    )
    overlays = [ovl1, ovl2]
    if trailing_kind == "rtlink":
        trailing = build_rtlink_overlay_container(overlays)
    elif trailing_kind == "fbov":
        trailing = build_borland_ovr(overlays)
    else:
        raise ValueError(trailing_kind)

    relocs = [
        RelocationEntry(offset=10, segment=0x0000),
        RelocationEntry(offset=0x0B00, segment=0x0000),
    ]
    mz = build_mz_executable(
        code_image=bytes(resident),
        initial_cs=0,
        initial_ip=0,
        initial_ss=0x0200,
        initial_sp=0xFFFE,
        relocations=relocs,
        trailing_data=trailing,
    )
    return mz, overlays


@pytest.mark.parametrize("trailing_kind", ["rtlink", "fbov"])
@pytest.mark.parametrize("packer_kind", ["exepack", "lzexe91"])
def test_trailing_rtlink_and_fbov_overlays_preserved_and_flattened(
    tmp_path: Path, trailing_kind: str, packer_kind: str
):
    unpacked_orig, orig_overlays = _build_overlay_app_mz(trailing_kind)
    packed_bytes = (
        pack_mz_with_exepack(unpacked_orig)
        if packer_kind == "exepack"
        else pack_mz_with_lzexe91(unpacked_orig)
    )

    orig_path = tmp_path / f"orig_{trailing_kind}.exe"
    packed_path = tmp_path / f"packed_{packer_kind}_{trailing_kind}.exe"
    orig_path.write_bytes(unpacked_orig)
    packed_path.write_bytes(packed_bytes)

    reg = UnpackerRegistry()
    register_builtin_unpackers(reg)
    # Verify idempotent registration
    register_builtin_unpackers(reg)

    img_orig, _ = load_target(orig_path, unpacker_registry=reg)
    img_packed, _ = load_target(packed_path, unpacker_registry=reg)

    expected_packer = "EXEPACK" if packer_kind == "exepack" else "LZEXE"
    assert img_orig.unpacked is False
    assert img_packed.unpacked is True
    assert img_packed.packer_detected == expected_packer
    assert img_packed.packer_status == "unpacked_hook"
    assert img_packed.resident_code == img_orig.resident_code
    assert len(img_packed.overlays) == len(orig_overlays) == 2
    assert [o.code for o in img_packed.overlays] == [o.code for o in orig_overlays]
    assert len(img_packed.thunks) == 2

    prog = flatten_program(img_packed)
    assert len(prog.overlay_regions) == 2
    assert len(prog.unresolved_thunks) == 0


def test_unpack_mz_file_single_layered_dry_run_and_non_packed(tmp_path: Path):
    code = _make_mixed_payload(seed=11, size=4096)
    relocs = [RelocationEntry(offset=0x0012, segment=0x0000), RelocationEntry(offset=0x0200, segment=0x0080)]
    trailing = build_rtlink_overlay_container(
        [
            OverlayDescriptor(
                overlay_id=1,
                name="ovl1",
                pool_id=0,
                runtime_segment=0x3000,
                file_offset=0,
                size=8,
                code=b"\x55\x8B\xEC\x31\xC0\x5D\xCB\x90",
                relocations=[],
                entry_points=[0],
            )
        ]
    )
    orig = build_mz_executable(code, relocations=relocs, trailing_data=trailing)

    # Double-packed: LZEXE 0.91 wrapping EXEPACK (with trailing overlay preserved across both!)
    exepacked = pack_mz_with_exepack(orig)
    double_packed = pack_mz_with_lzexe91(exepacked)

    in_file = tmp_path / "double.exe"
    out_file = tmp_path / "out" / "unpacked.exe"
    in_file.write_bytes(double_packed)

    # Dry run (out_path=None) should not create output file
    dry_info = unpack_mz_file(in_file)
    assert dry_info["unpacked"] is True
    assert dry_info["packer_detected"] == "LZEXE"
    assert dry_info["layers"] == ["LZEXE", "EXEPACK"]
    assert dry_info["out_path"] is None
    assert dry_info["trailing_bytes"] == len(trailing)

    # Write unpacked output
    info = unpack_mz_file(in_file, out_file)
    assert out_file.exists()
    assert info["out_path"] == str(out_file)
    assert info["layers"] == ["LZEXE", "EXEPACK"]
    assert info["relocation_count"] == 2
    out_bytes = out_file.read_bytes()
    out_hdr = parse_mz_header(out_bytes)
    assert out_bytes[out_hdr.header_size : out_hdr.image_end_offset] == code
    assert out_bytes[out_hdr.image_end_offset :] == trailing

    # ZPK1 works through unpack_mz_file too
    zpk_file = tmp_path / "zpk.exe"
    zpk_file.write_bytes(pack_mz_with_zpk1(orig))
    zpk_info = unpack_mz_file(zpk_file)
    assert zpk_info["unpacked"] is True
    assert zpk_info["packer_detected"] == "ZPK1"

    # Already unpacked file
    plain_file = tmp_path / "plain.exe"
    plain_file.write_bytes(orig)
    plain_info = unpack_mz_file(plain_file)
    assert plain_info["unpacked"] is False
    assert plain_info["packer_detected"] is None
    assert plain_info["layers"] == []

    # Unknown packer (PKLITE signature) is reported without failing
    pklite_hdr = bytearray(build_mz_executable(b"\x90" * 64))
    pklite_hdr[0x1E:0x24] = b"PKLITE"
    pklite_file = tmp_path / "pklite.exe"
    pklite_file.write_bytes(bytes(pklite_hdr))
    pklite_info = unpack_mz_file(pklite_file)
    assert pklite_info["unpacked"] is False
    assert pklite_info["packer_detected"] == "PKLITE"


@pytest.mark.parametrize("packer_kind", ["exepack", "lzexe91"])
def test_unpackers_pure_python_no_emu_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, packer_kind: str
):
    monkeypatch.setenv("DOS16RE_NO_EMU", "1")
    monkeypatch.setattr("dos16re.runtime_cfg._NO_EMU_OVERRIDE", None)
    assert is_no_emu() is True
    assert has_unicorn() is False
    assert has_capstone() is False

    unpacked_orig, _ = _build_overlay_app_mz("rtlink")
    packed_bytes = (
        pack_mz_with_exepack(unpacked_orig)
        if packer_kind == "exepack"
        else pack_mz_with_lzexe91(unpacked_orig)
    )
    exe_path = tmp_path / f"no_emu_{packer_kind}.exe"
    exe_path.write_bytes(packed_bytes)

    unpacked_out = tmp_path / f"no_emu_{packer_kind}_unpacked.exe"
    res = unpack_mz_file(exe_path, unpacked_out)
    assert res["unpacked"] is True

    reg = UnpackerRegistry()
    register_builtin_unpackers(reg)
    img, _ = load_target(exe_path, unpacker_registry=reg)
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)
    decompiled = decompile_program(program=prog, xref_db=xref_db, functions=funcs)

    assert len(prog.overlay_regions) == 2
    assert len(prog.unresolved_thunks) == 0
    assert len(decompiled) >= 2
