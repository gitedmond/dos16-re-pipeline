"""Borland Turbo Pascal / Borland C++ `.OVR` (FBOV) overlay container and VROOMM stub parser."""

from __future__ import annotations

import struct

from dos16re.models import OverlayDescriptor, RelocationEntry, ThunkEntry

BORLAND_FBOV_MAGIC = b"FBOV"


def build_borland_ovr(overlays: list[OverlayDescriptor]) -> bytes:
    """Build a synthetic Borland `FBOV` `.OVR` overlay container for testing."""
    # FBOV header: magic(4s), count(u16), flags(u16)
    # Per-overlay entry: ovl_id(u16), runtime_seg(u16), code_size(u16), reloc_count(u16), entry_count(u16)
    # Followed by code_bytes, relocs (u16 off, u16 seg), entry_points (u16)
    chunks = [struct.pack("<4sHH", BORLAND_FBOV_MAGIC, len(overlays), 0)]
    for ovl in overlays:
        chunks.append(
            struct.pack(
                "<HHHHH",
                ovl.overlay_id & 0xFFFF,
                ovl.runtime_segment & 0xFFFF,
                len(ovl.code) & 0xFFFF,
                len(ovl.relocations) & 0xFFFF,
                len(ovl.entry_points) & 0xFFFF,
            )
        )
        chunks.append(ovl.code)
        for r in ovl.relocations:
            chunks.append(struct.pack("<HH", r.offset & 0xFFFF, r.segment & 0xFFFF))
        for ep in ovl.entry_points:
            chunks.append(struct.pack("<H", ep & 0xFFFF))
    return b"".join(chunks)


def parse_borland_ovr(raw: bytes, source_file: str = "") -> list[OverlayDescriptor]:
    """Parse a Borland `FBOV` `.OVR` overlay file or appended `FBOV` section."""
    idx = raw.find(BORLAND_FBOV_MAGIC)
    if idx < 0 or idx + 8 > len(raw):
        return []
    _magic, count, _flags = struct.unpack_from("<4sHH", raw, idx)
    pos = idx + 8
    overlays: list[OverlayDescriptor] = []
    for _ in range(count):
        if pos + 10 > len(raw):
            break
        ovl_id, runtime_seg, code_sz, rel_cnt, ep_cnt = struct.unpack_from("<HHHHH", raw, pos)
        pos += 10
        code_off = pos
        code = raw[pos : pos + code_sz]
        pos += code_sz
        relocs: list[RelocationEntry] = []
        for _ in range(rel_cnt):
            ro, rs = struct.unpack_from("<HH", raw, pos)
            relocs.append(RelocationEntry(offset=ro, segment=rs))
            pos += 4
        eps: list[int] = []
        for _ in range(ep_cnt):
            eps.append(struct.unpack_from("<H", raw, pos)[0])
            pos += 2
        overlays.append(
            OverlayDescriptor(
                overlay_id=ovl_id,
                name=f"borland_ovl{ovl_id}",
                pool_id=0,
                runtime_segment=runtime_seg,
                file_offset=code_off,
                size=len(code),
                code=code,
                relocations=relocs,
                entry_points=eps,
                source_file=source_file,
                metadata={"overlay_format": "borland_fbov"},
            )
        )
    return overlays


def build_vroomm_stub(ovl_id: int, entry_offset: int) -> bytes:
    """Build a 5-byte Borland VROOMM `INT 3Fh` stub (`CD 3F <ovl_id:u8> <off:u16>`)."""
    return b"\xCD\x3F" + struct.pack("<BH", ovl_id & 0xFF, entry_offset & 0xFFFF)


def scan_vroomm_thunks(
    resident_code: bytes,
    resident_segment: int,
    valid_overlay_ids: set[int],
) -> list[ThunkEntry]:
    """Scan resident code for Borland VROOMM `INT 3Fh` overlay stubs."""
    thunks: list[ThunkEntry] = []
    pos = 0
    tid = 0
    while pos + 5 <= len(resident_code):
        if resident_code[pos] == 0xCD and resident_code[pos + 1] == 0x3F:
            ovl_id = resident_code[pos + 2]
            off = struct.unpack_from("<H", resident_code, pos + 3)[0]
            if ovl_id in valid_overlay_ids:
                thunks.append(
                    ThunkEntry(
                        thunk_id=tid,
                        resident_segment=resident_segment,
                        resident_offset=pos,
                        stub_size=5,
                        pattern_name="borland_vroomm_int3f",
                        target_overlay_id=ovl_id,
                        target_offset=off,
                    )
                )
                tid += 1
                pos += 5
                continue
        pos += 1
    return thunks
