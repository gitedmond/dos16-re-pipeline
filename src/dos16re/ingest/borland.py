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


def parse_borland_vroomm_fbov(
    full_exe: bytes,
    mz_header_size: int,
    mz_image_end: int,
    load_segment: int,
    source_file: str = "",
) -> tuple[list[OverlayDescriptor], list[ThunkEntry]]:
    """Parse a real Borland C++/Pascal VROOMM `FBOV` section appended to an MZ executable.

    Layout (Borland `OVERLAY.LIB` / VROOMM):
      - At `mz_image_end`: `char[4] "FBOV"`, `uint32 ovrsize`, `uint32 exeinfo`, `int32 segnum`.
      - At file offset `exeinfo`: `_SEGTABLE_` array of `segnum` 8-byte structs
        `(uint16 seg, uint16 maxoff, uint16 flags, uint16 minoff)`.
      - Entries with `flags & 0x0002` are overlay stub segments at file offset
        `mz_header_size + seg * 16`, beginning with a 32-byte stub header:
        `0xCD 0x3F`, `uint16 pad`, `uint32 foff` (relative to `fbov_off + 16`),
        `uint16 codesize`, `uint16 relocsize`, `uint16 nentries`, ...
        followed at `+0x20` by `nentries` 5-byte `CD 3F <off16> <pad>` thunks.
    """
    fbov_off = full_exe.find(BORLAND_FBOV_MAGIC, mz_image_end)
    if fbov_off < 0 or fbov_off + 16 > len(full_exe):
        return [], []

    magic, ovrsize, exeinfo, segnum = struct.unpack_from("<4sIIi", full_exe, fbov_off)
    if magic != BORLAND_FBOV_MAGIC:
        return [], []
    if segnum <= 0 or segnum > 4096:
        return [], []
    if exeinfo == 0 or exeinfo + segnum * 8 > len(full_exe):
        return [], []
    if ovrsize == 0 or fbov_off + 16 + ovrsize > len(full_exe) + 16:
        return [], []

    overlays: list[OverlayDescriptor] = []
    thunks: list[ThunkEntry] = []
    tid = 0

    for seg_idx in range(segnum):
        seg, maxoff, flags, _minoff = struct.unpack_from("<HHHH", full_exe, exeinfo + seg_idx * 8)
        if not (flags & 0x0002):
            continue
        stub_file_off = mz_header_size + seg * 16
        if stub_file_off + 32 > len(full_exe):
            continue
        if full_exe[stub_file_off : stub_file_off + 2] != b"\xCD\x3F":
            continue

        _int_op, _pad, foff, codesz, relocsz, nentries = struct.unpack_from(
            "<HHIHHH", full_exe, stub_file_off
        )
        code_file_off = fbov_off + 16 + foff
        if codesz == 0 or code_file_off + codesz > len(full_exe):
            continue
        code = full_exe[code_file_off : code_file_off + codesz]

        # Parse 16-bit intra-overlay relocation offsets immediately following the overlay code
        relocs: list[RelocationEntry] = []
        rel_file_off = code_file_off + codesz
        if relocsz > 0 and rel_file_off + relocsz <= len(full_exe):
            for rpos in range(0, relocsz - 1, 2):
                roff = struct.unpack_from("<H", full_exe, rel_file_off + rpos)[0]
                if roff < codesz:
                    relocs.append(RelocationEntry(offset=roff, segment=0))

        # Parse 5-byte VROOMM `CD 3F <off16> <pad>` thunks starting at stub + 0x20
        entry_points: list[int] = []
        seen_eps: set[int] = set()
        for k in range(nentries):
            t_file_off = stub_file_off + 0x20 + k * 5
            if t_file_off + 5 > len(full_exe):
                break
            if full_exe[t_file_off : t_file_off + 2] != b"\xCD\x3F":
                continue
            tgt_off = struct.unpack_from("<H", full_exe, t_file_off + 2)[0]
            if tgt_off < codesz and tgt_off not in seen_eps:
                seen_eps.add(tgt_off)
                entry_points.append(tgt_off)
            thunks.append(
                ThunkEntry(
                    thunk_id=tid,
                    resident_segment=(load_segment + seg) & 0xFFFF,
                    resident_offset=0x20 + k * 5,
                    stub_size=5,
                    pattern_name="borland_vroomm_fbov",
                    target_overlay_id=seg_idx,
                    target_offset=tgt_off,
                )
            )
            tid += 1

        overlays.append(
            OverlayDescriptor(
                overlay_id=seg_idx,
                name=f"ovr{seg_idx:03d}",
                pool_id=0,
                runtime_segment=(load_segment + seg) & 0xFFFF,
                file_offset=code_file_off,
                size=len(code),
                code=code,
                relocations=relocs,
                entry_points=entry_points,
                source_file=source_file,
                metadata={
                    "overlay_format": "borland_vroomm_fbov",
                    "stub_segment": seg,
                    "stub_size": maxoff,
                    "nentries": nentries,
                },
            )
        )

    return overlays, thunks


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
