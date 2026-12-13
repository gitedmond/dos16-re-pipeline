"""RTLink / Microsoft Overlay Manager (INT 3Fh) overlay container & thunk table parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from dos16re.ingest.mz import parse_mz_header, parse_relocations
from dos16re.models import OverlayDescriptor, RelocationEntry, ThunkEntry

RTLINK_CONTAINER_MAGIC = b"RTLK"


@dataclass
class CustomThunkPattern:
    """User-configurable binary pattern for recognizing custom RTLink thunk stubs."""

    name: str
    prefix: bytes
    stub_size: int
    overlay_id_offset: int
    overlay_id_size: int  # 1 or 2
    target_offset_offset: int
    target_offset_size: int = 2
    overlay_id_bias: int = 0


# Standard built-in RTLink / Microsoft Overlay Manager thunk stub patterns:
# 1) INT 3Fh inline/slot stub: CD 3F <ovl_id:u8> <target_off:u16>  (5 bytes)
# 2) RTLink 16-bit register thunk: B8 <ovl_id:u16> BA <target_off:u16> E9/EA ... (8 bytes with B8/BA/CD 3F)
DEFAULT_THUNK_PATTERNS: list[CustomThunkPattern] = [
    CustomThunkPattern(
        name="int3f_ovl8_off16",
        prefix=b"\xCD\x3F",
        stub_size=5,
        overlay_id_offset=2,
        overlay_id_size=1,
        target_offset_offset=3,
        target_offset_size=2,
    ),
]


def load_custom_thunk_patterns(path: str | Path) -> list[CustomThunkPattern]:
    """Load custom thunk pattern specs from a YAML or JSON file."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    raw_list = data.get("thunk_patterns", data) if isinstance(data, dict) else data
    patterns: list[CustomThunkPattern] = []
    for item in raw_list:
        patterns.append(
            CustomThunkPattern(
                name=str(item["name"]),
                prefix=bytes.fromhex(item["prefix_hex"]),
                stub_size=int(item["stub_size"]),
                overlay_id_offset=int(item["overlay_id_offset"]),
                overlay_id_size=int(item.get("overlay_id_size", 1)),
                target_offset_offset=int(item["target_offset_offset"]),
                target_offset_size=int(item.get("target_offset_size", 2)),
                overlay_id_bias=int(item.get("overlay_id_bias", 0)),
            )
        )
    return patterns


def build_rtlink_overlay_container(overlays: list[OverlayDescriptor]) -> bytes:
    """Serialize a list of OverlayDescriptors into an RTLink-style overlay container.

    Container Layout:
      [0..4]   Magic: b"RTLK"
      [4..6]   Version: uint16 (1)
      [6..8]   Overlay count: uint16
      [8..12]  Reserved / flags: uint32 (0)
      Directory entries (28 bytes each):
        overlay_id (u16), pool_id (u16), runtime_segment (u16),
        data_offset (u32, relative to container start), code_size (u32),
        reloc_offset (u32), reloc_count (u16), entry_offset (u32),
        entry_count (u16), name_offset (u16)
      Followed by code blobs, relocation tables, entry-point lists, and null-terminated names.
    """
    header_len = 12
    dir_entry_size = 28
    dir_size = len(overlays) * dir_entry_size
    cursor = header_len + dir_size

    dir_blobs: list[bytes] = []
    payload_blobs: list[bytes] = []

    for ovl in overlays:
        data_off = cursor
        code = ovl.code
        payload_blobs.append(code)
        cursor += len(code)

        reloc_off = cursor
        reloc_bytes = b"".join(struct.pack("<HH", r.offset, r.segment) for r in ovl.relocations)
        payload_blobs.append(reloc_bytes)
        cursor += len(reloc_bytes)

        entry_off = cursor
        entry_bytes = b"".join(struct.pack("<H", ep & 0xFFFF) for ep in ovl.entry_points)
        payload_blobs.append(entry_bytes)
        cursor += len(entry_bytes)

        name_off = cursor
        name_bytes = ovl.name.encode("ascii", errors="replace") + b"\x00"
        payload_blobs.append(name_bytes)
        cursor += len(name_bytes)

        dir_blobs.append(
            struct.pack(
                "<HHHII IHIHH".replace(" ", ""),
                ovl.overlay_id & 0xFFFF,
                ovl.pool_id & 0xFFFF,
                ovl.runtime_segment & 0xFFFF,
                data_off,
                len(code),
                reloc_off,
                len(ovl.relocations) & 0xFFFF,
                entry_off,
                len(ovl.entry_points) & 0xFFFF,
                name_off & 0xFFFF,
            )
        )

    header = struct.pack("<4sHHI", RTLINK_CONTAINER_MAGIC, 1, len(overlays), 0)
    return header + b"".join(dir_blobs) + b"".join(payload_blobs)


def parse_rtlink_overlay_container(
    container_bytes: bytes,
    base_file_offset: int = 0,
) -> list[OverlayDescriptor]:
    """Parse an RTLink overlay container (`RTLK`) or chained MS LINK `MZ` overlays."""
    if not container_bytes:
        return []

    # 1. Structured RTLink container (RTLK magic)
    magic_idx = container_bytes.find(RTLINK_CONTAINER_MAGIC)
    if magic_idx >= 0 and magic_idx + 12 <= len(container_bytes):
        sub = container_bytes[magic_idx:]
        magic, version, count, _flags = struct.unpack_from("<4sHHI", sub, 0)
        if magic == RTLINK_CONTAINER_MAGIC and version == 1 and count <= 512:
            overlays: list[OverlayDescriptor] = []
            pos = 12
            for _ in range(count):
                if pos + 28 > len(sub):
                    break
                (
                    ovl_id,
                    pool_id,
                    runtime_seg,
                    data_off,
                    code_size,
                    reloc_off,
                    reloc_cnt,
                    entry_off,
                    entry_cnt,
                    name_off,
                ) = struct.unpack_from("<HHHIIIHIHH", sub, pos)
                pos += 28
                code = sub[data_off : data_off + code_size]
                relocs: list[RelocationEntry] = []
                for r_i in range(reloc_cnt):
                    ro, rs = struct.unpack_from("<HH", sub, reloc_off + r_i * 4)
                    relocs.append(RelocationEntry(offset=ro, segment=rs))
                entries: list[int] = []
                for e_i in range(entry_cnt):
                    entries.append(struct.unpack_from("<H", sub, entry_off + e_i * 2)[0])
                name_end = sub.find(b"\x00", name_off)
                name = (
                    sub[name_off:name_end].decode("ascii", errors="replace")
                    if name_end > name_off
                    else f"overlay_{ovl_id}"
                )
                overlays.append(
                    OverlayDescriptor(
                        overlay_id=ovl_id,
                        name=name,
                        pool_id=pool_id,
                        runtime_segment=runtime_seg,
                        file_offset=base_file_offset + magic_idx + data_off,
                        size=len(code),
                        code=code,
                        relocations=relocs,
                        entry_points=entries,
                    )
                )
            return overlays

    # 2. Fallback: Chained standard MS LINK MZ appended overlays (e_ovno > 0)
    overlays = []
    offset = 0
    while offset + 28 <= len(container_bytes):
        if container_bytes[offset : offset + 2] not in (b"MZ", b"ZM"):
            break
        sub = container_bytes[offset:]
        hdr = parse_mz_header(sub)
        if hdr.image_end_offset <= hdr.header_size or hdr.image_end_offset > len(sub):
            break
        relocs = parse_relocations(sub, hdr)
        code = sub[hdr.header_size : hdr.image_end_offset]
        ovl_id = hdr.overlay_number if hdr.overlay_number > 0 else len(overlays) + 1
        overlays.append(
            OverlayDescriptor(
                overlay_id=ovl_id,
                name=f"mz_overlay_{ovl_id}",
                pool_id=0,
                runtime_segment=hdr.initial_cs or 0x3000,
                file_offset=base_file_offset + offset + hdr.header_size,
                size=len(code),
                code=code,
                relocations=relocs,
                entry_points=[hdr.initial_ip],
            )
        )
        # Align to next 512-byte boundary if padded, else advance by image_end_offset
        step = hdr.image_end_offset
        if step == 0:
            break
        offset += step
    return overlays


def scan_thunk_table(
    resident_code: bytes,
    resident_segment: int,
    valid_overlay_ids: set[int] | None = None,
    patterns: list[CustomThunkPattern] | None = None,
    thunk_region_bounds: tuple[int, int] | None = None,
) -> list[ThunkEntry]:
    """Scan resident code (or a specific thunk table range) for RTLink / INT 3Fh thunk stubs.

    Supports:
    - Standard `CD 3F <ovl_id:u8> <target_off:u16>` stubs (5 bytes)
    - User-configured custom RTLink thunk patterns
    """
    active_patterns = patterns if patterns is not None else DEFAULT_THUNK_PATTERNS
    start = thunk_region_bounds[0] if thunk_region_bounds else 0
    end = thunk_region_bounds[1] if thunk_region_bounds else len(resident_code)
    end = min(end, len(resident_code))

    thunks: list[ThunkEntry] = []
    pos = start
    next_id = 0

    while pos < end:
        matched = False
        for pat in active_patterns:
            if pos + pat.stub_size <= end and resident_code[pos : pos + len(pat.prefix)] == pat.prefix:
                ovl_raw = resident_code[
                    pos + pat.overlay_id_offset : pos + pat.overlay_id_offset + pat.overlay_id_size
                ]
                off_raw = resident_code[
                    pos + pat.target_offset_offset : pos + pat.target_offset_offset + pat.target_offset_size
                ]
                ovl_id = int.from_bytes(ovl_raw, "little") + pat.overlay_id_bias
                target_off = int.from_bytes(off_raw, "little")

                if valid_overlay_ids is None or ovl_id in valid_overlay_ids:
                    thunks.append(
                        ThunkEntry(
                            thunk_id=next_id,
                            resident_segment=resident_segment,
                            resident_offset=pos,
                            stub_size=pat.stub_size,
                            pattern_name=pat.name,
                            target_overlay_id=ovl_id,
                            target_offset=target_off,
                        )
                    )
                    next_id += 1
                    pos += pat.stub_size
                    matched = True
                    break
        if not matched:
            pos += 1

    return thunks


def extract_thunk_metadata(thunks: list[ThunkEntry]) -> dict[str, Any]:
    """Summarize discovered RTLink thunk table entries."""
    by_overlay: dict[int, int] = {}
    for t in thunks:
        by_overlay[t.target_overlay_id] = by_overlay.get(t.target_overlay_id, 0) + 1
    return {
        "total_thunks": len(thunks),
        "resolved_thunks": sum(1 for t in thunks if t.resolved_flat_addr is not None),
        "by_overlay": by_overlay,
    }
