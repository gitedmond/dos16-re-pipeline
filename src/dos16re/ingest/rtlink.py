"""RTLink (Pocket Soft E8/EA/idx + raw/.RTL), Microsoft Overlay Manager (INT 3Fh), and multi-dump matcher."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from dos16re.ingest.mz import parse_mz_header, parse_relocations
from dos16re.models import (
    DumpMapping,
    OverlayDescriptor,
    OverlaySolveReport,
    RelocationEntry,
    ThunkEntry,
)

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


# ---------------------------------------------------------------------------
# Phase 1.1: Real Pocket Soft .RTLink `E8 rel16; EA off16 seg16; idx(1|2B)` Thunk Scanner
# ---------------------------------------------------------------------------

def build_rtlink_e8_ea_thunk(
    entry_offset: int,
    manager_offset: int,
    target_offset: int,
    target_seg: int,
    overlay_id: int,
    idx_size: int = 1,
) -> bytes:
    """Encode a real-world Pocket Soft .RTLink thunk stub: `E8 rel16; EA off16 seg16; idx`."""
    rel16 = (manager_offset - (entry_offset + 3)) & 0xFFFF
    idx_fmt = "<B" if idx_size == 1 else "<H"
    return (
        b"\xE8"
        + struct.pack("<H", rel16)
        + b"\xEA"
        + struct.pack("<HH", target_offset & 0xFFFF, target_seg & 0xFFFF)
        + struct.pack(idx_fmt, overlay_id & (0xFF if idx_size == 1 else 0xFFFF))
    )


def scan_rtlink_e8_ea_thunks(
    resident_code: bytes,
    resident_segment: int,
    *,
    min_run: int = 3,
    start_thunk_id: int = 0,
    bounds: tuple[int, int] | None = None,
) -> list[ThunkEntry]:
    """Automatically detect packed runs of real RTLink `E8 rel16; EA off16 seg16; idx(1|2B)` thunks.

    Verifies that every `E8 rel16` in a run calls the *same* overlay-manager offset,
    automatically distinguishing 9-byte (1-byte index) vs 10-byte (2-byte index) layouts.
    """
    start = bounds[0] if bounds else 0
    end = min(bounds[1], len(resident_code)) if bounds else len(resident_code)
    thunks: list[ThunkEntry] = []
    pos = start
    next_id = start_thunk_id

    def _measure_run(run_start: int, idx_size: int) -> list[tuple[int, int, int, int, int]]:
        stride = 8 + idx_size
        entries: list[tuple[int, int, int, int, int]] = []
        cur = run_start
        expected_mgr: int | None = None
        while cur + stride <= end:
            if resident_code[cur] != 0xE8 or resident_code[cur + 3] != 0xEA:
                break
            rel16 = struct.unpack_from("<h", resident_code, cur + 1)[0]
            mgr_off = (cur + 3 + rel16) & 0xFFFF
            if expected_mgr is None:
                expected_mgr = mgr_off
            elif mgr_off != expected_mgr:
                break
            tgt_off, tgt_seg = struct.unpack_from("<HH", resident_code, cur + 4)
            ovl_idx = (
                resident_code[cur + 8]
                if idx_size == 1
                else struct.unpack_from("<H", resident_code, cur + 8)[0]
            )
            if ovl_idx > 1024:
                break
            entries.append((cur, mgr_off, tgt_off, tgt_seg, ovl_idx))
            cur += stride
        return entries

    while pos + 9 <= end:
        if resident_code[pos] == 0xE8 and resident_code[pos + 3] == 0xEA:
            run_9 = _measure_run(pos, idx_size=1)
            run_10 = _measure_run(pos, idx_size=2)
            # Prefer whichever stride achieves a strictly longer consistent manager-target run
            if len(run_10) > len(run_9) and len(run_10) >= min_run:
                chosen, idx_size = run_10, 2
            elif len(run_9) >= min_run:
                chosen, idx_size = run_9, 1
            elif len(run_10) >= min_run:
                chosen, idx_size = run_10, 2
            else:
                pos += 1
                continue

            stride = 8 + idx_size
            pat_name = "rtlink_e8_ea_idx8" if idx_size == 1 else "rtlink_e8_ea_idx16"
            for e_off, mgr_off, tgt_off, tgt_seg, ovl_idx in chosen:
                thunks.append(
                    ThunkEntry(
                        thunk_id=next_id,
                        resident_segment=resident_segment,
                        resident_offset=e_off,
                        stub_size=stride,
                        pattern_name=pat_name,
                        target_overlay_id=ovl_idx,
                        target_offset=tgt_off,
                        manager_offset=mgr_off,
                        target_seg=tgt_seg,
                    )
                )
                next_id += 1
            pos += len(chosen) * stride
            continue
        pos += 1

    return thunks


# ---------------------------------------------------------------------------
# Phase 1.3: Prologue-Alignment File Offset Solver (for raw overlays in .EXE / .RTL)
# ---------------------------------------------------------------------------

def is_16bit_prologue(buf: bytes, pos: int) -> tuple[bool, float, str]:
    """Check whether `buf[pos:]` starts with a known 16-bit MS Pascal / MS C function prologue."""
    rem = len(buf) - pos
    if rem < 3:
        return False, 0.0, ""
    b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]

    # `push bp; mov bp, sp` (`55 8B EC` or `55 89 E5`)
    if b0 == 0x55 and ((b1 == 0x8B and b2 == 0xEC) or (b1 == 0x89 and b2 == 0xE5)):
        if rem >= 5 and buf[pos + 3] == 0x81 and buf[pos + 4] == 0xEC:
            return True, 1.0, "push_bp_mov_bp_sp_sub_sp_imm16"
        if rem >= 5 and buf[pos + 3] == 0x83 and buf[pos + 4] == 0xEC:
            return True, 1.0, "push_bp_mov_bp_sp_sub_sp_imm8"
        if rem >= 4 and buf[pos + 3] in (0x56, 0x57, 0x1E, 0x8B, 0x89, 0xB8, 0x33, 0x31, 0xFF, 0x68, 0xCD, 0x9B, 0xD8, 0xD9, 0xDD):
            return True, 0.98, "push_bp_mov_bp_sp"
        return True, 0.95, "push_bp_mov_bp_sp"

    # Far Pascal / MS C `mov ax, ds; push bp; mov bp, sp` (`8C D8 55 8B EC` / `8C D8 55 89 E5`)
    if rem >= 5 and b0 == 0x8C and b1 == 0xD8 and b2 == 0x55:
        if (buf[pos + 3] == 0x8B and buf[pos + 4] == 0xEC) or (buf[pos + 3] == 0x89 and buf[pos + 4] == 0xE5):
            return True, 1.0, "mov_ax_ds_push_bp_mov_bp_sp"

    # `push ds; push bp; mov bp, sp` (`1E 55 8B EC`)
    if rem >= 4 and b0 == 0x1E and b1 == 0x55 and ((b2 == 0x8B and buf[pos + 3] == 0xEC) or (b2 == 0x89 and buf[pos + 3] == 0xE5)):
        return True, 1.0, "push_ds_push_bp_mov_bp_sp"

    # 80186/286 `enter imm16, level` (`C8 lo hi level` with level <= 8)
    if rem >= 4 and b0 == 0xC8 and buf[pos + 3] <= 8:
        return True, 0.85, "enter_imm16_level"

    return False, 0.0, ""


def solve_overlay_file_offsets(
    source_blobs: dict[str, bytes],
    thunks: list[ThunkEntry],
    *,
    align: int = 16,
    min_start_by_source: dict[str, int] | None = None,
) -> dict[int, OverlaySolveReport]:
    """Solve each overlay's raw file start offset `S` by aligning thunk targets to 16-bit prologues.

    Returns `{overlay_id: OverlaySolveReport}` with agreement counts, confidence, and conflicts.
    """
    targets_by_ovl: dict[int, list[int]] = {}
    for t in thunks:
        targets_by_ovl.setdefault(t.target_overlay_id, [])
        if t.target_offset not in targets_by_ovl[t.target_overlay_id]:
            targets_by_ovl[t.target_overlay_id].append(t.target_offset)

    min_starts = min_start_by_source or {}
    reports: dict[int, OverlaySolveReport] = {}
    claimed_starts: set[tuple[str, int]] = set()

    for ovl_id in sorted(targets_by_ovl.keys()):
        targets = sorted(targets_by_ovl[ovl_id])
        max_tgt = max(targets)
        total = len(targets)

        best_candidates: list[tuple[int, float, str, int, list[dict[str, Any]]]] = []
        best_agreed = -1
        best_score = -1.0

        for src_name, blob in source_blobs.items():
            min_s = min_starts.get(src_name, 0)
            limit = len(blob) - max_tgt - 3
            if limit < min_s:
                continue

            # Align starting position up to `align`
            start_s = ((min_s + align - 1) // align) * align if align > 1 else min_s
            step = max(1, align)

            for s in range(start_s, limit + 1, step):
                if (src_name, s) in claimed_starts:
                    continue
                agreed = 0
                score_sum = 0.0
                conflicts: list[dict[str, Any]] = []
                for idx_t, tgt in enumerate(targets):
                    ok, sc, kind = is_16bit_prologue(blob, s + tgt)
                    if ok:
                        agreed += 1
                        score_sum += sc + (0.01 if idx_t == 0 else 0.0)
                    else:
                        conflicts.append(
                            {
                                "target_offset": f"0x{tgt:04X}",
                                "file_offset": f"0x{s + tgt:X}",
                                "bytes_hex": blob[s + tgt : s + tgt + 4].hex(),
                                "reason": "not a recognized 16-bit function prologue",
                            }
                        )
                if agreed == 0:
                    continue
                if agreed > best_agreed or (agreed == best_agreed and score_sum > best_score):
                    best_agreed = agreed
                    best_score = score_sum
                    best_candidates = [(agreed, score_sum, src_name, s, conflicts)]
                elif agreed == best_agreed and abs(score_sum - best_score) < 1e-6:
                    best_candidates.append((agreed, score_sum, src_name, s, conflicts))

        if not best_candidates:
            reports[ovl_id] = OverlaySolveReport(
                overlay_id=ovl_id,
                source_file="",
                solved_file_offset=0,
                agreed_count=0,
                total_targets=total,
                confidence=0.0,
                conflicts=[{"reason": "no matching prologue alignment found in any source file"}],
            )
            continue

        agreed, _sc, src_name, best_s, conflicts = best_candidates[0]
        claimed_starts.add((src_name, best_s))
        ambig = [c[3] for c in best_candidates[1:] if c[2] == src_name]
        if ambig:
            conflicts = list(conflicts) + [
                {
                    "reason": "ambiguous equal-score file offsets",
                    "candidates": [f"0x{x:X}" for x in [best_s, *ambig]],
                }
            ]

        reports[ovl_id] = OverlaySolveReport(
            overlay_id=ovl_id,
            source_file=src_name,
            solved_file_offset=best_s,
            agreed_count=agreed,
            total_targets=total,
            confidence=(agreed / total) if total else 0.0,
            conflicts=conflicts,
            ambiguous_candidates=ambig,
        )

    return reports


def extract_solved_overlays(
    source_blobs: dict[str, bytes],
    solve_reports: dict[int, OverlaySolveReport],
    thunks: list[ThunkEntry],
    *,
    reloc_tables: dict[int, list[RelocationEntry]] | None = None,
    default_runtime_seg: int = 0x3000,
    explicit_sizes: dict[int, int] | None = None,
) -> list[OverlayDescriptor]:
    """Slice raw overlay bytes from `.EXE`/`.RTL` files using solved start offsets."""
    # Group solved overlays per source file, sorted by solved_file_offset, so each slice runs cleanly to the next overlay
    by_src: dict[str, list[OverlaySolveReport]] = {}
    for rep in solve_reports.values():
        if rep.source_file and rep.agreed_count > 0:
            by_src.setdefault(rep.source_file, []).append(rep)

    entries_by_ovl: dict[int, list[int]] = {}
    seg_by_ovl: dict[int, int] = {}
    for t in thunks:
        entries_by_ovl.setdefault(t.target_overlay_id, [])
        if t.target_offset not in entries_by_ovl[t.target_overlay_id]:
            entries_by_ovl[t.target_overlay_id].append(t.target_offset)
        if t.target_seg is not None and t.target_overlay_id not in seg_by_ovl:
            seg_by_ovl[t.target_overlay_id] = t.target_seg

    overlays: list[OverlayDescriptor] = []
    for src_name, reps in by_src.items():
        blob = source_blobs[src_name]
        reps.sort(key=lambda r: r.solved_file_offset)
        for idx, rep in enumerate(reps):
            start = rep.solved_file_offset
            next_start = reps[idx + 1].solved_file_offset if idx + 1 < len(reps) else len(blob)
            if explicit_sizes and rep.overlay_id in explicit_sizes:
                end = min(len(blob), start + explicit_sizes[rep.overlay_id])
            else:
                # Trim trailing zero padding at the end of the slice while keeping all functions intact
                raw_end = min(next_start, start + 0x10000)
                max_ep = max(entries_by_ovl.get(rep.overlay_id, [0]))
                end = raw_end
                while end > start + max_ep + 16 and blob[end - 1] == 0:
                    end -= 1
            code = blob[start:end]
            relocs = (reloc_tables or {}).get(rep.overlay_id, [])
            overlays.append(
                OverlayDescriptor(
                    overlay_id=rep.overlay_id,
                    name=f"ovl{rep.overlay_id}_{Path(src_name).stem}",
                    pool_id=0,
                    runtime_segment=seg_by_ovl.get(rep.overlay_id, default_runtime_seg),
                    file_offset=start,
                    size=len(code),
                    code=code,
                    relocations=list(relocs),
                    entry_points=sorted(entries_by_ovl.get(rep.overlay_id, [])),
                    source_file=src_name,
                    solve_report=rep,
                )
            )
    overlays.sort(key=lambda o: o.overlay_id)
    return overlays


# ---------------------------------------------------------------------------
# Phase 1.4: Per-Overlay Relocation Fixups
# ---------------------------------------------------------------------------

def encode_overlay_reloc_table(relocs: list[RelocationEntry]) -> bytes:
    """Encode a compact per-overlay relocation table: `<u16 count> + count * <u16 off, u16 seg>`."""
    return struct.pack("<H", len(relocs)) + b"".join(
        struct.pack("<HH", r.offset & 0xFFFF, r.segment & 0xFFFF) for r in relocs
    )


def parse_overlay_reloc_table(blob: bytes, offset: int) -> list[RelocationEntry]:
    """Parse a per-overlay relocation table at `offset`."""
    if offset + 2 > len(blob):
        return []
    count = struct.unpack_from("<H", blob, offset)[0]
    entries: list[RelocationEntry] = []
    pos = offset + 2
    for _ in range(count):
        if pos + 4 > len(blob):
            break
        off, seg = struct.unpack_from("<HH", blob, pos)
        entries.append(RelocationEntry(offset=off, segment=seg))
        pos += 4
    return entries


def apply_overlay_relocations(
    code: bytes,
    relocations: list[RelocationEntry],
    base_segment: int,
) -> bytes:
    """Apply per-overlay segment fixups (identical to DOS load-time relocation)."""
    if not relocations:
        return code
    buf = bytearray(code)
    for rel in relocations:
        lin = rel.linear_offset()
        if 0 <= lin <= len(buf) - 2:
            val = struct.unpack_from("<H", buf, lin)[0]
            struct.pack_into("<H", buf, lin, (val + base_segment) & 0xFFFF)
    return bytes(buf)


# ---------------------------------------------------------------------------
# Phase 1.5: Multi-Dump Resident Overlay Identification
# ---------------------------------------------------------------------------

def identify_dump_residents(
    dump_bytes: bytes,
    dump_id: str,
    overlays: list[OverlayDescriptor],
    candidate_segments: list[int],
    *,
    cs: int = 0x1000,
    ds: int = 0x2000,
    ss: int = 0x5000,
    dump_path: str = "",
    min_match_ratio: float = 0.85,
) -> DumpMapping:
    """Identify which overlay is resident at each candidate segment in a 1 MiB DOSBox-X memory dump.

    Masks out both per-overlay relocation fixup words and MS x87 patched FPU bytes
    (`CD 34..3D` on disk vs `9B D8..DF` in RAM) so relocated/patched dumps match file overlays cleanly.
    """
    mapping = DumpMapping(
        dump_id=dump_id,
        dump_path=dump_path,
        cs=cs,
        ds=ds,
        ss=ss,
    )

    for seg in sorted(set(candidate_segments)):
        phys = (seg & 0xFFFF) << 4
        if phys >= len(dump_bytes):
            continue

        best_ovl: int | None = None
        best_ratio = 0.0

        for ovl in overlays:
            if not ovl.code or phys + len(ovl.code) > len(dump_bytes):
                continue
            ram_slice = dump_bytes[phys : phys + len(ovl.code)]
            ratio = _masked_overlay_similarity(ovl.code, ram_slice, ovl.relocations)
            if ratio > best_ratio:
                best_ratio = ratio
                best_ovl = ovl.overlay_id

        if best_ovl is not None and best_ratio >= min_match_ratio:
            mapping.resident_overlays[seg] = best_ovl
            mapping.match_scores[seg] = best_ratio

    return mapping


def _masked_overlay_similarity(
    file_code: bytes,
    ram_code: bytes,
    relocs: list[RelocationEntry],
) -> float:
    n = min(len(file_code), len(ram_code))
    if n == 0:
        return 0.0

    # Mask relocation fixup 2-byte words (they differ in RAM by load segment)
    masked: set[int] = set()
    for r in relocs:
        lin = r.linear_offset()
        masked.add(lin)
        masked.add(lin + 1)

    # Also mask unpatched `CD 34..3D` <-> patched `9B D8..DF` x87 emulator 2-byte prefixes
    for i in range(n - 1):
        if file_code[i] == 0xCD and 0x34 <= file_code[i + 1] <= 0x3D:
            if ram_code[i] == 0x9B and 0xD8 <= ram_code[i + 1] <= 0xDF:
                masked.add(i)
                masked.add(i + 1)
            elif ram_code[i] == 0x90 and ram_code[i + 1] == 0x9B:
                masked.add(i)
                masked.add(i + 1)

    compared = 0
    matched = 0
    for i in range(n):
        if i in masked:
            continue
        compared += 1
        if file_code[i] == ram_code[i]:
            matched += 1
    return (matched / compared) if compared else 1.0


# ---------------------------------------------------------------------------
# Structured RTLK Container & Chained MS LINK MZ Overlay Support (preserved)
# ---------------------------------------------------------------------------

def build_rtlink_overlay_container(overlays: list[OverlayDescriptor]) -> bytes:
    """Serialize a list of OverlayDescriptors into an RTLK structured overlay container."""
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
                "<HHHIIIHIHH",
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
    source_file: str = "",
) -> list[OverlayDescriptor]:
    """Parse an RTLink overlay container (`RTLK`) or chained MS LINK `MZ` overlays."""
    if not container_bytes:
        return []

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
                        source_file=source_file,
                    )
                )
            return overlays

    # Fallback: Chained standard MS LINK MZ appended overlays (e_ovno > 0)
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
                source_file=source_file,
            )
        )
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
    """Scan resident code for BOTH real RTLink `E8/EA/idx` runs AND `INT 3Fh` / custom thunk stubs."""
    # 1. First scan for real Pocket Soft RTLink `E8 rel16; EA off16 seg16; idx` runs
    e8_ea = scan_rtlink_e8_ea_thunks(
        resident_code,
        resident_segment,
        min_run=3,
        bounds=thunk_region_bounds,
    )
    if valid_overlay_ids is not None:
        e8_ea = [t for t in e8_ea if t.target_overlay_id in valid_overlay_ids]

    occupied: set[int] = set()
    for t in e8_ea:
        for b in range(t.resident_offset, t.resident_offset + t.stub_size):
            occupied.add(b)

    # 2. Scan for INT 3Fh or user-supplied custom patterns outside E8/EA runs
    active_patterns = patterns if patterns is not None else DEFAULT_THUNK_PATTERNS
    start = thunk_region_bounds[0] if thunk_region_bounds else 0
    end = thunk_region_bounds[1] if thunk_region_bounds else len(resident_code)
    end = min(end, len(resident_code))

    other: list[ThunkEntry] = []
    pos = start
    next_id = len(e8_ea)

    while pos < end:
        if pos in occupied:
            pos += 1
            continue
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
                    other.append(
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

    all_thunks = sorted(e8_ea + other, key=lambda t: t.resident_offset)
    for idx, t in enumerate(all_thunks):
        t.thunk_id = idx
    return all_thunks


def extract_thunk_metadata(thunks: list[ThunkEntry]) -> dict[str, Any]:
    """Summarize discovered RTLink thunk table entries."""
    by_overlay: dict[int, int] = {}
    by_pattern: dict[str, int] = {}
    for t in thunks:
        by_overlay[t.target_overlay_id] = by_overlay.get(t.target_overlay_id, 0) + 1
        by_pattern[t.pattern_name] = by_pattern.get(t.pattern_name, 0) + 1
    return {
        "total_thunks": len(thunks),
        "resolved_thunks": sum(1 for t in thunks if t.resolved_flat_addr is not None),
        "by_overlay": by_overlay,
        "by_pattern": by_pattern,
    }
