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


@dataclass
class ThunkTableCandidate:
    """One contiguous E8/EA/idx RTLink thunk table discovered in a 1 MB dump or raw binary file."""

    source: str
    phys_addr: int
    segment: int
    offset: int
    entry_count: int
    stub_size: int
    pattern_name: str
    manager_offset: int
    thunks: list[ThunkEntry]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "phys_addr": f"0x{self.phys_addr:05X}",
            "segment": f"0x{self.segment:04X}",
            "offset": f"0x{self.offset:04X}",
            "entry_count": self.entry_count,
            "stub_size": self.stub_size,
            "pattern_name": self.pattern_name,
            "manager_offset": f"0x{self.manager_offset:04X}",
        }


def scan_linear_for_thunk_tables(
    blob: bytes,
    *,
    source_label: str = "dump",
    min_run: int = 3,
    primary_cs: int | None = None,
    resident_size: int = 0,
    start_thunk_id: int = 0,
    is_linear_ram: bool = True,
    base_segment: int = 0x1000,
) -> list[ThunkTableCandidate]:
    """Scan an entire 1 MB linear RAM dump (or raw EXE/RTL file) for packed E8/EA/idx thunk tables.

    Unlike single-segment scanning, this finds all RTLink thunk tables anywhere in the 1 MB address
    space (including large 100+ entry tables outside the dump's entry CS) and reports each candidate
    table with its entry count, segment:offset, and decoded ThunkEntry list.
    """
    n = len(blob)
    if n < 9 * min_run:
        return []

    tables: list[ThunkTableCandidate] = []
    next_id = start_thunk_id
    pos = 0
    end = n
    res_phys = (primary_cs << 4) if primary_cs is not None else -1
    res_end = res_phys + resident_size if primary_cs is not None else -1

    def _measure_run(run_start: int, idx_size: int) -> list[tuple[int, int, int, int, int]]:
        stride = 8 + idx_size
        entries: list[tuple[int, int, int, int, int]] = []
        cur = run_start
        expected_mgr: int | None = None
        while cur + stride <= end:
            if blob[cur] != 0xE8 or blob[cur + 3] != 0xEA:
                break
            rel16 = struct.unpack_from("<h", blob, cur + 1)[0]
            mgr_off = (cur + 3 + rel16) & 0xFFFF
            if expected_mgr is None:
                expected_mgr = mgr_off
            elif mgr_off != expected_mgr:
                break
            tgt_off, tgt_seg = struct.unpack_from("<HH", blob, cur + 4)
            ovl_idx = blob[cur + 8] if idx_size == 1 else struct.unpack_from("<H", blob, cur + 8)[0]
            if ovl_idx > 1024:
                break
            entries.append((cur, mgr_off, tgt_off, tgt_seg, ovl_idx))
            cur += stride
        return entries

    while pos + 9 <= end:
        idx_e8 = blob.find(b"\xE8", pos, end - 8)
        if idx_e8 < 0:
            break
        pos = idx_e8
        if blob[pos + 3] != 0xEA:
            pos += 1
            continue

        run_9 = _measure_run(pos, idx_size=1)
        run_10 = _measure_run(pos, idx_size=2)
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
        run_phys = chosen[0][0]
        if is_linear_ram:
            if res_phys <= run_phys < res_end:
                tbl_seg = primary_cs if primary_cs is not None else (run_phys >> 4)
                seg_base_phys = tbl_seg << 4
            else:
                tbl_seg = (run_phys >> 4) & 0xFFFF
                seg_base_phys = tbl_seg << 4
        else:
            tbl_seg = base_segment
            seg_base_phys = 0

        tbl_off = (run_phys - seg_base_phys) & 0xFFFF
        rel0 = struct.unpack_from("<h", blob, run_phys + 1)[0]
        mgr_in_seg = (tbl_off + 3 + rel0) & 0xFFFF

        tbl_thunks: list[ThunkEntry] = []
        for e_phys, _raw_mgr, tgt_off, tgt_seg, ovl_idx in chosen:
            e_off = (e_phys - seg_base_phys) & 0xFFFF
            tbl_thunks.append(
                ThunkEntry(
                    thunk_id=next_id,
                    resident_segment=tbl_seg,
                    resident_offset=e_off,
                    stub_size=stride,
                    pattern_name=pat_name,
                    target_overlay_id=ovl_idx,
                    target_offset=tgt_off,
                    manager_offset=mgr_in_seg,
                    target_seg=tgt_seg,
                )
            )
            next_id += 1

        tables.append(
            ThunkTableCandidate(
                source=source_label,
                phys_addr=run_phys,
                segment=tbl_seg,
                offset=tbl_off,
                entry_count=len(tbl_thunks),
                stub_size=stride,
                pattern_name=pat_name,
                manager_offset=mgr_in_seg,
                thunks=tbl_thunks,
            )
        )
        pos = run_phys + len(chosen) * stride

    return tables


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


def _quick_dump_match_score(
    candidate_slice: bytes,
    dump_blobs: list[bytes],
) -> float:
    """Fast check whether `candidate_slice` appears at any paragraph-aligned offset in any supplied 1 MB dump."""
    if not dump_blobs or len(candidate_slice) < 8:
        return 0.0
    anchors = _extract_overlay_anchors(candidate_slice, [], max_anchors=4)
    if not anchors:
        return 0.0
    best = 0.0
    eff_len = len(candidate_slice)
    while eff_len > 16 and candidate_slice[eff_len - 1] == 0:
        eff_len -= 1
    trimmed = candidate_slice[:eff_len]
    for db in dump_blobs:
        dlen = len(db)
        tried: set[int] = set()
        for a_off, a_bytes in anchors:
            pos = 0
            hits = 0
            while hits < 12:
                h = db.find(a_bytes, pos)
                if h < 0:
                    break
                base_phys = h - a_off
                if base_phys >= 0 and (base_phys & 0xF) == 0 and base_phys not in tried:
                    tried.add(base_phys)
                    avail = min(eff_len, dlen - base_phys)
                    if avail >= 8:
                        sc = _masked_overlay_similarity(trimmed[:avail], db[base_phys : base_phys + avail], [])
                        if sc > best:
                            best = sc
                            if best >= 0.95:
                                return best
                pos = h + 1
                hits += 1
    return best


def solve_overlay_file_offsets(
    source_blobs: dict[str, bytes],
    thunks: list[ThunkEntry],
    *,
    align: int = 16,
    min_start_by_source: dict[str, int] | None = None,
    dump_blobs: list[bytes] | None = None,
) -> dict[int, OverlaySolveReport]:
    """Solve each overlay's raw file start offset `S` by aligning thunk targets to 16-bit prologues.

    Disambiguates 1-target (and tied) overlays using prologue/epilogue validity, outgoing far-call
    agreement with known thunk addresses, monotone overlay layout order, and dump ground-truth
    matching when dumps are provided. Returns `{overlay_id: OverlaySolveReport}` with ranked
    candidates, confidence, and conflicts.
    """
    targets_by_ovl: dict[int, list[int]] = {}
    seg_by_ovl: dict[int, int] = {}
    known_thunk_seg_offs: set[tuple[int, int]] = set()
    for t in thunks:
        targets_by_ovl.setdefault(t.target_overlay_id, [])
        if t.target_offset not in targets_by_ovl[t.target_overlay_id]:
            targets_by_ovl[t.target_overlay_id].append(t.target_offset)
        if t.target_seg is not None and t.target_overlay_id not in seg_by_ovl:
            seg_by_ovl[t.target_overlay_id] = t.target_seg
        known_thunk_seg_offs.add((t.resident_segment & 0xFFFF, t.resident_offset & 0xFFFF))

    min_starts = min_start_by_source or {}
    reports: dict[int, OverlaySolveReport] = {}
    claimed_starts: set[tuple[str, int]] = set()
    prev_solved_by_src: dict[str, int] = {}
    dump_match_cache: dict[tuple[str, int], float] = {}

    # Pre-index every 16-bit prologue offset per source file ONCE so solving 100+ overlays across large EXEs is O(prologues)
    prologues_by_src: dict[str, list[int]] = {}
    for src_name, blob in source_blobs.items():
        min_s = min_starts.get(src_name, 0)
        n_b = len(blob)
        p_offs: list[int] = []
        # Fast C-speed scan for `55` (push bp), `8C D8 55`, `1E 55`, `C8` (enter)
        pos_55 = min_s
        while pos_55 + 3 <= n_b:
            hit = blob.find(b"\x55", pos_55)
            if hit < 0 or hit + 3 > n_b:
                break
            b1, b2 = blob[hit + 1], blob[hit + 2]
            if (b1 == 0x8B and b2 == 0xEC) or (b1 == 0x89 and b2 == 0xE5):
                p_offs.append(hit)
                if hit >= 2 and blob[hit - 2] == 0x8C and blob[hit - 1] == 0xD8:
                    p_offs.append(hit - 2)
                if hit >= 1 and blob[hit - 1] == 0x1E:
                    p_offs.append(hit - 1)
            pos_55 = hit + 1
        pos_c8 = min_s
        while pos_c8 + 4 <= n_b:
            hit = blob.find(b"\xC8", pos_c8)
            if hit < 0 or hit + 4 > n_b:
                break
            if blob[hit + 3] <= 8:
                p_offs.append(hit)
            pos_c8 = hit + 1
        prologues_by_src[src_name] = sorted(set(p_offs))

    for ovl_id in sorted(targets_by_ovl.keys()):
        targets = sorted(targets_by_ovl[ovl_id])
        expected_seg = seg_by_ovl.get(ovl_id)
        max_tgt = max(targets)
        total = len(targets)

        best_agreed = -1
        # Collect all candidates achieving `best_agreed` so we can rank them with multi-signal scoring
        top_tier: list[tuple[float, str, int, list[dict[str, Any]]]] = []

        for src_name, blob in source_blobs.items():
            min_s = min_starts.get(src_name, 0)
            limit = len(blob) - max_tgt - 3
            if limit < min_s:
                continue

            step = max(1, align)
            # Derive candidate starts `s` directly from pre-indexed prologues (`s = p - tgt`)!
            cand_s_set: set[int] = set()
            for tgt in targets:
                for p in prologues_by_src.get(src_name, ()):
                    s = p - tgt
                    if min_s <= s <= limit and (step <= 1 or (s % step) == 0):
                        cand_s_set.add(s)

            for s in sorted(cand_s_set):
                if (src_name, s) in claimed_starts:
                    continue
                # Skip RTLO-headed overlay blocks declaring a different runtime segment
                if s >= 16 and blob[s - 16 : s - 12] == b"RTLO" and expected_seg is not None:
                    rtlo_seg = struct.unpack_from("<H", blob, s - 12)[0]
                    if rtlo_seg != expected_seg:
                        continue
                agreed = 0
                score_sum = 0.0
                conflicts: list[dict[str, Any]] = []
                for idx_t, tgt in enumerate(targets):
                    ok, sc, _kind = is_16bit_prologue(blob, s + tgt)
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
                if agreed > best_agreed:
                    best_agreed = agreed
                    top_tier = [(score_sum, src_name, s, conflicts)]
                elif agreed == best_agreed:
                    top_tier.append((score_sum, src_name, s, conflicts))

        if not top_tier:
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

        # Multi-signal ranking across all top-agreement candidates (breaks 1-target ties cleanly!)
        # If there are many candidates (e.g. > 24), pre-filter by base score + boundary cleanliness before dump match
        scored_cands: list[tuple[float, str, int, list[dict[str, Any]], list[str]]] = []
        for base_sc, src_name, s, conflicts in top_tier:
            blob = source_blobs[src_name]
            comp = base_sc
            reasons: list[str] = [f"prologues={best_agreed}/{total}"]

            # 1. Clean preceding boundary (zero/nop/ret/retf/start)
            if s == min_starts.get(src_name, 0) or (s > 0 and blob[s - 1] in (0x00, 0x90, 0xCB, 0xC3)):
                comp += 0.20
                reasons.append("clean_boundary")

            # 2. Valid 16-bit far epilogue (`pop bp; retf [N]`) within 512B of first target
            win = blob[s + targets[0] : min(len(blob), s + targets[0] + 512)]
            if b"\x5D\xCB" in win or b"\x5D\xCA" in win:
                comp += 0.30
                reasons.append("valid_retf_epilogue")

            # 3. Outgoing far-call agreement with known thunk addresses
            if known_thunk_seg_offs:
                cf_pos = 0
                cf_hits = 0
                scan_w = blob[s : min(len(blob), s + 256)]
                while cf_pos + 5 <= len(scan_w):
                    cf_i = scan_w.find(b"\x9A", cf_pos)
                    if cf_i < 0 or cf_i + 5 > len(scan_w):
                        break
                    c_off, c_seg = struct.unpack_from("<HH", scan_w, cf_i + 1)
                    if (c_seg, c_off) in known_thunk_seg_offs:
                        cf_hits += 1
                    cf_pos = cf_i + 1
                if cf_hits > 0:
                    comp += 1.50 * min(cf_hits, 2)
                    reasons.append(f"thunk_call_agreement({cf_hits})")

            # 4. Monotone file-order bonus relative to previously solved overlay in same file
            prev_s = prev_solved_by_src.get(src_name)
            if prev_s is not None and s > prev_s:
                comp += 0.25
                if s - prev_s <= 0x10000:
                    comp += 0.15
                reasons.append("monotone_layout_order")

            # 5. Dump ground-truth match bonus (cached by (src_name, s) so 100+ overlays never re-scan dumps!)
            if dump_blobs and (len(top_tier) > 1 or total == 1):
                ckey = (src_name, s)
                if ckey not in dump_match_cache:
                    dump_match_cache[ckey] = _quick_dump_match_score(
                        blob[s : min(len(blob), s + 256)], dump_blobs
                    )
                dm_sc = dump_match_cache[ckey]
                if dm_sc >= 0.85:
                    comp += 2.50 * dm_sc
                    reasons.append(f"dump_ground_truth({dm_sc:.2f})")

            scored_cands.append((comp, src_name, s, conflicts, reasons))

        scored_cands.sort(key=lambda item: (-item[0], item[2]))
        best_comp, src_name, best_s, conflicts, _best_reasons = scored_cands[0]
        claimed_starts.add((src_name, best_s))
        prev_solved_by_src[src_name] = best_s

        # Identify true remaining ties (equal composite score to #1)
        near_ties = [c for c in scored_cands[1:] if abs(c[0] - best_comp) < 1e-6]
        ambig = [c[2] for c in near_ties if c[1] == src_name]
        if ambig:
            conflicts = list(conflicts) + [
                {
                    "reason": "ambiguous equal-score file offsets",
                    "candidates": [f"0x{x:X}" for x in [best_s, *ambig]],
                }
            ]

        if total > 1:
            conf = (best_agreed / total) * (1.0 / (1 + len(ambig)) if ambig else 1.0)
        else:
            if len(scored_cands) == 1:
                conf = 0.95
            else:
                margin = best_comp - scored_cands[1][0]
                if margin >= 0.25:
                    conf = min(0.99, 0.65 + 0.20 * min(1.7, margin))
                elif ambig:
                    conf = round(1.0 / (1 + len(ambig)), 4)
                else:
                    conf = 0.55

        ranked_out = [
            {
                "source_file": c[1],
                "file_offset": f"0x{c[2]:X}",
                "agreed": best_agreed,
                "composite_score": round(c[0], 3),
                "reasons": c[4],
            }
            for c in scored_cands[:5]
        ]

        reports[ovl_id] = OverlaySolveReport(
            overlay_id=ovl_id,
            source_file=src_name,
            solved_file_offset=best_s,
            agreed_count=best_agreed,
            total_targets=total,
            confidence=conf,
            conflicts=conflicts,
            ambiguous_candidates=ambig,
            ranked_candidates=ranked_out,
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
                # Stop before any RTLO overlay header so we never swallow a subsequent unreferenced overlay
                rtlo_pos = blob.find(b"RTLO", start + 16, next_start)
                capped_next = rtlo_pos if rtlo_pos > start else next_start
                max_ep = max(entries_by_ovl.get(rep.overlay_id, [0]))
                # Stop before a large zero gap (>= 64 zero bytes) after the last known thunk entry point
                # so trailing raw unreferenced overlays (e.g. FORM I/J after last thunked overlay) stay distinct!
                zero_gap = blob.find(b"\x00" * 64, start + max_ep + 16, capped_next)
                if zero_gap > start + max_ep + 16:
                    capped_next = zero_gap
                # Trim trailing zero padding at the end of the slice while keeping all functions intact
                raw_end = min(capped_next, start + 0x10000)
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


def _scan_prologues_in_code(code: bytes) -> list[int]:
    """Scan an overlay code block for all 16-bit function prologues (starting at offset 0 and after ret/retf)."""
    entries: list[int] = []
    n = len(code)
    if n < 3:
        return entries
    ok0, _, _ = is_16bit_prologue(code, 0)
    if ok0:
        entries.append(0)
    pos = 1
    while pos + 3 <= n:
        ok, _, _ = is_16bit_prologue(code, pos)
        if ok:
            # Prefer prologues preceded by a function terminator (ret/retf/nop/0x00) to avoid mid-instruction false hits
            prev = code[pos - 1]
            prev3 = code[pos - 3] if pos >= 3 else 0
            if prev in (0xCB, 0xC3, 0x90, 0x00, 0xCC) or prev3 in (0xCA, 0xC2):
                if pos not in entries:
                    entries.append(pos)
                pos += 3
                continue
        pos += 1
    return sorted(entries)


def discover_unreferenced_overlays(
    source_blobs: dict[str, bytes],
    known_overlays: list[OverlayDescriptor],
    *,
    min_start_by_source: dict[str, int] | None = None,
    default_runtime_seg: int = 0x6000,
    dump_blobs: list[tuple[str, bytes, set[int]]] | None = None,
) -> list[OverlayDescriptor]:
    """Discover overlays in `.EXE`/`.RTL` files that the thunk table NEVER references.

    Handles:
    1. Contiguous RTLink `RTLO` overlay headers (`magic='RTLO', runtime_seg, code_size, reloc_count`)
       with optional trailing relocation tables.
    2. Chained DOS `MZ` overlay headers inside uncovered trailing regions.
    3. Raw uncovered contiguous 16-bit prologue + `retf` boundary blocks (NO `RTLO` header required!),
       using dump-diff against supplied 1 MB memory dumps (`discovery_method='dump_diff'`) to pin exact
       runtime segments when resident, or raw boundary scan (`discovery_method='raw_scan'`) otherwise.
    """
    min_starts = min_start_by_source or {}
    next_id = max((o.overlay_id for o in known_overlays), default=0) + 1

    # Track covered file byte spans per source file
    covered_by_src: dict[str, list[tuple[int, int]]] = {}
    for ovl in known_overlays:
        if ovl.source_file:
            covered_by_src.setdefault(ovl.source_file, []).append(
                (ovl.file_offset, ovl.file_offset + ovl.size)
            )

    def _is_covered(src: str, start: int, end: int) -> bool:
        for cs, ce in covered_by_src.get(src, []):
            if start < ce and end > cs:
                return True
        return False

    def _match_block_in_dumps(code: bytes) -> tuple[int | None, float, str | None]:
        """Search supplied 1 MB dumps for a paragraph-aligned match to `code`, skipping reserved segments."""
        if not dump_blobs or len(code) < 8:
            return None, 0.0, None
        anchors = _extract_overlay_anchors(code, [], max_anchors=8)
        if not anchors:
            return None, 0.0, None
        eff_len = len(code)
        while eff_len > 16 and code[eff_len - 1] == 0:
            eff_len -= 1
        trimmed = code[:eff_len]
        best_seg: int | None = None
        best_sc = 0.0
        best_did: str | None = None
        for did, db, excluded_segs in dump_blobs:
            dlen = len(db)
            tried: set[int] = set()
            for a_off, a_bytes in anchors:
                pos = 0
                hits = 0
                while hits < 24:
                    h = db.find(a_bytes, pos)
                    if h < 0:
                        break
                    base_phys = h - a_off
                    if base_phys >= 0 and (base_phys & 0xF) == 0:
                        seg = base_phys >> 4
                        if 0 < seg <= 0xFFFF and seg not in excluded_segs and seg not in tried:
                            tried.add(seg)
                            avail = min(eff_len, dlen - base_phys)
                            if avail >= 8:
                                sc = _masked_overlay_similarity(trimmed[:avail], db[base_phys : base_phys + avail], [])
                                if sc > best_sc:
                                    best_sc = sc
                                    best_seg = seg
                                    best_did = did
                    pos = h + 1
                    hits += 1
        if best_seg is not None and best_sc >= 0.80:
            return best_seg, best_sc, best_did
        return None, best_sc, None

    discovered: list[OverlayDescriptor] = []
    fallback_seg_idx = 0

    for src_name, blob in source_blobs.items():
        min_s = min_starts.get(src_name, 0)
        n = len(blob)
        if min_s >= n:
            continue

        # Pass 1: Scan for `RTLO` overlay headers (`<4sHHHH4s`, 16 bytes)
        pos = min_s
        while pos + 16 <= n:
            idx = blob.find(b"RTLO", pos)
            if idx < 0 or idx + 16 > n:
                break
            _magic, runtime_seg, code_size, reloc_count, _resv, _pad = struct.unpack_from(
                "<4sHHHH4s", blob, idx
            )
            code_start = idx + 16
            code_end = code_start + code_size
            if 0 < code_size <= 0x10000 and code_end <= n and not _is_covered(src_name, code_start, code_end):
                code = blob[code_start:code_end]
                padded_end = code_start + ((code_size + 15) // 16) * 16
                relocs: list[RelocationEntry] = []
                span_end = padded_end if padded_end <= n else code_end
                if reloc_count > 0:
                    if padded_end + 2 + reloc_count * 4 <= n and struct.unpack_from("<H", blob, padded_end)[0] == reloc_count:
                        relocs = parse_overlay_reloc_table(blob, padded_end)
                        span_end = padded_end + 2 + reloc_count * 4
                    elif code_end + 2 + reloc_count * 4 <= n and struct.unpack_from("<H", blob, code_end)[0] == reloc_count:
                        relocs = parse_overlay_reloc_table(blob, code_end)
                        span_end = code_end + 2 + reloc_count * 4
                elif padded_end + 2 <= n and struct.unpack_from("<H", blob, padded_end)[0] == 0:
                    span_end = padded_end + 2

                entries = _scan_prologues_in_code(code) or [0]
                ovl = OverlayDescriptor(
                    overlay_id=next_id,
                    name=f"ovl{next_id}_unreferenced_{Path(src_name).stem}",
                    pool_id=0,
                    runtime_segment=runtime_seg if runtime_seg else default_runtime_seg,
                    file_offset=code_start,
                    size=len(code),
                    code=code,
                    relocations=relocs,
                    entry_points=entries,
                    source_file=src_name,
                    metadata={
                        "unreferenced_by_thunk_table": True,
                        "discovery_method": "rtlo_header",
                        "confidence": 0.95,
                        "header_file_offset": f"0x{idx:X}",
                    },
                )
                discovered.append(ovl)
                covered_by_src.setdefault(src_name, []).append((idx, span_end))
                next_id += 1
                pos = max(span_end, idx + 16)
            else:
                pos = idx + 4

        # Pass 2: Scan ALL uncovered regions (not just tail!) at 16-byte alignment for raw prologue+retf blocks
        #         and chained MZ overlay headers!
        scan_pos = ((min_s + 15) // 16) * 16
        while scan_pos + 16 <= n:
            if _is_covered(src_name, scan_pos, scan_pos + 16):
                # Jump past the covering span
                jump_to = max(
                    (ce for cs, ce in covered_by_src.get(src_name, []) if cs <= scan_pos < ce),
                    default=scan_pos + 16,
                )
                scan_pos = ((jump_to + 15) // 16) * 16
                continue

            # Check chained MZ overlay header
            if blob[scan_pos : scan_pos + 2] in (b"MZ", b"ZM") and scan_pos + 28 <= n:
                try:
                    hdr = parse_mz_header(blob[scan_pos:])
                    if hdr.header_size >= 32 and hdr.image_end_offset > hdr.header_size and scan_pos + hdr.image_end_offset <= n:
                        code = blob[scan_pos + hdr.header_size : scan_pos + hdr.image_end_offset]
                        relocs = parse_relocations(blob[scan_pos:], hdr)
                        entries = _scan_prologues_in_code(code) or [hdr.initial_ip]
                        d_seg, d_sc, d_id = _match_block_in_dumps(code)
                        r_seg = d_seg if d_seg is not None else (hdr.initial_cs or (default_runtime_seg + fallback_seg_idx * 0x100))
                        fallback_seg_idx += 1
                        ovl = OverlayDescriptor(
                            overlay_id=next_id,
                            name=f"ovl{next_id}_mz_ovl_{Path(src_name).stem}",
                            pool_id=0,
                            runtime_segment=r_seg,
                            file_offset=scan_pos + hdr.header_size,
                            size=len(code),
                            code=code,
                            relocations=relocs,
                            entry_points=entries,
                            source_file=src_name,
                            metadata={
                                "unreferenced_by_thunk_table": True,
                                "discovery_method": "dump_diff" if d_seg is not None else "mz_overlay",
                                "confidence": round(d_sc, 4) if d_seg is not None else 0.85,
                                "matched_dump_id": d_id,
                            },
                        )
                        discovered.append(ovl)
                        covered_by_src.setdefault(src_name, []).append((scan_pos, scan_pos + hdr.image_end_offset))
                        next_id += 1
                        scan_pos = ((scan_pos + hdr.image_end_offset + 15) // 16) * 16
                        continue
                except ValueError:
                    pass

            ok, _sc, _kind = is_16bit_prologue(blob, scan_pos)
            if ok:
                # Bound block by next covered span, next RTLO/MZ header, or >= 64-byte zero gap
                next_cov = min(
                    (cs for cs, _ce in covered_by_src.get(src_name, []) if cs > scan_pos),
                    default=n,
                )
                blk_end = min(next_cov, scan_pos + 0x10000)
                zero_run = blob.find(b"\x00" * 64, scan_pos + 8, blk_end)
                if zero_run > scan_pos:
                    blk_end = zero_run
                code = blob[scan_pos:blk_end].rstrip(b"\x00")
                if len(code) >= 8 and (0xCB in code or 0xCA in code):
                    entries = _scan_prologues_in_code(code) or [0]
                    d_seg, d_sc, d_id = _match_block_in_dumps(code)
                    if d_seg is not None:
                        r_seg = d_seg
                        method = "dump_diff"
                        conf = round(d_sc, 4)
                    else:
                        r_seg = default_runtime_seg + fallback_seg_idx * 0x100
                        fallback_seg_idx += 1
                        method = "raw_scan"
                        conf = 0.70 if len(entries) >= 2 else 0.55
                    ovl = OverlayDescriptor(
                        overlay_id=next_id,
                        name=f"ovl{next_id}_unreferenced_{Path(src_name).stem}",
                        pool_id=0,
                        runtime_segment=r_seg,
                        file_offset=scan_pos,
                        size=len(code),
                        code=code,
                        relocations=[],
                        entry_points=entries,
                        source_file=src_name,
                        metadata={
                            "unreferenced_by_thunk_table": True,
                            "discovery_method": method,
                            "confidence": conf,
                            "matched_dump_id": d_id,
                        },
                    )
                    discovered.append(ovl)
                    covered_by_src.setdefault(src_name, []).append((scan_pos, scan_pos + len(code)))
                    next_id += 1
                    scan_pos = ((scan_pos + len(code) + 15) // 16) * 16
                    continue
            scan_pos += 16

    return discovered


def infer_unreferenced_overlay_segments(
    overlays: list[OverlayDescriptor],
    *,
    thunks: list[ThunkEntry] | None = None,
    dump_mappings: list[DumpMapping] | None = None,
    candidate_segments: list[int] | None = None,
    known_reserved_end_seg: int | None = None,
) -> dict[int, dict[str, Any]]:
    """Automatically infer runtime segments for unreferenced overlays never seen in any dump
    and never called via a constant far call or thunk.

    Ranks candidate overlay arena segments using:
      1. Modal dump-confirmed resident segment of sibling overlays from the same source file.
      2. Modal dump-confirmed resident segment across all known overlays.
      3. Modal thunk target segment (useful in zero-dump mode).
      4. Explicitly seeded candidate overlay segments.
      5. Paragraph-aligned arena immediately above the resident CS/DS/SS footprint.

    Updates `ovl.runtime_segment` and records rationale in `ovl.metadata` for every
    inferred overlay, returning `{overlay_id: inference_report}`.
    """
    from collections import Counter

    thunks = thunks or []
    dump_mappings = dump_mappings or []

    # Collect dump-confirmed resident segments globally and per source file
    ovl_by_id = {o.overlay_id: o for o in overlays}
    confirmed_ovl_ids: set[int] = set()
    global_dump_segs: Counter[int] = Counter()
    source_dump_segs: dict[str, Counter[int]] = {}

    for dm in dump_mappings:
        for oid, info in dm.overlay_residency_report.items():
            if info.get("matched") and info.get("segment"):
                seg_val = int(str(info["segment"]), 16)
                confirmed_ovl_ids.add(oid)
                global_dump_segs[seg_val] += 1
                ovl = ovl_by_id.get(oid)
                if ovl and ovl.source_file:
                    source_dump_segs.setdefault(ovl.source_file, Counter())[seg_val] += 1

    # Also collect segments from thunk targets and known (non-raw-scan) overlays
    thunk_segs: Counter[int] = Counter()
    for t in thunks:
        if t.target_seg is not None and t.target_seg > 0:
            thunk_segs[t.target_seg] += 1

    known_src_segs: dict[str, Counter[int]] = {}
    for o in overlays:
        method = str(o.metadata.get("discovery_method", "thunk"))
        if method != "raw_scan" and o.runtime_segment > 0:
            if o.source_file:
                known_src_segs.setdefault(o.source_file, Counter())[o.runtime_segment] += 1

    reports: dict[int, dict[str, Any]] = {}

    for ovl in overlays:
        method = str(ovl.metadata.get("discovery_method", "thunk"))
        if method != "raw_scan":
            continue
        if ovl.overlay_id in confirmed_ovl_ids:
            continue  # Already pinned by a live dump match

        candidates: list[tuple[float, int, str]] = []
        seen_segs: set[int] = set()

        def _add_cand(score: float, seg: int, reason: str) -> None:
            if seg <= 0 or seg > 0xFFFF or seg in seen_segs:
                return
            seen_segs.add(seg)
            candidates.append((score, seg, reason))

        # 1. Same-source dump-confirmed arena segment
        if ovl.source_file and source_dump_segs.get(ovl.source_file):
            for seg, _cnt in source_dump_segs[ovl.source_file].most_common(3):
                _add_cand(0.82, seg, "same_source_dump_arena")

        # 2. Global dump-confirmed overlay arena segment
        for seg, _cnt in global_dump_segs.most_common(3):
            _add_cand(0.76, seg, "global_dump_overlay_arena")

        # 3. Same-source thunk/RTLO sibling segment
        if ovl.source_file and known_src_segs.get(ovl.source_file):
            for seg, _cnt in known_src_segs[ovl.source_file].most_common(3):
                _add_cand(0.72, seg, "same_source_sibling_arena")

        # 4. Thunk pool target segment (works even with 0 dumps)
        for seg, _cnt in thunk_segs.most_common(3):
            _add_cand(0.68, seg, "thunk_pool_segment")

        # 5. Explicitly seeded candidate overlay segments
        for seg in candidate_segments or []:
            _add_cand(0.64, seg, "seeded_candidate_segment")

        # 6. Post-resident memory arena fallback
        if known_reserved_end_seg is not None and 0 < known_reserved_end_seg <= 0xF000:
            aligned = ((known_reserved_end_seg + 0xFF) // 0x100) * 0x100
            _add_cand(0.50, aligned, "post_resident_arena")

        if not candidates:
            continue

        candidates.sort(key=lambda x: (-x[0], x[1]))
        best_score, best_seg, best_reason = candidates[0]
        ovl.runtime_segment = best_seg
        ovl.metadata["segment_inferred"] = True
        ovl.metadata["segment_inference_method"] = best_reason
        ovl.metadata["segment_inference_confidence"] = round(best_score, 4)
        ovl.metadata["segment_inference_candidates"] = [
            {"segment": f"0x{s:04X}", "score": round(sc, 4), "reason": r}
            for sc, s, r in candidates[:5]
        ]
        reports[ovl.overlay_id] = {
            "inferred_segment": f"0x{best_seg:04X}",
            "method": best_reason,
            "confidence": round(best_score, 4),
            "candidates": ovl.metadata["segment_inference_candidates"],
        }

    return reports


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

def _extract_overlay_anchors(
    code: bytes,
    relocs: list[RelocationEntry],
    *,
    max_anchors: int = 10,
) -> list[tuple[int, bytes]]:
    """Select distinctive 4-byte anchors inside `code` (skipping zeros, prologues, x87 INTs, reloc words)."""
    n = len(code)
    if n < 4:
        return []
    reloc_bytes: set[int] = set()
    for r in relocs:
        lin = r.linear_offset()
        reloc_bytes.add(lin)
        reloc_bytes.add(lin + 1)

    common_4b = {
        b"\x00\x00\x00\x00",
        b"\x90\x90\x90\x90",
        b"\x55\x8B\xEC\x83",
        b"\x55\x89\xE5\x83",
        b"\x55\x8B\xEC\x81",
        b"\x55\x89\xE5\x81",
    }

    # Find all valid candidate anchor offsets across the non-zero span
    eff_len = n
    while eff_len > 16 and code[eff_len - 1] == 0:
        eff_len -= 1

    valid_offs: list[int] = []
    pos = 0
    while pos + 4 <= eff_len:
        chunk = code[pos : pos + 4]
        if (
            chunk not in common_4b
            and not all(b == 0 for b in chunk)
            and not all(b == 0x90 for b in chunk)
            and b"\xCD" not in chunk
            and b"\x9A" not in chunk
            and b"\xEA" not in chunk
            and not any((pos + k) in reloc_bytes for k in range(4))
            and len(set(chunk)) >= 3
        ):
            valid_offs.append(pos)
            pos += 4
        else:
            pos += 1

    if not valid_offs:
        # Fallback: relax uniqueness filter for very short overlays
        for p in range(0, max(0, eff_len - 3), 4):
            chunk = code[p : p + 4]
            if any(b != 0 for b in chunk) and b"\xCD" not in chunk:
                valid_offs.append(p)

    if len(valid_offs) <= max_anchors:
        return [(o, code[o : o + 4]) for o in valid_offs]

    # Sample evenly across the entire overlay body so mutated regions never eliminate all anchors
    step = len(valid_offs) / max_anchors
    chosen = [valid_offs[int(i * step)] for i in range(max_anchors)]
    return [(o, code[o : o + 4]) for o in chosen]


def identify_dump_residents(
    dump_bytes: bytes,
    dump_id: str,
    overlays: list[OverlayDescriptor],
    candidate_segments: list[int] | None = None,
    *,
    seeded_segments: list[int] | None = None,
    forced_assignments: dict[int, int] | None = None,
    cs: int = 0x1000,
    ds: int = 0x2000,
    ss: int = 0x5000,
    dump_path: str = "",
    min_match_ratio: float = 0.85,
    seeded_min_match_ratio: float = 0.70,
    scan_full_dump: bool = True,
) -> DumpMapping:
    """Identify which overlay is resident at each paragraph-aligned segment across the ENTIRE 1 MiB dump.

    - Uses fast 4-byte non-x87/non-reloc anchors to locate every paragraph-aligned candidate segment
      across the whole 1 MiB dump (not just pre-guessed segments).
    - Compares with explicit & unannotated relocation masking + x87 patch masking.
    - Reports the best match, runner-up segment/score, and per-overlay scores for EVERY overlay
      (including unmatched ones).
    - `--overlay-seg` (`seeded_segments` / `forced_assignments`) seeds a segment with a relaxed
      match floor (`seeded_min_match_ratio`) or hard-pins `seg -> overlay_id`.
    """
    mapping = DumpMapping(
        dump_id=dump_id,
        dump_path=dump_path,
        cs=cs,
        ds=ds,
        ss=ss,
    )

    seeded_set = {s & 0xFFFF for s in (seeded_segments or [])}
    forced_map = {s & 0xFFFF: int(oid) for s, oid in (forced_assignments or {}).items()}
    base_cands = {s & 0xFFFF for s in (candidate_segments or [])} | seeded_set | set(forced_map.keys())
    dump_len = len(dump_bytes)

    # Track per-overlay candidate scores: ovl_id -> {seg: ratio}
    ovl_seg_scores: dict[int, dict[int, float]] = {}
    all_inspected_segs: set[int] = set(base_cands)

    for ovl in overlays:
        if not ovl.code:
            ovl_seg_scores[ovl.overlay_id] = {}
            continue

        eff_len = len(ovl.code)
        while eff_len > 16 and ovl.code[eff_len - 1] == 0:
            eff_len -= 1
        file_slice = ovl.code[:eff_len]

        ovl_cands: set[int] = set(base_cands)
        if scan_full_dump and dump_len >= 16:
            anchors = _extract_overlay_anchors(file_slice, ovl.relocations, max_anchors=10)
            for a_off, a_bytes in anchors:
                pos = 0
                hits = 0
                while hits < 48:
                    h = dump_bytes.find(a_bytes, pos)
                    if h < 0:
                        break
                    base_phys = h - a_off
                    if base_phys >= 0 and (base_phys & 0xF) == 0:
                        cand_seg = base_phys >> 4
                        if 0 < cand_seg <= 0xFFFF:
                            ovl_cands.add(cand_seg)
                    pos = h + 1
                    hits += 1

        seg_map: dict[int, float] = {}
        for seg in sorted(ovl_cands):
            phys = seg << 4
            if phys >= dump_len:
                continue
            avail = min(eff_len, dump_len - phys)
            if avail <= 0:
                continue
            ram_slice = dump_bytes[phys : phys + avail]
            ratio = _masked_overlay_similarity(file_slice[:avail], ram_slice, ovl.relocations)
            seg_map[seg] = ratio
            mapping.per_overlay_scores.setdefault(seg, {})[ovl.overlay_id] = ratio
            all_inspected_segs.add(seg)

        ovl_seg_scores[ovl.overlay_id] = seg_map

    # Ensure every base/seeded/matched segment has scores recorded for every overlay (for clean comparison)
    for seg in sorted(base_cands):
        phys = seg << 4
        if phys >= dump_len:
            continue
        for ovl in overlays:
            if not ovl.code or ovl.overlay_id in mapping.per_overlay_scores.get(seg, {}):
                continue
            eff_len = len(ovl.code)
            while eff_len > 16 and ovl.code[eff_len - 1] == 0:
                eff_len -= 1
            avail = min(eff_len, dump_len - phys)
            if avail <= 0:
                continue
            ratio = _masked_overlay_similarity(ovl.code[:avail], dump_bytes[phys : phys + avail], ovl.relocations)
            mapping.per_overlay_scores.setdefault(seg, {})[ovl.overlay_id] = ratio
            ovl_seg_scores.setdefault(ovl.overlay_id, {})[seg] = ratio

    # Assign overlays to segments:
    # 1. Explicit hard-pinned `--overlay-seg SEG=OVL` assignments first
    assigned_segs: set[int] = set()
    assigned_ovls: dict[int, tuple[int, float, bool]] = {}  # ovl_id -> (seg, score, forced_or_seeded)
    for seg, ovl_id in forced_map.items():
        sc = ovl_seg_scores.get(ovl_id, {}).get(seg, 0.0)
        mapping.resident_overlays[seg] = ovl_id
        mapping.match_scores[seg] = sc
        assigned_segs.add(seg)
        assigned_ovls[ovl_id] = (seg, sc, True)

    # 2. Best greedy match across all (ovl_id, seg) candidates meeting threshold (85% auto, 70% if --overlay-seg seeded)
    proposals: list[tuple[float, int, int, int, bool]] = []  # (score, seeded_priority, seg, ovl_id, is_seeded)
    for ovl in overlays:
        if ovl.overlay_id in assigned_ovls:
            continue
        for seg, ratio in ovl_seg_scores.get(ovl.overlay_id, {}).items():
            if seg in assigned_segs:
                continue
            is_seeded = seg in seeded_set
            thresh = seeded_min_match_ratio if is_seeded else min_match_ratio
            if ratio >= thresh:
                proposals.append((ratio, 1 if is_seeded else 0, seg, ovl.overlay_id, is_seeded))

    proposals.sort(key=lambda x: (-x[0], -x[1], x[2], x[3]))
    for ratio, _sp, seg, ovl_id, is_seeded in proposals:
        if seg in assigned_segs or ovl_id in assigned_ovls:
            continue
        mapping.resident_overlays[seg] = ovl_id
        mapping.match_scores[seg] = ratio
        assigned_segs.add(seg)
        assigned_ovls[ovl_id] = (seg, ratio, is_seeded)

    # 3. Build complete per-overlay residency report (matched + unmatched, with runner-up!)
    for ovl in overlays:
        oid = ovl.overlay_id
        scores_by_seg = ovl_seg_scores.get(oid, {})
        ranked = sorted(scores_by_seg.items(), key=lambda kv: (-kv[1], kv[0]))
        if oid in assigned_ovls:
            m_seg, m_sc, was_seeded = assigned_ovls[oid]
            runners = [(s, sc) for s, sc in ranked if s != m_seg]
            ru_seg, ru_sc = runners[0] if runners else (None, 0.0)
            mapping.overlay_residency_report[oid] = {
                "matched": True,
                "segment": f"0x{m_seg:04X}",
                "score": round(m_sc, 4),
                "runner_up_segment": f"0x{ru_seg:04X}" if ru_seg is not None else None,
                "runner_up_score": round(ru_sc, 4),
                "forced_or_seeded": was_seeded,
            }
        else:
            best_seg, best_sc = ranked[0] if ranked else (None, 0.0)
            ru_seg, ru_sc = ranked[1] if len(ranked) >= 2 else (None, 0.0)
            mapping.overlay_residency_report[oid] = {
                "matched": False,
                "segment": None,
                "best_candidate_segment": f"0x{best_seg:04X}" if best_seg is not None else None,
                "score": round(best_sc, 4),
                "runner_up_segment": f"0x{ru_seg:04X}" if ru_seg is not None else None,
                "runner_up_score": round(ru_sc, 4),
                "forced_or_seeded": False,
            }

    return mapping


def _masked_overlay_similarity(
    file_code: bytes,
    ram_code: bytes,
    relocs: list[RelocationEntry],
) -> float:
    n = min(len(file_code), len(ram_code))
    if n == 0:
        return 0.0

    # 1. Mask explicit relocation fixup 2-byte words (they differ in RAM by load segment)
    masked: set[int] = set()
    for r in relocs:
        lin = r.linear_offset()
        if 0 <= lin < n:
            masked.add(lin)
        if 0 <= lin + 1 < n:
            masked.add(lin + 1)

    # 2. Auto-mask unannotated far-call (`9A off16 seg16`) and far-jump (`EA off16 seg16`) segment fixups
    #    where opcode + 16-bit offset match between disk and RAM and only the 16-bit segment word was relocated.
    for i in range(n - 4):
        if file_code[i] in (0x9A, 0xEA) and file_code[i : i + 3] == ram_code[i : i + 3]:
            masked.add(i + 3)
            masked.add(i + 4)

    # 3. Mask runtime-patched MS x87 emulator interrupts (`CD 34..3D` <-> `9B/90 D8..DF`, `CD 3C`, `CD 3D`)
    for i in range(n - 1):
        f0, f1 = file_code[i], file_code[i + 1]
        r0, r1 = ram_code[i], ram_code[i + 1]
        # Standard INT 34h..3Bh -> FWAIT/NOP + D8..DF
        if f0 == 0xCD and 0x34 <= f1 <= 0x3B:
            expected_esc = 0xD8 + (f1 - 0x34)
            if r0 in (0x9B, 0x90) and r1 == expected_esc:
                masked.add(i)
                masked.add(i + 1)
        # Segment-override x87 INT 3Ch <esc_byte> -> FWAIT/NOP <seg_prefix> <D8..DF>
        elif f0 == 0xCD and f1 == 0x3C and i + 2 < n:
            if r0 in (0x9B, 0x90) and r1 in (0x26, 0x2E, 0x36, 0x3E) and 0xD8 <= ram_code[i + 2] <= 0xDF:
                masked.update((i, i + 1, i + 2))
            elif r0 in (0x26, 0x2E, 0x36, 0x3E) and 0xD8 <= r1 <= 0xDF:
                masked.update((i, i + 1))
        # Standalone FWAIT INT 3Dh -> 9B 90 / 90 9B / 90 90
        elif f0 == 0xCD and f1 == 0x3D:
            if (r0, r1) in ((0x9B, 0x90), (0x90, 0x9B), (0x90, 0x90)):
                masked.add(i)
                masked.add(i + 1)

    compared = 0
    matched = 0
    for i in range(n):
        if i in masked:
            continue
        # Ignore shared zero padding (0x00 == 0x00) so empty/zero-padded regions never inflate scores
        if file_code[i] == 0 and ram_code[i] == 0:
            continue
        compared += 1
        if file_code[i] == ram_code[i]:
            matched += 1
    return (matched / compared) if compared else 0.0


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
