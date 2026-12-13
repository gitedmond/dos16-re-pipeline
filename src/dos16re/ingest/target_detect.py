"""Target family detection: Clipper/dBASE p-code VM, MS Pascal 'Illegal Pcode' segments, Borland, MS C 5/6."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

_CLIPPER_MARKERS = [
    b"CLIPPER (R)",
    b"__WAIT_B",
    b"CLIPPER 5",
    b"Clipper/Summer",
    b"dBASE III",
    b"dBASE IV",
    b"BLINKER_PCODE_VM",
]

_PASCAL_PCODE_MARKERS = [
    b"Illegal Pcode",
    b"Illegal P-code",
    b"ILLEGAL PCODE",
]

_PCODE_SEG_MAGIC = b"PCOD"


@dataclass
class TargetDetection:
    """Detected target architecture/runtime family and any clean-stop or p-code warnings."""

    target_kind: str  # "dos16_rtlink", "dos16_mslink", "dos16_borland", "dos16_msc_small", "dos16_msc_medium", "clipper_pcode_vm", "ms_pascal_pcode"
    stop_decompilation: bool = False
    stop_reason: str = ""
    markers_found: list[str] = field(default_factory=list)
    pcode_segments: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_kind": self.target_kind,
            "stop_decompilation": self.stop_decompilation,
            "stop_reason": self.stop_reason,
            "markers_found": self.markers_found,
            "pcode_segments": self.pcode_segments,
        }


def detect_target_family(
    raw_bytes: bytes,
    resident_code: bytes,
    data_bytes: bytes,
    *,
    has_overlays: bool = False,
    is_borland: bool = False,
    has_rtlink_e8_ea: bool = False,
) -> TargetDetection:
    """Detect Clipper/dBASE p-code VMs, MS Pascal Illegal Pcode segments, Borland OVR, and MS C 5/6 models."""
    combined = raw_bytes + b"\x00" + resident_code + b"\x00" + data_bytes

    # 1. Clipper / dBASE p-code VM -> stop cleanly instead of producing garbage C!
    clipper_hits = [m.decode("ascii", errors="replace") for m in _CLIPPER_MARKERS if m in combined]
    if clipper_hits:
        return TargetDetection(
            target_kind="clipper_pcode_vm",
            stop_decompilation=True,
            stop_reason=(
                "Clipper/dBASE p-code VM detected ("
                + ", ".join(clipper_hits)
                + "). Native x86 decompilation stopped cleanly because application logic is stored as "
                "VM p-code tokens rather than 16-bit x86 instructions."
            ),
            markers_found=clipper_hits,
        )

    # 2. MS Pascal "Illegal Pcode" runtime path -> detect and report p-code segments cleanly!
    pcode_hits = [m.decode("ascii", errors="replace") for m in _PASCAL_PCODE_MARKERS if m in combined]
    pcode_segs: list[dict[str, Any]] = []
    scan_buf = raw_bytes if raw_bytes else (resident_code + b"\x00" + data_bytes)
    search_pos = 0
    while True:
        idx = scan_buf.find(_PCODE_SEG_MAGIC, search_pos)
        if idx < 0:
            break
        seg_len = struct.unpack_from("<H", scan_buf, idx + 4)[0] if idx + 6 <= len(scan_buf) else 0
        pcode_segs.append(
            {
                "magic": "PCOD",
                "offset": f"0x{idx:X}",
                "size": seg_len,
                "note": "MS Pascal p-code bytecode segment (not native 8086 x86)",
            }
        )
        search_pos = idx + 4

    if pcode_hits or pcode_segs:
        return TargetDetection(
            target_kind="ms_pascal_pcode",
            stop_decompilation=False,
            stop_reason=(
                "MS Pascal 'Illegal Pcode' runtime path detected. Reported p-code segments are excluded "
                "from native x86 lifting to avoid garbage disassembly."
            ),
            markers_found=pcode_hits,
            pcode_segments=pcode_segs,
        )

    # 3. Borland `.OVR` / VROOMM overlays
    if is_borland:
        return TargetDetection(target_kind="dos16_borland", markers_found=["FBOV"])

    # 4. Real RTLink (`E8/EA/idx`) vs MS LINK (`INT 3Fh`)
    if has_rtlink_e8_ea:
        return TargetDetection(target_kind="dos16_rtlink")
    if has_overlays:
        return TargetDetection(target_kind="dos16_mslink")

    # 5. Plain MS C 5/6 Small vs Medium model (no overlays):
    #    Detect `cdecl` caller cleanup (`83 C4 xx` = `add sp, imm8` after `call` / `lcall`) + near vs far calls
    has_add_sp = b"\x83\xC4" in resident_code
    has_far_ret = b"\xCB" in resident_code
    has_far_call = b"\x9A" in resident_code
    if has_add_sp:
        if has_far_ret and has_far_call:
            return TargetDetection(target_kind="dos16_msc_medium", markers_found=["cdecl_add_sp", "far_calls"])
        return TargetDetection(target_kind="dos16_msc_small", markers_found=["cdecl_add_sp", "near_calls"])

    return TargetDetection(target_kind="dos16_rtlink")
