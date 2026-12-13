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
    """Detected target architecture/runtime family with explainable selection & rejection reasons."""

    target_kind: str  # "dos16_rtlink", "dos16_mslink", "dos16_borland", "dos16_msc_small", "dos16_msc_medium", "clipper_pcode_vm", "ms_pascal_pcode"
    stop_decompilation: bool = False
    stop_reason: str = ""
    selected_reason: str = ""
    rejected_kinds: list[dict[str, str]] = field(default_factory=list)
    markers_found: list[str] = field(default_factory=list)
    pcode_segments: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_kind": self.target_kind,
            "selected_reason": self.selected_reason,
            "rejected_kinds": self.rejected_kinds,
            "stop_decompilation": self.stop_decompilation,
            "stop_reason": self.stop_reason,
            "markers_found": self.markers_found,
            "pcode_segments": self.pcode_segments,
        }


def _has_pcode_interpreter_loop(code: bytes) -> bool:
    """Detect a real 16-bit p-code bytecode interpreter dispatch loop (fetch byte + table jump).

    A bare `"Illegal Pcode"` string in the MS Pascal runtime error table is NOT sufficient:
    native MS Pascal binaries link that error message even when 100% native x86. Real p-code
    interpreters contain an opcode-fetch + indirect jump-table dispatch sequence such as:
      - `lodsb` (`AC`) ... `jmp word ptr [bx+disp]` / `[si+disp]` / `[di+disp]` (`FF 27/67/A7/24/64/A4/25/65/A5`)
      - `mov al, [si]` (`8A 04`) + `inc si` (`46`) ... indirect table jump (`FF 27/67/A7/...`)
    """
    n = len(code)
    if n < 6:
        return False

    indirect_jmp_modrms = {0x27, 0x67, 0xA7, 0x24, 0x64, 0xA4, 0x25, 0x65, 0xA5}

    # Scan for `lodsb` (0xAC) followed within 16 bytes by `FF <indirect_jmp_modrm>`
    pos = 0
    while pos < n - 2:
        idx = code.find(b"\xAC", pos)
        if idx < 0:
            break
        win_end = min(n - 1, idx + 16)
        for j in range(idx + 1, win_end):
            if code[j] == 0xFF and code[j + 1] in indirect_jmp_modrms:
                return True
        pos = idx + 1

    # Also check `mov al, [si]` (`8A 04`) or `mov bl, [si]` (`8A 1C`) + `inc si` (`46`) + indirect table jump
    for fetch_pat in (b"\x8A\x04", b"\x8A\x1C"):
        pos = 0
        while pos < n - 4:
            idx = code.find(fetch_pat, pos)
            if idx < 0:
                break
            win = code[idx + 2 : min(n, idx + 18)]
            if b"\x46" in win:
                for j in range(len(win) - 1):
                    if win[j] == 0xFF and win[j + 1] in indirect_jmp_modrms:
                        return True
            pos = idx + 2

    return False


def detect_target_family(
    raw_bytes: bytes,
    resident_code: bytes,
    data_bytes: bytes,
    *,
    has_overlays: bool = False,
    is_borland: bool = False,
    has_rtlink_e8_ea: bool = False,
) -> TargetDetection:
    """Detect Clipper/dBASE p-code VMs, MS Pascal p-code interpreters, Borland OVR, and MS C 5/6 models."""
    combined = raw_bytes + b"\x00" + resident_code + b"\x00" + data_bytes
    rejected: list[dict[str, str]] = []

    # 1. Clipper / dBASE p-code VM -> stop cleanly instead of producing garbage C!
    clipper_hits = [m.decode("ascii", errors="replace") for m in _CLIPPER_MARKERS if m in combined]
    if clipper_hits:
        return TargetDetection(
            target_kind="clipper_pcode_vm",
            selected_reason=f"Matched Clipper/dBASE p-code VM marker(s): {', '.join(clipper_hits)}",
            rejected_kinds=[],
            stop_decompilation=True,
            stop_reason=(
                "Clipper/dBASE p-code VM detected ("
                + ", ".join(clipper_hits)
                + "). Native x86 decompilation stopped cleanly because application logic is stored as "
                "VM p-code tokens rather than 16-bit x86 instructions."
            ),
            markers_found=clipper_hits,
        )
    rejected.append({"target_kind": "clipper_pcode_vm", "reason": "no Clipper/dBASE VM banner strings present"})

    # 2. MS Pascal p-code detection: require BOTH actual p-code segments AND a bytecode interpreter
    #    dispatch loop — NEVER misclassify native MS Pascal binaries just because their RTL error
    #    table contains the `"Illegal Pcode"` string!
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

    has_interp = _has_pcode_interpreter_loop(resident_code) or _has_pcode_interpreter_loop(raw_bytes)
    if pcode_segs and has_interp:
        markers = list(pcode_hits) + ["pcode_interpreter_dispatch_loop"]
        return TargetDetection(
            target_kind="ms_pascal_pcode",
            selected_reason=f"Detected {len(pcode_segs)} PCOD segment(s) AND 16-bit bytecode interpreter dispatch loop",
            rejected_kinds=rejected,
            stop_decompilation=False,
            stop_reason=(
                "MS Pascal p-code interpreter loop and PCOD segment(s) detected. Reported p-code "
                "segments are excluded from native x86 lifting to avoid garbage disassembly."
            ),
            markers_found=markers,
            pcode_segments=pcode_segs,
        )

    if pcode_hits:
        rejected.append(
            {
                "target_kind": "ms_pascal_pcode",
                "reason": (
                    f"saw RTL error string {pcode_hits!r}, but missing required structural evidence "
                    f"(pcode_segments={len(pcode_segs)}, interpreter_dispatch_loop={has_interp}); "
                    "native 1988 MS Pascal binaries routinely link this error string"
                ),
            }
        )
    else:
        rejected.append(
            {
                "target_kind": "ms_pascal_pcode",
                "reason": f"no PCOD segments ({len(pcode_segs)}) and no p-code interpreter loop ({has_interp})",
            }
        )

    extra_notes = [f"native_rtl_string:{m}" for m in pcode_hits]

    # 3. Borland `.OVR` / VROOMM overlays
    if is_borland:
        return TargetDetection(
            target_kind="dos16_borland",
            selected_reason="Detected Borland FBOV overlay header / VROOMM overlay table",
            rejected_kinds=rejected,
            markers_found=["FBOV", *extra_notes],
        )
    rejected.append({"target_kind": "dos16_borland", "reason": "no Borland FBOV overlay header found"})

    # 4. Real RTLink (`E8/EA/idx`) vs MS LINK (`INT 3Fh`)
    if has_rtlink_e8_ea:
        return TargetDetection(
            target_kind="dos16_rtlink",
            selected_reason="Detected Pocket Soft .RTLink E8/EA/idx thunk table run(s)",
            rejected_kinds=rejected,
            markers_found=extra_notes,
        )
    if has_overlays:
        rejected.append({"target_kind": "dos16_rtlink", "reason": "overlays present without E8/EA/idx RTLink thunk stubs"})
        return TargetDetection(
            target_kind="dos16_mslink",
            selected_reason="Detected 16-bit DOS overlays using MS LINK / INT 3Fh or container layout",
            rejected_kinds=rejected,
            markers_found=extra_notes,
        )

    # 5. Plain MS C 5/6 Small vs Medium model (no overlays):
    has_add_sp = b"\x83\xC4" in resident_code
    has_far_ret = b"\xCB" in resident_code
    has_far_call = b"\x9A" in resident_code
    if has_add_sp:
        rejected.append({"target_kind": "dos16_mslink", "reason": "no overlay tables or companion overlay files detected"})
        if has_far_ret and has_far_call:
            rejected.append({"target_kind": "dos16_msc_small", "reason": "far call (9A) and far return (CB) indicate medium/large code model"})
            return TargetDetection(
                target_kind="dos16_msc_medium",
                selected_reason="Detected cdecl caller cleanup (add sp, imm8) with far calls/returns and no overlays",
                rejected_kinds=rejected,
                markers_found=["cdecl_add_sp", "far_calls", *extra_notes],
            )
        rejected.append({"target_kind": "dos16_msc_medium", "reason": "no far call/return pair detected; near calls indicate small model"})
        return TargetDetection(
            target_kind="dos16_msc_small",
            selected_reason="Detected cdecl caller cleanup (add sp, imm8) with near calls and no overlays",
            rejected_kinds=rejected,
            markers_found=["cdecl_add_sp", "near_calls", *extra_notes],
        )

    rejected.append({"target_kind": "dos16_msc_small", "reason": "no cdecl caller cleanup (add sp, imm8) found in resident code"})
    rejected.append({"target_kind": "dos16_msc_medium", "reason": "no cdecl caller cleanup (add sp, imm8) found in resident code"})
    return TargetDetection(
        target_kind="dos16_rtlink",
        selected_reason="Defaulted to native 16-bit DOS MS Pascal / RTLink target (callee-cleanup or packed root requiring live dump)",
        rejected_kinds=rejected,
        markers_found=extra_notes,
    )
