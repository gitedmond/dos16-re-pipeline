"""Synthetic fixtures for Phase 6 target families: Borland OVR/VROOMM, Clipper VM, MS C 5/6, MS Pascal Illegal Pcode."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

from dos16re.ingest.borland import build_borland_ovr, build_vroomm_stub
from dos16re.ingest.mz import build_mz_executable
from dos16re.models import OverlayDescriptor
from fixtures.asm16 import assemble_16bit

LOAD_SEG = 0x1000
OVERLAY_SEG = 0x3000


def build_other_targets(out_dir: str | Path) -> dict[str, str]:
    """Generate synthetic 16-bit DOS fixtures for Borland OVR, Clipper VM, MS C 5/6 small/medium, and MS Pascal Pcode."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    # 1. Borland Turbo Pascal / Borland C++ `.EXE` + `.OVR` (FBOV) with VROOMM `INT 3Fh` stubs
    borl_ovl1, borl_ovl1_lbl = assemble_16bit(
        """
        borl_calc_tax:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 8]
            imul ax, word ptr [bp + 6]
            mov cx, 100
            cwd
            idiv cx
            pop bp
            retf 4
        """,
        base_offset=0,
    )
    borl_ovr = build_borland_ovr(
        [
            OverlayDescriptor(
                overlay_id=1,
                name="borland_ovl1",
                pool_id=0,
                runtime_segment=OVERLAY_SEG,
                file_offset=0,
                size=len(borl_ovl1),
                code=borl_ovl1,
                entry_points=[borl_ovl1_lbl["borl_calc_tax"]],
            )
        ]
    )
    vroomm_stub = build_vroomm_stub(1, borl_ovl1_lbl["borl_calc_tax"]).ljust(0x10, b"\x90")
    borl_main, _ = assemble_16bit(
        f"""
        borl_main:
            push bp
            mov bp, sp
            push word ptr [bp + 8]
            push word ptr [bp + 6]
            call_far 0x{LOAD_SEG:04X}, 0x0000
            add ax, 10
            pop bp
            retf 4
        """,
        base_offset=0x10,
    )
    borl_exe_path = out / "borland_app.exe"
    borl_ovr_path = out / "borland_app.ovr"
    borl_exe_path.write_bytes(build_mz_executable(vroomm_stub + borl_main, initial_cs=0, initial_ip=0x10))
    borl_ovr_path.write_bytes(borl_ovr)
    borl_exe_path.with_suffix(".meta.json").write_text(
        json.dumps(
            {
                "data_offset": len(vroomm_stub + borl_main),
                "symbols": {
                    "borl_main": {"kind": "code", "overlay_id": None, "offset": "0x0010"},
                    "borl_calc_tax": {"kind": "code", "overlay_id": 1, "offset": "0x0000"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 2. Clipper / dBASE p-code VM binary (synthetic VM banner + token stream -> must stop cleanly!)
    clipper_payload = (
        b"\xB8\x00\x4C\xCD\x21"
        + b"\x00" * 11
        + b"CLIPPER (R) 5.2e\x00__WAIT_B\x00BLINKER_PCODE_VM\x00"
        + bytes(range(64))
    )
    clipper_exe_path = out / "clipper_app.exe"
    clipper_exe_path.write_bytes(build_mz_executable(clipper_payload, initial_cs=0, initial_ip=0))

    # 3. Plain MS C 5/6 Small Model `.EXE` (near calls, `cdecl` caller cleanup `add sp, 4`, NO overlays)
    msc_small_code, msc_small_lbl = assemble_16bit(
        """
        msc_small_main:
            push bp
            mov bp, sp
            push word ptr [bp + 6]
            push word ptr [bp + 4]
            call msc_small_helper
            add sp, 4
            add ax, 5
            pop bp
            ret

        msc_small_helper:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 4]
            sub ax, word ptr [bp + 6]
            pop bp
            ret
        """,
        base_offset=0,
    )
    msc_small_path = out / "msc_small.exe"
    msc_small_path.write_bytes(build_mz_executable(msc_small_code, initial_cs=0, initial_ip=0))
    msc_small_path.with_suffix(".meta.json").write_text(
        json.dumps(
            {
                "data_offset": len(msc_small_code),
                "symbols": {
                    "msc_small_main": {"kind": "code", "overlay_id": None, "offset": f"0x{msc_small_lbl['msc_small_main']:04X}"},
                    "msc_small_helper": {"kind": "code", "overlay_id": None, "offset": f"0x{msc_small_lbl['msc_small_helper']:04X}"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 4. Plain MS C 5/6 Medium Model `.EXE` (far calls `call_far` + `retf`, `cdecl` caller cleanup `add sp, 4`, NO overlays)
    msc_med_code, msc_med_lbl = assemble_16bit(
        f"""
        msc_med_main:
            push bp
            mov bp, sp
            push word ptr [bp + 8]
            push word ptr [bp + 6]
            call_far 0x{LOAD_SEG:04X}, msc_med_helper
            add sp, 4
            imul ax, 2
            pop bp
            retf

        msc_med_helper:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 6]
            sub ax, word ptr [bp + 8]
            pop bp
            retf
        """,
        base_offset=0,
    )
    msc_med_path = out / "msc_medium.exe"
    msc_med_path.write_bytes(build_mz_executable(msc_med_code, initial_cs=0, initial_ip=0))
    msc_med_path.with_suffix(".meta.json").write_text(
        json.dumps(
            {
                "data_offset": len(msc_med_code),
                "symbols": {
                    "msc_med_main": {"kind": "code", "overlay_id": None, "offset": f"0x{msc_med_lbl['msc_med_main']:04X}"},
                    "msc_med_helper": {"kind": "code", "overlay_id": None, "offset": f"0x{msc_med_lbl['msc_med_helper']:04X}"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 5. MS Pascal p-code binary (real 16-bit bytecode interpreter dispatch loop + "Illegal Pcode" + `PCOD` segment)
    #    `lodsb; xor ah, ah; shl ax, 1; mov bx, ax; jmp word ptr [bx + 0x100]` (`AC 30 E4 D1 E0 89 C3 FF A7 00 01`)
    pcode_interp_stub = b"\xAC\x30\xE4\xD1\xE0\x89\xC3\xFF\xA7\x00\x01"
    native_padded = pcode_interp_stub.ljust(0x20, b"\x90")
    pcode_data = b"Illegal Pcode\x00\x00\x00" + b"PCOD" + struct.pack("<H", 32) + bytes(range(32))
    pcode_exe_path = out / "pascal_pcode.exe"
    pcode_exe_path.write_bytes(build_mz_executable(native_padded + pcode_data, initial_cs=0, initial_ip=0))
    pcode_exe_path.with_suffix(".meta.json").write_text(
        json.dumps({"data_offset": len(native_padded)}, indent=2),
        encoding="utf-8",
    )

    return {
        "borland_exe": str(borl_exe_path),
        "borland_ovr": str(borl_ovr_path),
        "clipper_exe": str(clipper_exe_path),
        "msc_small_exe": str(msc_small_path),
        "msc_medium_exe": str(msc_med_path),
        "pascal_pcode_exe": str(pcode_exe_path),
    }
