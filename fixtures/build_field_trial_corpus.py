"""Synthetic field-trial corpus reproducing all 6 real-world MS Pascal + RTLink failure shapes.

Zero third-party binaries or dumps: every byte is assembled synthetically to match field observations:
  1. Two packed E8/EA/idx thunk tables (107 entries & 116 entries) located OUTSIDE the dump's entry CS.
  2. Forced overlay segment residency matching with unannotated far-call relocations + patched x87 bytes.
  3. Functions targeted by the manifest's thunk table (including a thunk with no direct static caller).
  4. An unreferenced contiguous block of form-handler overlays AFTER the last thunk-referenced overlay,
     reached via far calls from another overlay (and via stored function pointer), never in the thunk table.
  5. `who-writes` runtime trace segment (0x4F18) differing from flatten-time segment (0x5729), plus many
     decoy indirect writes across overlays so static candidate ranking is exercised without a trace.
  6. A native MS Pascal binary containing the `"Illegal Pcode"` RTL error string (NO p-code VM/segments),
     AND a real p-code binary (interpreter dispatch loop + PCOD segment), AND a signatureless packed root
     (elevated entropy + 0 relocations / odd relocation table, no known packer magic string).
"""

from __future__ import annotations

import json
import os
import random
import struct
from pathlib import Path
from typing import Any

from dos16re.ingest.mz import build_mz_executable
from dos16re.ingest.rtlink import (
    apply_overlay_relocations,
    build_rtlink_e8_ea_thunk,
    encode_overlay_reloc_table,
)
from dos16re.models import RelocationEntry
from fixtures.asm16 import assemble_16bit
from fixtures.build_real_rtlink import _patch_int34_to_x87

ENTRY_CS = 0x1000
THUNK_SEG_A = 0x1800   # Outside ENTRY_CS 64 KB window! Holds 107-entry E8/EA/idx table
THUNK_SEG_B = 0x2400   # Outside ENTRY_CS 64 KB window! Holds 116-entry E8/EA/idx table
DATA_SEG = 0x3000
FLATTEN_OVL_SEG = 0x5729  # Flatten-time segment stored in overlay descriptor
TRACE_RUNTIME_SEG = 0x4F18  # Actual runtime segment where RTLink loaded ovl2 during trace!
FORM_OVL_SEG = 0x6200     # Segment for unreferenced form-handler overlay block
STACK_SEG = 0x7000

OFF_TARGET_FLAG = 0x3B58   # UI flag at DS:3B58 written via `mov byte ptr [di+20h], al` with di=0x3B38
OFF_TARGET_BASE = 0x3B38   # Struct base = 0x3B58 - 0x20
OFF_FPU_WORK = 0x01C0
OFF_FPU_HALF = 0x01A0
OFF_FPU_OUT = 0x01C8
OFF_FN_PTR_TABLE = 0x0200  # Stored far pointer into unreferenced form handler #2


def _u16_db(v: int) -> str:
    return f"0x{v & 0xFF:02X}, 0x{(v >> 8) & 0xFF:02X}"


def build_field_trial_corpus(out_dir: str | Path) -> dict[str, Any]:
    """Build synthetic fixtures reproducing all 6 real-world field-trial failure shapes."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 1. Build Overlay 1 (thunk-referenced, contains x87 INT 34h-3Dh + far calls)
    # ------------------------------------------------------------------
    ovl1_asm = f"""
    ovl1_rate_entry:
        push bp
        mov bp, sp
        sub sp, 4
        db 0xCD, 0x39, 0x06, {_u16_db(OFF_FPU_WORK)}
        db 0xCD, 0x38, 0x06, {_u16_db(OFF_FPU_HALF)}
        db 0xCD, 0x3B, 0x1E, {_u16_db(OFF_FPU_OUT)}
        db 0xCD, 0x3D
        mov ax, word ptr [0x{OFF_FPU_OUT:04X}]
        mov sp, bp
        pop bp
        retf

    ovl1_call_form_handler:
        push bp
        mov bp, sp
        push 7
        call_far 0x{FORM_OVL_SEG:04X}, 0x0000
        pop bp
        retf

    ovl1_thunk_only_target:
        push bp
        mov bp, sp
        mov ax, 42
        pop bp
        retf
    """
    ovl1_code, ovl1_lbl = assemble_16bit(ovl1_asm, base_offset=0)
    # Pad ovl1_code cleanly to 0x80 bytes (exact paragraph boundary)
    ovl1_padded = ovl1_code.ljust(0x80, b"\x00")

    # ------------------------------------------------------------------
    # 2. Build Overlay 2 (thunk-referenced, has reader + real [di+0x20] writer + decoy writes!)
    # ------------------------------------------------------------------
    ovl2_asm = f"""
    ovl2_read_ui_flag:
        push bp
        mov bp, sp
        mov al, byte ptr [0x{OFF_TARGET_FLAG:04X}]
        xor ah, ah
        pop bp
        retf

    ovl2_write_ui_flag_exact:
        push bp
        mov bp, sp
        mov di, 0x{OFF_TARGET_BASE:04X}
        mov al, byte ptr [bp + 6]
        mov byte ptr [di + 0x20], al
        xor ah, ah
        pop bp
        retf 2

    ovl2_decoy_writer_a:
        push bp
        mov bp, sp
        mov byte ptr [si + 0x04], 1
        mov byte ptr [bx + 0x08], 2
        pop bp
        retf
    """
    ovl2_code, ovl2_lbl = assemble_16bit(ovl2_asm, base_offset=0)
    ovl2_padded = ovl2_code.ljust(0x80, b"\x00")

    # ------------------------------------------------------------------
    # 3. Build Overlay 3 (decoy overlay with 40 unrelated indirect writes to test candidate ranking)
    # ------------------------------------------------------------------
    decoy_lines = ["ovl3_decoy_bulk:"]
    decoy_lines.append("    push bp")
    decoy_lines.append("    mov bp, sp")
    for k in range(30):
        decoy_lines.append(f"    mov byte ptr [bx + 0x{(k * 2 + 2):02X}], 0")
    decoy_lines.append("    pop bp")
    decoy_lines.append("    retf")
    ovl3_code, ovl3_lbl = assemble_16bit("\n".join(decoy_lines), base_offset=0)
    ovl3_padded = ovl3_code.ljust(0x100, b"\x00")

    # ------------------------------------------------------------------
    # 4. Build UNREFERENCED Form-Handler Overlay (Bug #4!)
    #    Lives contiguously AFTER the last thunk-referenced overlay in the file!
    #    NEVER appears in ANY thunk table — reached ONLY by `call_far 0x6200, 0x0000` from ovl1
    #    and by stored far function pointer at DS:0x0200!
    # ------------------------------------------------------------------
    form_asm = """
    form_handler_primary:
        push bp
        mov bp, sp
        mov ax, word ptr [bp + 6]
        add ax, 100
        pop bp
        retf 2

    form_handler_callback:
        push bp
        mov bp, sp
        mov ax, 777
        pop bp
        retf
    """
    form_code, form_lbl = assemble_16bit(form_asm, base_offset=0)
    form_padded = form_code.ljust(0x80, b"\x00")

    # ------------------------------------------------------------------
    # 5. Build Resident Code at ENTRY_CS (0x1000) + Two Large Thunk Tables OUTSIDE ENTRY_CS!
    #    - Table A at THUNK_SEG_A (0x1800): 107 back-to-back 9-byte E8/EA/idx8 entries
    #    - Table B at THUNK_SEG_B (0x2400): 116 back-to-back 9-byte E8/EA/idx8 entries
    # ------------------------------------------------------------------
    mgr_off_a = 0x0600
    mgr_off_b = 0x0700

    # Real targets cycling over ovl1, ovl2, ovl3 prologues so 100% of table entries resolve!
    targets_a = [
        (1, ovl1_lbl["ovl1_rate_entry"], FLATTEN_OVL_SEG),
        (1, ovl1_lbl["ovl1_call_form_handler"], FLATTEN_OVL_SEG),
        (1, ovl1_lbl["ovl1_thunk_only_target"], FLATTEN_OVL_SEG),
        (2, ovl2_lbl["ovl2_read_ui_flag"], FLATTEN_OVL_SEG),
        (2, ovl2_lbl["ovl2_write_ui_flag_exact"], FLATTEN_OVL_SEG),
        (2, ovl2_lbl["ovl2_decoy_writer_a"], FLATTEN_OVL_SEG),
        (3, ovl3_lbl["ovl3_decoy_bulk"], FLATTEN_OVL_SEG),
    ]
    table_a = bytearray()
    for i in range(107):
        ovl_id, toff, tseg = targets_a[i % len(targets_a)]
        table_a.extend(build_rtlink_e8_ea_thunk(i * 9, mgr_off_a, toff, tseg, ovl_id, idx_size=1))

    table_b = bytearray()
    for i in range(116):
        ovl_id, toff, tseg = targets_a[i % len(targets_a)]
        table_b.extend(build_rtlink_e8_ea_thunk(i * 9, mgr_off_b, toff, tseg, ovl_id, idx_size=1))

    # Resident entry at 0x1000:0000 calls thunk #0 (ovl1_rate_entry) and thunk #1 (ovl1_call_form_handler) in THUNK_SEG_A!
    # Notice thunk #2 (`ovl1_thunk_only_target`) is in Table A, NOT directly called by entry_main — tests Bug #3!
    res_entry_code, _ = assemble_16bit(
        f"""
        entry_main:
            push bp
            mov bp, sp
            call_far 0x{THUNK_SEG_A:04X}, 0x0000
            call_far 0x{THUNK_SEG_A:04X}, 0x0009
            pop bp
            retf
        """,
        base_offset=0,
    )
    # Include the standard MS Pascal RTL error string `"Illegal Pcode"` in native resident data (Bug #6!)
    native_rtl_err = b"Runtime Error\x00Illegal Pcode\x00Stack Overflow\x00"
    res_block = bytearray(0x0200)
    res_block[0 : len(res_entry_code)] = res_entry_code
    res_block[0x0100 : 0x0100 + len(native_rtl_err)] = native_rtl_err

    # ------------------------------------------------------------------
    # 6. Build Data Segment (DS = 0x3000)
    # ------------------------------------------------------------------
    data_buf = bytearray(0x4000)
    struct.pack_into("<d", data_buf, OFF_FPU_WORK, 12.6)
    struct.pack_into("<d", data_buf, OFF_FPU_HALF, 0.501)
    data_buf[OFF_TARGET_FLAG] = 0
    # Store far function pointer to `form_handler_callback` at DS:0x0200
    struct.pack_into("<HH", data_buf, OFF_FN_PTR_TABLE, form_lbl["form_handler_callback"], FORM_OVL_SEG)

    # ------------------------------------------------------------------
    # 7. Build Signatureless Packed-Root `.EXE` (Bug #6!) + Raw Overlays + Unreferenced Form Overlay (Bug #4!)
    #    - Root image has 0 relocations (`e_crlc=0`) and moderate-high compressed entropy (~6.6-7.0, NO packer magic string!)
    #    - Trailing raw overlays: ovl1, ovl2, ovl3, THEN contiguous RTLO header + unreferenced form_handler overlay!
    # ------------------------------------------------------------------
    rng = random.Random(2026)
    # Generate 2 KB pseudo-compressed bytes with entropy ~6.8 (alphabet of 128 byte values -> ~6.95 bits/byte, NO known signature!)
    compressed_root = bytes(rng.randrange(128) + 0x40 for _ in range(2048))
    # Prefix with tiny real-mode stub (`push cs; pop ds; xor si, si; ...`) — NO PKLITE/LZEXE/CUSTOMPK string!
    packed_stub = b"\x0E\x1F\x31\xF6\xB9\x00\x04\xEB\x02\x90\x90" + compressed_root
    mz_packed_root = build_mz_executable(
        code_image=packed_stub,
        initial_cs=0,
        initial_ip=0,
        relocations=[],  # 0 relocations on 2 KB elevated-entropy root -> packed root!
    )
    pad_mz = (16 - (len(mz_packed_root) % 16)) % 16
    ovl1_off = len(mz_packed_root) + pad_mz
    ovl2_off = ovl1_off + len(ovl1_padded)
    ovl3_off = ovl2_off + len(ovl2_padded)
    # RTLink overlay header marker `RTLO` for the contiguous unreferenced form-handler overlay after ovl3!
    form_hdr_off = ovl3_off + len(ovl3_padded)
    form_relocs: list[RelocationEntry] = []
    # RTLO descriptor: magic(4s), runtime_seg(u16), code_size(u16), reloc_count(u16), reserved(u16), pad(4s) -> 16B header
    form_hdr = struct.pack("<4sHHHH4s", b"RTLO", FORM_OVL_SEG, len(form_code), len(form_relocs), 0, b"\x00\x00\x00\x00")
    form_off = form_hdr_off + len(form_hdr)
    form_reloc_blob = encode_overlay_reloc_table(form_relocs)

    field_exe_bytes = (
        mz_packed_root
        + (b"\x00" * pad_mz)
        + ovl1_padded
        + ovl2_padded
        + ovl3_padded
        + form_hdr
        + form_padded
        + form_reloc_blob
    )
    field_exe_path = out / "field_rtlink.exe"
    field_exe_path.write_bytes(field_exe_bytes)

    # ------------------------------------------------------------------
    # 8. Build Native Unpacked MS Pascal EXE containing `"Illegal Pcode"` error string (Bug #6!)
    #    AND a REAL P-code EXE containing interpreter dispatch loop + PCOD segment!
    # ------------------------------------------------------------------
    native_pascal_code, _ = assemble_16bit(
        """
        push bp
        mov bp, sp
        mov ax, word ptr [bp + 6]
        add ax, 1
        pop bp
        retf 2
        """,
        base_offset=0,
    )
    native_pascal_img = native_pascal_code.ljust(0x40, b"\x90") + b"MS Pascal 4.0\x00Illegal Pcode\x00Divide by zero\x00"
    native_pascal_exe = out / "native_pascal_with_errstr.exe"
    native_pascal_exe.write_bytes(
        build_mz_executable(
            native_pascal_img,
            initial_cs=0,
            initial_ip=0,
            relocations=[RelocationEntry(0x0002, 0), RelocationEntry(0x0008, 0)],
        )
    )
    native_pascal_exe.with_suffix(".meta.json").write_text(
        json.dumps({"data_offset": 0x40}, indent=2),
        encoding="utf-8",
    )

    # Real p-code interpreter binary: `lodsb; xor ah, ah; shl ax, 1; mov bx, ax; jmp word ptr [bx + 0x100]` (`AC 30 E4 D1 E0 89 C3 FF A7 00 01`) + PCOD segment + "Illegal Pcode"
    pcode_interp = b"\xAC\x30\xE4\xD1\xE0\x89\xC3\xFF\xA7\x00\x01".ljust(0x30, b"\x90")
    pcode_data = b"Illegal Pcode\x00\x00\x00" + b"PCOD" + struct.pack("<H", 32) + bytes(range(32))
    real_pcode_exe = out / "real_pascal_pcode.exe"
    real_pcode_exe.write_bytes(build_mz_executable(pcode_interp + pcode_data, initial_cs=0, initial_ip=0))
    real_pcode_exe.with_suffix(".meta.json").write_text(
        json.dumps({"data_offset": 0x30}, indent=2),
        encoding="utf-8",
    )

    # ------------------------------------------------------------------
    # 9. Build 1 MiB DOSBox-X Memory Dump (`field_dump1.bin`)
    #    - Entry CS=0x1000 holds resident code (NO thunks here!)
    #    - THUNK_SEG_A=0x1800 holds 107-entry E8/EA/idx table (outside CS!)
    #    - THUNK_SEG_B=0x2400 holds 116-entry E8/EA/idx table (outside CS!)
    #    - DATA_SEG=0x3000 holds data segment
    #    - FLATTEN_OVL_SEG=0x5729 holds Overlay 1 WITH patched x87 bytes AND relocated call_far seg word!
    #    - TRACE_RUNTIME_SEG=0x4F18 holds Overlay 2 (loaded at 0x4F18 at trace time!)
    # ------------------------------------------------------------------
    dump1 = bytearray(0x10_0000)
    dump1[ENTRY_CS << 4 : (ENTRY_CS << 4) + len(res_block)] = res_block
    dump1[THUNK_SEG_A << 4 : (THUNK_SEG_A << 4) + len(table_a)] = table_a
    dump1[THUNK_SEG_B << 4 : (THUNK_SEG_B << 4) + len(table_b)] = table_b
    dump1[DATA_SEG << 4 : (DATA_SEG << 4) + len(data_buf)] = data_buf

    # Place Overlay 1 at FLATTEN_OVL_SEG with runtime-patched x87 bytes AND a relocated far-call segment word (unannotated!)
    ovl1_ram = bytearray(_patch_int34_to_x87(ovl1_code))
    cf_idx = ovl1_ram.find(b"\x9A")
    if cf_idx >= 0:
        # Simulate DOS/RTLink shifting far-call segment in RAM without an explicit .relocs.json entry!
        old_s = struct.unpack_from("<H", ovl1_ram, cf_idx + 3)[0]
        struct.pack_into("<H", ovl1_ram, cf_idx + 3, (old_s + 0x0400) & 0xFFFF)
    dump1[FLATTEN_OVL_SEG << 4 : (FLATTEN_OVL_SEG << 4) + len(ovl1_ram)] = ovl1_ram

    # Place Overlay 2 at TRACE_RUNTIME_SEG (0x4F18) in a second dump (`field_dump2.bin`)
    dump2 = bytearray(dump1)
    dump2[TRACE_RUNTIME_SEG << 4 : (TRACE_RUNTIME_SEG << 4) + len(ovl2_code)] = ovl2_code

    dump1_path = out / "field_dump1.bin"
    dump2_path = out / "field_dump2.bin"
    dump1_path.write_bytes(bytes(dump1))
    dump2_path.write_bytes(bytes(dump2))

    # Write JSONL trace where `ovl2_write_ui_flag_exact` runs at runtime CS=0x4F18 (NOT flatten segment 0x5729!)
    mov_di20_off = ovl2_code.find(b"\x88\x45\x20")
    assert mov_di20_off >= 0
    trace_path = out / "field_trace.jsonl"
    trace_rec = {
        "seq": 108,
        "cs": f"0x{TRACE_RUNTIME_SEG:04X}",
        "ip": f"0x{mov_di20_off:04X}",
        "op": "w",
        "seg": f"0x{DATA_SEG:04X}",
        "off": f"0x{OFF_TARGET_FLAG:04X}",
        "size": 1,
        "value": 1,
        "dump_id": "dump2",
        "overlay_id": 2,
        "base_reg": "di",
        "base_value": f"0x{OFF_TARGET_BASE:04X}",
        "displacement": 0x20,
        "regs": {"di": f"0x{OFF_TARGET_BASE:04X}", "ds": f"0x{DATA_SEG:04X}"},
    }
    trace_path.write_text(json.dumps(trace_rec) + "\n", encoding="utf-8")

    # Symbols JSON for field-trial corpus
    symbols = {
        "entry_main": {"kind": "code", "overlay_id": None, "offset": "0x0000"},
        "ovl1_rate_entry": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['ovl1_rate_entry']:04X}"},
        "ovl1_call_form_handler": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['ovl1_call_form_handler']:04X}"},
        "ovl1_thunk_only_target": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['ovl1_thunk_only_target']:04X}"},
        "ovl2_read_ui_flag": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_lbl['ovl2_read_ui_flag']:04X}"},
        "ovl2_write_ui_flag_exact": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_lbl['ovl2_write_ui_flag_exact']:04X}"},
        "ovl2_decoy_writer_a": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_lbl['ovl2_decoy_writer_a']:04X}"},
        "ovl3_decoy_bulk": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_lbl['ovl3_decoy_bulk']:04X}"},
        "UI_exp_rating_flag": {"kind": "data", "offset": f"0x{OFF_TARGET_FLAG:04X}", "struct": "UIState", "field": "exp_rating_flag", "struct_base": f"0x{OFF_TARGET_BASE:04X}"},
    }
    sym_path = out / "field_symbols.json"
    sym_path.write_text(json.dumps(symbols, indent=2), encoding="utf-8")

    return {
        "out_dir": str(out),
        "field_exe_path": str(field_exe_path),
        "native_pascal_exe": str(native_pascal_exe),
        "real_pcode_exe": str(real_pcode_exe),
        "dump1_path": str(dump1_path),
        "dump2_path": str(dump2_path),
        "trace_path": str(trace_path),
        "symbols_path": str(sym_path),
        "expected": {
            "table_a_seg": THUNK_SEG_A,
            "table_a_count": 107,
            "table_b_seg": THUNK_SEG_B,
            "table_b_count": 116,
            "ovl1_off": ovl1_off,
            "ovl2_off": ovl2_off,
            "ovl3_off": ovl3_off,
            "form_off": form_off,
            "flatten_ovl_seg": FLATTEN_OVL_SEG,
            "trace_runtime_seg": TRACE_RUNTIME_SEG,
            "form_ovl_seg": FORM_OVL_SEG,
            "mov_di20_off": mov_di20_off,
        },
    }
