"""Synthetic real-world Pocket Soft .RTLink + 1988 MS Pascal + shared .RTL + multi-dump corpus."""

from __future__ import annotations

import json
import os
import random
import struct
from pathlib import Path
from typing import Any

from dos16re.ingest.dump_loader import import_dosbox_x_log
from dos16re.ingest.manifest_builder import DumpSpec, build_manifest_from_dumps
from dos16re.ingest.mz import build_mz_executable
from dos16re.ingest.rtlink import (
    apply_overlay_relocations,
    build_rtlink_e8_ea_thunk,
    encode_overlay_reloc_table,
)
from dos16re.models import RelocationEntry
from fixtures.asm16 import assemble_16bit

LOAD_SEG = 0x1000
DATA_SEG = 0x2000
OVERLAY_SEG = 0x3000  # Shared runtime overlay window for ovl1, ovl2, ovl3
STACK_SEG = 0x5000
RTLINK_MGR_OFF = 0x0280

# Data segment offsets inside DS=0x2000
OFF_STATE_OPT = 0x0124        # byte: state option (1 = TX special rule)
OFF_COMPANY_CODE = 0x0130     # LSTRING: current company code ("HOM", "USF", "STD")
OFF_LSTR_HOM = 0x0140         # LSTRING "\x03HOM"
OFF_LSTR_USF = 0x0148         # LSTRING "\x03USF"
OFF_POPUP_STR = 0x0160        # LSTRING "Experience Rating Plan not available"
OFF_CONST_0_501 = 0x01A0      # float64 (8B): 0.501
OFF_CONST_100_0 = 0x01A8      # float64 (8B): 100.0
OFF_CONST_0_5001 = 0x01B0     # float64 (8B): 0.5001
OFF_CONST_0_5 = 0x01B8        # float64 (8B): 0.5
OFF_FPU_IN_R8 = 0x01C0        # float64 (8B): input operand for x87 rating math
OFF_FPU_OUT_I16 = 0x01C8      # int16 (2B): output integer after trunc/round
OFF_SET_ALLOWED = 0x01D0      # 32-byte Pascal SET (256-bit bitset of allowed class codes)
OFF_POLICY_BASE = 0x3B38      # PolicyRec base passed in DI=0x3B38
OFF_POLICY_FLAG = 0x3B58      # PolicyRec.exp_rating_flag = DI + 0x20 = DS:0x3B58!


def _put_lstr(buf: bytearray, off: int, text: str) -> None:
    raw = text.encode("ascii")
    buf[off] = len(raw)
    buf[off + 1 : off + 1 + len(raw)] = raw


def _build_data_segment() -> bytes:
    buf = bytearray(0x4000)
    buf[OFF_STATE_OPT] = 1
    _put_lstr(buf, OFF_COMPANY_CODE, "HOM")
    _put_lstr(buf, OFF_LSTR_HOM, "HOM")
    _put_lstr(buf, OFF_LSTR_USF, "USF")
    _put_lstr(buf, OFF_POPUP_STR, "Experience Rating Plan not available")
    struct.pack_into("<d", buf, OFF_CONST_0_501, 0.501)
    struct.pack_into("<d", buf, OFF_CONST_100_0, 100.0)
    struct.pack_into("<d", buf, OFF_CONST_0_5001, 0.5001)
    struct.pack_into("<d", buf, OFF_CONST_0_5, 0.5)
    struct.pack_into("<d", buf, OFF_FPU_IN_R8, 12.5)
    struct.pack_into("<h", buf, OFF_FPU_OUT_I16, 0)

    # Set bits 1, 5, 42, 200 in the 256-bit MS Pascal SET at OFF_SET_ALLOWED
    for elem in (1, 5, 42, 200):
        buf[OFF_SET_ALLOWED + (elem >> 3)] |= 1 << (elem & 7)

    buf[OFF_POLICY_BASE + 0x04] = 1   # territory active
    buf[OFF_POLICY_FLAG] = 0          # DS:0x3B58 cleared initially
    return bytes(buf)


def _patch_int34_to_x87(code: bytes) -> bytes:
    """Simulate Microsoft EMU.LIB runtime patching `CD 34..3B` -> `9B D8..DF`, `CD 3D` -> `90 9B` in RAM."""
    out = bytearray(code)
    i = 0
    while i < len(out) - 1:
        if out[i] == 0xCD and 0x34 <= out[i + 1] <= 0x3B:
            fpu_op = 0xD8 + (out[i + 1] - 0x34)
            out[i] = 0x9B
            out[i + 1] = fpu_op
            i += 2
        elif out[i] == 0xCD and out[i + 1] == 0x3D:
            out[i] = 0x90
            out[i + 1] = 0x9B
            i += 2
        else:
            i += 1
    return bytes(out)


def build_real_rtlink_corpus(out_dir: str | Path) -> dict[str, Any]:
    """Build synthetic real-world RTLink corpus with raw overlays, shared .RTL, E8/EA/idx thunks, relocs & 2 dumps."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    # Resident layout (CS = 0x1000):
    #   0x0000 .. 0x008F : Packed E8/EA/idx8 RTLink thunk table (10 entries * 9B = 90B)
    #   0x0100 .. 0x027F : Resident MS Pascal runtime helpers (LSTRING eq, SET membership, INT 21h display) + entry
    #   0x0280 .. 0x028F : RTLink overlay manager entry stub
    #   0x0300 .. 0x037F : Resident FAR entry function calling through E8/EA/idx thunks
    RT_LSTR_EQ_OFF = 0x0100
    RT_SET_IN_OFF = 0x0140
    RT_DISPLAY_POPUP_OFF = 0x0180
    RES_ENTRY_OFF = 0x0300

    # 1. Assemble Resident MS Pascal runtime helpers
    rt_lstr_eq_code, _ = assemble_16bit(
        """
        push bp
        mov bp, sp
        push si
        push di
        mov si, word ptr [bp + 8]
        mov di, word ptr [bp + 6]
        mov al, byte ptr [si]
        cmp al, byte ptr [di]
        jne l_ne
        xor ch, ch
        mov cl, al
        inc si
        inc di
        cld
        repe cmpsb
        jne l_ne
        mov ax, 1
        jmp l_done
    l_ne:
        xor ax, ax
    l_done:
        pop di
        pop si
        pop bp
        retf 4
        """,
        base_offset=RT_LSTR_EQ_OFF,
    )

    # MS Pascal SET membership helper: `PAS_SET_IN(elem_u8, set_ptr) -> 1 if bit set else 0`
    rt_set_in_code, _ = assemble_16bit(
        """
        push bp
        mov bp, sp
        mov bx, word ptr [bp + 6]
        mov ax, word ptr [bp + 8]
        mov cx, ax
        shr bx, 0
        mov si, ax
        shr si, 3
        and cx, 7
        mov dl, 1
        shl dl, cl
        mov al, byte ptr [bx + si]
        and al, dl
        cmp al, 0
        je set_no
        mov ax, 1
        jmp set_done
    set_no:
        xor ax, ax
    set_done:
        pop bp
        retf 4
        """,
        base_offset=RT_SET_IN_OFF,
    )

    # UI Popup Display wrapper: `show_popup_box(str_offset)`
    rt_display_code, _ = assemble_16bit(
        """
        push bp
        mov bp, sp
        mov dx, word ptr [bp + 6]
        mov ah, 9
        int 0x21
        mov ax, 1
        pop bp
        retf 2
        """,
        base_offset=RT_DISPLAY_POPUP_OFF,
    )

    # 2. Assemble Overlay 1 (RAW inside .EXE after packed root!)
    #    Uses UNPATCHED Microsoft x87 emulator interrupts (`CD 34..3D`)!
    #    - ovl1_round_half_up_501:   trunc(x + 0.501) using INT 39h (fld qword), INT 38h (fadd qword), INT 3Bh (fistp word)
    #    - ovl1_round_cents_5001:    trunc(x * 100.0 + 0.5001) using INT 39h/38h/3Bh
    #    - ovl1_fpu_denormal_rate:   loads REAL8 at DS:0x01C0 and multiplies -> triggers INT 75h on denormal/NaN!
    #
    # Exact unpatched MS EMU.LIB bytes:
    #   fld qword ptr [disp16]   = CD 39 06 <lo> <hi>   (DD /0 -> INT 39h, modrm=0x06)
    #   fadd qword ptr [disp16]  = CD 38 06 <lo> <hi>   (DC /0 -> INT 38h, modrm=0x06)
    #   fmul qword ptr [disp16]  = CD 38 0E <lo> <hi>   (DC /1 -> INT 38h, modrm=0x0E)
    #   fistp word ptr [disp16]  = CD 3B 1E <lo> <hi>   (DF /3 -> INT 3Bh, modrm=0x1E)
    #   fwait                    = CD 3D
    def _u16_db(v: int) -> str:
        return f"0x{v & 0xFF:02X}, 0x{(v >> 8) & 0xFF:02X}"

    ovl1_asm = f"""
    ovl1_round_half_up_501:
        push bp
        mov bp, sp
        db 0xCD, 0x39, 0x06, {_u16_db(OFF_FPU_IN_R8)}
        db 0xCD, 0x38, 0x06, {_u16_db(OFF_CONST_0_501)}
        db 0xCD, 0x3B, 0x1E, {_u16_db(OFF_FPU_OUT_I16)}
        db 0xCD, 0x3D
        mov ax, word ptr [0x{OFF_FPU_OUT_I16:04X}]
        pop bp
        retf

    ovl1_round_cents_5001:
        push bp
        mov bp, sp
        db 0xCD, 0x39, 0x06, {_u16_db(OFF_FPU_IN_R8)}
        db 0xCD, 0x38, 0x0E, {_u16_db(OFF_CONST_100_0)}
        db 0xCD, 0x38, 0x06, {_u16_db(OFF_CONST_0_5001)}
        db 0xCD, 0x3B, 0x1E, {_u16_db(OFF_FPU_OUT_I16)}
        db 0xCD, 0x3D
        mov ax, word ptr [0x{OFF_FPU_OUT_I16:04X}]
        pop bp
        retf

    ovl1_fpu_denormal_rate:
        push bp
        mov bp, sp
        db 0xCD, 0x39, 0x06, {_u16_db(OFF_FPU_IN_R8)}
        db 0xCD, 0x38, 0x0E, {_u16_db(OFF_CONST_100_0)}
        db 0xCD, 0x3B, 0x1E, {_u16_db(OFF_FPU_OUT_I16)}
        db 0xCD, 0x3D
        mov ax, word ptr [0x{OFF_FPU_OUT_I16:04X}]
        pop bp
        retf
    """
    ovl1_code, ovl1_labels = assemble_16bit(ovl1_asm, base_offset=0)

    # 3. Assemble Overlay 2 (RAW inside .EXE after Overlay 1!)
    #    - ovl2_set_exp_flag_indirect: writes DS:0x3B58 via `mov byte ptr [di + 0x20], al` (with DI=0x3B38)
    #    - ovl2_guarded_exp_popup:     guards call to `show_popup_box(OFF_POPUP_STR)` on:
    #                                  state_option (DS:0x0124) == 1 AND company_code (DS:0x0130) in {"HOM", "USF"}
    #    - ovl2_dead_legacy_handler:   DEAD function with ZERO callers and ZERO function pointers!
    #    NOTE: Uses segment word `0x0000` in `call_far 0x0000, ...` with per-overlay relocation fixups -> relocated to 0x1000!
    ovl2_asm = f"""
    ovl2_set_exp_flag_indirect:
        push bp
        mov bp, sp
        mov al, byte ptr [bp + 6]
        mov byte ptr [di + 0x20], al
        xor ah, ah
        pop bp
        retf 2

    ovl2_guarded_exp_popup:
        push bp
        mov bp, sp
        mov al, byte ptr [0x{OFF_STATE_OPT:04X}]
        cmp al, 1
        jne popup_skip
        push 0x{OFF_COMPANY_CODE:04X}
        push 0x{OFF_LSTR_HOM:04X}
        call_far 0x0000, 0x{RT_LSTR_EQ_OFF:04X}
        cmp ax, 1
        je popup_show
        push 0x{OFF_COMPANY_CODE:04X}
        push 0x{OFF_LSTR_USF:04X}
        call_far 0x0000, 0x{RT_LSTR_EQ_OFF:04X}
        cmp ax, 1
        jne popup_skip
    popup_show:
        push 0x{OFF_POPUP_STR:04X}
        call_far 0x0000, 0x{RT_DISPLAY_POPUP_OFF:04X}
        mov ax, 1
        jmp popup_done
    popup_skip:
        xor ax, ax
    popup_done:
        pop bp
        retf

    ovl2_dead_legacy_handler:
        push bp
        mov bp, sp
        mov ax, 0x0BAD
        pop bp
        retf
    """
    ovl2_code_unreloc, ovl2_labels = assemble_16bit(ovl2_asm, base_offset=0)
    # Collect per-overlay relocation offsets for every `call_far 0x0000, ...` (opcode 9A off16 seg16 -> seg16 at +3)
    ovl2_relocs: list[RelocationEntry] = []
    pos = 0
    while True:
        idx = ovl2_code_unreloc.find(b"\x9A", pos)
        if idx < 0:
            break
        if idx + 5 <= len(ovl2_code_unreloc) and struct.unpack_from("<H", ovl2_code_unreloc, idx + 3)[0] == 0:
            ovl2_relocs.append(RelocationEntry(offset=idx + 3, segment=0))
        pos = idx + 1

    # 4. Assemble Overlay 3 (stored RAW inside separate shared `.RTL` runtime library `shared_rt.rtl`!)
    #    - ovl3_rtl_orchestrator: FAR caller in `.RTL` that calls Overlay 1 & Overlay 2 through E8/EA/idx thunks
    #                             AND calls `PAS_SET_IN` (relocated far call to resident!)
    #    - ovl3_nested_outer & ovl3_nested_inner: Nested MS Pascal procedure passing static link at [bp+6] -> ss:[bx-2]
    THUNK_OVL1_ROUND_501 = 0 * 9
    THUNK_OVL1_ROUND_5001 = 1 * 9
    THUNK_OVL1_DENORMAL = 2 * 9
    THUNK_OVL2_SET_FLAG = 3 * 9
    THUNK_OVL2_GUARDED_POPUP = 4 * 9
    THUNK_OVL3_ORCHESTRATOR = 5 * 9
    THUNK_OVL3_NESTED_OUTER = 6 * 9
    THUNK_OVL3_CHECK_SET = 7 * 9

    ovl3_asm = f"""
    ovl3_rtl_orchestrator:
        push bp
        mov bp, sp
        sub sp, 2
        call_far 0x0000, 0x{THUNK_OVL1_ROUND_501:04X}
        mov word ptr [bp - 2], ax
        mov di, 0x{OFF_POLICY_BASE:04X}
        push 1
        call_far 0x0000, 0x{THUNK_OVL2_SET_FLAG:04X}
        call_far 0x0000, 0x{THUNK_OVL2_GUARDED_POPUP:04X}
        add ax, word ptr [bp - 2]
        mov sp, bp
        pop bp
        retf

    ovl3_nested_outer:
        push bp
        mov bp, sp
        sub sp, 2
        mov ax, word ptr [bp + 8]
        add ax, 100
        mov word ptr [bp - 2], ax
        push word ptr [bp + 6]
        push bp
        call_far 0x{OVERLAY_SEG:04X}, ovl3_nested_inner
        mov sp, bp
        pop bp
        retf 4

    ovl3_nested_inner:
        push bp
        mov bp, sp
        mov bx, word ptr [bp + 6]
        mov ax, word ptr ss:[bx - 2]
        add ax, word ptr [bp + 8]
        pop bp
        retf 4

    ovl3_check_class_in_set:
        push bp
        mov bp, sp
        push word ptr [bp + 6]
        push 0x{OFF_SET_ALLOWED:04X}
        call_far 0x0000, 0x{RT_SET_IN_OFF:04X}
        pop bp
        retf 2
    """
    ovl3_code_unreloc, ovl3_labels = assemble_16bit(ovl3_asm, base_offset=0)
    ovl3_relocs: list[RelocationEntry] = []
    pos = 0
    while True:
        idx = ovl3_code_unreloc.find(b"\x9A", pos)
        if idx < 0:
            break
        if idx + 5 <= len(ovl3_code_unreloc) and struct.unpack_from("<H", ovl3_code_unreloc, idx + 3)[0] == 0:
            ovl3_relocs.append(RelocationEntry(offset=idx + 3, segment=0))
        pos = idx + 1

    # 5. Build packed `E8 rel16; EA off16 seg16; idx(1B)` RTLink Thunk Table at 0x0000
    thunk_specs = [
        (1, ovl1_labels["ovl1_round_half_up_501"]),
        (1, ovl1_labels["ovl1_round_cents_5001"]),
        (1, ovl1_labels["ovl1_fpu_denormal_rate"]),
        (2, ovl2_labels["ovl2_set_exp_flag_indirect"]),
        (2, ovl2_labels["ovl2_guarded_exp_popup"]),
        (3, ovl3_labels["ovl3_rtl_orchestrator"]),
        (3, ovl3_labels["ovl3_nested_outer"]),
        (3, ovl3_labels["ovl3_check_class_in_set"]),
    ]
    thunk_blob = bytearray()
    for i, (ovl_id, tgt_off) in enumerate(thunk_specs):
        entry_off = i * 9
        thunk_blob.extend(
            build_rtlink_e8_ea_thunk(
                entry_offset=entry_off,
                manager_offset=RTLINK_MGR_OFF,
                target_offset=tgt_off,
                target_seg=OVERLAY_SEG,
                overlay_id=ovl_id,
                idx_size=1,
            )
        )

    # 6. Assemble Resident Entry Function (`resident_main_entry`) calling into Overlay 3 via E8/EA/idx thunk
    res_entry_code, _ = assemble_16bit(
        f"""
        push bp
        mov bp, sp
        call_far 0x{LOAD_SEG:04X}, 0x{THUNK_OVL3_ORCHESTRATOR:04X}
        pop bp
        retf
        """,
        base_offset=RES_ENTRY_OFF,
    )

    # Build unpacked resident segment buffer (0x0400 bytes)
    res_buf = bytearray(0x0400)
    res_buf[0 : len(thunk_blob)] = thunk_blob
    res_buf[RT_LSTR_EQ_OFF : RT_LSTR_EQ_OFF + len(rt_lstr_eq_code)] = rt_lstr_eq_code
    res_buf[RT_SET_IN_OFF : RT_SET_IN_OFF + len(rt_set_in_code)] = rt_set_in_code
    res_buf[RT_DISPLAY_POPUP_OFF : RT_DISPLAY_POPUP_OFF + len(rt_display_code)] = rt_display_code
    res_buf[RTLINK_MGR_OFF : RTLINK_MGR_OFF + 2] = b"\x90\xCB"  # dummy manager stub (hooked in Unicorn)
    res_buf[RES_ENTRY_OFF : RES_ENTRY_OFF + len(res_entry_code)] = res_entry_code
    resident_unpacked = bytes(res_buf)

    data_bytes = _build_data_segment()

    # 7. Write PACKED ROOT `.EXE` (`app_rtlink.exe`) with RAW Overlay 1 & Overlay 2 appended after MZ!
    #    Root uses an unknown custom packer marker + high-entropy payload -> detected as "packed, use a dump"!
    rng = random.Random(1988)
    packed_root_payload = b"CUSTOMPK" + bytes(rng.randrange(256) for _ in range(1024))
    mz_only = build_mz_executable(code_image=packed_root_payload, initial_cs=0, initial_ip=0)
    # Pad to 16-byte paragraph boundary before RAW overlays
    pad1 = (16 - (len(mz_only) % 16)) % 16
    ovl1_file_off = len(mz_only) + pad1
    ovl1_padded = ovl1_code.ljust(((len(ovl1_code) + 15) // 16) * 16, b"\x00")
    ovl2_file_off = ovl1_file_off + len(ovl1_padded)
    ovl2_padded = ovl2_code_unreloc.ljust(((len(ovl2_code_unreloc) + 15) // 16) * 16, b"\x00")
    ovl2_reloc_file_off = ovl2_file_off + len(ovl2_padded)
    ovl2_reloc_blob = encode_overlay_reloc_table(ovl2_relocs)

    exe_bytes = mz_only + (b"\x00" * pad1) + ovl1_padded + ovl2_padded + ovl2_reloc_blob
    exe_path = out / "app_rtlink.exe"
    exe_path.write_bytes(exe_bytes)

    # 8. Write separate shared `.RTL` runtime library (`shared_rt.rtl`) with RAW Overlay 3 + its reloc table!
    rtl_header = b"RTL_LIB_HDR\x00\x00\x00\x00\x00"  # 16 bytes
    ovl3_file_off = len(rtl_header)
    ovl3_padded = ovl3_code_unreloc.ljust(((len(ovl3_code_unreloc) + 15) // 16) * 16, b"\x00")
    ovl3_reloc_file_off = ovl3_file_off + len(ovl3_padded)
    ovl3_reloc_blob = encode_overlay_reloc_table(ovl3_relocs)
    rtl_path = out / "shared_rt.rtl"
    rtl_path.write_bytes(rtl_header + ovl3_padded + ovl3_reloc_blob)

    # Write per-overlay relocation table index sidecar (`app_rtlink.relocs.json`)
    relocs_sidecar = {
        "1": {"source_file": exe_path.name, "code_size": len(ovl1_code), "relocations": []},
        "2": {"source_file": exe_path.name, "code_size": len(ovl2_code_unreloc), "reloc_file_offset": f"0x{ovl2_reloc_file_off:X}"},
        "3": {"source_file": rtl_path.name, "code_size": len(ovl3_code_unreloc), "reloc_file_offset": f"0x{ovl3_reloc_file_off:X}"},
    }
    exe_path.with_suffix(".relocs.json").write_text(json.dumps(relocs_sidecar, indent=2), encoding="utf-8")

    # 9. Write TWO 1 MiB DOSBox-X raw linear memory dumps (`dump1.bin` & `dump2.bin`)
    #    - dump1.bin: Overlay 1 is resident at 0x3000:0000 (with RUNTIME-PATCHED x87 opcodes `9B D8..DF`!)
    #    - dump2.bin: Overlay 2 is resident at 0x3000:0000 (with RELOCATED segment fixups `0x1000`!)
    dump1 = bytearray(0x10_0000)
    dump1[LOAD_SEG << 4 : (LOAD_SEG << 4) + len(resident_unpacked)] = resident_unpacked
    dump1[DATA_SEG << 4 : (DATA_SEG << 4) + len(data_bytes)] = data_bytes
    ovl1_patched_ram = _patch_int34_to_x87(ovl1_code)
    dump1[OVERLAY_SEG << 4 : (OVERLAY_SEG << 4) + len(ovl1_patched_ram)] = ovl1_patched_ram
    dump1_path = out / "dump1.bin"
    dump1_path.write_bytes(bytes(dump1))

    dump2 = bytearray(0x10_0000)
    dump2[LOAD_SEG << 4 : (LOAD_SEG << 4) + len(resident_unpacked)] = resident_unpacked
    dump2[DATA_SEG << 4 : (DATA_SEG << 4) + len(data_bytes)] = data_bytes
    ovl2_reloc_ram = apply_overlay_relocations(ovl2_code_unreloc, ovl2_relocs, LOAD_SEG)
    dump2[OVERLAY_SEG << 4 : (OVERLAY_SEG << 4) + len(ovl2_reloc_ram)] = ovl2_reloc_ram
    dump2_path = out / "dump2.bin"
    dump2_path.write_bytes(bytes(dump2))

    # 10. Write synthetic DOSBox-X debugger watch log and import into canonical JSONL trace!
    #     Find exact offset of `mov byte ptr [di + 0x20], al` inside ovl2_set_exp_flag_indirect
    mov_di20_off = ovl2_code_unreloc.find(b"\x88\x45\x20")
    assert mov_di20_off >= 0
    dosbox_log = (
        "# DOSBox-X debugger memory watch log (synthetic)\n"
        f"seq=41 3000:{mov_di20_off:04X} mov byte [di+20],al DS:3B58=01 W DI=3B38 DS=2000 ES=2000 SS=5000 AX=0001\n"
        f"seq=42 3000:{ovl2_labels['ovl2_guarded_exp_popup']:04X} R 2000:0124 size=1 val=0x01 DS=2000\n"
    )
    dosbox_log_path = out / "dosbox_watch.log"
    dosbox_log_path.write_text(dosbox_log, encoding="utf-8")
    trace_jsonl_path = out / "watch_trace.jsonl"
    import_dosbox_x_log(dosbox_log_path, trace_jsonl_path, dump_id="dump2")

    # 11. Symbols / struct map JSON (describing data fields + human-readable names)
    symbols = {
        "PAS_LSTR_EQ": {"kind": "code", "overlay_id": None, "offset": f"0x{RT_LSTR_EQ_OFF:04X}"},
        "PAS_SET_IN": {"kind": "code", "overlay_id": None, "offset": f"0x{RT_SET_IN_OFF:04X}"},
        "show_popup_box": {"kind": "code", "overlay_id": None, "offset": f"0x{RT_DISPLAY_POPUP_OFF:04X}"},
        "resident_main_entry": {"kind": "code", "overlay_id": None, "offset": f"0x{RES_ENTRY_OFF:04X}"},
        "ovl1_round_half_up_501": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_round_half_up_501']:04X}"},
        "ovl1_round_cents_5001": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_round_cents_5001']:04X}"},
        "ovl1_fpu_denormal_rate": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_fpu_denormal_rate']:04X}"},
        "ovl2_set_exp_flag_indirect": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_set_exp_flag_indirect']:04X}"},
        "ovl2_guarded_exp_popup": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_guarded_exp_popup']:04X}"},
        "ovl2_dead_legacy_handler": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_dead_legacy_handler']:04X}"},
        "ovl3_rtl_orchestrator": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_rtl_orchestrator']:04X}"},
        "ovl3_nested_outer": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_nested_outer']:04X}"},
        "ovl3_nested_inner": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_nested_inner']:04X}"},
        "ovl3_check_class_in_set": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_check_class_in_set']:04X}"},
        # Struct/Data field map
        "state_option": {"kind": "data", "offset": f"0x{OFF_STATE_OPT:04X}", "struct": "StateCfg", "field": "state_option"},
        "company_code": {"kind": "data", "offset": f"0x{OFF_COMPANY_CODE:04X}", "struct": "PolicyHdr", "field": "company_code"},
        "fpu_input_r8": {"kind": "data", "offset": f"0x{OFF_FPU_IN_R8:04X}", "struct": "RatingWork", "field": "fpu_input_r8"},
        "fpu_output_i16": {"kind": "data", "offset": f"0x{OFF_FPU_OUT_I16:04X}", "struct": "RatingWork", "field": "fpu_output_i16"},
        "PolicyRec_exp_rating_flag": {"kind": "data", "offset": f"0x{OFF_POLICY_FLAG:04X}", "struct": "PolicyRec", "field": "exp_rating_flag"},
    }
    sym_path = out / "symbols.json"
    sym_path.write_text(json.dumps(symbols, indent=2), encoding="utf-8")

    # 12. Run our Automatic Manifest Generator (`build_manifest_from_dumps`)!
    manifest_dir = out / "auto_manifest"
    build_res = build_manifest_from_dumps(
        dumps=[
            DumpSpec("dump1", dump1_path, cs=LOAD_SEG, ds=DATA_SEG, ss=STACK_SEG, resident_size=0x400, data_size=0x4000),
            DumpSpec("dump2", dump2_path, cs=LOAD_SEG, ds=DATA_SEG, ss=STACK_SEG, resident_size=0x400, data_size=0x4000),
        ],
        exe_path=exe_path,
        rtl_paths=[rtl_path],
        out_dir=manifest_dir,
        candidate_overlay_segments=[OVERLAY_SEG],
        symbols_path=sym_path,
        trace_file=os.path.relpath(trace_jsonl_path, manifest_dir),
    )

    # Also set entry_point in generated manifest to resident_main_entry (0x0300)
    mpath = Path(build_res["manifest_path"])
    mdata = json.loads(mpath.read_text(encoding="utf-8"))
    mdata["entry_point"] = {"segment": f"0x{LOAD_SEG:04X}", "offset": f"0x{RES_ENTRY_OFF:04X}"}
    mpath.write_text(json.dumps(mdata, indent=2), encoding="utf-8")

    return {
        "out_dir": str(out),
        "exe_path": str(exe_path),
        "rtl_path": str(rtl_path),
        "dump1_path": str(dump1_path),
        "dump2_path": str(dump2_path),
        "manifest_path": str(mpath),
        "trace_jsonl_path": str(trace_jsonl_path),
        "dosbox_log_path": str(dosbox_log_path),
        "expected_file_offsets": {
            1: ovl1_file_off,
            2: ovl2_file_off,
            3: ovl3_file_off,
        },
        "build_result": build_res,
    }


if __name__ == "__main__":
    res = build_real_rtlink_corpus(Path(__file__).parent / "generated" / "real_rtlink")
    print(json.dumps(res["build_result"], indent=2))
