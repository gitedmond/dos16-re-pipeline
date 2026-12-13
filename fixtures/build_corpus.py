"""Generates a realistic 16-bit DOS MZ + RTLink Overlay + 1988 MS Pascal test corpus."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

from dos16re.ingest.mz import build_mz_executable, pack_mz_with_zpk1
from dos16re.ingest.rtlink import build_rtlink_overlay_container
from dos16re.models import OverlayDescriptor, RelocationEntry
from fixtures.asm16 import assemble_16bit, verify_disasm_16bit

LOAD_SEG = 0x1000
DATA_SEG = 0x2000
OVERLAY_SEG = 0x3000  # All 3 overlays intentionally share 0x3000 (overlapping runtime pool!)

# Data segment offsets
DATA_TX_LSTR = 0x0010        # LSTRING "\x02TX"
DATA_CA_LSTR = 0x0018        # LSTRING "\x02CA"
DATA_NY_LSTR = 0x0020        # LSTRING "\x02NY"
DATA_POPUP_LSTR = 0x0030     # LSTRING "Experience Rating Plan not available"
DATA_GLOBAL_FACTOR = 0x0080  # int16 global default surcharge (25)
DATA_POLICY_REC = 0x0100     # PolicyRec struct base (size 0x40)
#   +0x04: territory_code (int16)
#   +0x08: base_premium (int16)
#   +0x20: exp_rating_flag (uint8)  <-- matches the classic [di+0x20] indirect write!


def _build_data_segment() -> bytes:
    buf = bytearray(0x0200)

    def _put_lstr(off: int, s: str) -> None:
        raw = s.encode("ascii")
        buf[off] = len(raw)
        buf[off + 1 : off + 1 + len(raw)] = raw

    _put_lstr(DATA_TX_LSTR, "TX")
    _put_lstr(DATA_CA_LSTR, "CA")
    _put_lstr(DATA_NY_LSTR, "NY")
    _put_lstr(DATA_POPUP_LSTR, "Experience Rating Plan not available")
    struct.pack_into("<h", buf, DATA_GLOBAL_FACTOR, 25)

    # Default PolicyRec at 0x0100
    struct.pack_into("<h", buf, DATA_POLICY_REC + 0x04, 1)      # territory_code = 1
    struct.pack_into("<h", buf, DATA_POLICY_REC + 0x08, 3500)   # base_premium = 3500
    buf[DATA_POLICY_REC + 0x20] = 0                              # exp_rating_flag = 0
    return bytes(buf)


def build_corpus(out_dir: str | Path) -> dict[str, Any]:
    """Assemble and write the full 16-bit DOS + RTLink + MS Pascal test corpus."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dump_dir = out / "live_dump"
    dump_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # 1. Pre-assign Resident Runtime Helper offsets (after thunk table at 0x0000..0x007F)
    # ------------------------------------------------------------------
    # Thunk table slots (5 bytes each starting at 0x0000):
    #   slot 0 (0x0000): ovl1_calc_base_rate
    #   slot 1 (0x0005): ovl1_calc_experience_mod
    #   slot 2 (0x000A): ovl1_sum_schedule_loop
    #   slot 3 (0x000F): ovl1_dispatch_state_factor
    #   slot 4 (0x0014): ovl2_apply_real4_surcharge
    #   slot 5 (0x0019): ovl2_check_exp_rating_flag
    #   slot 6 (0x001E): ovl2_check_state_lstring
    #   slot 7 (0x0023): ovl2_nested_adjust_outer
    #   slot 8 (0x0028): ovl3_cross_overlay_quote
    #   slot 9 (0x002D): ovl3_clamp_and_deductible
    #   slot 10 (0x0032): ovl3_multi_tier_loop
    THUNK_OVL1_BASE_RATE = 0x0000
    THUNK_OVL1_EXP_MOD = 0x0005
    THUNK_OVL1_SUM_LOOP = 0x000A
    THUNK_OVL1_DISPATCH_STATE = 0x000F
    THUNK_OVL2_REAL4_SURCHARGE = 0x0014
    THUNK_OVL2_CHECK_EXP_FLAG = 0x0019
    THUNK_OVL2_CHECK_STATE_LSTR = 0x001E
    THUNK_OVL2_NESTED_OUTER = 0x0023
    THUNK_OVL3_CROSS_QUOTE = 0x0028
    THUNK_OVL3_CLAMP_DEDUCT = 0x002D
    THUNK_OVL3_MULTI_TIER = 0x0032
    THUNK_END = 0x0040

    # Assemble MS Pascal Runtime Helpers in Resident starting at 0x0040
    rt_asm = """
    PAS_R4_ADD:
        push bp
        mov bp, sp
        mov al, 1
        int 0x34
        pop bp
        retf 8

    PAS_R4_SUB:
        push bp
        mov bp, sp
        mov al, 2
        int 0x34
        pop bp
        retf 8

    PAS_R4_MUL:
        push bp
        mov bp, sp
        mov al, 3
        int 0x34
        pop bp
        retf 8

    PAS_R4_ROUND:
        push bp
        mov bp, sp
        mov al, 5
        int 0x34
        pop bp
        retf 4

    PAS_LSTR_LEN:
        push bp
        mov bp, sp
        mov si, word ptr [bp + 6]
        mov al, byte ptr [si]
        xor ah, ah
        pop bp
        retf 2

    PAS_LSTR_EQ:
        push bp
        mov bp, sp
        push si
        push di
        mov si, word ptr [bp + 8]
        mov di, word ptr [bp + 6]
        mov al, byte ptr [si]
        cmp al, byte ptr [di]
        jne lstr_ne
        xor ch, ch
        mov cl, al
        inc si
        inc di
        cld
        repe cmpsb
        jne lstr_ne
        mov ax, 1
        jmp lstr_done
    lstr_ne:
        xor ax, ax
    lstr_done:
        pop di
        pop si
        pop bp
        retf 4

    DOS_INT21_PRINT:
        push bp
        mov bp, sp
        mov dx, word ptr [bp + 6]
        mov ah, 9
        int 0x21
        pop bp
        retf 2
    """
    rt_code, rt_labels = assemble_16bit(rt_asm, base_offset=THUNK_END)

    # ------------------------------------------------------------------
    # 2. Assemble Overlay 1 (runtime_segment = 0x3000, pool 0)
    # ------------------------------------------------------------------
    ovl1_asm = """
    ovl1_calc_base_rate:
        push bp
        mov bp, sp
        mov ax, word ptr [bp + 8]
        mov cx, word ptr [bp + 6]
        cmp cx, 2
        jg tier_high
        cmp cx, 1
        je tier_mid
        imul ax, 3
        add ax, 100
        jmp base_done
    tier_mid:
        imul ax, 5
        add ax, 250
        jmp base_done
    tier_high:
        imul ax, 8
        add ax, 500
    base_done:
        pop bp
        retf 4

    ovl1_calc_experience_mod:
        push bp
        mov bp, sp
        mov cx, word ptr [bp + 6]
        cmp cx, 0
        jle exp_zero
        mov ax, word ptr [bp + 8]
        imul ax, 100
        mov bx, cx
        sar bx, 1
        add ax, bx
        cwd
        idiv cx
        jmp exp_done
    exp_zero:
        mov ax, 100
    exp_done:
        pop bp
        retf 4

    ovl1_sum_schedule_loop:
        push bp
        mov bp, sp
        sub sp, 4
        mov word ptr [bp - 2], 0
        mov word ptr [bp - 4], 0
    sum_loop:
        mov ax, word ptr [bp - 4]
        cmp ax, word ptr [bp + 8]
        jge sum_done
        mov ax, word ptr [bp - 2]
        add ax, word ptr [bp + 6]
        mov word ptr [bp - 2], ax
        cmp ax, 5000
        jge sum_cap
        inc word ptr [bp - 4]
        jmp sum_loop
    sum_cap:
        mov word ptr [bp - 2], 5000
    sum_done:
        mov ax, word ptr [bp - 2]
        mov sp, bp
        pop bp
        retf 4

    ovl1_dispatch_state_factor:
        push bp
        mov bp, sp
        mov ax, word ptr [bp + 6]
        cmp ax, 1
        je st_tx
        cmp ax, 2
        je st_ca
        cmp ax, 3
        je st_ny
        cmp ax, 4
        je st_fl
        mov ax, 100
        jmp st_done
    st_tx:
        mov ax, 115
        jmp st_done
    st_ca:
        mov ax, 125
        jmp st_done
    st_ny:
        mov ax, 130
        jmp st_done
    st_fl:
        mov ax, 105
    st_done:
        pop bp
        retf 2
    """
    ovl1_code, ovl1_labels = assemble_16bit(ovl1_asm, base_offset=0)
    verify_disasm_16bit(ovl1_code)

    # ------------------------------------------------------------------
    # 3. Assemble Overlay 2 (runtime_segment = 0x3000 [OVERLAPS OVL1!], pool 0)
    # ------------------------------------------------------------------
    # IEEE-754 float32 for 12.5f = 0x41480000 (hi=0x4148, lo=0x0000)
    ovl2_asm = f"""
    ovl2_apply_real4_surcharge:
        push bp
        mov bp, sp
        push word ptr [bp + 12]
        push word ptr [bp + 10]
        push word ptr [bp + 8]
        push word ptr [bp + 6]
        call_far 0x{LOAD_SEG:04X}, 0x{rt_labels['PAS_R4_MUL']:04X}
        push dx
        push ax
        push 0x4148
        push 0x0000
        call_far 0x{LOAD_SEG:04X}, 0x{rt_labels['PAS_R4_ADD']:04X}
        push dx
        push ax
        call_far 0x{LOAD_SEG:04X}, 0x{rt_labels['PAS_R4_ROUND']:04X}
        pop bp
        retf 8

    ovl2_check_exp_rating_flag:
        push bp
        mov bp, sp
        mov ax, word ptr [bp + 8]
        cmp ax, 1
        jne exp_avail
        mov cx, word ptr [bp + 6]
        cmp cx, 5000
        jge exp_avail
        mov dx, word ptr [di + 4]
        cmp dx, 0
        jle exp_avail
        mov byte ptr [di + 0x20], 1
        mov ax, 1
        jmp exp_flag_done
    exp_avail:
        mov byte ptr [di + 0x20], 0
        xor ax, ax
    exp_flag_done:
        pop bp
        retf 4

    ovl2_check_state_lstring:
        push bp
        mov bp, sp
        push word ptr [bp + 6]
        push 0x{DATA_TX_LSTR:04X}
        call_far 0x{LOAD_SEG:04X}, 0x{rt_labels['PAS_LSTR_EQ']:04X}
        cmp ax, 1
        je is_tx_str
        push word ptr [bp + 6]
        call_far 0x{LOAD_SEG:04X}, 0x{rt_labels['PAS_LSTR_LEN']:04X}
        cmp ax, 2
        je is_other_two
        xor ax, ax
        jmp lstr_chk_done
    is_tx_str:
        mov ax, 1
        jmp lstr_chk_done
    is_other_two:
        mov ax, 2
    lstr_chk_done:
        pop bp
        retf 2

    ovl2_nested_adjust_outer:
        push bp
        mov bp, sp
        sub sp, 2
        mov ax, word ptr [bp + 8]
        add ax, 50
        mov word ptr [bp - 2], ax
        push word ptr [bp + 6]
        push bp
        call_far 0x{OVERLAY_SEG:04X}, ovl2_nested_adjust_inner
        mov sp, bp
        pop bp
        retf 4

    ovl2_nested_adjust_inner:
        push bp
        mov bp, sp
        mov bx, word ptr [bp + 6]
        mov ax, word ptr ss:[bx - 2]
        mov cx, word ptr [bp + 8]
        shl cx, 1
        add ax, cx
        pop bp
        retf 4
    """
    ovl2_code, ovl2_labels = assemble_16bit(ovl2_asm, base_offset=0)
    verify_disasm_16bit(ovl2_code)

    # ------------------------------------------------------------------
    # 4. Assemble Overlay 3 (runtime_segment = 0x3000 [OVERLAPS OVL1 & OVL2!], pool 0)
    # ------------------------------------------------------------------
    ovl3_asm = f"""
    ovl3_cross_overlay_quote:
        push bp
        mov bp, sp
        sub sp, 4
        push word ptr [bp + 8]
        push 1
        call_far 0x{LOAD_SEG:04X}, 0x{THUNK_OVL1_BASE_RATE:04X}
        mov word ptr [bp - 2], ax
        push word ptr [bp + 6]
        call_far 0x{LOAD_SEG:04X}, 0x{THUNK_OVL1_DISPATCH_STATE:04X}
        mov word ptr [bp - 4], ax
        mov ax, word ptr [bp - 2]
        imul ax, word ptr [bp - 4]
        add ax, 50
        mov cx, 100
        cwd
        idiv cx
        mov sp, bp
        pop bp
        retf 4

    ovl3_clamp_and_deductible:
        push bp
        mov bp, sp
        mov ax, word ptr [bp + 10]
        mov bx, word ptr [bp + 8]
        mov cx, word ptr [bp + 6]
        test cx, 4
        je skip_deduct
        sub ax, 200
    skip_deduct:
        cmp ax, bx
        jge check_upper
        mov ax, bx
    check_upper:
        cmp ax, 10000
        jle clamp_done
        mov ax, 10000
    clamp_done:
        pop bp
        retf 6

    ovl3_multi_tier_loop:
        push bp
        mov bp, sp
        sub sp, 4
        mov word ptr [bp - 2], 0
        mov cx, word ptr [bp + 8]
        cmp cx, 0
        jle mt_done
    mt_loop:
        mov ax, word ptr [bp + 6]
        shr ax, 1
        add word ptr [bp - 2], ax
        add word ptr [bp - 2], cx
        dec cx
        cmp cx, 0
        jg mt_loop
    mt_done:
        mov ax, word ptr [bp - 2]
        mov sp, bp
        pop bp
        retf 4
    """
    ovl3_code, ovl3_labels = assemble_16bit(ovl3_asm, base_offset=0)
    verify_disasm_16bit(ovl3_code)

    # ------------------------------------------------------------------
    # 5. Assemble Resident Thunk Table + Top-Level Resident Entry Function
    # ------------------------------------------------------------------
    thunk_asm = f"""
        int3f 1, 0x{ovl1_labels['ovl1_calc_base_rate']:04X}
        int3f 1, 0x{ovl1_labels['ovl1_calc_experience_mod']:04X}
        int3f 1, 0x{ovl1_labels['ovl1_sum_schedule_loop']:04X}
        int3f 1, 0x{ovl1_labels['ovl1_dispatch_state_factor']:04X}
        int3f 2, 0x{ovl2_labels['ovl2_apply_real4_surcharge']:04X}
        int3f 2, 0x{ovl2_labels['ovl2_check_exp_rating_flag']:04X}
        int3f 2, 0x{ovl2_labels['ovl2_check_state_lstring']:04X}
        int3f 2, 0x{ovl2_labels['ovl2_nested_adjust_outer']:04X}
        int3f 3, 0x{ovl3_labels['ovl3_cross_overlay_quote']:04X}
        int3f 3, 0x{ovl3_labels['ovl3_clamp_and_deductible']:04X}
        int3f 3, 0x{ovl3_labels['ovl3_multi_tier_loop']:04X}
    """
    thunk_bytes, _ = assemble_16bit(thunk_asm, base_offset=0)
    assert len(thunk_bytes) <= THUNK_END
    thunk_padded = thunk_bytes.ljust(THUNK_END, b"\x90")

    res_entry_off = THUNK_END + len(rt_code)
    res_entry_asm = f"""
    resident_quote_pipeline:
        push bp
        mov bp, sp
        sub sp, 2
        push word ptr [bp + 8]
        push word ptr [bp + 6]
        call_far 0x{LOAD_SEG:04X}, 0x{THUNK_OVL3_CROSS_QUOTE:04X}
        mov word ptr [bp - 2], ax
        mov di, 0x{DATA_POLICY_REC:04X}
        push word ptr [bp + 6]
        push ax
        call_far 0x{LOAD_SEG:04X}, 0x{THUNK_OVL2_CHECK_EXP_FLAG:04X}
        cmp ax, 1
        jne quote_ret
        add word ptr [bp - 2], 75
    quote_ret:
        mov ax, word ptr [bp - 2]
        mov sp, bp
        pop bp
        retf 4
    """
    res_entry_code, res_entry_labels = assemble_16bit(res_entry_asm, base_offset=res_entry_off)
    resident_code = thunk_padded + rt_code + res_entry_code
    # Pad resident code to 16-byte paragraph boundary before appending data segment
    pad_len = (16 - (len(resident_code) % 16)) % 16
    resident_code_padded = resident_code + (b"\x00" * pad_len)
    verify_disasm_16bit(resident_code_padded, skip_ranges=[(0, THUNK_END)])

    data_bytes = _build_data_segment()
    full_mz_image = resident_code_padded + data_bytes

    # ------------------------------------------------------------------
    # 6. Build RTLink Overlay Container and Unpacked + Packed DOS MZ EXEs
    # ------------------------------------------------------------------
    overlays = [
        OverlayDescriptor(
            overlay_id=1,
            name="ovl1_rating_core",
            pool_id=0,
            runtime_segment=OVERLAY_SEG,
            file_offset=0,
            size=len(ovl1_code),
            code=ovl1_code,
            entry_points=[
                ovl1_labels["ovl1_calc_base_rate"],
                ovl1_labels["ovl1_calc_experience_mod"],
                ovl1_labels["ovl1_sum_schedule_loop"],
                ovl1_labels["ovl1_dispatch_state_factor"],
            ],
        ),
        OverlayDescriptor(
            overlay_id=2,
            name="ovl2_pascal_rules",
            pool_id=0,
            runtime_segment=OVERLAY_SEG,
            file_offset=0,
            size=len(ovl2_code),
            code=ovl2_code,
            entry_points=[
                ovl2_labels["ovl2_apply_real4_surcharge"],
                ovl2_labels["ovl2_check_exp_rating_flag"],
                ovl2_labels["ovl2_check_state_lstring"],
                ovl2_labels["ovl2_nested_adjust_outer"],
                ovl2_labels["ovl2_nested_adjust_inner"],
            ],
        ),
        OverlayDescriptor(
            overlay_id=3,
            name="ovl3_quote_orchestrator",
            pool_id=0,
            runtime_segment=OVERLAY_SEG,
            file_offset=0,
            size=len(ovl3_code),
            code=ovl3_code,
            entry_points=[
                ovl3_labels["ovl3_cross_overlay_quote"],
                ovl3_labels["ovl3_clamp_and_deductible"],
                ovl3_labels["ovl3_multi_tier_loop"],
            ],
        ),
    ]
    rtlink_blob = build_rtlink_overlay_container(overlays)

    # Find the segment word inside the first `call_far 0x1000, ...` in resident_quote_pipeline
    # Zero it pre-relocation and register an authentic DOS MZ relocation entry so load_segment=0x1000 fixes it up!
    res_buf = bytearray(full_mz_image)
    call_far_idx = res_buf.find(b"\x9A", res_entry_off)
    relocs: list[RelocationEntry] = []
    if call_far_idx >= 0:
        seg_word_off = call_far_idx + 3
        orig_seg = struct.unpack_from("<H", res_buf, seg_word_off)[0]
        struct.pack_into("<H", res_buf, seg_word_off, (orig_seg - LOAD_SEG) & 0xFFFF)
        relocs.append(RelocationEntry(offset=seg_word_off, segment=0))

    unpacked_exe = build_mz_executable(
        code_image=bytes(res_buf),
        initial_cs=0,
        initial_ip=res_entry_labels["resident_quote_pipeline"],
        initial_ss=0x4000,
        initial_sp=0x8000,
        relocations=relocs,
        trailing_data=rtlink_blob,
    )
    packed_exe = pack_mz_with_zpk1(unpacked_exe)

    exe_path = out / "legacy_rating.exe"
    packed_path = out / "legacy_rating_packed.exe"
    exe_path.write_bytes(unpacked_exe)
    packed_path.write_bytes(packed_exe)

    symbols = {
        # Code symbols (optional metadata; runtime helpers are also auto-recognized without symbols!)
        "resident_quote_pipeline": {"kind": "code", "overlay_id": None, "offset": f"0x{res_entry_labels['resident_quote_pipeline']:04X}"},
        "ovl1_calc_base_rate": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_calc_base_rate']:04X}"},
        "ovl1_calc_experience_mod": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_calc_experience_mod']:04X}"},
        "ovl1_sum_schedule_loop": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_sum_schedule_loop']:04X}"},
        "ovl1_dispatch_state_factor": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_labels['ovl1_dispatch_state_factor']:04X}"},
        "ovl2_apply_real4_surcharge": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_apply_real4_surcharge']:04X}"},
        "ovl2_check_exp_rating_flag": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_check_exp_rating_flag']:04X}"},
        "ovl2_check_state_lstring": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_check_state_lstring']:04X}"},
        "ovl2_nested_adjust_outer": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_nested_adjust_outer']:04X}"},
        "ovl2_nested_adjust_inner": {"kind": "code", "overlay_id": 2, "offset": f"0x{ovl2_labels['ovl2_nested_adjust_inner']:04X}"},
        "ovl3_cross_overlay_quote": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_cross_overlay_quote']:04X}"},
        "ovl3_clamp_and_deductible": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_clamp_and_deductible']:04X}"},
        "ovl3_multi_tier_loop": {"kind": "code", "overlay_id": 3, "offset": f"0x{ovl3_labels['ovl3_multi_tier_loop']:04X}"},
        # Data / struct symbols (for trace enrichment labeling)
        "PolicyRec_territory_code": {"kind": "data", "offset": f"0x{DATA_POLICY_REC + 0x04:04X}", "struct": "PolicyRec", "field": "territory_code"},
        "PolicyRec_base_premium": {"kind": "data", "offset": f"0x{DATA_POLICY_REC + 0x08:04X}", "struct": "PolicyRec", "field": "base_premium"},
        "PolicyRec_exp_rating_flag": {"kind": "data", "offset": f"0x{DATA_POLICY_REC + 0x20:04X}", "struct": "PolicyRec", "field": "exp_rating_flag"},
    }

    meta_payload = {
        "data_offset": len(resident_code_padded),
        "data_segment": f"0x{DATA_SEG:04X}",
        "thunk_region": {"start": "0x0000", "end": f"0x{THUNK_END:04X}"},
        "symbols": symbols,
    }
    for p in (exe_path, packed_path):
        p.with_suffix(".meta.json").write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # 7. Also emit a DOSBox-X style Live Memory Dump + Manifest in `live_dump/`
    # ------------------------------------------------------------------
    (dump_dir / "resident.bin").write_bytes(resident_code_padded)
    (dump_dir / "data.bin").write_bytes(data_bytes)
    (dump_dir / "ovl1.bin").write_bytes(ovl1_code)
    (dump_dir / "ovl2.bin").write_bytes(ovl2_code)
    (dump_dir / "ovl3.bin").write_bytes(ovl3_code)

    manifest = {
        "schema_version": 1,
        "source_name": "LEGACY_RATING.EXE",
        "load_segment": f"0x{LOAD_SEG:04X}",
        "data_segment": f"0x{DATA_SEG:04X}",
        "entry_point": {
            "segment": f"0x{LOAD_SEG:04X}",
            "offset": f"0x{res_entry_labels['resident_quote_pipeline']:04X}",
        },
        "resident_bin": "resident.bin",
        "data_bin": "data.bin",
        "thunk_region": {"start": "0x0000", "end": f"0x{THUNK_END:04X}"},
        "overlays": [
            {
                "overlay_id": 1,
                "name": "ovl1_rating_core",
                "pool_id": 0,
                "runtime_segment": f"0x{OVERLAY_SEG:04X}",
                "bin": "ovl1.bin",
                "entry_points": [f"0x{ep:04X}" for ep in overlays[0].entry_points],
            },
            {
                "overlay_id": 2,
                "name": "ovl2_pascal_rules",
                "pool_id": 0,
                "runtime_segment": f"0x{OVERLAY_SEG:04X}",
                "bin": "ovl2.bin",
                "entry_points": [f"0x{ep:04X}" for ep in overlays[1].entry_points],
            },
            {
                "overlay_id": 3,
                "name": "ovl3_quote_orchestrator",
                "pool_id": 0,
                "runtime_segment": f"0x{OVERLAY_SEG:04X}",
                "bin": "ovl3.bin",
                "entry_points": [f"0x{ep:04X}" for ep in overlays[2].entry_points],
            },
        ],
        "symbols": symbols,
    }
    manifest_path = dump_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Generate a real dynamic execution trace JSON (matching DOSBox-X / fptrace interchange schema)
    from dos16re.emu.oracle import Dos16Oracle
    from dos16re.flatten.flattener import flatten_program
    from dos16re.ingest import load_target, save_trace_json

    loaded_img, _ = load_target(manifest_path)
    loaded_prog = flatten_program(loaded_img)
    oracle = Dos16Oracle(loaded_prog)
    ep_flat = loaded_prog.flat_addr_by_symbol["resident_quote_pipeline"]
    tr1 = oracle.call_function(ep_flat, args=[(200, 2), (1, 2)], is_far=True, record_trace=True)
    tr2 = oracle.call_function(ep_flat, args=[(200, 2), (2, 2)], is_far=True, record_trace=True)
    trace_path = dump_dir / "trace.json"
    save_trace_json(tr1.traces + tr2.traces, trace_path)

    manifest["trace_file"] = "trace.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "exe_path": str(exe_path),
        "packed_exe_path": str(packed_path),
        "manifest_path": str(manifest_path),
        "trace_path": str(trace_path),
        "rt_labels": rt_labels,
        "ovl1_labels": ovl1_labels,
        "ovl2_labels": ovl2_labels,
        "ovl3_labels": ovl3_labels,
        "res_entry_labels": res_entry_labels,
    }


if __name__ == "__main__":
    base = Path(__file__).parent / "generated"
    info = build_corpus(base)
    from fixtures.build_field_trial_corpus import build_field_trial_corpus
    from fixtures.build_other_targets import build_other_targets
    from fixtures.build_real_rtlink import build_real_rtlink_corpus

    rtlink_info = build_real_rtlink_corpus(base / "real_rtlink")
    other_info = build_other_targets(base / "other_targets")
    field_info = build_field_trial_corpus(base / "field_trial")
    print("Built all synthetic 16-bit DOS corpora:")
    for k in ("exe_path", "packed_exe_path", "manifest_path"):
        print(f"  [mslink/int3f] {k}: {info[k]}")
    print(f"  [real_rtlink]  manifest: {rtlink_info['manifest_path']}")
    print(f"  [field_trial]  exe: {field_info['field_exe_path']}")
    for k, v in other_info.items():
        print(f"  [other_target] {k}: {v}")
