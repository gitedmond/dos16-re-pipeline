"""Tests for the 4 formerly-planned capabilities:
1. Arbitrary compiler jump-table switch recovery (CS and DS tables, base offset, bounds check).
2. Automatic segment inference for unreferenced overlays.
3. Native C compiler backend (gcc/clang) for external-oracle verification.
4. Live headless Ghidra integration test harness.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_function
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.models import BinaryImage, SegAddr
from dos16re.runtime_cfg import set_no_emu


def _build_cs_jumptable_program() -> BinaryImage:
    """Build a 16-bit function with a CS jump table for cases 1..4 + default:
      push bp
      mov  bp, sp
      mov  ax, [bp+4]     ; arg_bp_4 (selector)
      sub  ax, 1          ; base_val = 1
      cmp  ax, 3          ; 4 cases: 1, 2, 3, 4
      ja   L_default
      mov  bx, ax
      shl  bx, 1
      jmp  word ptr cs:[bx + L_table]
    L_case1: mov ax, 10; jmp L_done
    L_case2: mov ax, 20; jmp L_done
    L_case3: mov ax, 30; jmp L_done
    L_case4: mov ax, 40; jmp L_done
    L_default: mov ax, -1
    L_done:
      pop bp
      ret 2
    L_table: dw L_case1, L_case2, L_case3, L_case4
    """
    code = bytearray()
    code += b"\x55\x89\xE5"              # 00: push bp; mov bp, sp
    code += b"\x8B\x46\x04"              # 03: mov ax, [bp+4]
    code += b"\x2D\x01\x00"              # 06: sub ax, 1
    code += b"\x3D\x03\x00"              # 09: cmp ax, 3
    ja_pos = len(code)
    code += b"\x77\x00"                  # 0C: ja L_default (patched below)
    code += b"\x89\xC3"                  # 0E: mov bx, ax
    code += b"\xD1\xE3"                  # 10: shl bx, 1
    jmp_disp_pos = len(code) + 3
    code += b"\x2E\xFF\xA7\x00\x00"      # 12: jmp word ptr cs:[bx + L_table] (patched below)

    c1 = len(code)
    code += b"\xB8\x0A\x00"              # mov ax, 10
    j1 = len(code)
    code += b"\xEB\x00"                  # jmp short L_done

    c2 = len(code)
    code += b"\xB8\x14\x00"              # mov ax, 20
    j2 = len(code)
    code += b"\xEB\x00"

    c3 = len(code)
    code += b"\xB8\x1E\x00"              # mov ax, 30
    j3 = len(code)
    code += b"\xEB\x00"

    c4 = len(code)
    code += b"\xB8\x28\x00"              # mov ax, 40
    j4 = len(code)
    code += b"\xEB\x00"

    c_def = len(code)
    code += b"\xB8\xFF\xFF"              # mov ax, -1 (0xFFFF)

    c_done = len(code)
    code += b"\x5D\xC2\x02\x00"          # pop bp; ret 2

    tbl_off = len(code)
    code += struct.pack("<HHHH", c1, c2, c3, c4)

    # Patch relative branches & table displacement
    code[ja_pos + 1] = (c_def - (ja_pos + 2)) & 0xFF
    for jp in (j1, j2, j3, j4):
        code[jp + 1] = (c_done - (jp + 2)) & 0xFF
    struct.pack_into("<H", code, jmp_disp_pos, tbl_off)

    return BinaryImage(
        source_path="synthetic_jumptable.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        data_segment=0x2000,
        entry_point=SegAddr(0x1000, 0x0000),
        resident_code=bytes(code),
        data_bytes=b"\x00" * 64,
        symbols={"switch_dispatch": {"kind": "code", "segment": "0x1000", "offset": "0x0000"}},
    )


def _build_ds_jumptable_program() -> BinaryImage:
    """Build a 16-bit function whose jump table lives in DS:[bx + 0x0010] with 0-based cases 0..2."""
    code = bytearray()
    code += b"\x55\x89\xE5"              # push bp; mov bp, sp
    code += b"\x8B\x46\x04"              # mov ax, [bp+4]
    code += b"\x3D\x02\x00"              # cmp ax, 2
    ja_pos = len(code)
    code += b"\x77\x00"                  # ja L_default
    code += b"\x89\xC3"                  # mov bx, ax
    code += b"\x01\xDB"                  # add bx, bx
    code += b"\xFF\xA7\x10\x00"          # jmp word ptr [bx + 0x0010] (DS default)

    c0 = len(code)
    code += b"\xB8\x64\x00"              # mov ax, 100
    j0 = len(code)
    code += b"\xEB\x00"

    c1 = len(code)
    code += b"\xB8\xC8\x00"              # mov ax, 200
    j1 = len(code)
    code += b"\xEB\x00"

    c2 = len(code)
    code += b"\xB8\x2C\x01"              # mov ax, 300
    j2 = len(code)
    code += b"\xEB\x00"

    c_def = len(code)
    code += b"\x31\xC0"                  # xor ax, ax

    c_done = len(code)
    code += b"\x5D\xC2\x02\x00"          # pop bp; ret 2

    code[ja_pos + 1] = (c_def - (ja_pos + 2)) & 0xFF
    for jp in (j0, j1, j2):
        code[jp + 1] = (c_done - (jp + 2)) & 0xFF

    data = bytearray(64)
    struct.pack_into("<HHH", data, 0x10, c0, c1, c2)

    return BinaryImage(
        source_path="synthetic_ds_jumptable.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        data_segment=0x2000,
        entry_point=SegAddr(0x1000, 0x0000),
        resident_code=bytes(code),
        data_bytes=bytes(data),
        symbols={"ds_switch": {"kind": "code", "segment": "0x1000", "offset": "0x0000"}},
    )


@pytest.mark.parametrize("no_emu", [False, True])
def test_item1_cs_and_ds_jumptable_switch_recovery(no_emu: bool) -> None:
    set_no_emu(no_emu)
    try:
        # 1. CS-embedded jump table with base offset 1 (cases 1..4 + default)
        img = _build_cs_jumptable_program()
        prog = flatten_program(img)
        xrefs = build_xref_database(prog)
        funcs = discover_and_analyze_functions(prog, xrefs)
        fn = next(iter(funcs.values()))
        dec = decompile_function(prog, xrefs, funcs, fn)

        assert "switch (" in dec.c_code, f"Expected switch statement in:\n{dec.c_code}"
        for case_val in (1, 2, 3, 4):
            assert f"case {case_val}:" in dec.c_code
        assert "default:" in dec.c_code
        assert "jump_tables" in dec.ir.extra_metadata
        jt = dec.ir.extra_metadata["jump_tables"][0]
        assert jt["table_seg"] == "cs"
        assert jt["case_count"] == 4
        assert jt["base_value"] == 1

        # 2. DS-resident jump table (cases 0..2 + default)
        img2 = _build_ds_jumptable_program()
        prog2 = flatten_program(img2)
        xrefs2 = build_xref_database(prog2)
        funcs2 = discover_and_analyze_functions(prog2, xrefs2)
        fn2 = next(iter(funcs2.values()))
        dec2 = decompile_function(prog2, xrefs2, funcs2, fn2)

        assert "switch (" in dec2.c_code, f"Expected switch statement in:\n{dec2.c_code}"
        for case_val in (0, 1, 2):
            assert f"case {case_val}:" in dec2.c_code
        assert "default:" in dec2.c_code
        jt2 = dec2.ir.extra_metadata["jump_tables"][0]
        assert jt2["table_seg"] == "ds"
        assert jt2["case_count"] == 3
    finally:
        set_no_emu(False)
