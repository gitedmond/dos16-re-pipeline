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


def test_item2_unreferenced_overlay_segment_inference() -> None:
    from dos16re.ingest.rtlink import infer_unreferenced_overlay_segments
    from dos16re.models import DumpMapping, OverlayDescriptor, ThunkEntry

    # 1. Sibling overlay in same .RTL was matched at 0x4A00 in dump1; unreferenced ovl2 was never in any dump
    ovl1 = OverlayDescriptor(
        overlay_id=1,
        name="ovl1_known",
        pool_id=0,
        runtime_segment=0x4A00,
        file_offset=0x100,
        size=32,
        code=b"\x55\x89\xE5\x5D\xCB" + b"\x90" * 27,
        source_file="shared.rtl",
        metadata={"discovery_method": "thunk"},
    )
    ovl2 = OverlayDescriptor(
        overlay_id=2,
        name="ovl2_unreferenced",
        pool_id=0,
        runtime_segment=0x6000,  # placeholder before inference
        file_offset=0x200,
        size=32,
        code=b"\x55\x89\xE5\x5D\xCB" + b"\x90" * 27,
        source_file="shared.rtl",
        metadata={"discovery_method": "raw_scan", "unreferenced_by_thunk_table": True},
    )
    dm = DumpMapping(
        dump_id="dump1",
        dump_path="dump1.bin",
        cs=0x1000,
        ds=0x2000,
        ss=0x3000,
        overlay_residency_report={
            1: {"matched": True, "segment": "0x4A00", "score": 0.99},
            2: {"matched": False, "segment": None, "score": 0.12},
        },
    )
    reports = infer_unreferenced_overlay_segments([ovl1, ovl2], dump_mappings=[dm])
    assert 2 in reports
    assert ovl2.runtime_segment == 0x4A00
    assert ovl2.metadata["segment_inferred"] is True
    assert ovl2.metadata["segment_inference_method"] == "same_source_dump_arena"
    assert ovl2.metadata["segment_inference_confidence"] >= 0.8

    # 2. Zero-dump mode: infer from thunk pool target segment
    ovl3 = OverlayDescriptor(
        overlay_id=3,
        name="ovl3_zero_dump",
        pool_id=0,
        runtime_segment=0x6000,
        file_offset=0x400,
        size=16,
        code=b"\x55\x89\xE5\x5D\xCB" + b"\x90" * 11,
        source_file="app.exe",
        metadata={"discovery_method": "raw_scan", "unreferenced_by_thunk_table": True},
    )
    thunks = [
        ThunkEntry(
            thunk_id=0,
            resident_segment=0x1000,
            resident_offset=0x0100,
            stub_size=9,
            pattern_name="rtlink_e8_ea_idx8",
            target_overlay_id=1,
            target_offset=0x0000,
            target_seg=0x5200,
        )
    ]
    reports2 = infer_unreferenced_overlay_segments([ovl3], thunks=thunks)
    assert ovl3.runtime_segment == 0x5200
    assert reports2[3]["method"] == "thunk_pool_segment"

    # 3. No dumps and no thunks: infer post-resident arena segment
    ovl4 = OverlayDescriptor(
        overlay_id=4,
        name="ovl4_fallback",
        pool_id=0,
        runtime_segment=0x6000,
        file_offset=0x800,
        size=16,
        code=b"\x55\x89\xE5\x5D\xCB" + b"\x90" * 11,
        source_file="solo.exe",
        metadata={"discovery_method": "raw_scan", "unreferenced_by_thunk_table": True},
    )
    reports3 = infer_unreferenced_overlay_segments([ovl4], known_reserved_end_seg=0x3420)
    assert ovl4.runtime_segment == 0x3500
    assert reports3[4]["method"] == "post_resident_arena"


@pytest.mark.parametrize("compiler_name", ["gcc", "clang"])
def test_item3_native_c_compiler_backend_gcc_and_clang(
    tmp_path: Path, compiler_name: str, capsys
) -> None:
    import json
    import shutil

    if shutil.which(compiler_name) is None:
        pytest.skip(f"{compiler_name} not installed")

    from dos16re.cli import main
    from dos16re.verify.external_oracle import verify_external_oracle

    # 1. Compile and execute our jump-table switch function natively with gcc/clang
    img = _build_cs_jumptable_program()
    prog = flatten_program(img)
    xrefs = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xrefs)
    fn = next(iter(funcs.values()))
    dec = decompile_function(prog, xrefs, funcs, fn)

    def _switch_harness(ev, inp):
        return {"res": int(ev.call(fn.name, [inp["x"]]))}

    cases = [
        {"id": "c1", "input": {"x": 1}, "expected": {"res": 10}},
        {"id": "c2", "input": {"x": 2}, "expected": {"res": 20}},
        {"id": "c3", "input": {"x": 3}, "expected": {"res": 30}},
        {"id": "c4", "input": {"x": 4}, "expected": {"res": 40}},
        {"id": "def_0", "input": {"x": 0}, "expected": {"res": -1}},
        {"id": "def_9", "input": {"x": 9}, "expected": {"res": -1}},
    ]
    rep = verify_external_oracle(
        prog,
        {fn.flat_addr: dec},
        cases,
        _switch_harness,
        backend="native",
        compiler=compiler_name,
    )
    assert rep.passed, f"Native {compiler_name} mismatches: {rep.mismatches}"
    assert rep.backend == "native"
    assert compiler_name in (rep.compiler or "")

    # 2. Run real_rtlink corpus + unmodified example_oracle_harness.py through CLI --backend native --no-emu
    manifest_p = Path("fixtures/generated/real_rtlink/auto_manifest/manifest.json")
    harness_p = Path("fixtures/example_oracle_harness.py")
    if manifest_p.exists() and harness_p.exists():
        cases_p = tmp_path / "oracle_cases.json"
        cases_p.write_text(
            json.dumps(
                [
                    {
                        "id": "tx_hom_round_up",
                        "input": {"state_option": 1, "company_code": "HOM", "raw_rate": 10.4995},
                        "expected": {"rounded_rate": 11, "popup_shown": 1, "exp_rating_flag": 1},
                    },
                    {
                        "id": "tx_std_no_popup",
                        "input": {"state_option": 1, "company_code": "STD", "raw_rate": 25.5},
                        "expected": {"rounded_rate": 26, "popup_shown": 0, "exp_rating_flag": 0},
                    },
                ]
            ),
            encoding="utf-8",
        )
        rc = main(
            [
                "--no-emu",
                "verify",
                str(manifest_p),
                "--mode",
                "external-oracle",
                "--oracle-cases",
                str(cases_p),
                "--harness",
                str(harness_p),
                "--backend",
                "native",
                "--compiler",
                compiler_name,
                "--json",
            ]
        )
        out = json.loads(capsys.readouterr().out)
        assert rc == 0, out
        assert out["ok"] is True
        assert out["data"]["backend"] == "native"
        assert out["data"]["passed"] is True
        assert out["data"]["passed_cases"] == 2


