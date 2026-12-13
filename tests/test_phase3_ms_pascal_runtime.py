"""Phase 3 tests: x87 INT 34h-3Dh (unpatched & patched), INT 75h denormal traps, rounding idioms, SET, sig learner, nested procs."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from dos16re.abi import RuntimeSignatureMatcher, discover_and_analyze_functions
from dos16re.cli import main
from dos16re.decompile import decompile_program
from dos16re.decompile.ir import BinOp, CallExpr, Const, Var
from dos16re.decompile.rounding import recognize_rounding_idiom
from dos16re.disasm16 import decode_x87_or_int34_3d
from dos16re.emu import Dos16Oracle
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.verify import TestVector, verify_function_differential
from fixtures.build_real_rtlink import (
    OFF_FPU_IN_R8,
    OFF_FPU_OUT_I16,
    _patch_int34_to_x87,
    build_real_rtlink_corpus,
)


def test_phase3_int34_3d_decodes_identically_in_unpatched_and_patched_forms(tmp_path: Path):
    corpus = build_real_rtlink_corpus(tmp_path / "rtlink_fpu")
    img, _ = load_target(corpus["manifest_path"])

    # Unpatched file bytes (`CD 39 06 ...` / `CD 38 06 ...` / `CD 3B 1E ...` / `CD 3D`)
    prog_unpatched = flatten_program(img)
    xref_unpatched = build_xref_database(prog_unpatched)
    funcs_unpatched = discover_and_analyze_functions(prog_unpatched, xref_unpatched)
    dec_unpatched = decompile_program(prog_unpatched, xref_unpatched, funcs_unpatched)

    # Now patch Overlay 1 to runtime `9B D8..DF` FPU opcodes (as EMU.LIB does in RAM)
    img_patched, _ = load_target(corpus["manifest_path"])
    for ovl in img_patched.overlays:
        if ovl.overlay_id == 1:
            ovl.code = _patch_int34_to_x87(ovl.code)
    prog_patched = flatten_program(img_patched)
    xref_patched = build_xref_database(prog_patched)
    funcs_patched = discover_and_analyze_functions(prog_patched, xref_patched)
    dec_patched = decompile_program(prog_patched, xref_patched, funcs_patched)

    for fname in ("ovl1_round_half_up_501", "ovl1_round_cents_5001", "ovl1_fpu_denormal_rate"):
        c_unp = dec_unpatched[prog_unpatched.flat_addr_by_symbol[fname]].c_code
        c_pat = dec_patched[prog_patched.flat_addr_by_symbol[fname]].c_code
        assert c_unp == c_pat, f"Unpatched INT 34h-3Dh vs Patched 9B D8..DF C output differed for {fname}!"

    # Verify both unpatched and patched forms recognize `trunc(x + 0.501)` and `trunc(x * 10^2 + 0.5001)`!
    c_501 = dec_unpatched[prog_unpatched.flat_addr_by_symbol["ovl1_round_half_up_501"]].c_code
    assert "round_half_up_bias(mem_f64(0x1C0), 0.501)" in c_501
    assert "trunc(x + 0.501)" in c_501

    c_5001 = dec_unpatched[prog_unpatched.flat_addr_by_symbol["ovl1_round_cents_5001"]].c_code
    assert "round_decimal_half_up_bias(mem_f64(0x1C0), 2, 0.5001)" in c_5001
    assert "trunc(x * 10^2 + 0.5001)" in c_5001


def test_phase3_rounding_idiom_floor_half_up():
    expr = CallExpr(
        "pascal_floor_f64",
        None,
        (BinOp("+", Var("x", 8), Const(0, 8, is_float=True, float_val=0.5)),),
        "int16_t",
        "fpu_floor",
    )
    rec = recognize_rounding_idiom(expr)
    assert rec is not None
    assert rec.idiom_name == "floor_05"
    assert rec.formula == "floor(x + 0.5)"
    assert rec.replacement.target_name == "round_half_up"


def test_phase3_fpu_denormal_and_nan_trap_via_int75_without_crashing(tmp_path: Path):
    corpus = build_real_rtlink_corpus(tmp_path / "rtlink_trap")
    img, _ = load_target(corpus["manifest_path"])
    prog = flatten_program(img)
    oracle = Dos16Oracle(prog)

    fn_addr = prog.flat_addr_by_symbol["ovl1_fpu_denormal_rate"]

    # 1. Normal float64 input (12.34) executes cleanly without trapping: trunc(12.34 * 100) = 1234
    res_ok = oracle.call_function(
        fn_addr,
        data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 12.34)},
        is_far=True,
    )
    assert res_ok.trapped is False
    assert res_ok.ax_i16 == 1234

    # 2. IEEE-754 DENORMAL float64 (bits = 0x0000000000000001) traps via INT 75h / IRQ13 cleanly!
    denormal_bytes = struct.pack("<Q", 0x0000_0000_0000_0001)
    res_denorm = oracle.call_function(
        fn_addr,
        data_overrides={OFF_FPU_IN_R8: denormal_bytes},
        is_far=True,
    )
    assert res_denorm.trapped is True
    assert res_denorm.trap_kind == "fpu_denormal"
    assert res_denorm.trap_vector == 0x75
    assert "this input traps" in res_denorm.trap_message.lower()

    # 3. IEEE-754 NaN traps as `fpu_invalid` via INT 75h cleanly!
    nan_bytes = struct.pack("<Q", 0x7FF8_0000_0000_0001)
    res_nan = oracle.call_function(
        fn_addr,
        data_overrides={OFF_FPU_IN_R8: nan_bytes},
        is_far=True,
    )
    assert res_nan.trapped is True
    assert res_nan.trap_kind == "fpu_invalid"
    assert res_nan.trap_vector == 0x75

    # 4. Also verify runtime-PATCHED `9B D8..DF` FPU code traps identically on denormal!
    img_p, _ = load_target(corpus["manifest_path"])
    for ovl in img_p.overlays:
        if ovl.overlay_id == 1:
            ovl.code = _patch_int34_to_x87(ovl.code)
    prog_p = flatten_program(img_p)
    res_p_denorm = Dos16Oracle(prog_p).call_function(
        prog_p.flat_addr_by_symbol["ovl1_fpu_denormal_rate"],
        data_overrides={OFF_FPU_IN_R8: denormal_bytes},
        is_far=True,
    )
    assert res_p_denorm.trapped is True
    assert res_p_denorm.trap_kind == "fpu_denormal"
    assert res_p_denorm.trap_vector == 0x75


def test_phase3_rounding_and_set_and_nested_parent_vars_verified_differentially(tmp_path: Path):
    corpus = build_real_rtlink_corpus(tmp_path / "rtlink_p3_verify")
    img, _ = load_target(corpus["manifest_path"])
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)
    decompiled = decompile_program(prog, xref_db, funcs)

    # 1. Verify rounding functions differentially against Unicorn!
    rep_501 = verify_function_differential(
        prog,
        decompiled,
        prog.flat_addr_by_symbol["ovl1_round_half_up_501"],
        [
            TestVector([], data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 10.498)}, watch_data_offsets=[(OFF_FPU_OUT_I16, 2)]),
            TestVector([], data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 10.4995)}, watch_data_offsets=[(OFF_FPU_OUT_I16, 2)]),
            TestVector([], data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 10.5)}, watch_data_offsets=[(OFF_FPU_OUT_I16, 2)]),
        ],
    )
    assert rep_501.passed, rep_501.mismatches

    rep_5001 = verify_function_differential(
        prog,
        decompiled,
        prog.flat_addr_by_symbol["ovl1_round_cents_5001"],
        [
            TestVector([], data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 1.2349)}),
            TestVector([], data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 1.2350)}),
            TestVector([], data_overrides={OFF_FPU_IN_R8: struct.pack("<d", 9.9999)}),
        ],
    )
    assert rep_5001.passed, rep_5001.mismatches

    # 2. Verify MS Pascal SET membership (up to 255 elements: 1, 5, 42, 200 in set; 0, 199, 255 not in set)
    set_fn_addr = prog.flat_addr_by_symbol["ovl3_check_class_in_set"]
    assert "pas_set_in(" in decompiled[set_fn_addr].c_code
    rep_set = verify_function_differential(
        prog,
        decompiled,
        set_fn_addr,
        [TestVector([(e, 2)]) for e in (0, 1, 5, 42, 199, 200, 255)],
    )
    assert rep_set.passed, rep_set.mismatches

    # 3. Verify nested procedure static link displays enclosing parent variable name & passes differential verification
    inner_addr = prog.flat_addr_by_symbol["ovl3_nested_inner"]
    assert "parent:ovl3_nested_outer.local_1" in decompiled[inner_addr].c_code
    rep_nest = verify_function_differential(
        prog,
        decompiled,
        prog.flat_addr_by_symbol["ovl3_nested_outer"],
        [TestVector([(50, 2), (25, 2)]), TestVector([(0, 2), (7, 2)])],
    )
    assert rep_nest.passed, rep_nest.mismatches


def test_phase3_signature_learner_learns_and_matches_yaml(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "rtlink_learn")
    learned_yaml = tmp_path / "learned_sigs.yaml"

    rc = main(
        [
            "--no-emu",
            "learn-sigs",
            corpus["manifest_path"],
            "--example",
            "PAS_SET_IN=USER_SET_TEST:pascal_set",
            "--example",
            "PAS_LSTR_EQ=USER_STR_EQ:lstring",
            "--out",
            str(learned_yaml),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert len(out["data"]["signatures"]) == 2
    assert learned_yaml.exists()

    # Load learned signatures back into RuntimeSignatureMatcher and match against actual resident bytes
    matcher = RuntimeSignatureMatcher(extra_sig_paths=[learned_yaml])
    sig = matcher.get("USER_SET_TEST")
    assert sig is not None
    img, _ = load_target(corpus["manifest_path"])
    assert sig.matches_bytes(img.resident_code[0x0140 : 0x0140 + 32])


def test_phase3_int3c_segment_override_fpu_decode():
    # CD 3C D9 06 00 01 -> DS: fld qword ptr ds:[0x100] (seg=11b=DS, fpu=D8+1=D9? Wait: DD = D8+5 -> 0xC0 | 5 = 0xC5)
    raw = bytes([0xCD, 0x3C, 0xC5, 0x06, 0x00, 0x01])
    dec = decode_x87_or_int34_3d(raw, 0)
    assert dec is not None
    assert dec.mnemonic == "fld"
    assert dec.x87_emulator_form == "unpatched_int"
    assert "ds:" in dec.op_str
