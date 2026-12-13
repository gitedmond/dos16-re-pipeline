"""Phase 6 tests: Borland .OVR/VROOMM, Clipper p-code VM clean stop, MS C 5/6 small/medium, MS Pascal Illegal Pcode."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.cli import main
from dos16re.decompile import decompile_program
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.verify import TestVector, verify_function_differential
from fixtures.build_other_targets import build_other_targets


def test_phase6_borland_ovr_vroomm_flattens_decompiles_and_verifies(tmp_path: Path):
    targets = build_other_targets(tmp_path / "other")
    img, _ = load_target(targets["borland_exe"])
    assert img.target_kind == "dos16_borland"
    assert len(img.overlays) == 1
    assert len(img.thunks) == 1
    assert img.thunks[0].pattern_name == "borland_vroomm_int3f"

    prog = flatten_program(img)
    assert len(prog.unresolved_thunks) == 0
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)
    dec = decompile_program(prog, xref_db, funcs)

    main_addr = prog.flat_addr_by_symbol["borl_main"]
    assert "borl_calc_tax(" in dec[main_addr].c_code

    rep = verify_function_differential(
        prog,
        dec,
        main_addr,
        [TestVector([(500, 2), (8, 2)]), TestVector([(1000, 2), (15, 2)])],
    )
    assert rep.passed, rep.mismatches


def test_phase6_clipper_pcode_vm_detected_and_stops_cleanly(tmp_path: Path, capsys):
    targets = build_other_targets(tmp_path / "other")
    img, _ = load_target(targets["clipper_exe"])
    assert img.target_kind == "clipper_pcode_vm"
    assert img.metadata.get("stop_decompilation") is True

    rc = main(["--no-emu", "decompile", targets["clipper_exe"]])
    assert rc == 0
    out = capsys.readouterr().out
    assert "STOPPED CLEANLY" in out
    assert "clipper_pcode_vm" in out
    assert "p-code" in out.lower()


def test_phase6_msc_5_6_small_and_medium_models_cdecl_decompile_and_verify(tmp_path: Path):
    targets = build_other_targets(tmp_path / "other")

    # 1. MS C 5/6 Small Model (near calls, cdecl right-to-left args: arg_1 - arg_2 + 5)
    img_s, _ = load_target(targets["msc_small_exe"])
    assert img_s.target_kind == "dos16_msc_small"
    assert len(img_s.overlays) == 0
    prog_s = flatten_program(img_s)
    xref_s = build_xref_database(prog_s)
    funcs_s = discover_and_analyze_functions(prog_s, xref_s)
    main_s = funcs_s[prog_s.flat_addr_by_symbol["msc_small_main"]]
    assert main_s.calling_convention == "cdecl"
    assert main_s.is_far is False
    dec_s = decompile_program(prog_s, xref_s, funcs_s)
    assert "msc_small_helper(arg_1, arg_2)" in dec_s[main_s.flat_addr].c_code
    rep_s = verify_function_differential(
        prog_s,
        dec_s,
        main_s.flat_addr,
        [TestVector([(30, 2), (10, 2)]), TestVector([(100, 2), (5, 2)])],
    )
    assert rep_s.passed, rep_s.mismatches

    # 2. MS C 5/6 Medium Model (far calls, cdecl)
    img_m, _ = load_target(targets["msc_medium_exe"])
    assert img_m.target_kind == "dos16_msc_medium"
    assert len(img_m.overlays) == 0
    prog_m = flatten_program(img_m)
    xref_m = build_xref_database(prog_m)
    funcs_m = discover_and_analyze_functions(prog_m, xref_m)
    main_m = funcs_m[prog_m.flat_addr_by_symbol["msc_med_main"]]
    assert main_m.calling_convention == "cdecl"
    assert main_m.is_far is True
    dec_m = decompile_program(prog_m, xref_m, funcs_m)
    assert "msc_med_helper(arg_1, arg_2)" in dec_m[main_m.flat_addr].c_code
    rep_m = verify_function_differential(
        prog_m,
        dec_m,
        main_m.flat_addr,
        [TestVector([(30, 2), (10, 2)]), TestVector([(100, 2), (25, 2)])],
    )
    assert rep_m.passed, rep_m.mismatches


def test_phase6_ms_pascal_illegal_pcode_detected_and_reported(tmp_path: Path, capsys):
    targets = build_other_targets(tmp_path / "other")
    rc = main(["--no-emu", "inspect", targets["pascal_pcode_exe"], "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target_kind"] == "ms_pascal_pcode"
    assert "Illegal Pcode" in data["target_detection"]["markers_found"]
    assert len(data["pcode_segments"]) == 1
    assert data["pcode_segments"][0]["size"] == 32
