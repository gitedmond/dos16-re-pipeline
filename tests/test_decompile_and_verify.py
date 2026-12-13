"""Tests for decompilation quality and 12-function differential verification against Unicorn."""

from __future__ import annotations

import struct
from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_program
from dos16re.emu import enrich_with_traces
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.verify import TestVector, verify_function_differential

CORPUS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def _f32(v: float) -> int:
    return struct.unpack("<I", struct.pack("<f", v))[0]


def test_decompiled_c_and_pascal_output_structure_and_folding():
    img, traces = load_target(CORPUS_DIR / "live_dump" / "manifest.json")
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)
    enrich_with_traces(prog, xref_db, funcs, traces)

    decompiled = decompile_program(prog, xref_db, funcs, style="pascal")

    # 1. Switch structuring
    sw_c = decompiled[prog.flat_addr_by_symbol["ovl1_dispatch_state_factor"]].c_code
    assert "switch (ax)" in sw_c
    assert "case 1:" in sw_c and "case 4:" in sw_c

    # 2. Loop structuring
    loop_c = decompiled[prog.flat_addr_by_symbol["ovl1_sum_schedule_loop"]].c_code
    assert "while (" in loop_c
    assert "break;" in loop_c

    # 3. Folded MS Pascal 4-byte REAL float helpers
    r4_c = decompiled[prog.flat_addr_by_symbol["ovl2_apply_real4_surcharge"]].c_code
    assert "r4_mul(" in r4_c
    assert "r4_add(" in r4_c and "12.5f" in r4_c
    assert "pascal_round_r4(" in r4_c

    # 4. Folded MS Pascal LSTRING helpers
    lstr_c = decompiled[prog.flat_addr_by_symbol["ovl2_check_state_lstring"]].c_code
    assert "lstr_eq(" in lstr_c
    assert "lstr_len(" in lstr_c

    # 5. Trace-enriched indirect write annotation + provenance
    flag_c = decompiled[prog.flat_addr_by_symbol["ovl2_check_exp_rating_flag"]].c_code
    assert "PolicyRec.exp_rating_flag" in flag_c
    assert "(ovl2, 3000:002C)" in flag_c

    # 6. Nested MS Pascal static link access
    inner_c = decompiled[prog.flat_addr_by_symbol["ovl2_nested_adjust_inner"]].c_code
    assert "static_link" in inner_c
    assert "stack_i16((static_link + -2))" in inner_c

    # 7. Cross-overlay thunk resolution in C code
    cross_c = decompiled[prog.flat_addr_by_symbol["ovl3_cross_overlay_quote"]].c_code
    assert "ovl1_calc_base_rate(" in cross_c
    assert "ovl1_dispatch_state_factor(" in cross_c

    # 8. Optional Pascal-like style emitted
    base_pas = decompiled[prog.flat_addr_by_symbol["ovl1_calc_base_rate"]].pascal_code
    assert base_pas is not None
    assert "function ovl1_calc_base_rate" in base_pas


def test_differential_verification_all_12_functions_zero_mismatches():
    img, traces = load_target(CORPUS_DIR / "legacy_rating_packed.exe", trace_path=CORPUS_DIR / "live_dump" / "trace.json")
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)
    enrich_with_traces(prog, xref_db, funcs, traces)
    decompiled = decompile_program(prog, xref_db, funcs, style="c")

    suite: dict[str, list[TestVector]] = {
        "ovl1_calc_base_rate": [
            TestVector([(100, 2), (0, 2)], label="tier0"),
            TestVector([(100, 2), (1, 2)], label="tier1"),
            TestVector([(100, 2), (2, 2)], label="tier2"),
            TestVector([(100, 2), (3, 2)], label="tier_high"),
            TestVector([(0, 2), (1, 2)], label="zero_exposure"),
        ],
        "ovl1_calc_experience_mod": [
            TestVector([(85, 2), (100, 2)], label="credit_mod"),
            TestVector([(125, 2), (100, 2)], label="debit_mod"),
            TestVector([(10, 2), (0, 2)], label="zero_div_guard"),
            TestVector([(33, 2), (40, 2)], label="rounding_half_up"),
            TestVector([(1, 2), (3, 2)], label="small_fraction"),
        ],
        "ovl1_sum_schedule_loop": [
            TestVector([(0, 2), (100, 2)], label="zero_iters"),
            TestVector([(5, 2), (120, 2)], label="normal_sum"),
            TestVector([(100, 2), (100, 2)], label="hits_5000_cap"),
            TestVector([(50, 2), (100, 2)], label="exact_5000_cap"),
        ],
        "ovl1_dispatch_state_factor": [
            TestVector([(1, 2)], label="TX"),
            TestVector([(2, 2)], label="CA"),
            TestVector([(3, 2)], label="NY"),
            TestVector([(4, 2)], label="FL"),
            TestVector([(99, 2)], label="default"),
        ],
        "ovl2_apply_real4_surcharge": [
            TestVector([(_f32(100.0), 4), (_f32(1.15), 4)], label="standard"),
            TestVector([(_f32(250.5), 4), (_f32(0.8), 4)], label="fractional"),
            TestVector([(_f32(0.0), 4), (_f32(3.5), 4)], label="zero_base"),
            TestVector([(_f32(-40.0), 4), (_f32(1.25), 4)], label="negative_round"),
        ],
        "ovl2_check_exp_rating_flag": [
            TestVector([(1, 2), (2000, 2)], initial_regs={"di": 0x0100}, watch_data_offsets=[(0x0120, 1)], label="tx_under_cap"),
            TestVector([(1, 2), (5000, 2)], initial_regs={"di": 0x0100}, watch_data_offsets=[(0x0120, 1)], label="tx_at_cap"),
            TestVector([(2, 2), (2000, 2)], initial_regs={"di": 0x0100}, watch_data_offsets=[(0x0120, 1)], label="ca_not_flagged"),
            TestVector(
                [(1, 2), (2000, 2)],
                initial_regs={"di": 0x0100},
                data_overrides={0x0104: struct.pack("<h", 0)},
                watch_data_offsets=[(0x0120, 1)],
                label="zero_territory",
            ),
        ],
        "ovl2_check_state_lstring": [
            TestVector([(0x0010, 2)], label="TX_exact"),
            TestVector([(0x0018, 2)], label="CA_len2"),
            TestVector([(0x0020, 2)], label="NY_len2"),
            TestVector([(0x0030, 2)], label="long_popup_str"),
        ],
        "ovl2_nested_adjust_outer": [
            TestVector([(100, 2), (15, 2)], label="positive"),
            TestVector([(0, 2), (25, 2)], label="zero_base"),
            TestVector([(-20, 2), (10, 2)], label="negative_base"),
        ],
        "ovl3_cross_overlay_quote": [
            TestVector([(200, 2), (1, 2)], label="TX_quote"),
            TestVector([(150, 2), (2, 2)], label="CA_quote"),
            TestVector([(50, 2), (3, 2)], label="NY_quote"),
            TestVector([(100, 2), (99, 2)], label="default_quote"),
        ],
        "ovl3_clamp_and_deductible": [
            TestVector([(1000, 2), (500, 2), (0, 2)], label="no_deduct"),
            TestVector([(1000, 2), (500, 2), (4, 2)], label="with_deduct"),
            TestVector([(300, 2), (500, 2), (4, 2)], label="clamped_min"),
            TestVector([(12000, 2), (500, 2), (0, 2)], label="clamped_max"),
        ],
        "ovl3_multi_tier_loop": [
            TestVector([(0, 2), (100, 2)], label="zero_tiers"),
            TestVector([(5, 2), (40, 2)], label="even_step"),
            TestVector([(10, 2), (17, 2)], label="odd_shr"),
        ],
        "resident_quote_pipeline": [
            TestVector([(200, 2), (1, 2)], watch_data_offsets=[(0x0120, 1)], label="tx_full_pipeline"),
            TestVector([(200, 2), (2, 2)], watch_data_offsets=[(0x0120, 1)], label="ca_full_pipeline"),
            TestVector([(100, 2), (1, 2)], watch_data_offsets=[(0x0120, 1)], label="tx_small_exposure"),
        ],
    }

    assert len(suite) >= 12
    for fname, vecs in suite.items():
        fa = prog.flat_addr_by_symbol[fname]
        rep = verify_function_differential(prog, decompiled, fa, vecs)
        assert rep.passed, f"{fname} failed differential verification: {rep.mismatches}"
