"""Tests for 1988 Microsoft Pascal ABI analysis and runtime signature recognition."""

from __future__ import annotations

from pathlib import Path

import yaml

from dos16re.abi import RuntimeSignatureMatcher, discover_and_analyze_functions
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target

CORPUS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def test_ms_pascal_abi_params_locals_and_nested_static_link():
    img, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    # Check standard far Pascal procedure cleanup & parameter layout
    base_rate = funcs[prog.flat_addr_by_symbol["ovl1_calc_base_rate"]]
    assert base_rate.is_far is True
    assert base_rate.calling_convention == "pascal"
    assert base_rate.stack_cleanup_bytes == 4
    assert [p.bp_offset for p in base_rate.params] == [8, 6]  # Pascal left-to-right: highest BP offset first

    # Check local variables on stack
    sum_loop = funcs[prog.flat_addr_by_symbol["ovl1_sum_schedule_loop"]]
    assert len(sum_loop.locals) == 2
    assert {lv.bp_offset for lv in sum_loop.locals} == {-2, -4}

    # Check nested MS Pascal procedure static link detection!
    nested_inner = funcs[prog.flat_addr_by_symbol["ovl2_nested_adjust_inner"]]
    assert nested_inner.is_nested is True
    assert nested_inner.static_link_bp_offset == 6
    assert -2 in nested_inner.parent_frame_accesses
    assert any(p.is_static_link for p in nested_inner.params)


def test_runtime_helpers_auto_recognized_without_symbols():
    img, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    # Strip ALL symbols to verify heuristic/interrupt-based runtime recognition works blind
    img.symbols = {}
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    detected_helpers = {f.runtime_helper for f in funcs.values() if f.runtime_helper}
    assert "PAS_R4_ADD" in detected_helpers
    assert "PAS_R4_SUB" in detected_helpers
    assert "PAS_R4_MUL" in detected_helpers
    assert "PAS_R4_ROUND" in detected_helpers
    assert "PAS_LSTR_LEN" in detected_helpers
    assert "PAS_LSTR_EQ" in detected_helpers
    assert "DOS_INT21_PRINT" in detected_helpers


def test_user_extensible_yaml_signatures(tmp_path: Path):
    extra = tmp_path / "custom_sigs.yaml"
    extra.write_text(
        yaml.safe_dump(
            {
                "signatures": [
                    {
                        "name": "CUSTOM_EXPERIENCE_HELPER",
                        "category": "custom_math",
                        "semantic_op": "custom_exp",
                        "return_type": "int16_t",
                        "arity": 2,
                        "param_types": ["int16_t", "int16_t"],
                        "pattern_hex": "55 89 E5 ?? ??",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    matcher = RuntimeSignatureMatcher(extra_sig_paths=[extra])
    sig = matcher.get("CUSTOM_EXPERIENCE_HELPER")
    assert sig is not None
    assert sig.matches_bytes(b"\x55\x89\xE5\x90\x90")
    assert not sig.matches_bytes(b"\x90\x90\x90\x90\x90")
