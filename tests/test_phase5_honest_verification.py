"""Phase 5 tests: honest verification (decompiler fidelity naming, external oracle harness, fuzzing + shrinking)."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.cli import main
from dos16re.decompile import decompile_program
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.verify import fuzz_function_against_oracle
from fixtures.build_real_rtlink import build_real_rtlink_corpus

HARNESS_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "example_oracle_harness.py"


def test_phase5_external_oracle_verification_runs_in_no_emu_mode(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p5_oracle")
    cases_path = tmp_path / "screen_captures.json"
    cases_path.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": "tx_hom_round_up",
                        "input": {"state_option": 1, "company_code": "HOM", "raw_rate": 10.4995},
                        "expected": {"rounded_rate": 11, "popup_shown": 1, "exp_rating_flag": 1},
                    },
                    {
                        "id": "tx_usf_round_down",
                        "input": {"state_option": 1, "company_code": "USF", "raw_rate": 10.498},
                        "expected": {"rounded_rate": 10, "popup_shown": 1, "exp_rating_flag": 1},
                    },
                    {
                        "id": "tx_std_no_popup",
                        "input": {"state_option": 1, "company_code": "STD", "raw_rate": 25.5},
                        "expected": {"rounded_rate": 26, "popup_shown": 0, "exp_rating_flag": 0},
                    },
                    {
                        "id": "non_tx_hom_no_popup",
                        "input": {"state_option": 0, "company_code": "HOM", "raw_rate": 5.0},
                        "expected": {"rounded_rate": 5, "popup_shown": 0, "exp_rating_flag": 0},
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    rc = main(
        [
            "--no-emu",
            "verify",
            corpus["manifest_path"],
            "--mode",
            "external-oracle",
            "--oracle-cases",
            str(cases_path),
            "--harness",
            str(HARNESS_PATH),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["data"]["verification_kind"] == "external_oracle"
    assert out["data"]["passed"] is True
    assert out["data"]["passed_cases"] == 4


def test_phase5_fuzz_including_denormals_and_boundary_reals(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p5_fuzz")
    rc = main(
        [
            "fuzz",
            corpus["manifest_path"],
            "--func",
            "ovl1_round_half_up_501",
            "--trials",
            "25",
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    data = out["data"]
    assert data["failed"] is False
    assert data["trials_run"] == 25
    assert data["passed_trials"] == 25
    # Denormal + NaN + +Inf boundary inputs trapped identically on BOTH Unicorn (INT 75h) and CEvaluator!
    assert data["trapped_trials"] >= 4


def test_phase5_fuzzer_shrinks_counterexample_to_minimal_input():
    corpus_exe = Path(__file__).resolve().parent.parent / "fixtures" / "generated" / "legacy_rating.exe"
    img, _ = load_target(corpus_exe)
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)
    decompiled = decompile_program(prog, xref_db, funcs)

    # Inject a deliberate bug in `ovl1_calc_base_rate`: fail whenever exposure (arg_1) >= 10
    fn_addr = prog.flat_addr_by_symbol["ovl1_calc_base_rate"]
    orig_df = decompiled[fn_addr]
    buggy_c = orig_df.c_code.replace("return ax;", "if ((int16_t)(arg_1) >= (int16_t)(10)) { return (ax + 1); } return ax;")
    decompiled[fn_addr].c_code = buggy_c

    rep = fuzz_function_against_oracle(prog, decompiled, fn_addr, trials=30, seed=42)
    assert rep.failed is True
    assert rep.shrunk_counterexample is not None
    assert rep.shrink_steps > 0
    # Minimal failing exposure must shrink right down to exact threshold 10!
    shrunk_arg1 = rep.shrunk_counterexample["args"][0][0]
    assert shrunk_arg1 == 10
