"""Phase 4 tests: behavioural question commands (who-writes, reachable, gate, strings --show-sites, watch-run)."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.cli import main
from fixtures.build_real_rtlink import build_real_rtlink_corpus


def test_phase4_who_writes_finds_register_relative_di_plus_20h_via_trace(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p4_ww")
    rc = main(["--no-emu", "who-writes", corpus["manifest_path"], "DS:3B58", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    data = out["data"]
    assert data["field"] == "PolicyRec.exp_rating_flag"
    assert data["confirmed_writer_count"] >= 1
    w = data["writers"][0]
    assert w["function"] == "ovl2_set_exp_flag_indirect"
    assert w["evidence"] == "trace_confirmed_indirect"
    assert w["base_reg"] == "di"
    assert w["base_value"] == "0x3B38"
    assert w["displacement"] == 0x20
    assert w["dump_id"] == "dump2"
    assert w["trace_seq"] == 41


def test_phase4_reachable_proves_path_and_detects_dead_function(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p4_reach")

    # 1. Reachable across TWO RTLink E8/EA/idx thunks: resident_main_entry -> ovl3_rtl_orchestrator -> ovl1_round_half_up_501
    rc1 = main(
        [
            "--no-emu",
            "reachable",
            corpus["manifest_path"],
            "ovl1_round_half_up_501",
            "--from",
            "resident_main_entry",
            "--json",
        ]
    )
    assert rc1 == 0
    d1 = json.loads(capsys.readouterr().out)["data"]
    assert d1["reachable"] is True
    assert d1["proof_nodes"] == ["resident_main_entry", "ovl3_rtl_orchestrator", "ovl1_round_half_up_501"]
    assert all(e["edge_kind"] == "thunk_call" for e in d1["proof_edges"])

    # 2. Dead function with zero callers anywhere -> "no caller anywhere (dead)"
    rc2 = main(
        [
            "--no-emu",
            "reachable",
            corpus["manifest_path"],
            "ovl2_dead_legacy_handler",
            "--from",
            "resident_main_entry",
            "--json",
        ]
    )
    assert rc2 == 0
    d2 = json.loads(capsys.readouterr().out)["data"]
    assert d2["reachable"] is False
    assert d2["is_dead"] is True
    assert d2["verdict"] == "no caller anywhere (dead)"
    ev = d2["search_evidence"]
    assert ev["direct_callers"] == 0
    assert ev["thunk_callers"] == 0
    assert ev["stored_fn_ptr_refs"] == 0


def test_phase4_gate_expresses_branch_conditions_in_data_terms(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p4_gate")
    rc = main(["--no-emu", "gate", corpus["manifest_path"], "show_popup_box", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)["data"]
    assert data["call_site_count"] == 1
    cs = data["call_sites"][0]
    assert cs["caller"] == "ovl2_guarded_exp_popup"
    guard = cs["guard_summary"]
    assert "StateCfg.state_option (DS:0x0124) == 1" in guard
    assert '"HOM"' in guard
    assert '"USF"' in guard
    assert " OR " in guard


def test_phase4_strings_show_sites_reports_popup_function_and_condition(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p4_str")
    rc = main(
        [
            "--no-emu",
            "strings",
            corpus["manifest_path"],
            "--show-sites",
            "--filter",
            "Experience Rating",
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)["data"]
    assert data["string_count"] == 1
    item = data["strings"][0]
    assert item["string"]["value"] == "Experience Rating Plan not available"
    assert item["site_count"] >= 1
    site = item["sites"][0]
    assert site["function"] == "ovl2_guarded_exp_popup"
    assert "StateCfg.state_option (DS:0x0124) == 1" in site["condition"]
    assert '"HOM"' in site["condition"]
    assert '"USF"' in site["condition"]


def test_phase4_watch_run_logs_field_named_reads_writes_and_denormal_trap(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p4_wr")

    # 1. Watch-run on x87 rating rounding function with float64 input 10.4995 -> trunc(10.4995 + 0.501) = 11
    rc1 = main(
        [
            "watch-run",
            corpus["manifest_path"],
            "ovl1_round_half_up_501",
            "--mem",
            "0x01C0=f64:10.4995",
            "--json",
        ]
    )
    assert rc1 == 0
    d1 = json.loads(capsys.readouterr().out)["data"]
    assert d1["trapped"] is False
    assert d1["ax_i16"] == 11
    fields_touched = {ev["field"] for ev in d1["watch_events"]}
    assert "RatingWork.fpu_input_r8" in fields_touched
    assert "RatingWork.fpu_output_i16" in fields_touched

    # 2. Watch-run on indirect flag writer with DI=0x3B38 -> writes PolicyRec.exp_rating_flag!
    rc2 = main(
        [
            "watch-run",
            corpus["manifest_path"],
            "ovl2_set_exp_flag_indirect",
            "--arg",
            "1",
            "--reg",
            "di=0x3B38",
            "--json",
        ]
    )
    assert rc2 == 0
    d2 = json.loads(capsys.readouterr().out)["data"]
    assert any(ev["op"] == "w" and ev["field"] == "PolicyRec.exp_rating_flag" and ev["value"] == 1 for ev in d2["watch_events"])

    # 3. Watch-run with DENORMAL float64 reports INT 75h trap cleanly!
    rc3 = main(
        [
            "watch-run",
            corpus["manifest_path"],
            "ovl1_fpu_denormal_rate",
            "--mem",
            "0x01C0=hex:0100000000000000",
            "--json",
        ]
    )
    assert rc3 == 0
    d3 = json.loads(capsys.readouterr().out)["data"]
    assert d3["trapped"] is True
    assert d3["trap_kind"] == "fpu_denormal"
    assert d3["trap_vector"] == "0x75"
