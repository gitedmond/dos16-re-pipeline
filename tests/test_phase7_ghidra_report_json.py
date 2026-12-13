"""Phase 7 tests: Ghidra OVERLAY address spaces, Markdown audit reports, stable JSON schemas & JSON errors."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from dos16re.cli import main
from fixtures.build_real_rtlink import build_real_rtlink_corpus


def test_phase7_ghidra_export_uses_true_overlay_address_spaces(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p7_ghidra")
    out_dir = tmp_path / "ghidra_out"
    rc = main(["--no-emu", "export-ghidra", corpus["manifest_path"], "--out", str(out_dir), "--json"])
    assert rc == 0
    res = json.loads(capsys.readouterr().out)
    assert res["uses_ghidra_overlay_spaces"] is True
    assert res["overlay_spaces_exported"] == 3

    bundle = json.loads((out_dir / "ghidra_bundle.json").read_text(encoding="utf-8"))
    assert bundle["schema_version"] == 2
    assert bundle["uses_ghidra_overlay_spaces"] is True
    ovl_regions = [r for r in bundle["regions"] if r["kind"] == "overlay"]
    assert len(ovl_regions) == 3
    assert all(r["ghidra_overlay"] is True and r["ghidra_address_space"] == r["region_id"] for r in ovl_regions)
    assert len(bundle["dumps"]) == 2

    script_src = (out_dir / "import_dos16re_to_ghidra.py").read_text(encoding="utf-8")
    ast.parse(script_src)  # Valid Python syntax
    assert "createInitializedBlock(rid, start_addr, raw, is_overlay)" in script_src
    assert "RefType.UNCONDITIONAL_CALL" in script_src
    assert "addMemoryReference" in script_src


def test_phase7_report_command_writes_auditable_markdown_pages_with_evidence(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p7_rep")
    rep_dir = tmp_path / "audit_reports"
    rc = main(
        [
            "--no-emu",
            "report",
            corpus["manifest_path"],
            "--who-writes",
            "DS:3B58",
            "--reachable",
            "ovl1_round_half_up_501",
            "--reachable",
            "ovl2_dead_legacy_handler",
            "--from",
            "resident_main_entry",
            "--gate",
            "show_popup_box",
            "--out",
            str(rep_dir),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["data"]["pages_written"] == 4
    assert (rep_dir / "index.md").exists()

    ww_md = (rep_dir / "who-writes-ds_3b58.md").read_text(encoding="utf-8")
    assert "PolicyRec.exp_rating_flag" in ww_md
    assert "dump2" in ww_md
    assert "41" in ww_md
    assert "ovl2_set_exp_flag_indirect" in ww_md

    dead_md = (rep_dir / "reachable-ovl2_dead_legacy_handler.md").read_text(encoding="utf-8")
    assert "no caller anywhere (dead)" in dead_md

    live_md = (rep_dir / "reachable-ovl1_round_half_up_501.md").read_text(encoding="utf-8")
    assert "resident_main_entry" in live_md
    assert "ovl3_rtl_orchestrator" in live_md

    gate_md = (rep_dir / "gate-show_popup_box.md").read_text(encoding="utf-8")
    assert "StateCfg.state_option (DS:0x0124) == 1" in gate_md
    assert '"HOM"' in gate_md
    assert '"USF"' in gate_md


def test_phase7_json_output_and_json_errors_across_commands(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "p7_json")

    # 1. `decompile --json` emits valid JSON with rounding idiom metadata
    rc1 = main(
        [
            "--no-emu",
            "decompile",
            corpus["manifest_path"],
            "--func",
            "ovl1_round_half_up_501",
            "--json",
        ]
    )
    assert rc1 == 0
    j1 = json.loads(capsys.readouterr().out)
    assert j1["schema_version"] == 1
    assert j1["ok"] is True
    assert j1["command"] == "decompile"
    assert j1["data"]["rounding_idioms"][0]["idiom"] == "trunc_0501"

    # 2. Non-existent function with `--json` returns structured JSON error + non-zero exit code
    rc2 = main(["--no-emu", "gate", corpus["manifest_path"], "does_not_exist", "--json"])
    assert rc2 == 1
    j2 = json.loads(capsys.readouterr().out)
    assert j2["schema_version"] == 1
    assert j2["ok"] is False
    assert j2["error"]["code"] == "valueerror"
    assert "does_not_exist" in j2["error"]["message"]

    # 3. Emulation command under `--no-emu --json` returns structured `emulation_unavailable` JSON error
    rc3 = main(["--no-emu", "watch-run", corpus["manifest_path"], "ovl1_round_half_up_501", "--json"])
    assert rc3 == 2
    j3 = json.loads(capsys.readouterr().out)
    assert j3["ok"] is False
    assert j3["error"]["code"] == "emulation_unavailable"
