"""Pure-Python `--no-emu` tests requiring ZERO native wheels (no unicorn, capstone, or keystone)."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.cli import main

GEN_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"
HARNESS_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "example_oracle_harness.py"


def test_no_emu_static_pipeline_end_to_end_real_rtlink(tmp_path: Path, capsys):
    manifest = GEN_DIR / "real_rtlink" / "auto_manifest" / "manifest.json"
    assert manifest.exists(), "Run `python -m fixtures.build_corpus` to generate fixtures"

    # 1. inspect
    assert main(["--no-emu", "inspect", str(manifest), "--json"]) == 0
    ins = json.loads(capsys.readouterr().out)
    assert ins["flatten"]["overlay_count"] == 3
    assert ins["flatten"]["thunk_unresolved"] == 0

    # 2. who-writes DS:3B58
    assert main(["--no-emu", "who-writes", str(manifest), "DS:3B58", "--json"]) == 0
    ww = json.loads(capsys.readouterr().out)["data"]
    assert ww["confirmed_writer_count"] >= 1
    assert ww["writers"][0]["function"] == "ovl2_set_exp_flag_indirect"

    # 3. reachable (live + dead)
    assert main(["--no-emu", "reachable", str(manifest), "ovl2_dead_legacy_handler", "--from", "resident_main_entry", "--json"]) == 0
    dead = json.loads(capsys.readouterr().out)["data"]
    assert dead["verdict"] == "no caller anywhere (dead)"

    # 4. gate + strings --show-sites
    assert main(["--no-emu", "gate", str(manifest), "show_popup_box", "--json"]) == 0
    g = json.loads(capsys.readouterr().out)["data"]
    assert '"HOM"' in g["call_sites"][0]["guard_summary"]

    assert main(["--no-emu", "strings", str(manifest), "--show-sites", "--filter", "Experience Rating", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)["data"]
    assert st["strings"][0]["sites"][0]["function"] == "ovl2_guarded_exp_popup"

    # 5. decompile rounding idiom in pure-Python --no-emu mode
    assert main(["--no-emu", "decompile", str(manifest), "--func", "ovl1_round_half_up_501", "--json"]) == 0
    dec = json.loads(capsys.readouterr().out)["data"]
    assert "round_half_up_bias(mem_f64(0x1C0), 0.501)" in dec["code"]

    # 6. external-oracle verification runs in pure-Python --no-emu mode!
    cases_file = tmp_path / "cases.json"
    cases_file.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": "tx_hom",
                        "input": {"state_option": 1, "company_code": "HOM", "raw_rate": 10.4995},
                        "expected": {"rounded_rate": 11, "popup_shown": 1, "exp_rating_flag": 1},
                    },
                    {
                        "id": "tx_std",
                        "input": {"state_option": 1, "company_code": "STD", "raw_rate": 10.498},
                        "expected": {"rounded_rate": 10, "popup_shown": 0, "exp_rating_flag": 0},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    assert (
        main(
            [
                "--no-emu",
                "verify",
                str(manifest),
                "--mode",
                "external-oracle",
                "--oracle-cases",
                str(cases_file),
                "--harness",
                str(HARNESS_PATH),
                "--json",
            ]
        )
        == 0
    )
    ext = json.loads(capsys.readouterr().out)["data"]
    assert ext["passed"] is True

    # 7. export-ghidra + report in pure-Python --no-emu mode
    assert main(["--no-emu", "export-ghidra", str(manifest), "--out", str(tmp_path / "gh"), "--json"]) == 0
    gh = json.loads(capsys.readouterr().out)
    assert gh["uses_ghidra_overlay_spaces"] is True

    assert (
        main(
            [
                "--no-emu",
                "report",
                str(manifest),
                "--who-writes",
                "DS:3B58",
                "--gate",
                "show_popup_box",
                "--out",
                str(tmp_path / "rep"),
                "--json",
            ]
        )
        == 0
    )
    rep = json.loads(capsys.readouterr().out)["data"]
    assert rep["pages_written"] == 2


def test_no_emu_other_targets_static_detection(capsys):
    other = GEN_DIR / "other_targets"
    assert (other / "clipper_app.exe").exists()

    # Clipper p-code VM stops cleanly
    assert main(["--no-emu", "decompile", str(other / "clipper_app.exe")]) == 0
    assert "clipper_pcode_vm" in capsys.readouterr().out

    # Borland OVR/VROOMM flattens & decompiles cleanly
    assert main(["--no-emu", "decompile", str(other / "borland_app.exe"), "--func", "borl_main", "--json"]) == 0
    assert "borl_calc_tax(" in json.loads(capsys.readouterr().out)["data"]["code"]

    # MS C 5/6 small & medium models detected cleanly
    assert main(["--no-emu", "inspect", str(other / "msc_small.exe"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["target_kind"] == "dos16_msc_small"
    assert main(["--no-emu", "inspect", str(other / "msc_medium.exe"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["target_kind"] == "dos16_msc_medium"

    # MS Pascal Illegal Pcode detected cleanly
    assert main(["--no-emu", "inspect", str(other / "pascal_pcode.exe"), "--json"]) == 0
    pcode = json.loads(capsys.readouterr().out)
    assert pcode["target_kind"] == "ms_pascal_pcode"
    assert len(pcode["pcode_segments"]) == 1


def test_no_emu_field_trial_pcode_and_packed_root_detection(capsys):
    field_dir = GEN_DIR / "field_trial"
    assert (field_dir / "native_pascal_with_errstr.exe").exists()

    # Native MS Pascal containing "Illegal Pcode" RTL error string must NOT be mislabeled p-code
    assert main(["--no-emu", "inspect", str(field_dir / "native_pascal_with_errstr.exe"), "--json"]) == 0
    native = json.loads(capsys.readouterr().out)
    assert native["target_kind"] != "ms_pascal_pcode"
    assert native["pcode_segments"] == []

    # Genuine p-code binary (interpreter dispatch loop + PCOD segment) IS labeled ms_pascal_pcode
    assert main(["--no-emu", "inspect", str(field_dir / "real_pascal_pcode.exe"), "--json"]) == 0
    real_pc = json.loads(capsys.readouterr().out)
    assert real_pc["target_kind"] == "ms_pascal_pcode"
    assert len(real_pc["pcode_segments"]) == 1

    # Signatureless packed root (high entropy + 0 relocations) IS detected as packed_use_dump
    assert main(["--no-emu", "inspect", str(field_dir / "field_rtlink.exe"), "--json"]) == 0
    packed = json.loads(capsys.readouterr().out)
    assert packed["packer_status"] == "packed_use_dump"
    assert packed["packer_detected"] is not None
    assert "take a dump after the first overlay loads" in (packed.get("packer_advice") or "").lower()


def test_no_emu_map_overlays_and_trace_field_and_inspect_reasons(tmp_path: Path, capsys):
    field_dir = GEN_DIR / "field_trial"
    manifest = GEN_DIR / "real_rtlink" / "auto_manifest" / "manifest.json"

    # 1. inspect explains target_kind & rejected_kinds cleanly in --no-emu mode
    assert main(["--no-emu", "inspect", str(field_dir / "native_pascal_with_errstr.exe"), "--json"]) == 0
    td = json.loads(capsys.readouterr().out)["target_detection"]
    assert td["selected_reason"]
    assert any(r["target_kind"] == "ms_pascal_pcode" for r in td["rejected_kinds"])

    # 2. map-overlays works with 0 dumps in pure-Python --no-emu mode
    md_out = tmp_path / "map.md"
    assert main(["--no-emu", "map-overlays", "--exe", str(field_dir / "field_rtlink.exe"), "--out-md", str(md_out), "--json"]) == 0
    mo = json.loads(capsys.readouterr().out)["data"]
    assert mo["overlay_count"] >= 1
    assert md_out.exists()

    # 3. trace-field works in pure-Python --no-emu mode
    assert main(["--no-emu", "trace-field", str(manifest), "DS:3B58", "--width", "1", "--json"]) == 0
    tf = json.loads(capsys.readouterr().out)["data"]
    assert len(tf["trace_confirmed_writers"]) >= 1
