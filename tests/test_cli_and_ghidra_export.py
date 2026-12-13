"""End-to-end tests for all `dos16re` CLI subcommands and the Ghidra export bundle."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from dos16re.cli import main

CORPUS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def test_cli_inspect_json(capsys):
    rc = main(["inspect", str(CORPUS_DIR / "legacy_rating_packed.exe"), "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["unpacked"] is True
    assert data["flatten"]["overlay_count"] == 3
    assert data["flatten"]["thunk_resolved"] == 11
    assert len(data["functions"]) >= 12


def test_cli_flatten_to_dir(tmp_path: Path, capsys):
    out_dir = tmp_path / "flat"
    rc = main(["flatten", str(CORPUS_DIR / "legacy_rating.exe"), "--out", str(out_dir), "--json"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["thunk_unresolved"] == 0
    assert (out_dir / "flattened_map.json").exists()
    assert (out_dir / "resident.bin").exists()
    assert (out_dir / "ovl1.bin").exists()
    assert (out_dir / "ovl2.bin").exists()
    assert (out_dir / "ovl3.bin").exists()


def test_cli_xrefs_with_trace_and_string_search(capsys):
    rc = main(["xrefs", str(CORPUS_DIR / "live_dump" / "manifest.json"), "--string", "TX", "--json"])
    assert rc == 0
    hits = json.loads(capsys.readouterr().out)
    assert len(hits) == 1
    assert hits[0]["string"]["value"] == "TX"

    rc2 = main(["xrefs", str(CORPUS_DIR / "live_dump" / "manifest.json"), "--to", "ovl1_calc_base_rate", "--json"])
    assert rc2 == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(x["kind"] == "thunk_call" for x in payload["xrefs"])


def test_cli_decompile_single_and_batch(tmp_path: Path, capsys):
    rc = main(
        [
            "decompile",
            str(CORPUS_DIR / "live_dump" / "manifest.json"),
            "--func",
            "ovl2_check_exp_rating_flag",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "PolicyRec.exp_rating_flag" in out
    assert "mem_write_u8((di + 0x20), 1);" in out

    # Batch export to directory (Pascal style)
    pas_dir = tmp_path / "pas_out"
    rc2 = main(["decompile", str(CORPUS_DIR / "legacy_rating.exe"), "--style", "pascal", "--out", str(pas_dir)])
    assert rc2 == 0
    assert (pas_dir / "ovl1.pas").exists()
    assert (pas_dir / "ovl2.pas").exists()
    assert (pas_dir / "ovl3.pas").exists()


def test_cli_verify_passes_all_functions(capsys):
    rc = main(["verify", str(CORPUS_DIR / "live_dump" / "manifest.json"), "--cases", "6", "--json"])
    assert rc == 0
    res = json.loads(capsys.readouterr().out)
    assert res["all_passed"] is True
    assert res["functions_verified"] == 12


def test_cli_export_ghidra_bundle(tmp_path: Path, capsys):
    out_dir = tmp_path / "ghidra_export"
    rc = main(["export-ghidra", str(CORPUS_DIR / "live_dump" / "manifest.json"), "--out", str(out_dir), "--json"])
    assert rc == 0
    res = json.loads(capsys.readouterr().out)
    assert res["regions_exported"] == 5  # resident + data + 3 overlays
    assert res["functions_exported"] >= 12

    bundle_path = out_dir / "ghidra_bundle.json"
    script_path = out_dir / "import_dos16re_to_ghidra.py"
    assert bundle_path.exists()
    assert script_path.exists()

    # Verify exported Ghidra Python script parses as valid Python AST
    ast.parse(script_path.read_text(encoding="utf-8"))

    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert len(bundle["regions"]) == 5
    assert len(bundle["thunks"]) == 11
    assert any(
        any(ia["label"] == "PolicyRec.exp_rating_flag" for ia in f.get("indirect_accesses", []))
        for f in bundle["functions"]
    )
