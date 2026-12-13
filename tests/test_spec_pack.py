"""Tests for Component 6: Clean-room specification & golden-test pack generator."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from dos16re.cli import main
from fixtures.build_real_rtlink import build_real_rtlink_corpus


def test_export_spec_pack_generates_complete_compilable_handoff(
    tmp_path: Path, capsys
) -> None:
    corpus = build_real_rtlink_corpus(tmp_path / "spec_corpus")

    flog = tmp_path / "fileio.log"
    flog.write_text(
        'emu=10.0 op=open ah=3D handle=5 name="POLICIES.DAT" caller=1000:0000 stack=0000\n'
        'emu=12.0 op=read ah=3F handle=5 name="POLICIES.DAT" count=32 caller=1000:0000 stack=0000\n',
        encoding="utf-8",
    )

    snap = tmp_path / "popup.txt"
    snap.write_text(
        "  Experience Rating Plan not available\n" + "\n" * 24 + "--- cursor row=0 col=0\n",
        encoding="utf-8",
    )

    pack_dir = tmp_path / "spec_pack"
    rc = main(
        [
            "--no-emu",
            "export-spec",
            corpus["manifest_path"],
            "--entry",
            "ovl2_guarded_exp_popup",
            "--entry",
            "ovl1_round_half_up_501",
            "--fileio",
            str(flog),
            "--snap",
            str(snap),
            "--out",
            str(pack_dir),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    data = payload["data"]

    assert (pack_dir / "SPEC.md").exists()
    assert (pack_dir / "manifest_summary.json").exists()
    assert (pack_dir / "golden" / "vectors.json").exists()
    assert (pack_dir / "schemas" / "schemas.json").exists()
    assert (pack_dir / "screens" / "popup.md").exists()
    ref_c = pack_dir / "reference" / "lifted_subsystem.c"
    assert ref_c.exists()

    spec_md = (pack_dir / "SPEC.md").read_text(encoding="utf-8")
    assert "ovl2_guarded_exp_popup" in spec_md
    assert "ovl1_round_half_up_501" in spec_md

    # Verify the exported C99 reference unit compiles cleanly with gcc!
    if shutil.which("gcc"):
        obj = tmp_path / "lifted_subsystem.o"
        res = subprocess.run(
            ["gcc", "-std=c99", "-Wno-unused-variable", "-Wno-unused-label", "-c", str(ref_c), "-o", str(obj)],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"gcc failed on exported reference C:\n{res.stderr}"
