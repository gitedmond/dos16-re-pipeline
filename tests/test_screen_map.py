"""Tests for Component 4: Screen-to-Code mapping bridging harness/ snapshots and dos16re."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.cli import main
from fixtures.build_real_rtlink import build_real_rtlink_corpus


def test_map_screen_links_snapshot_and_dump_to_overlay_function_and_fields(
    tmp_path: Path, capsys
) -> None:
    corpus = build_real_rtlink_corpus(tmp_path / "s2c_corpus")

    # Build a synthetic 80x25 snapshot containing the popup string from real_rtlink
    # plus a highlighted input field box (attr 0x70 on a 0x1F screen)
    lines = [" " * 80 for _ in range(25)]
    lines[2] = "  Experience Rating Plan not available                                          "
    lines[5] = "  Company Code: HOM     State Option: 1                                         "

    attr_rows = []
    for r in range(25):
        row = [0x1F] * 80
        if r == 5:
            for c in range(16, 22):
                row[c] = 0x70  # highlighted input box for Company Code
        attr_rows.append("".join(f"{a:02X}" for a in row))

    snap_path = tmp_path / "popup_screen.txt"
    snap_path.write_text(
        "\n".join(lines) + "\n--- cursor row=5 col=16\n" + "\n".join(attr_rows) + "\n",
        encoding="utf-8",
    )

    map_path = tmp_path / "popup_screen.map.txt"
    map_path.write_text(
        "[REGISTERS]\nCS=1000 DS=2000 ES=2000 SS=5000\nIP=0000 FLAGS=0202\n",
        encoding="utf-8",
    )

    out_md = tmp_path / "screen_map.md"
    rc = main(
        [
            "--no-emu",
            "map-screen",
            corpus["manifest_path"],
            "--snap",
            str(snap_path),
            "--map",
            str(map_path),
            "--out",
            str(out_md),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    data = payload["data"]
    assert data["screen_name"] == "popup_screen"
    assert data["active_pc"] is not None
    assert len(data["detected_input_fields"]) == 1
    assert data["detected_input_fields"][0]["left_label"] == "Company Code"
    assert data["detected_input_fields"][0]["text"] == "HOM"
    assert len(data["owning_functions"]) >= 1
    assert out_md.exists()
    assert "Company Code" in out_md.read_text(encoding="utf-8")
