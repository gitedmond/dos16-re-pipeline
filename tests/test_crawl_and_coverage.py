"""Tests for Component 5: Coverage-guided menu crawler and RE coverage report."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from dos16re.cli import main
from fixtures.build_real_rtlink import build_real_rtlink_corpus


def test_menu_crawler_discovers_all_screens_without_cycles(tmp_path: Path) -> None:
    crawler_path = Path("harness/analysis/menu_crawler.py").resolve()
    spec = importlib.util.spec_from_file_location("menu_crawler", crawler_path)
    assert spec and spec.loader
    crawler = importlib.util.module_from_spec(spec)
    sys.modules["menu_crawler"] = crawler
    spec.loader.exec_module(crawler)

    # Synthetic 3-screen interactive TUI menu app
    app = tmp_path / "tui_menu.py"
    app.write_text(
        "import sys\n"
        "state = 'MAIN'\n"
        "while True:\n"
        "    if state == 'MAIN':\n"
        "        sys.stdout.write('\\x1b[2J\\x1b[1;1HMAIN MENU\\r\\n1) Policies\\r\\n2) Rates\\r\\n')\n"
        "    elif state == 'POL':\n"
        "        sys.stdout.write('\\x1b[2J\\x1b[1;1HPOLICIES SCREEN\\r\\nPress key\\r\\n')\n"
        "    elif state == 'RATES':\n"
        "        sys.stdout.write('\\x1b[2J\\x1b[1;1HRATES SCREEN\\r\\nPress key\\r\\n')\n"
        "    sys.stdout.flush()\n"
        "    line = sys.stdin.readline()\n"
        "    if not line:\n"
        "        break\n"
        "    k = line.strip()\n"
        "    if state == 'MAIN' and k == '1':\n"
        "        state = 'POL'\n"
        "    elif state == 'MAIN' and k == '2':\n"
        "        state = 'RATES'\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "crawl_out"
    graph = crawler.crawl_menu_tree(
        [sys.executable, str(app)],
        out_dir,
        candidate_keys=["1", "2"],
        max_depth=1,
        max_states=8,
        settle_sec=0.05,
        send_enter=True,
    )
    assert graph["state_count"] == 3
    titles = {n["title"] for n in graph["nodes"]}
    assert "MAIN MENU" in titles
    assert "POLICIES SCREEN" in titles
    assert "RATES SCREEN" in titles
    assert (out_dir / "screen_graph.json").exists()
    assert len(graph["scripts"]) == 3
    assert "autodump on" in Path(graph["scripts"][0]).read_text(encoding="utf-8")


def test_coverage_cli_reports_overlay_and_function_coverage(tmp_path: Path, capsys) -> None:
    corpus = build_real_rtlink_corpus(tmp_path / "cov_corpus")
    out_md = tmp_path / "coverage.md"
    rc = main(
        [
            "--no-emu",
            "coverage",
            corpus["manifest_path"],
            "--out",
            str(out_md),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    data = payload["data"]
    assert data["total_overlays"] == 3
    assert data["covered_overlays"] >= 2
    assert data["overlay_coverage_pct"] > 0
    assert out_md.exists()
