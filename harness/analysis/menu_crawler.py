#!/usr/bin/env python3
"""Coverage-guided BFS TUI menu crawler for legacy/modern apps.

Explores a menu tree up to `max_depth` and `max_states`, hashing normalized
80x25 screens to avoid cycles, and writes:
  - `screen_graph.json`: nodes (screen hash, title, key path) and edges
  - `crawl_<N>.txt`: runnable harness scripts (with `autodump on` + `snap`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import threading
import time
from collections import deque
from typing import Any

# Allow importing sibling modern_runner.py
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from modern_runner import PtySession, VT80x25Screen, encode_key_token


def _screen_hash(text: str) -> str:
    norm = "\n".join(line.rstrip() for line in text.splitlines()).strip()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _screen_title(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s[:64]
    return "<blank>"


def _wait_settled(screen: VT80x25Screen, settle_sec: float = 0.08, max_wait: float = 1.5) -> str:
    last_d = ""
    since = time.monotonic()
    deadline = since + max_wait
    while True:
        txt, _, _, dig = screen.snapshot()
        now = time.monotonic()
        if dig != last_d:
            last_d = dig
            since = now
        if (now - since) >= settle_sec and txt.strip():
            return txt
        if now >= deadline:
            return txt
        time.sleep(0.015)


def crawl_menu_tree(
    exe_cmd: list[str],
    out_dir: pathlib.Path,
    *,
    candidate_keys: list[str] | None = None,
    max_depth: int = 2,
    max_states: int = 16,
    settle_sec: float = 0.08,
    send_enter: bool = False,
) -> dict[str, Any]:
    """BFS-crawl an interactive PTY menu app by replaying each prefix path cleanly."""
    keys = candidate_keys or ["1", "2", "3", "4"]
    out_dir.mkdir(parents=True, exist_ok=True)

    def _run_path(path: list[str]) -> tuple[str, str]:
        screen = VT80x25Screen()
        session = PtySession(exe_cmd)
        stop_ev = threading.Event()

        def _reader() -> None:
            while not stop_ev.is_set():
                chunk = session.read(4096)
                if chunk:
                    screen.feed(chunk.decode("utf-8", errors="replace"))
                elif not session.is_alive():
                    break
                else:
                    time.sleep(0.01)

        th = threading.Thread(target=_reader, daemon=True)
        th.start()
        try:
            txt = _wait_settled(screen, settle_sec=settle_sec)
            for k in path:
                session.write(encode_key_token(k))
                if send_enter:
                    session.write(b"\r")
                txt = _wait_settled(screen, settle_sec=settle_sec)
            return _screen_hash(txt), txt
        finally:
            stop_ev.set()
            session.close()
            th.join(timeout=1.0)

    root_hash, root_txt = _run_path([])
    nodes: dict[str, dict[str, Any]] = {
        root_hash: {
            "id": root_hash,
            "title": _screen_title(root_txt),
            "path": [],
            "depth": 0,
        }
    }
    edges: list[dict[str, Any]] = []
    queue: deque[tuple[str, list[str]]] = deque([(root_hash, [])])

    while queue and len(nodes) < max_states:
        cur_hash, cur_path = queue.popleft()
        if len(cur_path) >= max_depth:
            continue
        for k in keys:
            if len(nodes) >= max_states:
                break
            nxt_path = cur_path + [k]
            nxt_hash, nxt_txt = _run_path(nxt_path)
            edges.append({"from": cur_hash, "key": k, "to": nxt_hash})
            if nxt_hash not in nodes:
                nodes[nxt_hash] = {
                    "id": nxt_hash,
                    "title": _screen_title(nxt_txt),
                    "path": nxt_path,
                    "depth": len(nxt_path),
                }
                queue.append((nxt_hash, nxt_path))

    # Emit runnable harness scenario scripts for every discovered non-root state
    scripts_written: list[str] = []
    for idx, node in enumerate(nodes.values(), start=1):
        lines = [
            f"# Auto-crawled scenario #{idx}: {node['title']}",
            "timeout 120",
            "settle 300",
            "fileio on",
            f"autodump on crawl_{idx}",
            "idle",
            "snap root",
        ]
        for step_i, k in enumerate(node["path"], start=1):
            tok = f"{k} enter" if send_enter else k
            lines.append(f"key {tok}")
            lines.append("idle")
            lines.append(f"snap s{step_i:02d}")
        lines.append("exit")
        sp = out_dir / f"crawl_{idx:03d}.txt"
        sp.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        scripts_written.append(str(sp))

    graph = {
        "state_count": len(nodes),
        "edge_count": len(edges),
        "nodes": list(nodes.values()),
        "edges": edges,
        "scripts": scripts_written,
    }
    (out_dir / "screen_graph.json").write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    return graph


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coverage-guided BFS TUI menu crawler.")
    parser.add_argument("--exe", required=True, help="Target command/executable to crawl")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="Output directory for graph and scripts")
    parser.add_argument("--keys", default="1,2,3,4", help="Comma-separated navigation keys")
    parser.add_argument("--max-depth", type=int, default=2)
    parser.add_argument("--max-states", type=int, default=16)
    args = parser.parse_args(argv)

    graph = crawl_menu_tree(
        [args.exe],
        args.out,
        candidate_keys=[k.strip() for k in args.keys.split(",") if k.strip()],
        max_depth=args.max_depth,
        max_states=args.max_states,
    )
    print(f"Crawled {graph['state_count']} screen states, {graph['edge_count']} transitions -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
