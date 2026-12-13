#!/usr/bin/env python3
"""Layer 3 script instrumentation and screen-by-screen parity diff engine.

Commands:
  parity_diff.py instrument <script> <out>
  parity_diff.py diff <legacy_dir> <modern_dir> <report.md> [--allow allowlist.json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any


NON_SNAPSHOT_FILES = {
    "screen.txt",
    "status.txt",
    "script.txt",
    "printout.txt",
}

_CURSOR_RE = re.compile(r"^---\s+cursor\s+row=(\d+)\s+col=(\d+)\s*$")
_FREE_SPACE_RE = re.compile(
    r"(?i)(\b[\d,]+\s+(bytes|kb|k|mb|gb)\s+free\b|\bfree\s+(disk\s+)?space\b)"
)
_DEFAULT_BANNER_RES = [
    re.compile(r"(?i)^\s*\[?\s*modern\s+(build|version|dev)\b"),
]


@dataclasses.dataclass
class ParsedSnapshot:
    name: str
    raw_lines: list[str]
    cursor: tuple[int, int] | None
    attrs: list[list[int]] | None  # 25 rows x 80 DOS attribute bytes


@dataclasses.dataclass
class ColourRun:
    row: int
    col_start: int
    col_end: int
    legacy_attr: str
    modern_attr: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "row": self.row,
            "col_start": self.col_start,
            "col_end": self.col_end,
            "legacy_attr": self.legacy_attr,
            "modern_attr": self.modern_attr,
        }


@dataclasses.dataclass
class ScreenDiffResult:
    name: str
    classification: str  # same | cursor | layout | content | missing
    allowed: bool
    allow_reason: str
    legacy_cursor: tuple[int, int] | None
    modern_cursor: tuple[int, int] | None
    detail: str
    colour_runs: list[ColourRun]
    colour_allowed: bool


def instrument_script(lines: list[str]) -> list[str]:
    """Insert `idle` and `snap step-NNN` after every `key` or `type` line."""
    out: list[str] = []
    step = 0
    for line in lines:
        out.append(line)
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Handle optional legacy-only / modern-only prefixes
        core = stripped
        low = core.lower()
        if low.startswith("legacy-only "):
            core = core[len("legacy-only ") :].strip()
        elif low.startswith("modern-only "):
            core = core[len("modern-only ") :].strip()
        op = core.split(None, 1)[0].lower() if core else ""
        if op in ("key", "type"):
            step += 1
            out.append("idle")
            out.append(f"snap step-{step:03d}")
    return out


def is_snapshot_file(path: pathlib.Path) -> bool:
    if path.suffix.lower() != ".txt":
        return False
    low = path.name.lower()
    if low in NON_SNAPSHOT_FILES:
        return False
    if low.endswith(".map.txt"):
        return False
    if low.startswith("legacy-view-"):
        return False
    return True


def parse_snapshot(path: pathlib.Path) -> ParsedSnapshot:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    text_lines: list[str] = []
    cursor: tuple[int, int] | None = None
    attr_lines: list[str] = []
    in_attrs = False

    for line in lines:
        if not in_attrs:
            m = _CURSOR_RE.match(line.strip())
            if m:
                cursor = (int(m.group(1)), int(m.group(2)))
                in_attrs = True
                continue
            text_lines.append(line)
        else:
            if line.strip():
                attr_lines.append(line.strip())

    attrs: list[list[int]] | None = None
    if attr_lines:
        parsed_rows: list[list[int]] = []
        valid = True
        for row_hex in attr_lines:
            hex_clean = row_hex.replace(" ", "")
            if len(hex_clean) % 2 != 0:
                valid = False
                break
            try:
                parsed_rows.append(
                    [int(hex_clean[i : i + 2], 16) for i in range(0, len(hex_clean), 2)]
                )
            except ValueError:
                valid = False
                break
        if valid and parsed_rows:
            attrs = parsed_rows

    return ParsedSnapshot(
        name=path.stem,
        raw_lines=text_lines,
        cursor=cursor,
        attrs=attrs,
    )


def _map_box_drawing_to_spaces(s: str) -> str:
    out: list[str] = []
    for ch in s:
        cp = ord(ch)
        if 0x2500 <= cp <= 0x259F:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def normalize_screen_lines(
    lines: list[str],
    extra_banner_patterns: list[re.Pattern[str]] | None = None,
) -> list[str]:
    """Normalize screen text for parity diffing."""
    banners = list(_DEFAULT_BANNER_RES)
    if extra_banner_patterns:
        banners.extend(extra_banner_patterns)

    norm: list[str] = []
    for line in lines:
        if any(pat.search(line) for pat in banners):
            continue
        if _FREE_SPACE_RE.search(line):
            continue
        mapped = _map_box_drawing_to_spaces(line)
        norm.append(mapped.rstrip())
    # Strip trailing blank lines so banner/free-space drops do not shift line count
    while norm and norm[-1] == "":
        norm.pop()
    return norm


def diff_attributes(
    leg_attrs: list[list[int]] | None,
    mod_attrs: list[list[int]] | None,
) -> list[ColourRun]:
    """Compare two attribute grids and return differing runs per row."""
    if not leg_attrs or not mod_attrs:
        return []
    runs: list[ColourRun] = []
    rows = min(len(leg_attrs), len(mod_attrs))
    for r in range(rows):
        lr = leg_attrs[r]
        mr = mod_attrs[r]
        cols = min(len(lr), len(mr))
        c = 0
        while c < cols:
            if lr[c] == mr[c]:
                c += 1
                continue
            la = lr[c]
            ma = mr[c]
            start = c
            while c + 1 < cols and lr[c + 1] == la and mr[c + 1] == ma:
                c += 1
            runs.append(
                ColourRun(
                    row=r,
                    col_start=start,
                    col_end=c,
                    legacy_attr=f"0x{la:02X}",
                    modern_attr=f"0x{ma:02X}",
                )
            )
            c += 1
    return runs


def load_allowlist(path: pathlib.Path | None) -> dict[str, Any]:
    if path is None or not path.exists():
        return {"screens": {}, "colour": {}, "banner_patterns": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {"screens": {}, "colour": {}, "banner_patterns": []}
    data.setdefault("screens", {})
    data.setdefault("colour", {})
    data.setdefault("banner_patterns", [])
    return data


def _check_status(cap_dir: pathlib.Path) -> str:
    st_path = cap_dir / "status.txt"
    tmp_path = cap_dir / "status.txt.tmp"
    raw = ""
    if st_path.exists():
        raw = st_path.read_text(encoding="utf-8", errors="replace").strip()
    elif tmp_path.exists():
        raw = tmp_path.read_text(encoding="utf-8", errors="replace").strip()
    else:
        return "FAIL MISSING_STATUS"
    first = raw.splitlines()[0].strip() if raw else ""
    if first.startswith("RUNNING"):
        return f"FAIL STALE_RUNNING ({first})"
    return first or "FAIL EMPTY_STATUS"


def compare_directories(
    legacy_dir: pathlib.Path,
    modern_dir: pathlib.Path,
    allowlist: dict[str, Any] | None = None,
) -> tuple[list[ScreenDiffResult], dict[str, Any]]:
    allow = allowlist or {"screens": {}, "colour": {}, "banner_patterns": []}
    banner_pats = [re.compile(p) for p in allow.get("banner_patterns", [])]
    allowed_screens: dict[str, Any] = allow.get("screens", {})
    allowed_colour: dict[str, Any] = allow.get("colour", {})

    leg_snaps = {
        p.stem: parse_snapshot(p)
        for p in sorted(legacy_dir.glob("*.txt"))
        if is_snapshot_file(p)
    }
    mod_snaps = {
        p.stem: parse_snapshot(p)
        for p in sorted(modern_dir.glob("*.txt"))
        if is_snapshot_file(p)
    }

    all_names = sorted(set(leg_snaps) | set(mod_snaps))
    results: list[ScreenDiffResult] = []
    counts = {"same": 0, "cursor": 0, "layout": 0, "content": 0, "missing": 0}
    open_counts = {"same": 0, "cursor": 0, "layout": 0, "content": 0, "missing": 0}
    colour_payload: dict[str, Any] = {"screens": {}}

    for name in all_names:
        ls = leg_snaps.get(name)
        ms = mod_snaps.get(name)

        colour_runs: list[ColourRun] = []
        detail = ""
        if ls is None or ms is None:
            cls = "missing"
            side = "modern" if ls is not None else "legacy"
            detail = f"missing on {side}"
        else:
            ln = normalize_screen_lines(ls.raw_lines, banner_pats)
            mn = normalize_screen_lines(ms.raw_lines, banner_pats)
            if ln == mn:
                if ls.cursor == ms.cursor:
                    cls = "same"
                else:
                    cls = "cursor"
                    detail = f"legacy={ls.cursor} modern={ms.cursor}"
                colour_runs = diff_attributes(ls.attrs, ms.attrs)
            else:
                l_words = " ".join("\n".join(ln).split())
                m_words = " ".join("\n".join(mn).split())
                if l_words == m_words:
                    cls = "layout"
                    detail = "same words in same order, different columns/spacing"
                else:
                    cls = "content"
                    # Find first differing line for concise report summary
                    first_diff = ""
                    for idx in range(max(len(ln), len(mn))):
                        a = ln[idx] if idx < len(ln) else "<EOF>"
                        b = mn[idx] if idx < len(mn) else "<EOF>"
                        if a != b:
                            first_diff = f"row {idx}: legacy={a!r} vs modern={b!r}"
                            break
                    detail = first_diff

        counts[cls] += 1
        allow_entry = allowed_screens.get(name)
        is_allowed = False
        allow_reason = ""
        if cls != "same" and isinstance(allow_entry, dict):
            allowed_types = allow_entry.get("types") or ([allow_entry["type"]] if "type" in allow_entry else [])
            if not allowed_types or cls in allowed_types:
                is_allowed = True
                allow_reason = str(allow_entry.get("reason", "allowlisted"))
        if not is_allowed and cls != "same":
            open_counts[cls] += 1

        colour_allowed = False
        if colour_runs:
            c_entry = allowed_colour.get(name)
            if isinstance(c_entry, dict):
                allowed_rows = c_entry.get("rows")
                if allowed_rows is None or all(r.row in allowed_rows for r in colour_runs):
                    colour_allowed = True
            colour_payload["screens"][name] = {
                "classification": cls,
                "allowed": colour_allowed,
                "runs": [r.to_dict() for r in colour_runs],
            }

        results.append(
            ScreenDiffResult(
                name=name,
                classification=cls,
                allowed=is_allowed,
                allow_reason=allow_reason,
                legacy_cursor=ls.cursor if ls else None,
                modern_cursor=ms.cursor if ms else None,
                detail=detail,
                colour_runs=colour_runs,
                colour_allowed=colour_allowed,
            )
        )

    summary = {
        "legacy_status": _check_status(legacy_dir),
        "modern_status": _check_status(modern_dir),
        "total_screens": len(all_names),
        "counts": counts,
        "open_counts": open_counts,
        "colour_diff_screens": len(colour_payload["screens"]),
        "colour_open_screens": sum(
            1 for v in colour_payload["screens"].values() if not v["allowed"]
        ),
        "colour_payload": colour_payload,
    }
    return results, summary


def render_markdown_report(
    legacy_dir: pathlib.Path,
    modern_dir: pathlib.Path,
    results: list[ScreenDiffResult],
    summary: dict[str, Any],
) -> str:
    c = summary["counts"]
    oc = summary["open_counts"]
    lines = [
        f"# Parity Diff Report: {legacy_dir.name} vs {modern_dir.name}",
        "",
        f"- Legacy status: `{summary['legacy_status']}`",
        f"- Modern status: `{summary['modern_status']}`",
        f"- Total screens: `{summary['total_screens']}`",
        "",
        "## Classification Summary",
        "",
        "| Class | Total | Open (Unallowed) |",
        "| --- | ---: | ---: |",
        f"| same | {c['same']} | 0 |",
        f"| cursor | {c['cursor']} | {oc['cursor']} |",
        f"| layout | {c['layout']} | {oc['layout']} |",
        f"| content | {c['content']} | {oc['content']} |",
        f"| missing | {c['missing']} | {oc['missing']} |",
        "",
        "## Per-Screen Results",
        "",
        "| Screen | Class | Allowed | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for r in results:
        al = f"yes ({r.allow_reason})" if r.allowed else ("-" if r.classification == "same" else "no")
        detail = r.detail.replace("|", "\\|")
        lines.append(f"| `{r.name}` | {r.classification} | {al} | {detail} |")

    lines.extend([
        "",
        "## Colour Differences (Reported Separately)",
        "",
        f"- Screens with attribute diffs (same/cursor only): `{summary['colour_diff_screens']}` (open: `{summary['colour_open_screens']}`)",
        "",
    ])
    any_colour = False
    for r in results:
        if not r.colour_runs:
            continue
        any_colour = True
        tag = " (allowlisted)" if r.colour_allowed else ""
        lines.append(f"### `{r.name}`{tag}")
        for run in r.colour_runs:
            lines.append(
                f"- row {run.row}, cols {run.col_start}..{run.col_end}: legacy `{run.legacy_attr}` vs modern `{run.modern_attr}`"
            )
        lines.append("")
    if not any_colour:
        lines.append("No attribute differences detected on `same`/`cursor` screens.")
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parity script instrumentation and diff tool.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_inst = sub.add_parser("instrument", help="Insert idle + snap step-NNN after every key/type line.")
    p_inst.add_argument("script", type=pathlib.Path)
    p_inst.add_argument("out", type=pathlib.Path)

    p_diff = sub.add_parser("diff", help="Compare legacy and modern snapshot directories.")
    p_diff.add_argument("legacy_dir", type=pathlib.Path)
    p_diff.add_argument("modern_dir", type=pathlib.Path)
    p_diff.add_argument("report", type=pathlib.Path)
    p_diff.add_argument("--allow", type=pathlib.Path, default=None)

    args = parser.parse_args(argv)

    if args.cmd == "instrument":
        src_lines = args.script.read_text(encoding="utf-8").splitlines()
        out_lines = instrument_script(src_lines)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")
        return 0

    if args.cmd == "diff":
        allow = load_allowlist(args.allow)
        results, summary = compare_directories(args.legacy_dir, args.modern_dir, allow)
        md = render_markdown_report(args.legacy_dir, args.modern_dir, results, summary)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(md, encoding="utf-8", newline="\n")

        colour_path = pathlib.Path(str(args.report) + ".colour.json")
        colour_path.write_text(
            json.dumps(summary["colour_payload"], indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        oc = summary["open_counts"]
        total_open = oc["cursor"] + oc["layout"] + oc["content"] + oc["missing"]
        bad_status = (
            not summary["legacy_status"].startswith("DONE")
            or not summary["modern_status"].startswith("DONE")
        )
        print(
            f"parity_diff: same={summary['counts']['same']} "
            f"cursor={summary['counts']['cursor']} layout={summary['counts']['layout']} "
            f"content={summary['counts']['content']} missing={summary['counts']['missing']} "
            f"open={total_open} colour_diff_screens={summary['colour_diff_screens']}"
        )
        return 1 if (total_open > 0 or bad_status) else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
