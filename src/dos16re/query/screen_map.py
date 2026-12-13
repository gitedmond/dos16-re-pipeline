"""Screen-to-Code mapping: bridges harness/ TUI snapshots + dumps directly into dos16re."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo
from dos16re.query.questions import query_strings_with_sites

_CURSOR_RE = re.compile(r"^---\s+cursor\s+row=(\d+)\s+col=(\d+)\s*$")
_REG_RE = re.compile(r"\b(CS|IP|DS|ES|SS|SP|AX|BX|CX|DX)=([0-9A-Fa-f]{4})\b")


@dataclass
class DetectedFieldBox:
    row: int
    col_start: int
    col_end: int
    attr: int
    text: str
    left_label: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "row": self.row,
            "col_start": self.col_start,
            "col_end": self.col_end,
            "width": self.col_end - self.col_start + 1,
            "attr": f"0x{self.attr:02X}",
            "text": self.text,
            "left_label": self.left_label,
        }


@dataclass
class ScreenContext:
    snap_name: str
    lines: list[str]
    cursor: tuple[int, int] | None
    attrs: list[list[int]] | None
    detected_fields: list[DetectedFieldBox] = field(default_factory=list)
    registers: dict[str, int] = field(default_factory=dict)


def _detect_field_boxes(lines: list[str], attrs: list[list[int]] | None) -> list[DetectedFieldBox]:
    """Identify editable/highlighted input field regions by contrasting DOS background attributes."""
    if not attrs:
        return []
    bg_hist = Counter((a >> 4) & 0xF for row in attrs for a in row)
    if not bg_hist:
        return []
    dominant_bg, _ = bg_hist.most_common(1)[0]

    boxes: list[DetectedFieldBox] = []
    for r, row_attrs in enumerate(attrs):
        line = lines[r] if r < len(lines) else ""
        cols = len(row_attrs)
        c = 0
        while c < cols:
            bg = (row_attrs[c] >> 4) & 0xF
            if bg == dominant_bg:
                c += 1
                continue
            attr = row_attrs[c]
            start = c
            while c + 1 < cols and row_attrs[c + 1] == attr:
                c += 1
            width = c - start + 1
            if width >= 3:
                txt = line[start : c + 1].strip() if start < len(line) else ""
                left_label = line[:start].strip()
                # Keep the trailing label segment after any box-drawing border or double-space
                left_parts = re.split(r"[\u2500-\u259F]|\s{2,}", left_label)
                label = left_parts[-1].strip(" :") if left_parts else ""
                boxes.append(
                    DetectedFieldBox(
                        row=r,
                        col_start=start,
                        col_end=c,
                        attr=attr,
                        text=txt,
                        left_label=label,
                    )
                )
            c += 1
    return boxes


def parse_capture_screen_and_map(
    snap_path: str | Path,
    map_path: str | Path | None = None,
) -> ScreenContext:
    """Parse a harness `<name>.txt` snapshot and optional `<name>.map.txt` memory dump map."""
    sp = Path(snap_path)
    raw_lines = sp.read_text(encoding="utf-8", errors="replace").splitlines()
    text_lines: list[str] = []
    cursor: tuple[int, int] | None = None
    attr_rows: list[list[int]] = []
    in_attrs = False

    for ln in raw_lines:
        if not in_attrs:
            m = _CURSOR_RE.match(ln.strip())
            if m:
                cursor = (int(m.group(1)), int(m.group(2)))
                in_attrs = True
                continue
            text_lines.append(ln)
        else:
            clean = ln.strip().replace(" ", "")
            if clean and len(clean) % 2 == 0:
                try:
                    attr_rows.append([int(clean[i : i + 2], 16) for i in range(0, len(clean), 2)])
                except ValueError:
                    pass

    attrs = attr_rows if attr_rows else None
    fields = _detect_field_boxes(text_lines, attrs)

    regs: dict[str, int] = {}
    if map_path is not None and Path(map_path).exists():
        mtxt = Path(map_path).read_text(encoding="utf-8", errors="replace")
        for rm in _REG_RE.finditer(mtxt):
            regs[rm.group(1).upper()] = int(rm.group(2), 16)

    return ScreenContext(
        snap_name=sp.stem,
        lines=text_lines,
        cursor=cursor,
        attrs=attrs,
        detected_fields=fields,
        registers=regs,
    )


def map_screen_to_code(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    screen_ctx: ScreenContext,
) -> dict[str, Any]:
    """Map a captured TUI screen to its owning overlays, functions, matched strings, and DS fields."""
    full_screen_lower = "\n".join(screen_ctx.lines).lower()

    # 1. Match visible screen text against all discovered program strings + displaying functions
    str_sites = query_strings_with_sites(program, xref_db, functions)
    matched_strings: list[dict[str, Any]] = []
    matched_func_names: set[str] = set()
    matched_regions: set[str] = set()

    for entry in str_sites.get("strings", []):
        s_obj = entry.get("string") if isinstance(entry.get("string"), dict) else entry
        val = str(s_obj.get("value", "")).strip()
        if len(val) < 4:
            continue
        if val.lower() in full_screen_lower:
            matched_strings.append({"value": val, "sites": entry.get("sites", [])})
            for site in entry.get("sites", []):
                if site.get("function"):
                    matched_func_names.add(str(site["function"]))
                prov = str(site.get("function_provenance", ""))
                if prov:
                    matched_regions.add(prov.split(":", 1)[0])

    # 2. Resolve active CS:IP from paired dump map if available
    active_pc: dict[str, Any] | None = None
    if "CS" in screen_ctx.registers and "IP" in screen_ctx.registers:
        cs_v = screen_ctx.registers["CS"]
        ip_v = screen_ctx.registers["IP"]
        for reg in program.all_regions:
            if reg.runtime_segment == cs_v and 0 <= ip_v < reg.size:
                flat_pc = reg.flat_base + ip_v
                active_fn = None
                for f in functions.values():
                    if f.flat_addr <= flat_pc < f.flat_addr + f.size:
                        active_fn = f
                        matched_func_names.add(f.name)
                        break
                matched_regions.add(reg.region_id)
                active_pc = {
                    "seg_off": f"{cs_v:04X}:{ip_v:04X}",
                    "region_id": reg.region_id,
                    "overlay_id": reg.overlay_id,
                    "function": active_fn.name if active_fn else None,
                }
                break

    # 3. Collect DS fields read/written by all matched screen handler functions
    sym_by_off: dict[int, str] = {}
    for sname, sinfo in program.image.symbols.items():
        if sinfo.get("kind") == "data":
            off_r = sinfo.get("offset", 0)
            off = int(off_r, 16) if isinstance(off_r, str) else int(off_r)
            sym_by_off[off] = sname

    fn_by_name = {f.name: f for f in functions.values()}
    backing_ds_fields: list[dict[str, Any]] = []
    seen_ds: set[tuple[str, int, str]] = set()
    data_base = program.data_region.flat_base
    data_end = data_base + program.data_region.size

    for fname in sorted(matched_func_names):
        fn = fn_by_name.get(fname)
        if fn is None:
            continue
        for xr in xref_db.xrefs:
            if not (fn.flat_addr <= xr.from_addr < fn.flat_addr + fn.size):
                continue
            if xr.kind in ("data_read", "data_write", "indirect_read", "indirect_write") and data_base <= xr.to_addr < data_end:
                off = xr.to_addr - data_base
                key = (fname, off, xr.kind)
                if key not in seen_ds:
                    seen_ds.add(key)
                    backing_ds_fields.append(
                        {
                            "function": fname,
                            "ds_offset": f"0x{off:04X}",
                            "symbol": sym_by_off.get(off),
                            "access_kind": xr.kind,
                        }
                    )

    return {
        "screen_name": screen_ctx.snap_name,
        "cursor": list(screen_ctx.cursor) if screen_ctx.cursor else None,
        "active_pc": active_pc,
        "owning_regions": sorted(matched_regions),
        "owning_functions": sorted(matched_func_names),
        "matched_strings": matched_strings,
        "detected_input_fields": [b.to_dict() for b in screen_ctx.detected_fields],
        "backing_ds_fields": backing_ds_fields,
    }


def render_screen_map_markdown(mapping: dict[str, Any]) -> str:
    """Render a screen-to-code mapping dict as an auditable Markdown report."""
    lines = [
        f"# Screen-to-Code Map: `{mapping['screen_name']}`",
        "",
        f"- **Cursor:** `{mapping['cursor']}`",
        f"- **Active PC (dump):** `{mapping['active_pc']}`",
        f"- **Owning regions/overlays:** `{', '.join(mapping['owning_regions']) or 'none'}`",
        f"- **Owning functions:** `{', '.join(mapping['owning_functions']) or 'none'}`",
        "",
        "## Matched Screen Strings",
        "",
    ]
    if mapping["matched_strings"]:
        for ms in mapping["matched_strings"]:
            sites = ", ".join(s.get("function") or "?" for s in ms.get("sites", []))
            lines.append(f"- `\"{ms['value']}\"` -> functions: `{sites}`")
    else:
        lines.append("- (none)")

    lines.extend(["", "## Detected Input Fields (Attribute Grid)", ""])
    if mapping["detected_input_fields"]:
        for bf in mapping["detected_input_fields"]:
            lines.append(
                f"- row {bf['row']}, cols {bf['col_start']}..{bf['col_end']} "
                f"(attr `{bf['attr']}`): label=`{bf['left_label']}` value=`{bf['text']}`"
            )
    else:
        lines.append("- (none)")

    lines.extend(["", "## Backing DS Fields", ""])
    if mapping["backing_ds_fields"]:
        for df in mapping["backing_ds_fields"]:
            lines.append(
                f"- `{df['function']}` {df['access_kind']} `DS:{df['ds_offset']}` "
                f"({df['symbol'] or 'unnamed'})"
            )
    else:
        lines.append("- (none)")

    return "\n".join(lines) + "\n"
