"""Tests for the self-contained interactive HTML5 workbench exporter."""

from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from dos16re.abi import discover_and_analyze_functions
from dos16re.emu import enrich_with_traces
from dos16re.export.workbench import export_html_workbench
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.models import BinaryImage, SegAddr
from dos16re.runtime_cfg import set_no_emu

GEN_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


class _WorkbenchHTMLParser(HTMLParser):
    """Minimal HTMLParser extracting <title> and all <script> tags with attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title_chunks: list[str] = []
        self.scripts: list[tuple[dict[str, str | None], list[str]]] = []
        self._cur_script: tuple[dict[str, str | None], list[str]] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t == "script":
            self._cur_script = (dict(attrs), [])

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "script" and self._cur_script is not None:
            self.scripts.append(self._cur_script)
            self._cur_script = None

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_chunks.append(data)
        if self._cur_script is not None:
            self._cur_script[1].append(data)


def _extract_payload(html_text: str) -> tuple[str, dict[str, Any], str]:
    """Extract title, JSON payload (via HTMLParser + regex), and main JS text."""
    parser = _WorkbenchHTMLParser()
    parser.feed(html_text)
    parser.close()

    assert len(parser.scripts) == 2, f"Expected 2 <script> tags, got {len(parser.scripts)}"
    payload_attrs, payload_chunks = parser.scripts[0]
    assert payload_attrs.get("id") == "dos16re-payload"
    assert payload_attrs.get("type") == "application/json"

    raw_from_parser = "".join(payload_chunks)
    regex_m = re.search(
        r'<script\s+id="dos16re-payload"\s+type="application/json">(.*?)</script>',
        html_text,
        re.DOTALL,
    )
    assert regex_m is not None
    assert regex_m.group(1) == raw_from_parser

    unescaped = raw_from_parser.replace("<\\/", "</")
    payload = json.loads(unescaped)
    js_text = "".join(parser.scripts[1][1])
    return "".join(parser.title_chunks), payload, js_text


def test_workbench_real_rtlink_export_and_payload(tmp_path: Path) -> None:
    manifest = GEN_DIR / "real_rtlink" / "auto_manifest" / "manifest.json"
    assert manifest.exists(), "Run `python -m fixtures.build_corpus` to generate fixtures"

    set_no_emu(True)
    try:
        image, traces = load_target(manifest)
        program = flatten_program(image)
        xref_db = build_xref_database(program)
        functions = discover_and_analyze_functions(program, xref_db)
        enrich_with_traces(program, xref_db, functions, traces)

        out_html = tmp_path / "nested" / "workbench.html"
        summary = export_html_workbench(program, xref_db, functions, out_html)
    finally:
        set_no_emu(False)

    # Confirm no native wheels are imported by --no-emu workbench pipeline in an isolated process
    import os
    import subprocess
    import sys as _sys

    env = dict(os.environ)
    env["DOS16RE_NO_EMU"] = "1"
    probe = subprocess.run(
        [
            _sys.executable,
            "-c",
            (
                "import sys; "
                "from dos16re.ingest import load_target; "
                "from dos16re.flatten import flatten_program, build_xref_database; "
                "from dos16re.abi import discover_and_analyze_functions; "
                "from dos16re.export.workbench import export_html_workbench; "
                "bad = [m for m in ('unicorn', 'capstone', 'keystone') if m in sys.modules]; "
                "assert not bad, f'Forbidden native modules loaded: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    assert probe.returncode == 0, probe.stderr

    assert out_html.exists()
    assert summary["out_path"] == str(out_html)
    assert summary["size_bytes"] == out_html.stat().st_size
    assert summary["size_bytes"] > 10 * 1024
    assert summary["function_count"] == len(functions)
    assert summary["overlay_count"] == 3
    assert summary["string_count"] == len(xref_db.strings)

    html_text = out_html.read_text(encoding="utf-8")
    assert "http://" not in html_text
    assert "https://" not in html_text
    assert "\u2014" not in html_text

    title_text, payload, js_text = _extract_payload(html_text)
    assert "dos16re Workbench" in title_text

    # Optional Node.js syntax check on generated inline script when Node is available
    node_bin = shutil.which("node")
    if node_bin:
        js_file = tmp_path / "workbench_ui.js"
        js_file.write_text(js_text, encoding="utf-8")
        proc = subprocess.run([node_bin, "--check", str(js_file)], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr

    meta = payload["metadata"]
    assert meta["target_kind"] == "dos16_rtlink"
    assert meta["stop_decompilation"] is False
    assert meta["entry_point"]["function_name"] == "resident_main_entry"

    mmap = payload["memory_map"]
    assert mmap["resident"]["region_id"] == "resident"
    assert mmap["data"]["region_id"] == "data"
    assert len(mmap["overlays"]) == 3
    for ovl in mmap["overlays"]:
        assert ovl["region_id"].startswith("ovl")
        assert ovl["size"] > 0
        assert len(ovl["dump_mappings"]) == 2

    fns = payload["functions"]
    assert len(fns) == len(functions)
    addrs = [int(f["flat_addr"], 16) for f in fns]
    assert addrs == sorted(addrs)

    by_name = {f["name"]: f for f in fns}
    assert by_name["resident_main_entry"]["callees"][0]["name"] == "ovl3_rtl_orchestrator"
    assert by_name["resident_main_entry"]["callees"][0]["kind"] == "thunk_call"

    orch = by_name["ovl3_rtl_orchestrator"]
    assert orch["overlay_id"] == 3
    assert any(c["name"] == "resident_main_entry" for c in orch["callers"])
    assert any(c["name"] == "ovl1_round_half_up_501" for c in orch["callees"])
    assert any(c["name"] == "ovl2_guarded_exp_popup" for c in orch["callees"])
    assert "ovl1_round_half_up_501(" in orch["c_code"]
    assert orch["pascal_code"] is not None
    assert "function ovl3_rtl_orchestrator" in orch["pascal_code"]

    popup = by_name["ovl2_guarded_exp_popup"]
    assert popup["overlay_id"] == 2
    assert len(popup["cfg"]["nodes"]) == 6
    edge_kinds = {e["kind"] for e in popup["cfg"]["edges"]}
    assert {"true", "false", "jump"}.issubset(edge_kinds)
    assert any("Experience Rating Plan not available" in s["value"] for s in popup["strings"])
    assert any(c["name"] == "PAS_LSTR_EQ" for c in popup["callees"])
    assert any(c["name"] == "show_popup_box" for c in popup["callees"])

    rnd = by_name["ovl1_round_half_up_501"]
    assert rnd["overlay_id"] == 1
    assert any(ri["idiom"] == "trunc_0501" for ri in rnd["rounding_idioms"])

    flag_fn = by_name["ovl2_set_exp_flag_indirect"]
    assert len(flag_fn["indirect_accesses"]) >= 1

    dead_fn = by_name["ovl2_dead_legacy_handler"]
    assert dead_fn["callers"] == []
    assert dead_fn["callees"] == []

    assert any(
        s["value"] == "Experience Rating Plan not available"
        and any(site["function"] == "ovl2_guarded_exp_popup" for site in s["sites"])
        for s in payload["strings"]
    )


def test_workbench_xss_and_title_escaping(tmp_path: Path) -> None:
    xss_payload = '</script><img src=x onerror=alert(1)><!--evil-->'
    evil_title = 'Audit </script><script>alert(1)</script> & "Report"'

    # Simple function referencing the malicious string offset 0x0010 in data segment
    code = bytearray()
    code += b"\x55\x89\xE5"          # push bp; mov bp, sp
    code += b"\xB8\x10\x00"          # mov ax, 0x0010
    code += b"\x5D\xCB"              # pop bp; retf

    data = bytearray(128)
    raw_xss = xss_payload.encode("ascii") + b"\x00"
    data[0x10 : 0x10 + len(raw_xss)] = raw_xss

    img = BinaryImage(
        source_path="xss</script>_test.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        data_segment=0x2000,
        entry_point=SegAddr(0x1000, 0x0000),
        resident_code=bytes(code),
        data_bytes=bytes(data),
        symbols={"evil</script>_fn": {"kind": "code", "offset": "0x0000"}},
    )

    set_no_emu(True)
    try:
        prog = flatten_program(img)
        xref_db = build_xref_database(prog)
        funcs = discover_and_analyze_functions(prog, xref_db)
        out_html = tmp_path / "xss.html"
        export_html_workbench(prog, xref_db, funcs, out_html, title=evil_title)
    finally:
        set_no_emu(False)

    html_text = out_html.read_text(encoding="utf-8")
    assert "http://" not in html_text
    assert "https://" not in html_text
    assert "</script><img" not in html_text
    assert "</script><script>" not in html_text
    assert "<\\/script><img src=x onerror=alert(1)>" in html_text
    assert "&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in html_text

    # Outside the JSON payload tag, the raw XSS string must never appear unescaped
    outside_payload = re.sub(
        r'<script\s+id="dos16re-payload"\s+type="application/json">.*?</script>',
        "",
        html_text,
        flags=re.DOTALL,
    )
    assert "<img src=x onerror=alert(1)>" not in outside_payload

    title_text, payload, _js = _extract_payload(html_text)
    assert title_text == evil_title
    assert any(s["value"] == xss_payload for s in payload["strings"])
    assert payload["functions"][0]["name"] == "evil</script>_fn"


def test_workbench_switch_cfg_asm_cap_type_report_and_pcode_stop(tmp_path: Path) -> None:
    from dos16re.models import OverlayDescriptor

    # 1. Switch jump-table function in resident + >400-instruction function in overlay 1
    code = bytearray()
    code += b"\x55\x89\xE5"              # 00: push bp; mov bp, sp
    code += b"\x8B\x46\x04"              # 03: mov ax, [bp+4]
    code += b"\x3D\x02\x00"              # 06: cmp ax, 2
    ja_pos = len(code)
    code += b"\x77\x00"                  # 09: ja L_default
    code += b"\x89\xC3"                  # 0B: mov bx, ax
    code += b"\xD1\xE3"                  # 0D: shl bx, 1
    jmp_disp_pos = len(code) + 3
    code += b"\x2E\xFF\xA7\x00\x00"      # 0F: jmp word ptr cs:[bx + L_table]

    c0 = len(code)
    code += b"\xB8\x0A\x00\xEB\x00"
    j0 = len(code) - 1
    c1 = len(code)
    code += b"\xB8\x14\x00\xEB\x00"
    j1 = len(code) - 1
    c2 = len(code)
    code += b"\xB8\x1E\x00\xEB\x00"
    j2 = len(code) - 1
    c_def = len(code)
    code += b"\x31\xC0"
    c_done = len(code)
    code += b"\x5D\xC2\x02\x00"

    tbl_off = len(code)
    code += struct.pack("<HHH", c0, c1, c2)
    code[ja_pos + 1] = (c_def - (ja_pos + 2)) & 0xFF
    for jp in (j0, j1, j2):
        code[jp] = (c_done - (jp + 1)) & 0xFF
    struct.pack_into("<H", code, jmp_disp_pos, tbl_off)

    # Overlay 1 function with 415 NOPs + retf to exercise the 400-insn cap
    ovl1_code = b"\x55\x89\xE5" + (b"\x90" * 415) + b"\x5D\xCB"

    img = BinaryImage(
        source_path="switch_and_big.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        data_segment=0x2000,
        entry_point=SegAddr(0x1000, 0x0000),
        resident_code=bytes(code),
        data_bytes=b"\x00" * 32,
        overlays=[
            OverlayDescriptor(
                overlay_id=1,
                name="ovl1",
                pool_id=0,
                runtime_segment=0x3000,
                file_offset=0,
                size=len(ovl1_code),
                code=ovl1_code,
                entry_points=[0],
            )
        ],
        symbols={
            "switch_fn": {"kind": "code", "offset": "0x0000"},
            "huge_fn": {"kind": "code", "overlay_id": 1, "offset": "0x0000"},
        },
    )

    class _DummyTypeReport:
        header_text = "typedef struct { int16_t flag; } PolicyRec;"

        def to_dict(self) -> dict[str, Any]:
            return {
                "globals": [{"offset": "0x3B58", "name": "exp_flag", "type": "uint8_t"}],
                "structs": [{"name": "PolicyRec", "fields": [{"offset": 0, "name": "flag", "type": "int16_t"}]}],
            }

    set_no_emu(True)
    try:
        prog = flatten_program(img)
        xref_db = build_xref_database(prog)
        funcs = discover_and_analyze_functions(prog, xref_db)
        out_html = tmp_path / "sw_big.html"
        export_html_workbench(
            prog,
            xref_db,
            funcs,
            out_html,
            include_pascal=False,
            type_report=_DummyTypeReport(),
        )
    finally:
        set_no_emu(False)

    _t, payload, _js = _extract_payload(out_html.read_text(encoding="utf-8"))
    by_name = {f["name"]: f for f in payload["functions"]}

    sw = by_name["switch_fn"]
    assert sw["pascal_code"] is None
    assert any(e["kind"] == "switch" for e in sw["cfg"]["edges"])

    huge = by_name["huge_fn"]
    assert len(huge["asm"]) == 401
    assert huge["asm"][-1].get("truncated") is True

    assert payload["types"]["header_text"] == "typedef struct { int16_t flag; } PolicyRec;"
    assert payload["types"]["globals"][0]["name"] == "exp_flag"

    # 2. Clipper p-code VM clean stop handling
    clipper_exe = GEN_DIR / "other_targets" / "clipper_app.exe"
    if clipper_exe.exists():
        set_no_emu(True)
        try:
            c_img, _ = load_target(clipper_exe)
            c_prog = flatten_program(c_img)
            c_xref = build_xref_database(c_prog)
            c_funcs = discover_and_analyze_functions(c_prog, c_xref)
            c_out = tmp_path / "clipper.html"
            export_html_workbench(c_prog, c_xref, c_funcs, c_out)
        finally:
            set_no_emu(False)
        _ct, c_payload, _cjs = _extract_payload(c_out.read_text(encoding="utf-8"))
        assert c_payload["metadata"]["stop_decompilation"] is True
        assert c_payload["metadata"]["stop_reason"]
