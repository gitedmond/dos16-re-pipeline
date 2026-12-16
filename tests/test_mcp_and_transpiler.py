"""Tests for the pure-stdlib MCP JSON-RPC 2.0 server and standalone C99 + ctypes transpiler."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from dos16re.abi import discover_and_analyze_functions
from dos16re.export.transpiler import TranspiledDosApp, _compile_shared_lib, transpile_to_modern_package
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.mcp_server import Dos16McpServer, PipelineCache, run_mcp_stdio_server
from dos16re.models import BinaryImage, SegAddr

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "fixtures" / "generated" / "real_rtlink" / "auto_manifest" / "manifest.json"
CLIPPER_EXE = REPO_ROOT / "fixtures" / "generated" / "other_targets" / "clipper_app.exe"


def _has_c_compiler() -> bool:
    return any(shutil.which(c) for c in ("gcc", "clang", "cc"))


def _frame_lsp(obj: dict[str, Any]) -> bytes:
    body = json.dumps(obj).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _parse_lsp_stream(raw: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    pos = 0
    while pos < len(raw):
        while pos < len(raw) and raw[pos : pos + 1] in (b"\r", b"\n"):
            pos += 1
        if pos >= len(raw):
            break
        sep = raw.find(b"\r\n\r\n", pos)
        assert sep != -1, f"Malformed LSP frame header in {raw[pos:]!r}"
        header_block = raw[pos:sep].decode("ascii")
        cl: int | None = None
        for line in header_block.split("\r\n"):
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
        assert cl is not None, f"Missing Content-Length in {header_block!r}"
        start = sep + 4
        end = start + cl
        assert end <= len(raw), f"Truncated LSP payload: expected {cl} bytes, got {len(raw) - start}"
        messages.append(json.loads(raw[start:end].decode("utf-8")))
        pos = end
    return messages


def test_no_top_level_native_wheel_imports() -> None:
    """Importing mcp_server and transpiler must never pull in unicorn, capstone, or keystone."""
    code = (
        "import sys; "
        "import dos16re.mcp_server; "
        "import dos16re.export.transpiler; "
        "bad = [m for m in ('unicorn', 'capstone', 'keystone') if m in sys.modules]; "
        "assert not bad, f'Unexpected native imports: {bad}'"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_mcp_server_direct_tools_resources_cache_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert MANIFEST_PATH.exists(), "Run `python -m fixtures.build_corpus` to generate fixtures"
    server = Dos16McpServer(default_target=str(MANIFEST_PATH), no_emu=True)

    # 1. initialize, notifications/initialized, ping
    init_resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2024-11-05"
    assert init_resp["result"]["serverInfo"] == {"name": "dos16re", "version": "0.1.0"}

    assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    ping_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}

    # 2. tools/list has all 8 core tools
    list_resp = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    expected_core = {
        "dos16re_inspect",
        "dos16re_list_functions",
        "dos16re_decompile",
        "dos16re_who_writes",
        "dos16re_reachable",
        "dos16re_gate",
        "dos16re_strings",
        "dos16re_coverage",
    }
    assert expected_core.issubset(tool_names)

    # 3. tools/call across core tools and verify PipelineCache reuse
    def _call(rid: int, name: str, arguments: dict[str, Any] | None = None) -> tuple[dict[str, Any], bool]:
        resp = server.handle_message(
            {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}
        )
        assert resp is not None
        res = resp["result"]
        txt = res["content"][0]["text"]
        if res["isError"]:
            return {"error_text": txt}, True
        return json.loads(txt), False

    ins_data, is_err = _call(10, "dos16re_inspect")
    assert not is_err
    assert ins_data["flatten"]["overlay_count"] == 3
    assert ins_data["flatten"]["thunk_unresolved"] == 0
    assert server.cache.misses == 1
    assert server.cache.hits == 0

    fns_ovl1, is_err = _call(11, "dos16re_list_functions", {"overlay_id": 1})
    assert not is_err
    assert fns_ovl1["count"] == 3
    assert all(f["overlay_id"] == 1 for f in fns_ovl1["functions"])
    assert server.cache.misses == 1
    assert server.cache.hits == 1

    fns_res, is_err = _call(12, "dos16re_list_functions", {"overlay_id": "resident"})
    assert not is_err
    assert fns_res["count"] >= 4
    assert all(f["overlay_id"] is None for f in fns_res["functions"])

    dec_data, is_err = _call(13, "dos16re_decompile", {"func": "ovl1_round_half_up_501", "style": "c"})
    assert not is_err
    assert "round_half_up_bias(mem_f64(0x1C0), 0.501)" in dec_data["code"]

    dec_pas, is_err = _call(14, "dos16re_decompile", {"func": "ovl1_round_half_up_501", "style": "pascal"})
    assert not is_err
    assert "function ovl1_round_half_up_501" in dec_pas["code"]

    ww_data, is_err = _call(15, "dos16re_who_writes", {"location": "DS:3B58", "width": 1})
    assert not is_err
    assert ww_data["confirmed_writer_count"] >= 1
    assert ww_data["writers"][0]["function"] == "ovl2_set_exp_flag_indirect"

    rch_dead, is_err = _call(
        16, "dos16re_reachable", {"function": "ovl2_dead_legacy_handler", "from_entry": "resident_main_entry"}
    )
    assert not is_err
    assert rch_dead["reachable"] is False
    assert rch_dead["is_dead"] is True

    rch_live, is_err = _call(17, "dos16re_reachable", {"function": "ovl2_guarded_exp_popup"})
    assert not is_err
    assert rch_live["reachable"] is True

    gate_data, is_err = _call(18, "dos16re_gate", {"function": "show_popup_box"})
    assert not is_err
    assert '"HOM"' in gate_data["call_sites"][0]["guard_summary"]

    str_data, is_err = _call(19, "dos16re_strings", {"filter": "Experience Rating", "show_sites": True})
    assert not is_err
    assert str_data["string_count"] == 1
    assert str_data["strings"][0]["sites"][0]["function"] == "ovl2_guarded_exp_popup"

    str_nosites, is_err = _call(20, "dos16re_strings", {"filter": "HOM", "show_sites": False})
    assert not is_err
    assert str_nosites["string_count"] >= 1
    assert str_nosites["strings"][0]["sites"] == []

    cov_data, is_err = _call(21, "dos16re_coverage")
    assert not is_err
    assert cov_data["total_overlays"] == 3
    assert cov_data["covered_overlays"] == 2
    assert len(server.cache) == 1
    assert server.cache.misses == 1
    assert server.cache.hits >= 10

    # 4. resources/list & resources/read
    rlist = server.handle_message({"jsonrpc": "2.0", "id": 30, "method": "resources/list"})
    assert rlist is not None
    uris = {r["uri"] for r in rlist["result"]["resources"]}
    assert "dos16re://target/summary" in uris
    assert "dos16re://target/functions" in uris

    rread = server.handle_message(
        {"jsonrpc": "2.0", "id": 31, "method": "resources/read", "params": {"uri": "dos16re://function/ovl1_round_half_up_501"}}
    )
    assert rread is not None
    assert "round_half_up_bias" in rread["result"]["contents"][0]["text"]

    # 5. Error handling (unknown tool, missing args, bad func, unknown method, invalid request)
    unk_err, is_err = _call(40, "dos16re_nonexistent_tool", {})
    assert is_err and "Unknown tool" in unk_err["error_text"]

    miss_arg, is_err = _call(41, "dos16re_decompile", {})
    assert is_err and "func" in miss_arg["error_text"]

    bad_fn, is_err = _call(42, "dos16re_decompile", {"func": "no_such_func_xyz"})
    assert is_err and "not found" in bad_fn["error_text"].lower()

    bad_style, is_err = _call(43, "dos16re_decompile", {"func": "ovl1_round_half_up_501", "style": "rust"})
    assert is_err

    no_default_srv = Dos16McpServer(default_target=None, no_emu=True)
    missing_target = no_default_srv.handle_message(
        {"jsonrpc": "2.0", "id": 44, "method": "tools/call", "params": {"name": "dos16re_inspect", "arguments": {}}}
    )
    assert missing_target is not None
    assert missing_target["result"]["isError"] is True

    unk_method = server.handle_message({"jsonrpc": "2.0", "id": 45, "method": "unknown/method"})
    assert unk_method is not None
    assert unk_method["error"]["code"] == -32601

    invalid_req = server.handle_message(["not", "a", "dict"])  # type: ignore[arg-type]
    assert invalid_req is not None
    assert invalid_req["error"]["code"] == -32600

    # 6. Dynamic peer tools: verify real peer modules if installed, and hiding/showing dynamically
    if importlib.util.find_spec("dos16re.query.symbolic") is not None:
        sp_real, is_err = _call(46, "dos16re_solve_path", {"goal": "show_popup_box", "from_entry": "ovl2_guarded_exp_popup"})
        assert not is_err and sp_real["reachable_symbolically"] is True
        er_real, is_err = _call(47, "dos16re_extract_rules", {"func": "ovl2_guarded_exp_popup"})
        assert not is_err and er_real["rule_count"] >= 2
    if importlib.util.find_spec("dos16re.decompile.type_recovery") is not None:
        rt_real, is_err = _call(48, "dos16re_recover_types")
        assert not is_err and len(rt_real["globals"]) >= 1
    if importlib.util.find_spec("dos16re.query.binary_diff") is not None:
        bd_real, is_err = _call(49, "dos16re_diff_binaries", {"target_a": str(MANIFEST_PATH), "target_b": str(MANIFEST_PATH)})
        assert not is_err and bd_real["summary"]["identical"] == 14

    # When peer modules are unavailable, tools/list omits them and tools/call fails cleanly
    with monkeypatch.context() as mp:
        mp.setitem(sys.modules, "dos16re.query.symbolic", None)
        mp.setitem(sys.modules, "dos16re.decompile.type_recovery", None)
        mp.setitem(sys.modules, "dos16re.query.binary_diff", None)
        hidden_list = server.handle_message({"jsonrpc": "2.0", "id": 491, "method": "tools/list"})
        assert hidden_list is not None
        hidden_names = {t["name"] for t in hidden_list["result"]["tools"]}
        assert "dos16re_solve_path" not in hidden_names
        assert "dos16re_recover_types" not in hidden_names
        assert "dos16re_diff_binaries" not in hidden_names
        _, is_err = _call(492, "dos16re_solve_path", {"goal": "show_popup_box"})
        assert is_err

    # When mock peer modules are loaded, tools/list exposes them and tools/call adapts to them
    fake_sym = types.ModuleType("dos16re.query.symbolic")
    fake_sym.solve_path = lambda program, goal, max_paths=64: {"goal": goal, "max_paths": max_paths, "paths": [["ok"]]}  # type: ignore[attr-defined]
    fake_sym.extract_rules = lambda ir_func, max_paths=64: {"func": ir_func.info.name, "rules": ["r1"]}  # type: ignore[attr-defined]

    fake_tr = types.ModuleType("dos16re.decompile.type_recovery")
    fake_tr.recover_types = lambda program, functions: {"functions": len(functions)}  # type: ignore[attr-defined]

    fake_bd = types.ModuleType("dos16re.query.binary_diff")
    fake_bd.diff_binaries = lambda program_a, program_b: {"same_source": program_a.image.source_path == program_b.image.source_path}  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "dos16re.query.symbolic", fake_sym)
    monkeypatch.setitem(sys.modules, "dos16re.decompile.type_recovery", fake_tr)
    monkeypatch.setitem(sys.modules, "dos16re.query.binary_diff", fake_bd)

    dyn_list = server.handle_message({"jsonrpc": "2.0", "id": 50, "method": "tools/list"})
    assert dyn_list is not None
    dyn_names = {t["name"] for t in dyn_list["result"]["tools"]}
    assert {
        "dos16re_solve_path",
        "dos16re_extract_rules",
        "dos16re_recover_types",
        "dos16re_diff_binaries",
    }.issubset(dyn_names)

    sp_res, is_err = _call(51, "dos16re_solve_path", {"goal": "show_popup_box", "max_paths": 16})
    assert not is_err and sp_res["max_paths"] == 16

    er_res, is_err = _call(52, "dos16re_extract_rules", {"func": "ovl1_round_half_up_501"})
    assert not is_err and er_res["func"] == "ovl1_round_half_up_501"

    rt_res, is_err = _call(53, "dos16re_recover_types")
    assert not is_err and rt_res["functions"] >= 10

    bd_res, is_err = _call(54, "dos16re_diff_binaries", {"target_a": str(MANIFEST_PATH), "target_b": str(MANIFEST_PATH)})
    assert not is_err and bd_res["same_source"] is True

    # 7. PipelineCache LRU eviction test
    cache = PipelineCache(max_entries=1)
    b1 = cache.get(MANIFEST_PATH)
    b2 = cache.get(MANIFEST_PATH)
    assert b1 is b2
    assert len(cache) == 1
    assert cache.hits == 1 and cache.misses == 1
    if CLIPPER_EXE.exists():
        copy_exe = tmp_path / "clipper_copy.exe"
        shutil.copy2(CLIPPER_EXE, copy_exe)
        cache.get(copy_exe)
        assert len(cache) == 1
        assert cache.misses == 2


def test_mcp_stdio_server_newline_delimited_framing() -> None:
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dos16re_inspect", "arguments": {}}},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "dos16re_decompile", "arguments": {"func": "ovl1_round_half_up_501"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "dos16re_who_writes", "arguments": {"location": "DS:3B58"}},
        },
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "bad_tool", "arguments": {}}},
    ]
    in_bytes = b"\n".join(json.dumps(r).encode("utf-8") for r in reqs) + b"\n{not valid json\n"
    in_bytes += json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}).encode("utf-8") + b"\n"

    stdin = io.BytesIO(in_bytes)
    stdout = io.BytesIO()
    rc = run_mcp_stdio_server(default_target=str(MANIFEST_PATH), no_emu=True, stdin=stdin, stdout=stdout)
    assert rc == 0

    lines = [ln for ln in stdout.getvalue().decode("utf-8").splitlines() if ln.strip()]
    # 7 responses (notifications/initialized produces no response; invalid json produces Parse error; ping succeeds)
    assert len(lines) == 8
    parsed = {msg.get("id"): msg for msg in (json.loads(ln) for ln in lines)}

    assert parsed[1]["result"]["protocolVersion"] == "2024-11-05"
    assert parsed[1]["result"]["serverInfo"]["name"] == "dos16re"
    assert any(t["name"] == "dos16re_decompile" for t in parsed[2]["result"]["tools"])

    ins_out = json.loads(parsed[3]["result"]["content"][0]["text"])
    assert ins_out["flatten"]["overlay_count"] == 3

    dec_out = json.loads(parsed[4]["result"]["content"][0]["text"])
    assert "round_half_up_bias" in dec_out["code"]

    ww_out = json.loads(parsed[5]["result"]["content"][0]["text"])
    assert ww_out["writers"][0]["function"] == "ovl2_set_exp_flag_indirect"

    assert parsed[6]["result"]["isError"] is True
    assert parsed[None]["error"]["code"] == -32700
    assert parsed[7]["result"] == {}


def test_mcp_stdio_server_content_length_framing() -> None:
    reqs = [
        {"jsonrpc": "2.0", "id": 101, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 102, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 103, "method": "tools/call", "params": {"name": "dos16re_inspect", "arguments": {}}},
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {"name": "dos16re_decompile", "arguments": {"func": "ovl1_round_half_up_501"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {"name": "dos16re_who_writes", "arguments": {"location": "DS:3B58"}},
        },
        {"jsonrpc": "2.0", "id": 106, "method": "tools/call", "params": {"name": "unknown_tool", "arguments": {}}},
    ]
    raw_in = b"".join(_frame_lsp(r) for r in reqs)
    bad_body = b"{broken"
    raw_in += f"Content-Length: {len(bad_body)}\r\n\r\n".encode("ascii") + bad_body
    raw_in += _frame_lsp({"jsonrpc": "2.0", "id": 107, "method": "ping"})

    stdin = io.BytesIO(raw_in)
    stdout = io.BytesIO()
    rc = run_mcp_stdio_server(default_target=str(MANIFEST_PATH), no_emu=True, stdin=stdin, stdout=stdout)
    assert rc == 0

    raw_out = stdout.getvalue()
    assert raw_out.startswith(b"Content-Length:")
    msgs = _parse_lsp_stream(raw_out)
    assert len(msgs) == 8
    by_id = {m.get("id"): m for m in msgs}

    assert by_id[101]["result"]["protocolVersion"] == "2024-11-05"
    assert any(t["name"] == "dos16re_who_writes" for t in by_id[102]["result"]["tools"])
    ins_out = json.loads(by_id[103]["result"]["content"][0]["text"])
    assert ins_out["flatten"]["overlay_count"] == 3
    dec_out = json.loads(by_id[104]["result"]["content"][0]["text"])
    assert "round_half_up_bias" in dec_out["code"]
    ww_out = json.loads(by_id[105]["result"]["content"][0]["text"])
    assert ww_out["confirmed_writer_count"] >= 1
    assert by_id[106]["result"]["isError"] is True
    assert by_id[None]["error"]["code"] == -32700
    assert by_id[107]["result"] == {}


def test_transpile_real_rtlink_and_execute_with_ctypes(tmp_path: Path) -> None:
    assert MANIFEST_PATH.exists(), "Run `python -m fixtures.build_corpus` to generate fixtures"
    img, _ = load_target(MANIFEST_PATH)
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    functions = discover_and_analyze_functions(prog, xref_db)

    pkg_dir = tmp_path / "modern_rtlink_pkg"
    summary = transpile_to_modern_package(prog, xref_db, functions, pkg_dir, compile_shared_lib=False)

    expected_files = [
        "dos16_runtime.h",
        "program.c",
        "abi_manifest.json",
        "Makefile",
        "CMakeLists.txt",
        "runner.py",
    ]
    for fname in expected_files:
        assert (pkg_dir / fname).exists(), f"Missing generated file: {fname}"

    abi_manifest = json.loads((pkg_dir / "abi_manifest.json").read_text(encoding="utf-8"))
    assert abi_manifest["source_name"] == "manifest.json"
    assert abi_manifest["stopped"] is False
    exported_names = {f["name"] for f in abi_manifest["functions"]}
    assert {"ovl1_round_half_up_501", "ovl1_round_cents_5001", "ovl2_set_exp_flag_indirect", "show_popup_box"}.issubset(
        exported_names
    )
    assert any(sym["name"] == "fpu_input_r8" for sym in abi_manifest["dgroup_symbols"])

    # Also test entry_funcs BFS pruning
    pruned_dir = tmp_path / "pruned_pkg"
    pruned_summary = transpile_to_modern_package(
        prog,
        xref_db,
        functions,
        pruned_dir,
        entry_funcs=["ovl3_rtl_orchestrator"],
    )
    assert "ovl3_rtl_orchestrator" in pruned_summary["functions"]
    assert "ovl1_round_half_up_501" in pruned_summary["functions"]
    assert "ovl2_dead_legacy_handler" not in pruned_summary["functions"]

    if not _has_c_compiler():
        pytest.skip("No native C compiler (gcc/clang/cc) available on PATH")

    # Test standalone runner.py compiling shared library on demand and executing real Pascal math + DGROUP!
    spec = importlib.util.spec_from_file_location("standalone_rtlink_runner", pkg_dir / "runner.py")
    assert spec is not None and spec.loader is not None
    runner_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner_mod)

    with runner_mod.TranspiledDosApp(pkg_dir) as app:
        assert app.lib_path.exists()
        # Initial DGROUP has 12.5 at 0x01C0 -> round_half_up_bias(12.5, 0.501) == 13
        assert app.read_f64(0x01C0) == pytest.approx(12.5)
        assert app.call("ovl1_round_half_up_501") == 13

        # Boundary tests
        app.write_f64(0x01C0, 10.4995)
        assert app.call("ovl1_round_half_up_501") == 11
        app.write_f64(0x01C0, 10.498)
        assert app.call("ovl1_round_half_up_501") == 10
        app.write_f64(0x01C0, 12.345)
        assert app.call("ovl1_round_cents_5001") == 1235

        # DGROUP persistence across calls
        ret_flag = app.call("ovl2_set_exp_flag_indirect", 1, initial_regs={"di": 0x3B38})
        assert ret_flag == 1
        assert app.read_u8(0x3B58) == 1
        assert app.call("ovl2_guarded_exp_popup") == 1

        app.write_lstring(0x0130, "STD")
        assert app.read_lstring(0x0130) == "STD"
        assert app.call("ovl2_guarded_exp_popup") == 0

        # Reset restores initial DGROUP
        app.reset()
        assert app.read_f64(0x01C0) == pytest.approx(12.5)
        assert app.read_u8(0x3B58) == 0
        assert app.read_lstring(0x0130) == "HOM"


def test_transpile_synthetic_int21h_and_vga_b800_and_stop_decompilation(tmp_path: Path) -> None:
    """Verify INT 21h AH=09h/02h, INT 10h AH=0Eh, stdout capture, VGA B800 screen text, and stop_decompilation."""
    # Pure 16-bit x86 machine code (works with or without Keystone/Capstone):
    #   dos_print_hello (0x0000): mov dx, 0x0010; mov ah, 9; int 0x21; retf
    #   dos_tty_ok      (0x0008): mov ah, 2; mov dx, 0x000A; int 0x21; mov ah, 0x0E; mov al, 'O'; int 0x10; mov al, 'K'; int 0x10; retf
    fn_hello_bytes = b"\xBA\x10\x00\xB4\x09\xCD\x21\xCB"
    fn_tty_bytes = b"\xB4\x02\xBA\x0A\x00\xCD\x21\xB4\x0E\xB0\x4F\xCD\x10\xB0\x4B\xCD\x10\xCB"
    code = fn_hello_bytes + fn_tty_bytes

    data_buf = bytearray(256)
    msg = b"HELLO DOS$"
    data_buf[0x10 : 0x10 + len(msg)] = msg

    image = BinaryImage(
        source_path="synthetic_dos.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=code,
        data_segment=0x2000,
        data_bytes=bytes(data_buf),
        entry_point=SegAddr(0x1000, 0x0000),
        symbols={
            "dos_print_hello": {"kind": "code", "overlay_id": None, "offset": "0x0000"},
            "dos_tty_ok": {"kind": "code", "overlay_id": None, "offset": "0x0008"},
            "hello_msg": {"kind": "data", "offset": "0x0010"},
        },
    )
    prog = flatten_program(image)
    xref_db = build_xref_database(prog)
    functions = discover_and_analyze_functions(prog, xref_db)

    pkg_dir = tmp_path / "dos_hello_pkg"
    summary = transpile_to_modern_package(
        prog,
        xref_db,
        functions,
        pkg_dir,
        compile_shared_lib=_has_c_compiler(),
    )
    assert summary["function_count"] == 2

    if _has_c_compiler():
        assert summary["shared_lib"] is not None
        assert Path(summary["shared_lib"]).exists()

        app = TranspiledDosApp(pkg_dir)
        try:
            app.call("dos_print_hello")
            assert app.get_stdout() == "HELLO DOS"

            screen = app.get_screen_text()
            assert len(screen) == 25
            assert all(len(row) == 80 for row in screen)
            assert screen[0].startswith("HELLO DOS")

            app.call("dos_tty_ok")
            assert app.get_stdout() == "HELLO DOS\nOK"
            screen2 = app.get_screen_text()
            assert screen2[0].startswith("HELLO DOS")
            assert screen2[1].startswith("OK")

            app.reset()
            assert app.get_stdout() == ""
            assert app.get_screen_text()[0].strip() == ""
        finally:
            app.close()

    # Check clean stop_decompilation handling on p-code target
    if CLIPPER_EXE.exists():
        c_img, _ = load_target(CLIPPER_EXE)
        c_prog = flatten_program(c_img)
        c_xr = build_xref_database(c_prog)
        c_fns = discover_and_analyze_functions(c_prog, c_xr)
        stop_dir = tmp_path / "stopped_pkg"
        stop_summary = transpile_to_modern_package(c_prog, c_xr, c_fns, stop_dir)
        assert stop_summary["stopped"] is True
        assert stop_summary["function_count"] == 0
        assert stop_summary["functions"] == []
        assert (stop_dir / "program.c").exists()


def test_windows_compile_flags_omit_fpic_and_lm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure Windows builds never pass -fPIC or -lm."""
    (tmp_path / "program.c").write_text("int x = 0;\n", encoding="utf-8")
    captured_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], capture_output: bool = True, text: bool = True) -> Any:
        captured_cmds.append(list(cmd))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("dos16re.export.transpiler.os.name", "nt")
    monkeypatch.setattr("dos16re.export.transpiler.find_c_compiler", lambda preferred="auto": "gcc")
    monkeypatch.setattr("dos16re.export.transpiler.subprocess.run", fake_run)

    lib_p, _cc = _compile_shared_lib(tmp_path)
    assert lib_p.name == "libdos16_app.dll"
    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    assert "-fPIC" not in cmd
    assert "-lm" not in cmd
