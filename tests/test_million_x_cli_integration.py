"""End-to-end integration tests for the next-generation dos16re CLI and MCP tools."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from dos16re.cli import main
from dos16re.ingest.borland import build_borland_ovr, build_vroomm_stub
from dos16re.ingest.mz import RelocationEntry, build_mz_executable
from dos16re.ingest.unpackers import pack_mz_with_exepack, pack_mz_with_lzexe91
from dos16re.mcp_server import Dos16McpServer

GEN_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def _build_packed_overlaid_pair(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Build v1 (EXEPACK + OVR) and v2 (LZEXE91 + OVR) DOS MZ executables for end-to-end CLI tests."""
    # Resident entry calls stub at +0x0010 -> overlay 1 at offset 0x0000
    res_stub = build_vroomm_stub(1, 0x0000)
    # Resident proc + stub + two simple helper procedures
    entry_code = (
        b"\x55\x89\xe5"  # push bp; mov bp, sp
        b"\x8b\x46\x04"  # mov ax, [bp+4]
        b"\xe8\x07\x00"  # call 0x0010 (thunk stub)
        b"\x5d\xc3"      # pop bp; ret
    ).ljust(0x10, b"\x90")
    resident_v1 = (entry_code + res_stub).ljust(0x120, b"\x90")

    # Overlay 1 (v1): rating function comparing ax with 500 -> returns ax + 50 vs ax
    #   push bp; mov bp, sp
    #   cmp ax, 500 (0x01F4)  -> 3D F4 01
    #   jle +6                  -> 7E 06
    #   add ax, 50              -> 05 32 00
    #   mov [0x0210], ax        -> A3 10 02
    #   pop bp; retf            -> 5D CB
    ovl1_v1_code = (
        b"\x55\x89\xe5"
        b"\x3d\xf4\x01"
        b"\x7e\x06"
        b"\x05\x32\x00"
        b"\xa3\x10\x02"
        b"\x5d\xcb"
        b"\xeb\x00"
        b"\xa3\x10\x02"
        b"\x5d\xcb"
    )
    # Use branch cleanly without dead bytes:
    ovl1_v1_code = (
        b"\x55\x89\xe5"        # 00: push bp; mov bp, sp
        b"\x3d\xf4\x01"        # 03: cmp ax, 500
        b"\x7e\x05"            # 06: jle 0x0D
        b"\x05\x32\x00"        # 08: add ax, 50
        b"\xeb\x03"            # 0B: jmp 0x10
        b"\x2d\x0a\x00"        # 0D: sub ax, 10
        b"\xa3\x10\x02"        # 10: mov [0x0210], ax
        b"\x5d\xcb"            # 13: pop bp; retf
    )
    # Overlay 1 (v2): modified threshold 650 (0x028A) and relocated by NOP prefix inside overlay
    ovl1_v2_code = (b"\x90" * 12) + (
        b"\x55\x89\xe5"
        b"\x3d\x8a\x02"        # cmp ax, 650
        b"\x7e\x05"
        b"\x05\x32\x00"
        b"\xeb\x03"
        b"\x2d\x0a\x00"
        b"\xa3\x10\x02"
        b"\x5d\xcb"
    )

    from dos16re.models import OverlayDescriptor

    ovr_v1 = build_borland_ovr([
        OverlayDescriptor(
            overlay_id=1,
            name="borland_ovl1",
            pool_id=0,
            runtime_segment=0x3000,
            file_offset=0,
            size=len(ovl1_v1_code),
            code=ovl1_v1_code,
            entry_points=[0],
        )
    ])
    ovr_v2 = build_borland_ovr([
        OverlayDescriptor(
            overlay_id=1,
            name="borland_ovl1",
            pool_id=0,
            runtime_segment=0x3000,
            file_offset=0,
            size=len(ovl1_v2_code),
            code=ovl1_v2_code,
            entry_points=[12],
        )
    ])

    raw_v1 = build_mz_executable(
        resident_v1,
        initial_cs=0,
        initial_ip=0,
        relocations=[RelocationEntry(offset=2, segment=0)],
        trailing_data=ovr_v1,
    )
    raw_v2 = build_mz_executable(
        resident_v1,
        initial_cs=0,
        initial_ip=0,
        relocations=[RelocationEntry(offset=2, segment=0)],
        trailing_data=ovr_v2,
    )

    v1_packed = tmp_path / "app_v1_exepack.exe"
    v2_packed = tmp_path / "app_v2_lz91.exe"
    v1_unpacked = tmp_path / "app_v1_unpacked.exe"
    v1_packed.write_bytes(pack_mz_with_exepack(raw_v1))
    v2_packed.write_bytes(pack_mz_with_lzexe91(raw_v2))
    return v1_packed, v2_packed, v1_unpacked


def test_end_to_end_cli_unpack_types_symbolic_diff_workbench_transpile(
    tmp_path: Path, capsys
) -> None:
    manifest = GEN_DIR / "real_rtlink" / "auto_manifest" / "manifest.json"
    assert manifest.exists(), "Run `python -m fixtures.build_corpus` to generate fixtures"

    v1_packed, v2_packed, v1_unpacked = _build_packed_overlaid_pair(tmp_path)

    # 1. Auto-unpack inside `inspect` + explicit `unpack` CLI
    assert main(["--no-emu", "inspect", str(v1_packed), "--json"]) == 0
    ins = json.loads(capsys.readouterr().out)
    assert ins["packer_detected"] == "EXEPACK"
    assert ins["unpacked"] is True
    assert ins["flatten"]["overlay_count"] == 1

    assert main(["--no-emu", "unpack", str(v1_packed), "--out", str(v1_unpacked), "--json"]) == 0
    unp = json.loads(capsys.readouterr().out)["data"]
    assert unp["unpacked"] is True
    assert unp["packer_detected"] == "EXEPACK"
    assert v1_unpacked.exists()

    # 2. `diff-bins` across EXEPACK v1 and LZEXE91 v2 (verifying auto-unpack + diff)
    diff_md = tmp_path / "diff.md"
    assert main(["--no-emu", "diff-bins", str(v1_packed), str(v2_packed), "--out", str(diff_md), "--json"]) == 0
    diff_res = json.loads(capsys.readouterr().out)["data"]
    assert diff_res["summary"]["identical"] >= 1
    assert diff_md.exists()

    # 3. `recover-types` on real_rtlink manifest
    hdr_path = tmp_path / "recovered_types.h"
    assert main(["--no-emu", "recover-types", str(manifest), "--out", str(hdr_path), "--json"]) == 0
    rt_res = json.loads(capsys.readouterr().out)["data"]
    assert rt_res["summary"]["global_count"] >= 1
    assert hdr_path.exists()

    # 4. `solve-path` + `extract-rules` on real_rtlink manifest
    assert main(["--no-emu", "solve-path", str(manifest), "show_popup_box", "--json"]) == 0
    sp_res = json.loads(capsys.readouterr().out)["data"]
    assert sp_res["reachable_symbolically"] is True
    assert sp_res["feasible_count"] >= 1

    rules_md = tmp_path / "rules.md"
    rules_csv = tmp_path / "rules.csv"
    assert (
        main(
            [
                "--no-emu",
                "extract-rules",
                str(manifest),
                "--func",
                "ovl2_guarded_exp_popup",
                "--out",
                str(rules_md),
                "--csv",
                str(rules_csv),
                "--json",
            ]
        )
        == 0
    )
    er_res = json.loads(capsys.readouterr().out)["data"]
    assert er_res["rule_count"] >= 2
    assert rules_md.exists() and rules_csv.exists()

    # 5. `workbench` CLI
    wb_html = tmp_path / "workbench.html"
    assert main(["--no-emu", "workbench", str(manifest), "--out", str(wb_html), "--json"]) == 0
    wb_res = json.loads(capsys.readouterr().out)["data"]
    assert wb_html.exists()
    assert wb_res["function_count"] >= 4
    assert wb_res["overlay_count"] == 3

    # 6. `transpile` CLI (with --build when gcc/clang available)
    pkg_dir = tmp_path / "modern_pkg"
    tr_argv = ["--no-emu", "transpile", str(manifest), "--out", str(pkg_dir), "--json"]
    if shutil.which("gcc") or shutil.which("clang"):
        tr_argv.append("--build")
    assert main(tr_argv) == 0
    tr_res = json.loads(capsys.readouterr().out)["data"]
    assert (pkg_dir / "dos16_runtime.h").exists()
    assert (pkg_dir / "program.c").exists()
    assert (pkg_dir / "runner.py").exists()
    if shutil.which("gcc") or shutil.which("clang"):
        assert tr_res["shared_lib"] is not None

    # 7. MCP server exposes all 12 tools (8 core + 4 peer capabilities)
    srv = Dos16McpServer(default_target=str(manifest), no_emu=True)
    tl_resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert tl_resp is not None
    tool_names = {t["name"] for t in tl_resp["result"]["tools"]}
    expected_tools = {
        "dos16re_inspect",
        "dos16re_list_functions",
        "dos16re_decompile",
        "dos16re_who_writes",
        "dos16re_reachable",
        "dos16re_gate",
        "dos16re_strings",
        "dos16re_coverage",
        "dos16re_solve_path",
        "dos16re_extract_rules",
        "dos16re_recover_types",
        "dos16re_diff_binaries",
    }
    assert expected_tools.issubset(tool_names)

    for tool_name, t_args in [
        ("dos16re_recover_types", {}),
        ("dos16re_solve_path", {"goal": "show_popup_box"}),
        ("dos16re_extract_rules", {"func": "ovl2_guarded_exp_popup"}),
        ("dos16re_diff_binaries", {"target_a": str(v1_packed), "target_b": str(v2_packed)}),
    ]:
        call_resp = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": t_args},
            }
        )
        assert call_resp is not None
        assert call_resp["result"]["isError"] is False, f"{tool_name} failed: {call_resp}"
