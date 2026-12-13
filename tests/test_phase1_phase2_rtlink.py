"""Phase 1 & Phase 2 tests: Real RTLink (E8/EA/idx, raw/.RTL, prologue solver, relocs, multi-dump) & manifest/JSONL."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.cli import main
from dos16re.emu import enrich_with_traces
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import (
    build_rtlink_e8_ea_thunk,
    load_target,
    scan_rtlink_e8_ea_thunks,
    solve_overlay_file_offsets,
)
from dos16re.models import ThunkEntry
from fixtures.build_real_rtlink import build_real_rtlink_corpus


def test_phase1_real_rtlink_corpus_flattens_with_100pct_thunk_resolution_and_cross_overlay_call_graph(tmp_path: Path):
    corpus = build_real_rtlink_corpus(tmp_path / "real_rtlink")
    build_res = corpus["build_result"]

    # 1. Packed root detected as packed (NOT unpacked via unknown custom unpacker)
    raw_img, _ = load_target(corpus["exe_path"])
    assert raw_img.packer_detected == "UNKNOWN_CUSTOM_PACKER"
    assert raw_img.packer_status == "packed_use_dump"
    assert raw_img.unpacked is False
    assert "use a dump" in raw_img.metadata.get("packer_advice", "").lower()

    # 2. Auto-generated manifest solved raw overlays in BOTH .EXE and shared .RTL at exact expected file offsets
    assert build_res["overlays_solved"] == 3
    for ovl_id, expected_off in corpus["expected_file_offsets"].items():
        sr = build_res["solve_reports"][str(ovl_id)]
        assert int(sr["solved_file_offset"], 16) == expected_off
        assert sr["confidence"] == 1.0
        assert sr["conflicts"] == []
    assert build_res["solve_reports"]["3"]["source_file"] == "shared_rt.rtl"

    # 3. Two 1 MB dumps with DIFFERENT residents at the exact same segment 0x3000 identified independently!
    dump_map = {d["dump_id"]: d for d in build_res["dumps"]}
    assert dump_map["dump1"]["resident_overlays"]["0x3000"] == 1
    assert dump_map["dump2"]["resident_overlays"]["0x3000"] == 2
    assert dump_map["dump1"]["match_scores"]["0x3000"] == 1.0
    assert dump_map["dump2"]["match_scores"]["0x3000"] == 1.0

    # 4. Flattening applies per-overlay relocations and achieves 100% E8/EA/idx thunk resolution
    img, traces = load_target(corpus["manifest_path"])
    assert len(img.thunks) == 8
    assert all(t.pattern_name == "rtlink_e8_ea_idx8" for t in img.thunks)

    prog = flatten_program(img)
    assert len(prog.unresolved_thunks) == 0
    assert prog.overlay_relocations_applied[2] >= 3
    assert prog.overlay_relocations_applied[3] >= 4

    # 5. Full cross-overlay call graph including FAR callers of functions only reached through thunks!
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    # resident_main_entry -> (thunk) -> ovl3_rtl_orchestrator -> (thunk) -> ovl1_round_half_up_501 & ovl2_set_exp_flag_indirect & ovl2_guarded_exp_popup
    orch_addr = prog.flat_addr_by_symbol["ovl3_rtl_orchestrator"]
    round_addr = prog.flat_addr_by_symbol["ovl1_round_half_up_501"]
    flag_addr = prog.flat_addr_by_symbol["ovl2_set_exp_flag_indirect"]
    popup_addr = prog.flat_addr_by_symbol["ovl2_guarded_exp_popup"]

    assert any(x.kind == "thunk_call" and x.from_region == "resident" for x in xref_db.xrefs_to(orch_addr))
    assert any(x.kind == "thunk_call" and x.from_region == "ovl3" for x in xref_db.xrefs_to(round_addr))
    assert any(x.kind == "thunk_call" and x.from_region == "ovl3" for x in xref_db.xrefs_to(flag_addr))
    assert any(x.kind == "thunk_call" and x.from_region == "ovl3" for x in xref_db.xrefs_to(popup_addr))

    # 6. JSONL trace imported from DOSBox-X log resolves [di+0x20] -> DS:0x3B58 (PolicyRec.exp_rating_flag) via dump2!
    assert len(traces) == 2
    enr = enrich_with_traces(prog, xref_db, funcs, traces)
    assert enr.indirect_xrefs_resolved >= 1
    flag_fn = funcs[flag_addr]
    assert any(
        ia["effective_offset"] == 0x3B58 and ia["dump_id"] == "dump2" and ia["seq"] == 41
        for ia in flag_fn.indirect_accesses
    )


def test_phase1_large_120_entry_e8_ea_idx16_thunk_table_detection():
    mgr_off = 0x1800
    buf = bytearray(0x0100)  # leading non-thunk code
    for i in range(120):
        entry_off = 0x0100 + i * 10
        buf.extend(
            build_rtlink_e8_ea_thunk(
                entry_offset=entry_off,
                manager_offset=mgr_off,
                target_offset=(i * 0x20) & 0xFFFF,
                target_seg=0x3000,
                overlay_id=(i % 12) + 1,
                idx_size=2,
            )
        )
    thunks = scan_rtlink_e8_ea_thunks(bytes(buf), resident_segment=0x1000)
    assert len(thunks) == 120
    assert all(t.pattern_name == "rtlink_e8_ea_idx16" and t.stub_size == 10 for t in thunks)
    assert all(t.manager_offset == mgr_off for t in thunks)


def test_phase1_prologue_solver_reports_confidence_and_conflicts():
    # Build raw blob with 2 valid prologues (`55 8B EC 81 EC 04 00`) and 1 bad target offset (`90 90 90`)
    blob = bytearray(0x100)
    blob[0x20 : 0x27] = b"\x55\x8B\xEC\x81\xEC\x04\x00"
    blob[0x40 : 0x45] = b"\x55\x8B\xEC\x83\xEC"
    blob[0x60 : 0x64] = b"\x90\x90\x90\x90"  # conflict!
    thunks = [
        ThunkEntry(0, 0x1000, 0, 9, "rtlink_e8_ea_idx8", target_overlay_id=5, target_offset=0x0000),
        ThunkEntry(1, 0x1000, 9, 9, "rtlink_e8_ea_idx8", target_overlay_id=5, target_offset=0x0020),
        ThunkEntry(2, 0x1000, 18, 9, "rtlink_e8_ea_idx8", target_overlay_id=5, target_offset=0x0040),
    ]
    reports = solve_overlay_file_offsets({"test.rtl": bytes(blob)}, thunks, align=16)
    rep = reports[5]
    assert rep.solved_file_offset == 0x20
    assert rep.agreed_count == 2
    assert rep.total_targets == 3
    assert abs(rep.confidence - (2 / 3)) < 1e-4
    assert len(rep.conflicts) == 1
    assert rep.conflicts[0]["target_offset"] == "0x0040"


def test_phase2_cli_build_manifest_and_import_dosbox_log_no_emu(tmp_path: Path, capsys):
    corpus = build_real_rtlink_corpus(tmp_path / "src_corpus")
    out_jsonl = tmp_path / "imported.jsonl"
    rc1 = main(
        [
            "--no-emu",
            "import-dosbox-log",
            corpus["dosbox_log_path"],
            "--out",
            str(out_jsonl),
            "--dump-id",
            "dump2",
            "--json",
        ]
    )
    assert rc1 == 0
    j1 = json.loads(capsys.readouterr().out)
    assert j1["ok"] is True
    assert j1["data"]["records_written"] == 2

    out_man = tmp_path / "cli_manifest"
    rc2 = main(
        [
            "--no-emu",
            "build-manifest",
            "--exe",
            corpus["exe_path"],
            "--rtl",
            corpus["rtl_path"],
            "--dump",
            f"{corpus['dump1_path']}:cs=1000,ds=2000,ss=5000,id=dump1,res_size=0x400,data_size=0x4000",
            "--dump",
            f"{corpus['dump2_path']}:cs=1000,ds=2000,ss=5000,id=dump2,res_size=0x400,data_size=0x4000",
            "--trace",
            str(out_jsonl),
            "--out",
            str(out_man),
            "--json",
        ]
    )
    assert rc2 == 0
    j2 = json.loads(capsys.readouterr().out)
    assert j2["ok"] is True
    assert j2["data"]["overlays_solved"] == 3
    assert (out_man / "manifest.json").exists()
