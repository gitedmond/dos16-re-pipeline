"""TDD regression tests for real-world field-test items 1-11 (CXXISAK0/CXXISAI4/CXXISAD2 shapes).

Every test in this file is written to FAIL before its corresponding fix and PASS after, using
genuine detection rather than hard-coded answers.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from dos16re.cli import main
from dos16re.ingest import DumpSpec, build_manifest_from_dumps, load_target
from fixtures.build_field_trial_corpus import build_field_trial_corpus
from fixtures.build_real_shapes_corpus import (
    build_cxxisad2_fixture,
    build_cxxisai4_fixture,
    build_cxxisak0_fixture,
    build_scale_105_overlays_fixture,
    build_trace_field_fixture,
)


# ---------------------------------------------------------------------------
# Item 1: Whole-1MB-dump paragraph-aligned residency scan, runner-up, --overlay-seg, multi-dump
# ---------------------------------------------------------------------------

def test_item1_whole_dump_residency_scan_cxxisai4_runner_up_and_overlay_seg(tmp_path: Path):
    fx = build_cxxisai4_fixture(tmp_path / "gl")
    exp = fx["expected"]

    # 1A. WITHOUT --overlay-seg: whole-1MB-dump paragraph scan MUST discover overlays 1@3E6F, 2@4668, 12@560F!
    res_auto = build_manifest_from_dumps(
        dumps=[
            DumpSpec("dump1", Path(fx["dump1_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"]),
            DumpSpec("dump2", Path(fx["dump2_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"]),
        ],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man_auto",
    )
    d1 = {d["dump_id"]: d for d in res_auto["dumps"]}["dump1"]
    d2 = {d["dump_id"]: d for d in res_auto["dumps"]}["dump2"]

    assert d1["resident_overlays"].get(f"0x{exp['ovl1_seg']:04X}") == 1
    assert d1["resident_overlays"].get(f"0x{exp['ovl2_seg']:04X}") == 2
    assert d1["resident_overlays"].get(f"0x{exp['ovl12_seg']:04X}") == 12
    # Multi-dump: dump2 has a different resident set (ovl 3 @ 560F, ovl 4 @ 3E6F)
    assert d2["resident_overlays"].get(f"0x{exp['ovl12_seg']:04X}") == 3
    assert d2["resident_overlays"].get(f"0x{exp['ovl1_seg']:04X}") == 4

    # Must report score AND runner-up for EVERY overlay (including unmatched ones like ovl 5!)
    rep = d1.get("overlay_residency_report", {})
    assert "12" in rep and "5" in rep and "11" in rep
    assert rep["12"]["matched"] is True
    assert rep["12"]["segment"] == f"0x{exp['ovl12_seg']:04X}"
    assert rep["12"]["score"] >= 0.85
    assert "runner_up_score" in rep["12"]
    assert rep["5"]["matched"] is False
    assert "score" in rep["5"] and "runner_up_score" in rep["5"]

    # Borderline ovl 11 (~78% match at 0x5A00) is NOT matched automatically above 85% threshold...
    assert f"0x{exp['ovl11_seg']:04X}" not in d1["resident_overlays"]

    # 1B. WITH --overlay-seg 5A00: seeding/forcing MUST demonstrably change the result to match ovl 11 at 0x5A00!
    res_seeded = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(fx["dump1_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"])],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man_seeded",
        candidate_overlay_segments=[exp["ovl11_seg"]],
    )
    d1_seeded = res_seeded["dumps"][0]
    assert d1_seeded["resident_overlays"].get(f"0x{exp['ovl11_seg']:04X}") == 11


# ---------------------------------------------------------------------------
# Item 2: Universal SEG:OFF addressing for any resident overlay across CLI commands
# ---------------------------------------------------------------------------

def test_item2_resident_overlay_seg_off_addressable_across_all_commands(tmp_path: Path, capsys):
    fx = build_cxxisai4_fixture(tmp_path / "gl2")
    exp = fx["expected"]
    res = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(fx["dump1_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"])],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man2",
    )
    man = res["manifest_path"]
    target_segoff = exp["fn_038c_seg_off"]  # "560F:038C"

    # 1. reachable 560F:038C
    assert main(["--no-emu", "reachable", man, target_segoff, "--json"]) == 0
    r_data = json.loads(capsys.readouterr().out)["data"]
    assert r_data["is_dead"] is False

    # 2. decompile --func 560F:038C
    assert main(["--no-emu", "decompile", man, "--func", target_segoff, "--json"]) == 0
    d_data = json.loads(capsys.readouterr().out)["data"]
    assert "0x0140" in d_data["code"] or "0x140" in d_data["code"]

    # 3. xrefs --to 560F:038C
    assert main(["--no-emu", "xrefs", man, "--to", target_segoff, "--json"]) == 0
    x_data = json.loads(capsys.readouterr().out)
    assert "xrefs" in x_data

    # 4. who-writes 2200:0140 (DS:0140 written by 560F:038C)
    assert main(["--no-emu", "who-writes", man, f"{fx['ds']:04X}:0140", "--json"]) == 0
    w_data = json.loads(capsys.readouterr().out)["data"]
    assert w_data["confirmed_writer_count"] >= 1

    # 5. strings --show-sites --func 560F:038C
    assert main(["--no-emu", "strings", man, "--show-sites", "--func", target_segoff, "--json"]) == 0
    s_data = json.loads(capsys.readouterr().out)["data"]
    assert any("GL Experience Rating Notice" in it["string"]["value"] for it in s_data["strings"])


# ---------------------------------------------------------------------------
# Item 3: reachable never marks thunk targets dead, distinguishes indirects, explores >1 node
# ---------------------------------------------------------------------------

def test_item3_reachable_thunk_callers_indirect_verdict_and_multi_node_exploration(tmp_path: Path, capsys):
    fx = build_cxxisai4_fixture(tmp_path / "gl3")
    exp = fx["expected"]
    res = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(fx["dump1_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"])],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man3",
    )
    man = res["manifest_path"]

    # 3A. Thunk-targeted function (`560F:038C`, thunk idx 2): NEVER dead, thunk_callers > 0, "reached via thunk idx 2"
    assert main(["--no-emu", "reachable", man, exp["fn_038c_seg_off"], "--json"]) == 0
    r_thunk = json.loads(capsys.readouterr().out)["data"]
    assert r_thunk["is_dead"] is False
    assert r_thunk["search_evidence"]["thunk_callers"] > 0
    assert "reached via thunk idx 2" in r_thunk["verdict"]
    # Entry exploration MUST traverse past the `jmp gl_real_main` trampoline (> 1 node explored!)
    assert r_thunk["nodes_explored"] > 1

    # 3B. Stored far-pointer target (`ovl12_indirect_handler`): "reachable only indirectly (unresolved)", NOT dead!
    assert main(["--no-emu", "reachable", man, exp["indirect_fn_seg_off"], "--json"]) == 0
    r_ind = json.loads(capsys.readouterr().out)["data"]
    assert r_ind["is_dead"] is False
    assert "reachable only indirectly (unresolved)" in r_ind["verdict"]
    assert r_ind["nodes_explored"] > 1

    # 3C. Truly dead function (`ovl12_truly_dead`): verdict mentions dead AND lists unresolved indirect-call sites!
    assert main(["--no-emu", "reachable", man, exp["dead_fn_seg_off"], "--json"]) == 0
    r_dead = json.loads(capsys.readouterr().out)["data"]
    assert r_dead["is_dead"] is True
    assert r_dead["nodes_explored"] > 1
    assert len(r_dead.get("unresolved_indirect_call_sites", [])) >= 1


# ---------------------------------------------------------------------------
# Item 4: Unreferenced raw overlays (NO RTLO), dump-diff discovery, 1-target disambiguation
# ---------------------------------------------------------------------------

def test_item4_cxxisad2_raw_unreferenced_form_overlay_dump_diff_and_1target_disambiguation(tmp_path: Path, capsys):
    fx = build_cxxisad2_fixture(tmp_path / "crime")
    exp = fx["expected"]

    res = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(fx["dump_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"])],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man_crime",
    )
    # 1. 1-target Overlay 5 must solve cleanly to its true file offset with confidence > 0.5 (not flat 15-way tie!)
    sr5 = res["solve_reports"]["5"]
    assert int(sr5["solved_file_offset"], 16) == exp["ovl5_file_off"]
    assert sr5["confidence"] > 0.5
    assert len(sr5.get("ranked_candidates", [])) >= 1

    # 2. Raw unreferenced FORM I/J overlay (NO RTLO header!) must be modeled & mapped to runtime segment 0x6400!
    assert res["overlays_solved"] >= 7
    man = res["manifest_path"]
    assert main(["--no-emu", "reachable", man, exp["form_i_seg_off"], "--json"]) == 0
    rch = json.loads(capsys.readouterr().out)["data"]
    assert rch["reachable"] is True
    assert rch["nodes_explored"] > 1


# ---------------------------------------------------------------------------
# Item 5: who-writes intra+inter-procedural DI/SI/BX const-prop, grouped/capped ranking, trace runtime CS
# ---------------------------------------------------------------------------

def test_item5_who_writes_const_prop_grouped_candidates_and_trace_runtime_seg(tmp_path: Path, capsys):
    fx = build_trace_field_fixture(tmp_path / "tf")
    exp = fx["expected"]

    # Build manifest WITHOUT trace first -> test static intra- and inter-procedural constant propagation!
    res_static = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(fx["dump_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"])],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man_tf_static",
        symbols_path=fx["symbols_path"],
    )
    assert main(["--no-emu", "who-writes", res_static["manifest_path"], "DS:3B58", "--top", "5", "--json"]) == 0
    ww_static = json.loads(capsys.readouterr().out)["data"]

    writer_fns = {w["function"] for w in ww_static["writers"]}
    # Must statically resolve BOTH intra-function (`mov bx, 3B00; add bx, 38; mov di, bx; mov [di+20], cl`)
    # AND inter-procedural (`caller_sets_di_interproc` -> `callee_writes_di_20`) writers!
    assert "intra_prop_writer" in writer_fns
    assert "callee_writes_di_20" in writer_fns
    # Must group and cap unresolved candidates!
    assert "grouped_candidates" in ww_static
    assert len(ww_static["unresolved_indirect_candidates"]) <= 5
    assert ww_static["total_candidate_count"] >= 30

    # Now WITH trace (`4F18:7BED` in fn `4F18:7A65`, flatten seg was `5729`) -> provenance MUST use `4F18:7BED`!
    assert main(["--no-emu", "who-writes", res_static["manifest_path"], "DS:3B58", "--trace", fx["jsonl_path"], "--json"]) == 0
    ww_tr = json.loads(capsys.readouterr().out)["data"]
    tr_writers = [w for w in ww_tr["writers"] if w["evidence"] == "trace_confirmed_indirect"]
    assert len(tr_writers) >= 1
    assert any("4F18:7BED" in w["provenance"] for w in tr_writers)
    assert all("5729:" not in w["provenance"] for w in tr_writers)


# ---------------------------------------------------------------------------
# Item 6: CXXISAK0/CXXISAI4 thunk regression + p-code false-positive + signatureless packed root
# ---------------------------------------------------------------------------

def test_item6_cxxisak0_cxxisai4_thunk_regression_and_pcode_packed_root(tmp_path: Path):
    # 6A. CXXISAK0: 116-entry E8/EA/idx16 table at linear 0x48AB7 outside CS=0x0D15, 13 overlays
    wc = build_cxxisak0_fixture(tmp_path / "wc")
    res_wc = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(wc["dump_path"]), cs=wc["cs"], ds=wc["ds"], ss=wc["ss"])],
        exe_path=wc["exe_path"],
        out_dir=tmp_path / "man_wc",
    )
    assert res_wc["thunks_detected"] == 116
    assert res_wc["overlays_solved"] >= 13
    assert any(int(t["phys_addr"], 16) == 0x48AB7 and t["entry_count"] == 116 for t in res_wc["thunk_tables"])

    # 6B. CXXISAI4: 107-entry E8/EA/idx16 table at linear 0x3C181 outside CS
    gl = build_cxxisai4_fixture(tmp_path / "gl6")
    res_gl = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(gl["dump1_path"]), cs=gl["cs"], ds=gl["ds"], ss=gl["ss"])],
        exe_path=gl["exe_path"],
        out_dir=tmp_path / "man_gl6",
    )
    assert res_gl["thunks_detected"] == 107
    assert any(int(t["phys_addr"], 16) == 0x3C181 and t["entry_count"] == 107 for t in res_gl["thunk_tables"])

    # 6C. Native MS Pascal with "Illegal Pcode" string + signatureless packed root
    ft = build_field_trial_corpus(tmp_path / "ft6")
    img_nat, _ = load_target(ft["native_pascal_exe"])
    assert img_nat.target_kind != "ms_pascal_pcode"
    img_pk, _ = load_target(ft["field_exe_path"])
    assert img_pk.packer_status == "packed_use_dump"


# ---------------------------------------------------------------------------
# Item 7: `map-overlays` command (0 or more dumps, JSON + auditable Markdown)
# ---------------------------------------------------------------------------

def test_item7_map_overlays_command_json_and_markdown_zero_and_multi_dumps(tmp_path: Path, capsys):
    fx = build_cxxisad2_fixture(tmp_path / "crime7")
    md_out = tmp_path / "overlay_map.md"

    # 7A. With dump: unified table with thunk + dump_diff/raw_scan overlays, scores, confidence, and Markdown report
    rc = main(
        [
            "--no-emu",
            "map-overlays",
            "--exe",
            fx["exe_path"],
            "--dump",
            f"{fx['dump_path']}:cs={fx['cs']:04X},ds={fx['ds']:04X},ss={fx['ss']:04X},id=dump1",
            "--out-md",
            str(md_out),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)["data"]
    ovls = payload["overlays"]
    assert len(ovls) >= 7
    methods = {o["discovery_method"] for o in ovls}
    assert "thunk" in methods
    assert any(m in methods for m in ("dump_diff", "raw_scan"))
    for o in ovls:
        for k in ("overlay_id", "file_offset", "size", "resident_segments", "match_score", "discovery_method", "confidence"):
            assert k in o
    assert md_out.exists()
    md_text = md_out.read_text(encoding="utf-8")
    assert "| Overlay |" in md_text and "Confidence" in md_text

    # 7B. With ZERO dumps: still succeeds and lists raw/file overlays!
    rc0 = main(["--no-emu", "map-overlays", "--exe", fx["exe_path"], "--json"])
    assert rc0 == 0
    p0 = json.loads(capsys.readouterr().out)["data"]
    assert len(p0["overlays"]) >= 1


# ---------------------------------------------------------------------------
# Item 8: `trace-field` workflow (DS offset + width + DOSBox-X log -> separated trace & static)
# ---------------------------------------------------------------------------

def test_item8_trace_field_workflow_with_dosbox_log_and_width(tmp_path: Path, capsys):
    fx = build_trace_field_fixture(tmp_path / "tf8")
    res = build_manifest_from_dumps(
        dumps=[DumpSpec("dump1", Path(fx["dump_path"]), cs=fx["cs"], ds=fx["ds"], ss=fx["ss"])],
        exe_path=fx["exe_path"],
        out_dir=tmp_path / "man_tf8",
        symbols_path=fx["symbols_path"],
    )

    rc = main(
        [
            "--no-emu",
            "trace-field",
            res["manifest_path"],
            "DS:3B58",
            "--width",
            "2",
            "--dosbox-log",
            fx["dosbox_log_path"],
            "--dump-id",
            "dump1",
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)["data"]
    assert data["width"] == 2
    assert len(data["trace_confirmed_writers"]) >= 1
    assert any("4F18:7BED" in w["provenance"] for w in data["trace_confirmed_writers"])
    assert len(data["trace_confirmed_readers"]) >= 1
    assert len(data["static_confirmed_writers"]) >= 1
    assert len(data["static_confirmed_readers"]) >= 1
    assert "static_indirect_candidates" in data


# ---------------------------------------------------------------------------
# Item 9: Explainable target detection in `inspect` + RTLink packed-root capture guidance
# ---------------------------------------------------------------------------

def test_item9_inspect_explains_target_kind_rejected_kinds_and_rtlink_capture_advice(tmp_path: Path, capsys):
    ft = build_field_trial_corpus(tmp_path / "ft9")

    # 9A. Native MS Pascal with "Illegal Pcode" string -> explains why chosen AND why ms_pascal_pcode was rejected!
    assert main(["--no-emu", "inspect", ft["native_pascal_exe"], "--json"]) == 0
    ins_nat = json.loads(capsys.readouterr().out)
    td = ins_nat["target_detection"]
    assert td.get("selected_reason")
    rejected = {r["target_kind"]: r["reason"] for r in td.get("rejected_kinds", [])}
    assert "ms_pascal_pcode" in rejected
    assert "clipper_pcode_vm" in rejected

    # 9B. Pocket Soft RTLink packed root -> says "take a dump after the first overlay loads"!
    assert main(["--no-emu", "inspect", ft["field_exe_path"], "--json"]) == 0
    ins_pk = json.loads(capsys.readouterr().out)
    assert ins_pk["packer_status"] == "packed_use_dump"
    advice = (ins_pk.get("packer_advice") or "").lower()
    assert "take a dump after the first overlay loads" in advice


# ---------------------------------------------------------------------------
# Item 10: Performance (< 30s on 1 MB dump + 105 overlays in --no-emu) & robustness (JSON errors, never traceback)
# ---------------------------------------------------------------------------

def test_item10_performance_105_overlays_under_30s_and_malformed_inputs_json_errors(tmp_path: Path, capsys):
    # 10A. Scale performance: 1 MB dump + 105 overlays in --no-emu mode < 30s!
    sc = build_scale_105_overlays_fixture(tmp_path / "scale")
    t0 = time.perf_counter()
    assert (
        main(
            [
                "--no-emu",
                "map-overlays",
                "--exe",
                sc["exe_path"],
                "--dump",
                f"{sc['dump_path']}:cs={sc['cs']:04X},ds={sc['ds']:04X},ss={sc['ss']:04X},id=dump1",
                "--json",
            ]
        )
        == 0
    )
    out_map = json.loads(capsys.readouterr().out)["data"]
    elapsed = time.perf_counter() - t0
    assert len(out_map["overlays"]) >= 105
    assert elapsed < 30.0, f"map-overlays on 105 overlays took {elapsed:.2f}s (>= 30s)"

    # 10B. Malformed / truncated / corrupt inputs MUST return structured JSON errors, never tracebacks!
    bad_empty = tmp_path / "empty.exe"
    bad_empty.write_bytes(b"")
    bad_trunc_mz = tmp_path / "trunc_mz.exe"
    bad_trunc_mz.write_bytes(b"MZ\x10\x00\x01")
    bad_json = tmp_path / "corrupt_manifest.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    bad_dump = tmp_path / "trunc_dump.bin"
    bad_dump.write_bytes(b"\x00" * 100)

    for bad_argv in [
        ["--no-emu", "inspect", str(bad_empty), "--json"],
        ["--no-emu", "inspect", str(bad_trunc_mz), "--json"],
        ["--no-emu", "inspect", str(bad_json), "--json"],
        ["--no-emu", "map-overlays", "--exe", str(bad_trunc_mz), "--json"],
        ["--no-emu", "build-manifest", "--exe", str(bad_trunc_mz), "--dump", f"{bad_dump}:cs=1000,ds=2000,ss=5000", "--out", str(tmp_path / "o"), "--json"],
    ]:
        rc = main(bad_argv)
        assert rc != 0
        raw_out = capsys.readouterr().out
        err_obj = json.loads(raw_out)
        assert err_obj["ok"] is False
        assert "error" in err_obj and err_obj["error"]["message"]


# ---------------------------------------------------------------------------
# Item 11: Real-world field guide & CHANGELOG existence and structure
# ---------------------------------------------------------------------------

def test_item11_field_guide_and_changelog_present():
    repo_root = Path(__file__).resolve().parent.parent
    fg = repo_root / "docs" / "FIELD_GUIDE.md"
    cl = repo_root / "CHANGELOG.md"
    assert fg.exists(), "docs/FIELD_GUIDE.md missing"
    assert cl.exists(), "CHANGELOG.md missing"
    fg_txt = fg.read_text(encoding="utf-8")
    for kw in ("DOSBox-X", "map-overlays", "trace-field", "560F", "packed root"):
        assert kw.lower() in fg_txt.lower()
    cl_txt = cl.read_text(encoding="utf-8")
    assert "Before" in cl_txt and "After" in cl_txt
