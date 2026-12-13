"""Regression tests for all 6 real-world field-trial issues (written TDD-first to fail before fixes)."""

from __future__ import annotations

import json
from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.emu import enrich_with_traces
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import DumpSpec, build_manifest_from_dumps, load_target
from dos16re.query import query_reachable, query_who_writes
from fixtures.build_field_trial_corpus import (
    DATA_SEG,
    ENTRY_CS,
    FLATTEN_OVL_SEG,
    FORM_OVL_SEG,
    STACK_SEG,
    TRACE_RUNTIME_SEG,
    build_field_trial_corpus,
)


def _build_field_manifest(tmp_path: Path):
    corpus = build_field_trial_corpus(tmp_path / "field")
    man_dir = tmp_path / "field_manifest"
    res = build_manifest_from_dumps(
        dumps=[
            DumpSpec("dump1", Path(corpus["dump1_path"]), cs=ENTRY_CS, ds=DATA_SEG, ss=STACK_SEG, resident_size=0x200, data_size=0x4000),
            DumpSpec("dump2", Path(corpus["dump2_path"]), cs=ENTRY_CS, ds=DATA_SEG, ss=STACK_SEG, resident_size=0x200, data_size=0x4000),
        ],
        exe_path=corpus["field_exe_path"],
        out_dir=man_dir,
        candidate_overlay_segments=[FLATTEN_OVL_SEG, TRACE_RUNTIME_SEG],
        symbols_path=corpus["symbols_path"],
        trace_file=corpus["trace_path"],
    )
    return corpus, res


def test_field1_whole_1mb_dump_thunk_scan_finds_107_and_116_entry_tables_outside_cs(tmp_path: Path):
    """Issue 1: Thunk tables (107 & 116 entries) outside entry CS must be found across the full 1 MB dump."""
    corpus, res = _build_field_manifest(tmp_path)
    assert res["thunks_detected"] == 107 + 116
    tables = res.get("thunk_tables", [])
    assert len(tables) >= 2
    counts = sorted(t["entry_count"] for t in tables)
    assert counts == [107, 116]
    segs = {int(t["segment"], 16) for t in tables}
    assert corpus["expected"]["table_a_seg"] in segs
    assert corpus["expected"]["table_b_seg"] in segs


def test_field2_overlay_residency_matches_with_reloc_and_x87_masks_and_reports_scores(tmp_path: Path):
    """Issue 2: Dump residency check must match overlay at forced segment (masking unannotated relocs + patched x87) and report per-overlay scores."""
    _, res = _build_field_manifest(tmp_path)
    dumps = {d["dump_id"]: d for d in res["dumps"]}

    # dump1 has Overlay 1 at 0x5729 with patched x87 opcodes AND an unannotated relocated far-call segment word!
    d1 = dumps["dump1"]
    assert d1["resident_overlays"].get(f"0x{FLATTEN_OVL_SEG:04X}") == 1
    assert d1["match_scores"][f"0x{FLATTEN_OVL_SEG:04X}"] >= 0.90
    # Must report per-overlay match scores for every overlay at the inspected segment!
    assert "per_overlay_scores" in d1
    seg_scores = d1["per_overlay_scores"][f"0x{FLATTEN_OVL_SEG:04X}"]
    assert "1" in seg_scores and "2" in seg_scores and "3" in seg_scores
    assert seg_scores["1"] > seg_scores["2"]

    # dump2 has Overlay 2 at 0x4F18
    d2 = dumps["dump2"]
    assert d2["resident_overlays"].get(f"0x{TRACE_RUNTIME_SEG:04X}") == 2


def test_field3_reachable_treats_thunk_entries_as_callers_and_shows_thunk_idx(tmp_path: Path):
    """Issue 3: Functions targeted by the manifest's thunk table must NOT be reported dead, and proof path must show 'reached via thunk idx N'."""
    _, res = _build_field_manifest(tmp_path)
    img, _ = load_target(res["manifest_path"])
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    entry_addr = prog.flat_addr_by_symbol["entry_main"]
    # 1. `ovl1_rate_entry` is called by `entry_main` via thunk idx 0 -> proof path must say "reached via thunk idx 0"
    rate_addr = prog.flat_addr_by_symbol["ovl1_rate_entry"]
    r1 = query_reachable(prog, xref_db, funcs, rate_addr, entry_addr)
    assert r1["reachable"] is True
    assert any("reached via thunk idx 0" in e.get("note", "") for e in r1["proof_edges"])

    # 2. `ovl1_thunk_only_target` is targeted by thunk idx 2, with NO static call from `entry_main` -> NOT dead!
    thunk_only_addr = prog.flat_addr_by_symbol["ovl1_thunk_only_target"]
    r2 = query_reachable(prog, xref_db, funcs, thunk_only_addr, entry_addr)
    assert r2.get("is_dead") is False
    assert "dead" not in r2["verdict"].lower()
    assert "reached via thunk idx 2" in r2["verdict"] or any(
        "reached via thunk idx 2" in str(x) for x in r2.get("thunk_table_callers", [])
    )


def test_field4_unreferenced_form_handler_overlay_modelled_and_reachable_via_far_call(tmp_path: Path):
    """Issue 4: Contiguous overlays never referenced by the thunk table must be discovered, modelled, and linked via far calls."""
    _, res = _build_field_manifest(tmp_path)
    # 3 thunk-referenced overlays + 1 unreferenced form-handler overlay = 4 overlays!
    assert res["overlays_solved"] >= 4
    img, _ = load_target(res["manifest_path"])
    assert len(img.overlays) >= 4
    unreferenced = [o for o in img.overlays if o.runtime_segment == FORM_OVL_SEG]
    assert len(unreferenced) == 1

    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    # `ovl1_call_form_handler` executes `call_far 0x6200, 0x0000` into the unreferenced overlay -> must resolve!
    form_ovl = unreferenced[0]
    form_fn_flat = prog.overlay_flat_addr(form_ovl.overlay_id, 0)
    assert form_fn_flat is not None and form_fn_flat in funcs
    entry_addr = prog.flat_addr_by_symbol["entry_main"]
    rch = query_reachable(prog, xref_db, funcs, form_fn_flat, entry_addr)
    assert rch["reachable"] is True
    assert "ovl1_call_form_handler" in rch["proof_nodes"]


def test_field5_who_writes_uses_trace_runtime_segment_and_ranks_static_candidates(tmp_path: Path):
    """Issue 5: `who-writes` must print trace's runtime segment (4F18, not flatten 5729) and rank static candidates without a trace."""
    _, res = _build_field_manifest(tmp_path)

    # Part A: WITH trace -> provenance must report runtime trace segment `4F18`, NOT flatten segment `5729`!
    img_tr, traces = load_target(res["manifest_path"])
    prog_tr = flatten_program(img_tr)
    xref_tr = build_xref_database(prog_tr)
    funcs_tr = discover_and_analyze_functions(prog_tr, xref_tr)
    enrich_with_traces(prog_tr, xref_tr, funcs_tr, traces)

    ww_tr = query_who_writes(prog_tr, xref_tr, funcs_tr, "DS:3B58")
    assert ww_tr["confirmed_writer_count"] >= 1
    w0 = ww_tr["writers"][0]
    assert f"{TRACE_RUNTIME_SEG:04X}:" in w0["provenance"]
    assert f"{FLATTEN_OVL_SEG:04X}:" not in w0["provenance"]

    # Part B: WITHOUT trace -> `ovl2_write_ui_flag_exact` is statically resolved via DI constant propagation
    # into confirmed writers, AND remaining static indirect candidates are ranked so same-overlay candidates
    # (`ovl2_decoy_writer_a`, co-located with reader `ovl2_read_ui_flag`) outrank all 30 `ovl3` decoys!
    img_no_tr, _ = load_target(res["manifest_path"])
    prog_nt = flatten_program(img_no_tr)
    xref_nt = build_xref_database(prog_nt)
    funcs_nt = discover_and_analyze_functions(prog_nt, xref_nt)

    ww_nt = query_who_writes(prog_nt, xref_nt, funcs_nt, "DS:3B58")
    assert any(
        w["function"] == "ovl2_write_ui_flag_exact" and w["evidence"] == "static_const_prop_indirect"
        for w in ww_nt["writers"]
    )
    cands = ww_nt["unresolved_indirect_candidates"]
    assert len(cands) >= 30
    assert cands[0]["function"] == "ovl2_decoy_writer_a"
    assert cands[0]["score"] > cands[-1]["score"]
    assert any("same overlay" in r.lower() for r in cands[0]["reasons"])


def test_field6_native_pascal_not_mislabeled_pcode_and_signatureless_packed_root_detected(tmp_path: Path):
    """Issue 6: Native MS Pascal with 'Illegal Pcode' string must NOT be labeled p-code; signatureless packed root MUST be detected."""
    corpus = build_field_trial_corpus(tmp_path / "field6")

    # 1. Native MS Pascal with `"Illegal Pcode"` error string (NO interpreter dispatch loop, NO PCOD segments) -> NOT p-code!
    img_native, _ = load_target(corpus["native_pascal_exe"])
    assert img_native.target_kind != "ms_pascal_pcode"
    assert img_native.metadata.get("pcode_segments", []) == []

    # 2. Real MS Pascal p-code binary (interpreter dispatch loop + PCOD segment + string) -> IS `ms_pascal_pcode`!
    img_pcode, _ = load_target(corpus["real_pcode_exe"])
    assert img_pcode.target_kind == "ms_pascal_pcode"
    assert len(img_pcode.metadata.get("pcode_segments", [])) == 1

    # 3. Signatureless packed root (elevated entropy ~6.9 + 0 relocations, NO known packer signature string!) -> detected as packed_use_dump!
    img_packed, _ = load_target(corpus["field_exe_path"])
    assert img_packed.packer_status == "packed_use_dump"
    assert img_packed.packer_detected is not None
    assert img_packed.unpacked is False
