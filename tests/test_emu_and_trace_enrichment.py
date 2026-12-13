"""Tests for 16-bit Unicorn emulator oracle (RTLink swapping) and dynamic trace enrichment."""

from __future__ import annotations

from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.emu import Dos16Oracle, enrich_with_traces
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target

CORPUS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def test_unicorn_oracle_dynamic_overlay_swapping_at_shared_segment():
    img, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    prog = flatten_program(img)
    oracle = Dos16Oracle(prog)

    # resident_quote_pipeline(200, 1 [TX]):
    #   -> calls ovl3_cross_overlay_quote (loads ovl3 @ 0x3000)
    #     -> calls ovl1_calc_base_rate(200, 1) (swaps ovl1 @ 0x3000) -> 200*5 + 250 = 1250
    #     -> returns to ovl3 (restores ovl3 @ 0x3000)
    #     -> calls ovl1_dispatch_state_factor(1) (swaps ovl1 @ 0x3000) -> 115
    #     -> returns to ovl3 (restores ovl3 @ 0x3000) -> (1250*115 + 50)/100 = 1438 (16-bit wrap -> exact check)
    #   -> calls ovl2_check_exp_rating_flag (swaps ovl2 @ 0x3000) -> sets PolicyRec[+0x20] = 1
    ep = prog.flat_addr_by_symbol["resident_quote_pipeline"]
    res = oracle.call_function(ep, args=[(200, 2), (1, 2)], is_far=True, record_trace=True)

    assert res.overlays_loaded == [3, 1, 3, 1, 3, 2]
    assert res.data_bytes[0x0120] == 1  # PolicyRec.exp_rating_flag set via [di+0x20]!
    assert len(res.traces) > 40


def test_trace_enrichment_resolves_indirect_di_plus_20h():
    img, _ = load_target(CORPUS_DIR / "legacy_rating.exe")
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    flag_fn = funcs[prog.flat_addr_by_symbol["ovl2_check_exp_rating_flag"]]
    before_unresolved = len(xref_db.unresolved_indirects())
    assert before_unresolved > 0
    assert flag_fn.indirect_accesses == []

    # Run live Unicorn trace and feed into trace enrichment
    oracle = Dos16Oracle(prog)
    ep = prog.flat_addr_by_symbol["resident_quote_pipeline"]
    res = oracle.call_function(ep, args=[(200, 2), (1, 2)], is_far=True, record_trace=True)

    report = enrich_with_traces(prog, xref_db, funcs, res.traces)
    assert report.indirect_xrefs_resolved >= 2
    assert len(xref_db.unresolved_indirects()) < before_unresolved
    assert flag_fn.observed_ds == 0x2000

    labels = {ia["label"] for ia in flag_fn.indirect_accesses}
    assert "PolicyRec.exp_rating_flag" in labels
    assert "PolicyRec.territory_code" in labels

    # Confirm concrete XREF now points directly to data_region + 0x0120
    flag_flat_addr = prog.data_flat_addr(0x0120)
    assert flag_flat_addr is not None
    flag_xrefs = xref_db.xrefs_to(flag_flat_addr)
    assert any(x.kind == "indirect_write" and "PolicyRec.exp_rating_flag" in x.note for x in flag_xrefs)


def test_trace_enrichment_from_imported_live_dump_json():
    img, traces = load_target(CORPUS_DIR / "live_dump" / "manifest.json")
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    report = enrich_with_traces(prog, xref_db, funcs, traces)
    assert report.indirect_xrefs_resolved >= 2
    flag_fn = funcs[prog.flat_addr_by_symbol["ovl2_check_exp_rating_flag"]]
    assert any(ia["effective_offset"] == 0x0120 for ia in flag_fn.indirect_accesses)
