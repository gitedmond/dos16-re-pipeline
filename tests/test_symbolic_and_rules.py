"""Tests for pure-Python 16-bit symbolic path exploration, constraint solving, and decision-table extraction."""

from __future__ import annotations

import ast
import csv
import io
import json
import struct
from pathlib import Path

import pytest

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_function
from dos16re.decompile.ir import (
    Assign,
    BasicBlock,
    BinOp,
    CondJump,
    Const,
    IRFunction,
    Jump,
    MemLoad,
    MemStore,
    ReturnStmt,
    Var,
)
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.models import BinaryImage, FunctionInfo, ParamInfo, SegAddr
from dos16re.query.symbolic import (
    SymBin,
    SymConst,
    SymStringConstraint,
    SymUnary,
    SymVar,
    eval_sym_expr,
    explore_function_paths,
    extract_decision_table,
    format_sym_expr,
    render_decision_table_csv,
    render_decision_table_markdown,
    solve_constraints,
    solve_path_to_target,
)
from dos16re.runtime_cfg import set_no_emu
from dos16re.verify.c_eval import CEvaluator

REAL_RTLINK_MANIFEST = (
    Path(__file__).resolve().parent.parent
    / "fixtures"
    / "generated"
    / "real_rtlink"
    / "auto_manifest"
    / "manifest.json"
)


def test_symbolic_module_has_no_native_or_z3_imports() -> None:
    sym_path = Path(__file__).resolve().parent.parent / "src" / "dos16re" / "query" / "symbolic.py"
    source = sym_path.read_text(encoding="utf-8")
    assert "\u2014" not in source
    tree = ast.parse(source)
    banned = {"unicorn", "capstone", "keystone", "z3"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in banned
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in banned


def test_sym_expr_eval_and_formatting_16bit_semantics() -> None:
    x = SymVar("x", size=2, signed=True)
    b = SymVar("b", size=1, signed=False)

    # 16-bit signed wrap-around
    wrap_add = SymBin("+", SymConst(32767), SymConst(1))
    assert eval_sym_expr(wrap_add, {}) == -32768

    # Signed vs unsigned shift right
    sar_neg = SymBin(">>", SymConst(-4), SymConst(1), signed=True)
    shr_u16 = SymBin(">>", SymConst(0xFFFF), SymConst(1), signed=False)
    assert eval_sym_expr(sar_neg, {}) == -2
    assert eval_sym_expr(shr_u16, {}) == 32767

    # Unsigned vs signed comparison
    u_cmp = SymBin("u>", x, SymConst(40000), signed=False)
    s_cmp = SymBin("<", x, SymConst(0), signed=True)
    assert eval_sym_expr(u_cmp, {"x": -1}) == 1
    assert eval_sym_expr(s_cmp, {"x": -1}) == 1
    assert eval_sym_expr(u_cmp, {"x": 10}) == 0

    # 8-bit unsigned clamping and sign/zero extension
    assert eval_sym_expr(b, {"b": 300}) == 44
    assert eval_sym_expr(SymUnary("sext16", b), {"b": 0xFE}) == -2
    assert eval_sym_expr(SymUnary("zext16", b), {"b": 0xFE}) == 254

    # Human-readable formatting
    e = SymBin("+", SymBin("*", x, SymConst(2)), SymConst(10))
    assert format_sym_expr(e) == "(x * 2) + 10"


def test_constraint_solver_numeric_and_string_edge_cases() -> None:
    x = SymVar("x", size=2, signed=True)
    y = SymVar("y", size=2, signed=True)
    b = SymVar("b", size=1, signed=False)

    # Empty constraints
    assert solve_constraints([]) == {}

    # Contradictions -> None
    assert solve_constraints([SymBin(">", x, SymConst(10)), SymBin("<", x, SymConst(5))]) is None
    assert solve_constraints([SymBin("==", x, SymConst(5)), SymUnary("!", SymBin("==", x, SymConst(5)))]) is None
    assert solve_constraints([SymBin(">", b, SymConst(255))]) is None
    assert solve_constraints([SymBin(">=", x, SymConst(0)), SymBin("u>", x, SymConst(40000), signed=False)]) is None

    # Unsigned 16-bit interval
    u_w = solve_constraints(
        [SymBin("u>", x, SymConst(40000), signed=False), SymBin("u<", x, SymConst(40005), signed=False)]
    )
    assert u_w is not None and 40001 <= u_w["x"] <= 40004

    # Multi-variable relational + equality propagation
    rel_preds = [
        SymBin(">", x, SymConst(10)),
        SymBin("==", y, SymBin("+", x, SymConst(2))),
        SymBin("<", y, SymConst(20)),
    ]
    rel_w = solve_constraints(rel_preds)
    assert rel_w is not None
    assert all(eval_sym_expr(p, rel_w) != 0 for p in rel_preds)

    # Bitmask + range constraint
    mask_preds = [
        SymBin(">", x, SymConst(100)),
        SymBin("==", SymBin("&", x, SymConst(0x0F)), SymConst(5)),
    ]
    mask_w = solve_constraints(mask_preds)
    assert mask_w is not None
    assert all(eval_sym_expr(p, mask_w) != 0 for p in mask_preds)

    # String constraints: positive, negated, compatible, contradictory
    assert solve_constraints([], [SymStringConstraint("company_code", 0x0130, "HOM", False)]) == {
        "company_code": "HOM"
    }
    assert solve_constraints([], [SymStringConstraint("company_code", 0x0130, "HOM", True)]) == {
        "company_code": "OTHER"
    }
    assert solve_constraints(
        [],
        [
            SymStringConstraint("company_code", 0x0130, "HOM", True),
            SymStringConstraint("company_code", 0x0130, "USF", False),
        ],
    ) == {"company_code": "USF"}
    assert (
        solve_constraints(
            [],
            [
                SymStringConstraint("company_code", 0x0130, "HOM", False),
                SymStringConstraint("company_code", 0x0130, "USF", False),
            ],
        )
        is None
    )
    assert (
        solve_constraints(
            [],
            [
                SymStringConstraint("company_code", 0x0130, "HOM", False),
                SymStringConstraint("company_code", 0x0130, "HOM", True),
            ],
        )
        is None
    )


def test_ds_write_then_read_and_bounded_loop_exploration() -> None:
    # Build minimal empty BinaryImage + IRFunction testing:
    # 1) MemLoad before MemStore -> input SymVar("flag_in")
    # 2) MemStore DS:0x0210 = arg_1 + 7, then MemLoad DS:0x0210 -> reads arg_1 + 7
    # 3) Bounded loop (`max_loop_visits=2`) terminates cleanly
    img = BinaryImage(
        source_path="mem_loop.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=b"\xC3",
        data_segment=0x2000,
        data_bytes=b"\x00" * 0x400,
        entry_point=SegAddr(0x1000, 0),
        symbols={"flag_in": {"kind": "data", "offset": "0x0208"}},
    )
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)

    finfo = FunctionInfo(
        name="mem_loop_fn",
        flat_addr=0x00010000,
        size=16,
        region_id="resident",
        overlay_id=None,
        orig_seg=0x1000,
        orig_off=0x0000,
        is_far=False,
        params=[ParamInfo("arg_1", 4, 2, "int16_t")],
        return_type="int16_t",
    )
    ir = IRFunction(
        info=finfo,
        entry_addr=0x00010000,
        ordered_addrs=[0x00010000, 0x00010004, 0x00010008],
        param_names=[("arg_1", "int16_t")],
    )
    b0 = BasicBlock(
        start_addr=0x00010000,
        stmts=[
            Assign("ax", MemLoad("ds", Const(0x0208), size=2)),
            MemStore("ds", Const(0x0210), BinOp("+", Var("arg_1"), Const(7)), size=2),
            Assign("cx", MemLoad("ds", Const(0x0210), size=2)),
            Jump(0x00010004),
        ],
        succs=[0x00010004],
    )
    b1 = BasicBlock(
        start_addr=0x00010004,
        stmts=[
            Assign("ax", BinOp("+", Var("ax"), Var("cx"))),
            CondJump(BinOp(">", Var("arg_1"), Const(0)), 0x00010004, 0x00010008),
        ],
        succs=[0x00010004, 0x00010008],
        preds=[0x00010000, 0x00010004],
    )
    b2 = BasicBlock(
        start_addr=0x00010008,
        stmts=[ReturnStmt(Var("ax"))],
        preds=[0x00010004],
        is_return=True,
    )
    ir.blocks = {0x00010000: b0, 0x00010004: b1, 0x00010008: b2}

    paths, _pruned, _trunc = explore_function_paths(prog, xref_db, {finfo.flat_addr: finfo}, ir, max_loop_visits=2)
    assert len(paths) == 1
    st, ret_sym = paths[0]
    assert st.ds_writes == [("DS:0x0210", "arg_1 + 7")]
    assert ret_sym is not None
    ret_str = format_sym_expr(ret_sym)
    assert "flag_in" in ret_str
    assert "arg_1 + 7" in ret_str


def test_contradictory_branch_pruned_as_infeasible() -> None:
    # 0x0000: push bp; mov bp, sp; cmp ax, 10; jle 0x11; cmp ax, 5; jge 0x11; call 0x15; nop; xor ax, ax; pop bp; ret
    # 0x0015: push bp; mov bp, sp; mov ax, 42; pop bp; ret
    code = bytes.fromhex(
        "55 89 E5"
        "83 F8 0A"
        "7E 09"
        "83 F8 05"
        "7D 04"
        "E8 05 00"
        "90"
        "31 C0"
        "5D C3"
        "55 89 E5 B8 2A 00 5D C3"
    )
    img = BinaryImage(
        source_path="contra.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=code,
        data_segment=0x2000,
        data_bytes=b"\x00" * 0x100,
        entry_point=SegAddr(0x1000, 0),
        symbols={
            "caller_contra": {"kind": "code", "offset": "0x0000"},
            "dead_branch_target": {"kind": "code", "offset": "0x0015"},
        },
    )
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    dt = extract_decision_table(prog, xref_db, funcs, "caller_contra")
    assert dt["infeasible_paths_pruned"] >= 1
    assert all(r["witness_return"] == 0 for r in dt["rules"])
    assert all("dead_branch_target" not in r["calls"] for r in dt["rules"])

    path_res = solve_path_to_target(
        prog, xref_db, funcs, "dead_branch_target", entry_selector="caller_contra"
    )
    assert path_res["reachable_symbolically"] is False
    assert path_res["feasible_count"] == 0
    assert path_res["infeasible_paths_pruned"] >= 1


def test_multi_tier_rating_decision_table_matches_c_evaluator() -> None:
    # rate_tiered(arg_1):
    #   < 10   -> DS:0x0200 = 100, return arg_1 + 50
    #   10..50 -> DS:0x0200 = 200, return arg_1 * 2
    #   > 50   -> DS:0x0200 = 300, return arg_1 * 3 + 10
    code = bytes.fromhex(
        "55 89 E5"
        "8B 46 04"
        "83 F8 0A"
        "7C 13"
        "83 F8 32"
        "7E 19"
        "C7 06 00 02 2C 01"
        "6B C0 03"
        "05 0A 00"
        "EB 14"
        "C7 06 00 02 64 00"
        "05 32 00"
        "EB 09"
        "C7 06 00 02 C8 00"
        "6B C0 02"
        "5D C2 02 00"
    )
    img = BinaryImage(
        source_path="tiered.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=code,
        data_segment=0x2000,
        data_bytes=b"\x00" * 0x400,
        entry_point=SegAddr(0x1000, 0),
        symbols={"rate_tiered": {"kind": "code", "offset": "0x0000"}},
    )
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    report = extract_decision_table(prog, xref_db, funcs, "rate_tiered")
    assert report["function"] == "rate_tiered"
    assert report["rule_count"] == 3
    assert report["infeasible_paths_pruned"] == 0

    fn = funcs[prog.flat_addr_by_symbol["rate_tiered"]]
    decompiled = decompile_function(prog, xref_db, funcs, fn, style="c")
    c_eval = CEvaluator([decompiled.c_code], data_memory=prog.data_region.data)

    seen_ds_vals: set[int] = set()
    for rule in report["rules"]:
        assert ("DS:0x0200", "100") in rule["ds_writes"] or ("DS:0x0200", "200") in rule["ds_writes"] or ("DS:0x0200", "300") in rule["ds_writes"]
        arg_val = rule["witness_inputs"]["arg_1"]
        c_ret = c_eval.call("rate_tiered", [arg_val])
        assert c_ret == rule["witness_return"]
        ds_written = struct.unpack_from("<h", c_eval.data_mem, 0x0200)[0]
        assert ds_written == int(rule["ds_writes"][0][1])
        seen_ds_vals.add(ds_written)

    assert seen_ds_vals == {100, 200, 300}

    # Verify Markdown & CSV renderers
    md = render_decision_table_markdown(report)
    assert "# Decision Table: `rate_tiered`" in md
    assert "DS:0x0200 = 100" in md
    assert "arg_1 + 50" in md

    csv_txt = render_decision_table_csv(report)
    rows = list(csv.reader(io.StringIO(csv_txt)))
    assert rows[0] == [
        "rule_id",
        "conditions",
        "ds_writes",
        "calls",
        "return_formula",
        "witness_inputs",
        "witness_return",
    ]
    assert len(rows) == 4


@pytest.mark.parametrize("no_emu_mode", [False, True])
def test_real_rtlink_symbolic_paths_and_decision_table(
    monkeypatch: pytest.MonkeyPatch, no_emu_mode: bool
) -> None:
    import dos16re.runtime_cfg as runtime_cfg

    assert REAL_RTLINK_MANIFEST.exists(), "Run `python -m fixtures.build_corpus` to generate fixtures"
    prev_override = runtime_cfg._NO_EMU_OVERRIDE
    try:
        if no_emu_mode:
            monkeypatch.setenv("DOS16RE_NO_EMU", "1")
            set_no_emu(True)
        else:
            monkeypatch.delenv("DOS16RE_NO_EMU", raising=False)
            set_no_emu(False)

        img, _ = load_target(REAL_RTLINK_MANIFEST)
        prog = flatten_program(img)
        xref_db = build_xref_database(prog)
        funcs = discover_and_analyze_functions(prog, xref_db)

        # 1. Reachability + concrete witnesses to show_popup_box
        popup_paths = solve_path_to_target(prog, xref_db, funcs, "show_popup_box")
        assert popup_paths["reachable_symbolically"] is True
        assert popup_paths["entry"] == "resident_main_entry"
        assert popup_paths["feasible_count"] == 2
        witnesses = [p["witness_inputs"] for p in popup_paths["feasible_paths"]]
        assert {"state_option": 1, "company_code": "HOM"} in witnesses
        assert {"state_option": 1, "company_code": "USF"} in witnesses
        assert popup_paths["feasible_paths"][0]["call_chain"] == [
            "resident_main_entry",
            "ovl3_rtl_orchestrator",
            "ovl2_guarded_exp_popup",
            "show_popup_box",
        ]
        # Verify JSON serializability
        json.dumps(popup_paths)

        # 2. Same via SEG:OFF and string:<substr> selectors
        seg_paths = solve_path_to_target(prog, xref_db, funcs, "1000:0180")
        assert seg_paths["feasible_count"] == 2
        str_paths = solve_path_to_target(prog, xref_db, funcs, "string:Experience Rating")
        assert str_paths["reachable_symbolically"] is True
        assert {"state_option": 1, "company_code": "HOM"} in [
            p["witness_inputs"] for p in str_paths["feasible_paths"]
        ]

        # 3. Reachability to ovl2_set_exp_flag_indirect
        flag_paths = solve_path_to_target(prog, xref_db, funcs, "ovl2_set_exp_flag_indirect")
        assert flag_paths["reachable_symbolically"] is True
        assert flag_paths["feasible_count"] >= 1
        assert flag_paths["feasible_paths"][0]["call_chain"] == [
            "resident_main_entry",
            "ovl3_rtl_orchestrator",
            "ovl2_set_exp_flag_indirect",
        ]
        assert isinstance(flag_paths["feasible_paths"][0]["witness_inputs"], dict)

        # 4. Dead function is unreachable symbolically
        dead_paths = solve_path_to_target(prog, xref_db, funcs, "ovl2_dead_legacy_handler")
        assert dead_paths["reachable_symbolically"] is False
        assert dead_paths["feasible_count"] == 0

        # 5. Decision table for ovl2_guarded_exp_popup
        dt = extract_decision_table(prog, xref_db, funcs, "ovl2_guarded_exp_popup")
        assert dt["rule_count"] == 4
        popup_rules = [r for r in dt["rules"] if "show_popup_box" in r["calls"]]
        assert len(popup_rules) == 2
        assert {r["witness_inputs"]["company_code"] for r in popup_rules} == {"HOM", "USF"}
        assert all(r["witness_return"] == 1 for r in popup_rules)
    finally:
        runtime_cfg._NO_EMU_OVERRIDE = prev_override
