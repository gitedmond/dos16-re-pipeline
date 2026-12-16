"""Tests for intra-block IR dataflow cleanup and static type recovery."""

from __future__ import annotations

import copy
import os
import shutil
import struct
import subprocess
from pathlib import Path

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_program
from dos16re.decompile.dataflow import clean_ir_dataflow
from dos16re.decompile.emitter import emit_c_function
from dos16re.decompile.ir import (
    Assign,
    BasicBlock,
    BinOp,
    CallExpr,
    CallStmt,
    CondJump,
    Const,
    IRFunction,
    Jump,
    MemLoad,
    MemStore,
    RegPair,
    ReturnStmt,
    Var,
)
from dos16re.decompile.lifter import lift_function
from dos16re.decompile.optimize import optimize_ir
from dos16re.decompile.structuring import structure_cfg
from dos16re.decompile.type_recovery import (
    RecoveredArray,
    RecoveredField,
    RecoveredStruct,
    TypeRecoveryReport,
    annotate_c_with_types,
    emit_c_header,
    recover_program_types,
)
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.models import BinaryImage, FunctionInfo, ParamInfo, SegAddr
from dos16re.verify.c_eval import CEvaluator

CORPUS_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "generated"


def _emit(ir_func: IRFunction) -> str:
    return emit_c_function(ir_func, structure_cfg(ir_func))


def _make_func_info(
    name: str = "test_fn",
    *,
    return_type: str = "int16_t",
    params: list[ParamInfo] | None = None,
) -> FunctionInfo:
    return FunctionInfo(
        name=name,
        flat_addr=0x00010000,
        size=32,
        region_id="resident",
        overlay_id=None,
        orig_seg=0x1000,
        orig_off=0x0000,
        return_type=return_type,
        params=params or [],
    )


def test_clean_ir_dataflow_drops_dead_shuffles_and_preserves_c_eval() -> None:
    params = [ParamInfo("arg_1", 6, 2, "int16_t"), ParamInfo("arg_2", 4, 2, "int16_t")]
    fn = _make_func_info("arith_shuffle", params=params)

    # Chained dead register shuffles: cx -> bx -> both overwritten; plus unused si/di in used_regs.
    bb = BasicBlock(
        start_addr=0x00010000,
        stmts=[
            Assign("cx", Var("arg_1", 2)),
            Assign("bx", Var("cx", 2)),
            Assign("cx", Const(999, 2)),
            Assign("bx", Const(111, 2)),
            Assign("cx", Var("arg_2", 2)),
            Assign("bx", BinOp("+", Var("arg_1", 2), Var("cx", 2))),
            Assign("ax", BinOp("*", Var("bx", 2), Const(3, 2))),
            ReturnStmt(Var("ax", 2)),
        ],
        is_return=True,
    )
    ir_before = IRFunction(
        info=fn,
        entry_addr=0x00010000,
        blocks={0x00010000: bb},
        ordered_addrs=[0x00010000],
        used_regs={"ax", "bx", "cx", "si", "di"},
        param_names=[("arg_1", "int16_t"), ("arg_2", "int16_t")],
    )
    ir_after = copy.deepcopy(ir_before)
    clean_ir_dataflow(ir_after)

    assert len(ir_after.blocks[0x00010000].stmts) == 4
    assert "si" not in ir_after.used_regs
    assert "di" not in ir_after.used_regs
    assert ir_after.used_regs == {"ax", "bx", "cx"}

    c_before = _emit(ir_before)
    c_after = _emit(ir_after)
    assert "int16_t si" not in c_after
    assert "int16_t di" not in c_after

    ev_before = CEvaluator([c_before])
    ev_after = CEvaluator([c_after])
    for a, b in [(0, 0), (5, 7), (-12, 40), (300, -17)]:
        assert ev_before.call("arith_shuffle", [a, b]) == ev_after.call("arith_shuffle", [a, b])


def test_clean_ir_dataflow_preserves_aliases_calls_mem_and_branches() -> None:
    callee_fn = _make_func_info("bump_mem", return_type="int16_t", params=[ParamInfo("arg_1", 4, 2, "int16_t")])
    callee_bb = BasicBlock(
        start_addr=0x00010000,
        stmts=[
            Assign("ax", BinOp("+", MemLoad("ds", BinOp("+", Var("di", 2), Const(4, 2)), 2), Var("arg_1", 2))),
            MemStore("ds", BinOp("+", Var("di", 2), Const(4, 2)), Var("ax", 2), 2),
            ReturnStmt(Var("ax", 2)),
        ],
        is_return=True,
    )
    callee_ir = IRFunction(
        info=callee_fn,
        entry_addr=0x00010000,
        blocks={0x00010000: callee_bb},
        ordered_addrs=[0x00010000],
        used_regs={"ax", "di"},
        param_names=[("arg_1", "int16_t")],
    )
    callee_c = _emit(callee_ir)

    caller_fn = _make_func_info("caller_flow", params=[ParamInfo("arg_1", 4, 2, "int16_t")])
    b0, b1, b2, b3 = 0x00010100, 0x00010120, 0x00010140, 0x00010160
    blocks = {
        b0: BasicBlock(
            start_addr=b0,
            stmts=[
                # Dead al overwritten by al (ah must stay!)
                Assign("al", Const(1, 1), size=1),
                Assign("ah", Const(2, 1), size=1),
                Assign("al", Const(3, 1), size=1),
                Assign("bx", Var("ax", 2)),  # reads ax -> keeps ah=2, al=3
                # Live di passed implicitly into CallExpr; later di overwrite MUST NOT drop first di
                Assign("di", Const(0x0100, 2)),
                Assign("ax", CallExpr("bump_mem", None, (Const(10, 2),), "int16_t")),
                # Preceding ax call result is dead because next ax assignment overwrites it,
                # so CallExpr must turn into CallStmt to keep memory side effect!
                Assign("ax", BinOp("+", Var("bx", 2), Const(1, 2))),
                # cx dead across MemStore that does not read cx
                Assign("cx", Const(77, 2)),
                MemStore("ds", Const(0x0200, 2), Var("ax", 2), 2),
                Assign("cx", Var("arg_1", 2)),
                CondJump(BinOp(">", Var("cx", 2), Const(0, 2)), b1, b2),
            ],
            succs=[b1, b2],
        ),
        b1: BasicBlock(
            start_addr=b1,
            stmts=[
                # cx read comes from b0 across branch edge
                Assign("dx", BinOp("+", Var("cx", 2), Const(5, 2))),
                Jump(b3),
            ],
            succs=[b3],
            preds=[b0],
        ),
        b2: BasicBlock(
            start_addr=b2,
            stmts=[
                Assign("dx", Const(99, 2)),
                Jump(b3),
            ],
            succs=[b3],
            preds=[b0],
        ),
        b3: BasicBlock(
            start_addr=b3,
            stmts=[
                Assign("ax", BinOp("+", Var("dx", 2), MemLoad("ds", Const(0x0104, 2), 2))),
                ReturnStmt(Var("ax", 2)),
            ],
            preds=[b1, b2],
            is_return=True,
        ),
    }
    ir_before = IRFunction(
        info=caller_fn,
        entry_addr=b0,
        blocks=blocks,
        ordered_addrs=[b0, b1, b2, b3],
        used_regs={"ax", "al", "ah", "bx", "cx", "dx", "di", "si"},
        param_names=[("arg_1", "int16_t")],
    )
    ir_after = copy.deepcopy(ir_before)
    clean_ir_dataflow(ir_after)

    b0_stmts = ir_after.blocks[b0].stmts
    # First `al = 1` and `cx = 77` were dropped; `ax = bump_mem(10)` became CallStmt!
    assert any(isinstance(s, CallStmt) and s.call.target_name == "bump_mem" for s in b0_stmts)
    assert not any(isinstance(s, Assign) and s.target == "al" and s.expr == Const(1, 1) for s in b0_stmts)
    assert not any(isinstance(s, Assign) and s.target == "cx" and s.expr == Const(77, 2) for s in b0_stmts)
    assert any(isinstance(s, Assign) and s.target == "di" and s.expr == Const(0x0100, 2) for s in b0_stmts)
    assert "si" not in ir_after.used_regs

    c_before = _emit(ir_before)
    c_after = _emit(ir_after)

    for arg in (-3, 0, 7, 15):
        init_data = bytearray(1024)
        struct.pack_into("<h", init_data, 0x0104, 20)
        ev1 = CEvaluator([callee_c, c_before], data_memory=bytes(init_data))
        ev2 = CEvaluator([callee_c, c_after], data_memory=bytes(init_data))
        r1 = ev1.call("caller_flow", [arg])
        r2 = ev2.call("caller_flow", [arg])
        assert r1 == r2
        assert ev1.data_mem[:1024] == ev2.data_mem[:1024]


def test_clean_ir_dataflow_di_call_overwrite_and_void_return_regs() -> None:
    # Overwriting di with CallExpr must NOT drop prior `di = 0x0100` because CEvaluator passes di in pass_regs.
    fn = _make_func_info("di_call_guard", return_type="void")
    bb = BasicBlock(
        start_addr=0x00010000,
        stmts=[
            Assign("di", Const(0x0100, 2)),
            Assign("di", CallExpr("helper", None, (), "int16_t")),
            ReturnStmt(None),
        ],
        is_return=True,
    )
    ir = IRFunction(
        info=fn,
        entry_addr=0x00010000,
        blocks={0x00010000: bb},
        ordered_addrs=[0x00010000],
        used_regs={"ax", "di"},
    )
    clean_ir_dataflow(ir)
    assert len(ir.blocks[0x00010000].stmts) == 3
    # Void function prunes unused `ax`
    assert "ax" not in ir.used_regs
    assert "di" in ir.used_regs

    # Non-void function preserves ax/dx/dx_ax if already in used_regs or ReturnStmt
    fn2 = _make_func_info("nonvoid_ret", return_type="int32_t")
    bb2 = BasicBlock(
        start_addr=0x00010000,
        stmts=[
            Assign("cx", Const(1, 2)),
            Assign("cx", Const(2, 2)),
            Assign("ax", Var("cx", 2)),
            Assign("dx", Const(0, 2)),
            ReturnStmt(RegPair(Var("dx", 2), Var("ax", 2))),
        ],
        is_return=True,
    )
    ir2 = IRFunction(
        info=fn2,
        entry_addr=0x00010000,
        blocks={0x00010000: bb2},
        ordered_addrs=[0x00010000],
        used_regs={"ax", "dx", "dx_ax", "cx"},
    )
    clean_ir_dataflow(ir2)
    assert {"ax", "dx", "dx_ax"}.issubset(ir2.used_regs)
    assert len(ir2.blocks[0x00010000].stmts) == 4


def test_clean_ir_dataflow_preserves_live_dump_c_eval() -> None:
    img, traces = load_target(CORPUS_DIR / "live_dump" / "manifest.json")
    prog = flatten_program(img)
    xdb = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xdb)
    decompiled = decompile_program(prog, xdb, funcs, style="c")
    c_before_all = [decompiled[fa].c_code for fa in sorted(decompiled)]

    c_after_all: list[str] = []
    for fa in sorted(funcs):
        ir = optimize_ir(lift_function(prog, xdb, funcs, funcs[fa]))
        clean_ir_dataflow(ir)
        c_after_all.append(emit_c_function(ir, structure_cfg(ir), xref_db=xdb))

    ev_before = CEvaluator(c_before_all, data_memory=prog.data_region.data)
    ev_after = CEvaluator(c_after_all, data_memory=prog.data_region.data)

    for fname, args, init_regs in [
        ("ovl1_calc_base_rate", [100, 1], None),
        ("ovl1_calc_experience_mod", [33, 40], None),
        ("ovl1_dispatch_state_factor", [2], None),
        ("ovl2_check_exp_rating_flag", [1, 2000], {"di": 0x0100}),
        ("ovl3_cross_overlay_quote", [200, 1], None),
        ("resident_quote_pipeline", [200, 1], None),
    ]:
        assert ev_before.call(fname, args, initial_regs=init_regs) == ev_after.call(fname, args, initial_regs=init_regs)
        assert ev_before.data_mem[:1024] == ev_after.data_mem[:1024]


def test_recover_program_types_synthetic_structs_arrays_and_gcc_c99(tmp_path: Path) -> None:
    # Build synthetic 16-bit x86 functions exercising pointer structs, scaled arrays, and DGROUP globals
    # fn1 (0x0000): struct writer + scaled word array at 0x0200
    #   push bp; mov bp, sp
    #   mov word ptr [bx + 0], 10      ; C7 07 0A 00
    #   mov byte ptr [bx + 2], 1       ; C6 47 02 01
    #   mov dword ptr [bx + 4], ...    ; wait: 16-bit x86 reads/writes 16-bit or 32-bit FPU via INT 34h/D9!
    #   Let's write:
    #   mov word ptr [bx + 0], ax      ; 89 07
    #   mov byte ptr [bx + 2], cl      ; 88 4F 02
    #   fld dword ptr [bx + 4]         ; D9 47 04  (4-byte float at +4!)
    #   fld1                           ; D9 E8
    #   faddp st(1), st(0)             ; DE C1
    #   fstp dword ptr [bx + 4]        ; D9 5F 04
    #   mov si, word ptr [bp + 4]      ; 8B 76 04
    #   shl si, 1                      ; D1 E6     (stride = 2)
    #   mov ax, word ptr [si + 0x0200] ; 8B 84 00 02
    #   pop bp; ret 2                  ; 5D C2 02 00
    fn1_code = bytes.fromhex(
        "55 89 E5 "
        "89 07 "
        "88 4F 02 "
        "D9 47 04 "
        "D9 E8 "
        "DE C1 "
        "D9 5F 04 "
        "8B 76 04 "
        "D1 E6 "
        "8B 84 00 02 "
        "5D C2 02 00"
    )
    off_fn2 = len(fn1_code)
    # fn2: compatible struct reader via `di`: reads [di+0] (word), [di+8] (word), writes global [0x0110] (word)
    #   push bp; mov bp, sp
    #   mov ax, word ptr [di + 0]      ; 8B 05
    #   add ax, word ptr [di + 8]      ; 03 45 08
    #   mov word ptr [0x0110], ax      ; A3 10 01
    #   pop bp; ret                    ; 5D C3
    fn2_code = bytes.fromhex(
        "55 89 E5 "
        "8B 05 "
        "03 45 08 "
        "A3 10 01 "
        "5D C3"
    )
    off_fn3 = off_fn2 + len(fn2_code)
    # fn3: incompatible struct via `si` ([si+0] byte, [si+1] word -> conflicts at +0 with Record_01!)
    # plus second scaled array via `shl bx, 2` (stride = 4) at 0x0300
    #   push bp; mov bp, sp
    #   mov al, byte ptr [si + 0]      ; 8A 04
    #   mov dx, word ptr [si + 1]      ; 8B 54 01
    #   mov bx, word ptr [bp + 4]      ; 8B 5E 04
    #   shl bx, 2                      ; C1 E3 02
    #   mov ax, word ptr [bx + 0x0300] ; 8B 87 00 03
    #   pop bp; ret 2                  ; 5D C2 02 00
    fn3_code = bytes.fromhex(
        "55 89 E5 "
        "8A 04 "
        "8B 54 01 "
        "8B 5E 04 "
        "C1 E3 02 "
        "8B 87 00 03 "
        "5D C2 02 00"
    )
    off_pcode = off_fn3 + len(fn3_code)
    # Dummy p-code marked function that must be skipped by type recovery
    pcode_bytes = b"\x55\x89\xE5\xA1\x99\x09\x5D\xC3"

    resident = fn1_code + fn2_code + fn3_code + pcode_bytes
    data_buf = bytearray(1024)
    # Put float32 12.5f at 0x0300 to test float heuristic on stride-4 array
    struct.pack_into("<f", data_buf, 0x0300, 12.5)

    img = BinaryImage(
        source_path="synthetic_types.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=resident,
        data_segment=0x2000,
        data_bytes=bytes(data_buf),
        entry_point=SegAddr(0x1000, 0),
        symbols={
            "struct_writer": {"kind": "code", "offset": "0x0000"},
            "struct_reader": {"kind": "code", "offset": f"0x{off_fn2:04X}"},
            "other_record_fn": {"kind": "code", "offset": f"0x{off_fn3:04X}"},
            "pcode_skipped_fn": {"kind": "code", "offset": f"0x{off_pcode:04X}"},
            "global_sum": {"kind": "data", "offset": "0x0110"},
            "named_only_flag": {"kind": "data", "offset": "0x0180"},
        },
    )
    prog = flatten_program(img)
    xdb = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xdb)
    pcode_fa = prog.flat_addr_by_symbol["pcode_skipped_fn"]
    funcs[pcode_fa].runtime_category = "pcode"

    report = recover_program_types(prog, xdb, funcs)
    rep_dict = report.to_dict()
    assert rep_dict["summary"]["functions_analyzed"] == 3

    # Globals: global_sum written by struct_reader, named_only_flag from symbol table, and NOT 0x0999 from pcode_skipped_fn
    g_by_off = {g.offset: g for g in report.globals}
    assert 0x0110 in g_by_off
    assert g_by_off[0x0110].name == "global_sum"
    assert g_by_off[0x0110].c_type == "int16_t"
    assert "struct_reader" in g_by_off[0x0110].writers
    assert 0x0180 in g_by_off
    assert g_by_off[0x0180].c_type == "uint8_t"
    assert 0x0999 not in g_by_off

    # Scaled arrays: stride 2 @ 0x0200 and stride 4 @ 0x0300 (float heuristic!)
    arr_by_base = {a.base_offset: a for a in report.arrays}
    assert 0x0200 in arr_by_base
    assert arr_by_base[0x0200].elem_size == 2
    assert arr_by_base[0x0200].elem_type == "int16_t"
    assert 0x0300 in arr_by_base
    assert arr_by_base[0x0300].elem_size == 4
    assert arr_by_base[0x0300].elem_type == "float"

    # Structs: struct_writer and struct_reader merged into Record_01; other_record_fn stayed Record_02
    assert len(report.structs) == 2
    rec1 = next(s for s in report.structs if "struct_writer" in s.functions)
    assert rec1.name == "Record_01"
    assert set(rec1.functions) == {"struct_reader", "struct_writer"}
    rec1_fields = {f.offset: f for f in rec1.fields}
    assert list(rec1_fields.keys()) == [0, 2, 4, 8]
    assert rec1_fields[0].c_type == "int16_t"
    assert rec1_fields[2].c_type == "uint8_t"
    assert rec1_fields[4].c_type == "float"
    assert rec1_fields[8].c_type == "int16_t"
    assert rec1.total_size == 10

    rec2 = next(s for s in report.structs if "other_record_fn" in s.functions)
    assert rec2.name == "Record_02"
    rec2_fields = {f.offset: f for f in rec2.fields}
    assert list(rec2_fields.keys()) == [0, 1]

    # Check header emission and compile with gcc -std=c99 when available
    header_src = emit_c_header(report)
    assert "#ifndef DOS16RE_RECOVERED_TYPES_H" in header_src
    assert "#pragma pack(push, 1)" in header_src
    assert "#define DGROUP_OFF_GLOBAL_SUM 0x0110" in header_src
    assert "DGROUP_Layout;" in header_src

    gcc = shutil.which("gcc")
    if gcc:
        hdr_path = tmp_path / "recovered_types.h"
        hdr_path.write_text(header_src, encoding="utf-8")
        c_test = tmp_path / "check_offsets.c"
        c_test.write_text(
            "\n".join(
                [
                    "#include <stddef.h>",
                    "#include <stdio.h>",
                    '#include "recovered_types.h"',
                    "",
                    "_Static_assert(offsetof(Record_01, field_0000) == 0, \"field_0000\");",
                    "_Static_assert(offsetof(Record_01, field_0002) == 2, \"field_0002\");",
                    "_Static_assert(offsetof(Record_01, field_0004) == 4, \"field_0004\");",
                    "_Static_assert(offsetof(Record_01, field_0008) == 8, \"field_0008\");",
                    "_Static_assert(sizeof(Record_01) == 10, \"sizeof Record_01\");",
                    "_Static_assert(offsetof(Record_02, field_0000) == 0, \"r2 field_0000\");",
                    "_Static_assert(offsetof(Record_02, field_0001) == 1, \"r2 field_0001\");",
                    "_Static_assert(offsetof(DGROUP_Layout, global_sum) == DGROUP_OFF_GLOBAL_SUM, \"global_sum\");",
                    "",
                    "int main(void) {",
                    "    if (offsetof(Record_01, field_0000) != 0) return 1;",
                    "    if (offsetof(Record_01, field_0002) != 2) return 2;",
                    "    if (offsetof(Record_01, field_0004) != 4) return 3;",
                    "    if (offsetof(Record_01, field_0008) != 8) return 4;",
                    "    if (offsetof(DGROUP_Layout, global_sum) != 0x0110) return 5;",
                    "    return 0;",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        exe_name = "check_offsets.exe" if os.name == "nt" else "check_offsets"
        exe_path = tmp_path / exe_name
        comp = subprocess.run([gcc, "-std=c99", "-Wall", "-Wextra", str(c_test), "-o", str(exe_path)], capture_output=True, text=True)
        assert comp.returncode == 0, f"gcc failed: {comp.stderr}"
        run = subprocess.run([str(exe_path)], capture_output=True, text=True)
        assert run.returncode == 0


def test_recover_program_types_explicit_ir_scaled_array_forms() -> None:
    # Verify explicit IR scaled array AST patterns (`(idx << k) + base` and `base + (idx * k)`)
    report = TypeRecoveryReport(
        globals=[
            RecoveredField(0x0100, 2, "int16_t", "base_val", ["f1"], []),
            RecoveredField(0x0104, 4, "float", "rate_val", ["f1"], ["f2"]),
        ],
        arrays=[
            RecoveredArray(0x0200, 2, "int16_t", "arr_0200", ["f1"]),
            RecoveredArray(0x0300, 6, "uint8_t[6]", "arr_0300", ["f2"]),
        ],
        structs=[
            RecoveredStruct(
                name="Record_01",
                total_size=8,
                fields=[
                    RecoveredField(0, 2, "int16_t", "field_0000", ["f1"], []),
                    RecoveredField(4, 4, "float", "field_0004", [], ["f2"]),
                ],
                functions=["f1", "f2"],
            )
        ],
        summary={"global_count": 2, "array_count": 2, "struct_count": 1},
    )
    d = report.to_dict()
    assert d["arrays"][1]["elem_size"] == 6
    hdr = emit_c_header(report)
    assert "DGROUP_ARR_ARR_0200_BASE 0x0200" in hdr
    assert "DGROUP_ARR_ARR_0300_STRIDE 6" in hdr

    # Test direct AST matching helper via MemLoad/MemStore in a synthetic single-block IR check
    from dos16re.decompile.type_recovery import _match_scaled_array

    e1 = BinOp("+", BinOp("<<", Var("ax", 2), Const(2, 2)), Const(0x0400, 2))
    e2 = BinOp("+", Const(0x0500, 2), BinOp("*", Var("cx", 2), Const(12, 2)))
    assert _match_scaled_array(e1) == (0x0400, 4)
    assert _match_scaled_array(e2) == (0x0500, 12)


def test_recover_program_types_and_annotate_real_rtlink(tmp_path: Path) -> None:
    manifest = CORPUS_DIR / "real_rtlink" / "auto_manifest" / "manifest.json"
    img, _traces = load_target(manifest)
    prog = flatten_program(img)
    xref_db = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xref_db)

    report = recover_program_types(prog, xref_db, funcs)
    g_by_name = {g.name: g for g in report.globals}

    assert g_by_name["state_option"].offset == 0x0124
    assert g_by_name["state_option"].c_type == "uint8_t"
    assert "ovl2_guarded_exp_popup" in g_by_name["state_option"].readers

    assert g_by_name["company_code"].offset == 0x0130
    assert g_by_name["company_code"].string_preview == "HOM"

    assert g_by_name["fpu_input_r8"].offset == 0x01C0
    assert g_by_name["fpu_input_r8"].c_type == "double"
    assert "ovl1_round_half_up_501" in g_by_name["fpu_input_r8"].readers

    assert g_by_name["fpu_output_i16"].offset == 0x01C8
    assert g_by_name["fpu_output_i16"].c_type == "int16_t"
    assert "ovl1_round_half_up_501" in g_by_name["fpu_output_i16"].writers

    assert g_by_name["PolicyRec_exp_rating_flag"].offset == 0x3B58
    assert g_by_name["PolicyRec_exp_rating_flag"].c_type == "uint8_t"

    # Verify annotate_c_with_types annotates emitted C cleanly and stays parseable by CEvaluator
    decompiled = decompile_program(prog, xref_db, funcs, style="c")
    round_c = decompiled[prog.flat_addr_by_symbol["ovl1_round_half_up_501"]].c_code
    ann_c = annotate_c_with_types(round_c, report)
    assert "/* DGROUP.fpu_input_r8 */" in ann_c
    assert "/* DGROUP.fpu_output_i16 */" in ann_c
    # Idempotency check
    assert annotate_c_with_types(ann_c, report) == ann_c

    # Annotated C executes identically in CEvaluator
    data_copy = bytearray(prog.data_region.data)
    struct.pack_into("<d", data_copy, 0x01C0, 10.4995)
    ev_raw = CEvaluator([round_c], data_memory=bytes(data_copy))
    ev_ann = CEvaluator([ann_c], data_memory=bytes(data_copy))
    assert ev_raw.call("ovl1_round_half_up_501", []) == ev_ann.call("ovl1_round_half_up_501", []) == 11

    # Verify live_dump also recovers Record_01 with exact offsets +4 and +0x20
    live_img, _ = load_target(CORPUS_DIR / "live_dump" / "manifest.json")
    live_prog = flatten_program(live_img)
    live_xdb = build_xref_database(live_prog)
    live_funcs = discover_and_analyze_functions(live_prog, live_xdb)
    live_rep = recover_program_types(live_prog, live_xdb, live_funcs)
    assert len(live_rep.structs) == 1
    assert live_rep.structs[0].name == "Record_01"
    assert [f.offset for f in live_rep.structs[0].fields] == [4, 32]

    # Verify emitted headers compile cleanly with gcc -std=c99
    gcc = shutil.which("gcc")
    if gcc:
        hdr = emit_c_header(report)
        (tmp_path / "recovered_types.h").write_text(hdr, encoding="utf-8")
        c_check = tmp_path / "check_real.c"
        c_check.write_text(
            "\n".join(
                [
                    "#include <stddef.h>",
                    '#include "recovered_types.h"',
                    '_Static_assert(offsetof(DGROUP_Layout, state_option) == DGROUP_OFF_STATE_OPTION, "state_option");',
                    '_Static_assert(offsetof(DGROUP_Layout, company_code) == DGROUP_OFF_COMPANY_CODE, "company_code");',
                    '_Static_assert(offsetof(DGROUP_Layout, fpu_input_r8) == DGROUP_OFF_FPU_INPUT_R8, "fpu_input_r8");',
                    '_Static_assert(offsetof(DGROUP_Layout, fpu_output_i16) == DGROUP_OFF_FPU_OUTPUT_I16, "fpu_output_i16");',
                    '_Static_assert(offsetof(DGROUP_Layout, PolicyRec_exp_rating_flag) == DGROUP_OFF_POLICYREC_EXP_RATING_FLAG, "flag");',
                    "int main(void) { return 0; }",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        comp = subprocess.run([gcc, "-std=c99", "-c", str(c_check), "-o", str(tmp_path / "check_real.o")], capture_output=True, text=True)
        assert comp.returncode == 0, f"gcc failed: {comp.stderr}"

        live_hdr = emit_c_header(live_rep)
        (tmp_path / "live_types.h").write_text(live_hdr, encoding="utf-8")
        c_live = tmp_path / "check_live.c"
        c_live.write_text(
            "\n".join(
                [
                    "#include <stddef.h>",
                    '#include "live_types.h"',
                    '_Static_assert(offsetof(Record_01, field_0004) == 4, "field_0004");',
                    '_Static_assert(offsetof(Record_01, field_0020) == 0x20, "field_0020");',
                    "int main(void) { return 0; }",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        comp_live = subprocess.run([gcc, "-std=c99", "-c", str(c_live), "-o", str(tmp_path / "check_live.o")], capture_output=True, text=True)
        assert comp_live.returncode == 0, f"gcc failed: {comp_live.stderr}"
