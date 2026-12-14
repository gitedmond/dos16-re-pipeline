"""Offline regression tests for real-world 16-bit DOS hardening fixes.

Each test reproduces a specific edge case discovered when running the full
dos16re pipeline against real GPL-2.0 FreeDOS binaries (FDISK, FORMAT, XCOPY,
and FreeCOM COMMAND.COM) and verifying clean `gcc -std=c99` compilation.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from dos16re.abi.pascal import _analyze_function_abi, discover_and_analyze_functions
from dos16re.decompile.emitter import emit_c_function
from dos16re.decompile.ir import (
    Assign,
    BasicBlock,
    BinOp,
    CondJump,
    Const,
    IRFunction,
    Jump,
    ReturnStmt,
    Var,
)
from dos16re.decompile.lifter import _try_int, lift_function
from dos16re.decompile.structuring import structure_cfg
from dos16re.disasm16 import decode_pure_python_16
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.flatten.xrefs import DisasmInsn, XRefDatabase
from dos16re.models import FunctionInfo, BinaryImage, ParamInfo
from dos16re.verify.native_c_backend import build_native_c_unit


def _compile_c99_if_gcc(c_sources: list[str]) -> None:
    if not shutil.which("gcc"):
        return
    unit_src, _ = build_native_c_unit(c_sources)
    with tempfile.TemporaryDirectory() as td:
        c_file = Path(td) / "unit.c"
        o_file = Path(td) / "unit.o"
        c_file.write_text(unit_src, encoding="utf-8")
        proc = subprocess.run(
            ["gcc", "-std=c99", "-Wno-unused-variable", "-Wno-unused-label", "-c", str(c_file), "-o", str(o_file)],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"gcc -std=c99 failed:\n{proc.stderr}"


def test_negative_hex_and_extended_mem_operands() -> None:
    """Negative hex immediates (-0xa) and tbyte/gs: memory operands must never become invalid C identifiers."""
    assert _try_int("-0xa") == -10
    assert _try_int("+0x10") == 16
    assert _try_int("-0xF11") == -0xF11

    image = BinaryImage(
        source_path="synthetic.exe",
        source_kind="mz_exe",
        load_segment=0x0000,
        data_segment=0x1000,
        target_kind="dos16_msc_small",
        resident_code=b"\x90" * 0x200,
        data_bytes=b"\x00" * 0x100,
    )
    program = flatten_program(image)
    reg = program.resident_region
    base = reg.flat_base
    info = FunctionInfo(
        name="sub_0100",
        flat_addr=base + 0x0100,
        size=16,
        region_id="resident_code",
        orig_seg=0x0000,
        orig_off=0x0100,
        overlay_id=None,
        return_type="int16_t",
    )
    insns = [
        DisasmInsn(base + 0x0100, "resident_code", None, 0x0100, 3, "mov", "ax, -0xa", b"\xb8\xf6\xff"),
        DisasmInsn(base + 0x0103, "resident_code", None, 0x0103, 3, "mov", "bl, byte ptr gs:[0x1234]", b"\x65\x8a\x1e"),
        DisasmInsn(base + 0x0106, "resident_code", None, 0x0106, 2, "fbld", "tbyte ptr [si + 3]", b"\xdf\x64"),
        DisasmInsn(base + 0x0108, "resident_code", None, 0x0108, 2, "mov", "st(0), ax", b"\x90\x90"),
        DisasmInsn(base + 0x010A, "resident_code", None, 0x010A, 1, "ret", "", b"\xc3"),
    ]
    xrefs = XRefDatabase(program=program)
    xrefs.instructions_by_region["resident_code"] = insns

    ir_func = lift_function(program, xrefs, {info.flat_addr: info}, info)
    structured = structure_cfg(ir_func)
    c_code = emit_c_function(ir_func, structured, xrefs)

    assert "int16_t -0xa" not in c_code
    assert "tbyte ptr" not in c_code
    assert "byte ptr" not in c_code
    _compile_c99_if_gcc([c_code])


def test_irreducible_cfg_goto_labels_always_defined_and_valid_c99() -> None:
    """Every emitted `goto L_XXXXXXXX;` must have a matching `L_XXXXXXXX: ;` label with no duplicates."""
    info = FunctionInfo(
        name="sub_irred",
        flat_addr=0x2000,
        size=32,
        region_id="resident_code",
        orig_seg=0,
        orig_off=0,
        overlay_id=None,
        return_type="int16_t",
    )
    ir_func = IRFunction(info=info, entry_addr=0x2000, ordered_addrs=[0x2000, 0x2004, 0x2008, 0x200C])
    # Irreducible two-entry loop: 0x2000 -> (0x2004 | 0x2008); 0x2004 <-> 0x2008; 0x2008 -> 0x200C
    b0 = BasicBlock(
        start_addr=0x2000,
        stmts=[CondJump(BinOp("==", Var("ax", 2), Const(0, 2)), 0x2004, 0x2008)],
        succs=[0x2004, 0x2008],
    )
    b1 = BasicBlock(
        start_addr=0x2004,
        stmts=[Assign("ax", BinOp("+", Var("ax", 2), Const(1, 2)), 2), Jump(0x2008)],
        preds=[0x2000, 0x2008],
        succs=[0x2008],
    )
    b2 = BasicBlock(
        start_addr=0x2008,
        stmts=[
            Assign("bx", BinOp("+", Var("bx", 2), Const(1, 2)), 2),
            CondJump(BinOp("<", Var("bx", 2), Const(5, 2)), 0x2004, 0x200C),
        ],
        preds=[0x2000, 0x2004],
        succs=[0x2004, 0x200C],
    )
    b3 = BasicBlock(
        start_addr=0x200C,
        stmts=[ReturnStmt(Var("ax", 2))],
        preds=[0x2008],
        is_return=True,
    )
    ir_func.blocks = {0x2000: b0, 0x2004: b1, 0x2008: b2, 0x200C: b3}

    structured = structure_cfg(ir_func)
    c_code = emit_c_function(ir_func, structured)

    gotos = set(re.findall(r"goto (L_[0-9A-F]{8});", c_code))
    labels = re.findall(r"^(L_[0-9A-F]{8}):", c_code, flags=re.MULTILINE)
    assert gotos.issubset(set(labels)), f"Undefined goto targets: {gotos - set(labels)}"
    assert len(labels) == len(set(labels)), f"Duplicate labels emitted: {labels}"
    _compile_c99_if_gcc([c_code])


def test_implausible_ret_immediate_does_not_explode_params() -> None:
    """Packed/data bytes decoded as `ret 0xFE00` must not synthesize 32,000+ fake parameters."""
    image = BinaryImage(
        source_path="packed.exe",
        source_kind="mz_exe",
        load_segment=0x1000,
        data_segment=0x2000,
        target_kind="dos16_msc_medium",
        resident_code=b"\x55\x89\xe5\xc2\x00\xfe",
        data_bytes=b"",
    )
    program = flatten_program(image)
    xrefs = build_xref_database(program)
    reg = program.resident_region
    insns = [
        DisasmInsn(reg.flat_base, reg.region_id, None, 0, 1, "push", "bp", b"\x55"),
        DisasmInsn(reg.flat_base + 1, reg.region_id, None, 1, 2, "mov", "bp, sp", b"\x89\xe5"),
        DisasmInsn(reg.flat_base + 3, reg.region_id, None, 3, 3, "ret", "0xfe00", b"\xc2\x00\xfe"),
    ]
    info = _analyze_function_abi("sub_0000", reg.flat_base, 6, reg, insns, xrefs)
    assert info.stack_cleanup_bytes == 0
    assert len(info.params) == 0


def test_duplicate_runtime_helper_names_and_call_arity_compile_cleanly() -> None:
    """Two functions matching the same runtime signature get unique C names, and cross-block calls pad arity."""
    # Two functions that both contain `repz cmpsb` (matches PAS_LSTR_EQ signature) + a caller
    # Func 1 @ 0x0000: push bp; mov bp, sp; mov ax, [bp+4]; mov bx, [bp+6]; repz cmpsb; pop bp; ret
    f1 = b"\x55\x89\xe5\x8b\x46\x04\x8b\x5e\x06\xf3\xa6\x5d\xc3"
    # Func 2 @ 0x000D: push bp; mov bp, sp; mov ax, [bp+4]; repz cmpsb; pop bp; ret
    f2 = b"\x55\x89\xe5\x8b\x46\x04\xf3\xa6\x5d\xc3"
    # Caller @ 0x0017: push bp; mov bp, sp; call f1 (0 pushes in block); call f2; pop bp; ret
    # f1 is at 0x0000, call at 0x001A (next=0x001D), rel = -0x1D = 0xFFE3
    # f2 is at 0x000D, call at 0x001D (next=0x0020), rel = -0x13 = 0xFFED
    f3 = b"\x55\x89\xe5\xe8\xe3\xff\xe8\xed\xff\x5d\xc3"
    code = f1 + f2 + f3

    image = BinaryImage(
        source_path="dup_rt.exe",
        source_kind="mz_exe",
        load_segment=0x1000,
        data_segment=0x2000,
        target_kind="dos16_msc_small",
        resident_code=code,
        data_bytes=b"",
    )
    program = flatten_program(image)
    xrefs = build_xref_database(program)
    funcs = discover_and_analyze_functions(program, xrefs)

    names = [fn.name for fn in funcs.values()]
    assert len(names) == len(set(names)), f"Duplicate function names discovered: {names}"

    c_sources: list[str] = []
    for fn in funcs.values():
        ir_f = lift_function(program, xrefs, funcs, fn)
        st = structure_cfg(ir_f)
        c_sources.append(emit_c_function(ir_f, st, xrefs))
    _compile_c99_if_gcc(c_sources)


def test_disasm16_real_world_8086_186_opcodes() -> None:
    """Verify newly added standard 8086/186 opcodes in pure-Python disasm16.py."""
    cases = [
        (b"\xf2\xae", "repne scasb", ""),
        (b"\xac", "lodsb", ""),
        (b"\x60", "pusha", ""),
        (b"\x61", "popa", ""),
        (b"\x9c", "pushf", ""),
        (b"\x9d", "popf", ""),
        (b"\xf8", "clc", ""),
        (b"\xfa", "cli", ""),
        (b"\xcc", "int3", ""),
        (b"\xec", "in", "al, dx"),
        (b"\xee", "out", "dx, al"),
        (b"\xe3\x04", "jcxz", "0x6"),
        (b"\x87\x07", "xchg", "word ptr [bx], ax"),
        (b"\x8f\x07", "pop", "word ptr [bx]"),
        (b"\x65\x8a\x07", "mov", "al, byte ptr gs:[bx]"),
    ]
    for raw, exp_mnem, exp_ops in cases:
        ins = decode_pure_python_16(raw, 0)
        assert ins.mnemonic == exp_mnem, f"{raw.hex()}: got {ins.mnemonic!r}, expected {exp_mnem!r}"
        assert ins.op_str == exp_ops, f"{raw.hex()}: got {ins.op_str!r}, expected {exp_ops!r}"
        assert ins.size == len(raw)


def test_borland_vroomm_fbov_segtable_parser() -> None:
    """Parse real Borland C++/Pascal VROOMM FBOV header + _SEGTABLE_ + 32B stub + 5B INT 3Fh thunks."""
    import struct
    from dos16re.ingest.borland import parse_borland_vroomm_fbov

    hdr_sz = 0x20
    # Resident image: 0x00..0x0F = _SEGTABLE_ (2 entries x 8B), 0x10..0x39 = stub for seg 1 (32B hdr + 2x5B thunks)
    exeinfo = hdr_sz + 0x00
    stub_seg = 1  # resident offset 0x10 -> file offset hdr_sz + 0x10
    ovl_code = b"\x55\x8b\xec\xb8\x2a\x00\x5d\xcb" + b"\x55\x8b\xec\xb8\x07\x00\x5d\xcb"
    ovl_relocs = struct.pack("<H", 4)
    stub_hdr = struct.pack("<HHIHHH", 0x3FCD, 0, 0, len(ovl_code), len(ovl_relocs), 2) + b"\x00" * 18
    stub_thunks = b"\xcd\x3f" + struct.pack("<HB", 0x0000, 0) + b"\xcd\x3f" + struct.pack("<HB", 0x0008, 0)
    stub_bytes = stub_hdr + stub_thunks
    segtable = (
        struct.pack("<HHHH", 0, 0x0010, 0x0001, 0)  # regular code seg
        + struct.pack("<HHHH", stub_seg, len(stub_bytes), 0x0003, 0)  # overlay stub seg
    )
    resident = segtable + stub_bytes
    mz_image_end = hdr_sz + len(resident)
    fbov_hdr = struct.pack("<4sIIi", b"FBOV", len(ovl_code) + len(ovl_relocs), exeinfo, 2)
    full_exe = b"MZ" + b"\x00" * (hdr_sz - 2) + resident + fbov_hdr + ovl_code + ovl_relocs

    overlays, thunks = parse_borland_vroomm_fbov(
        full_exe, mz_header_size=hdr_sz, mz_image_end=mz_image_end, load_segment=0x1000, source_file="vroomm.exe"
    )
    assert len(overlays) == 1
    assert overlays[0].overlay_id == 1
    assert overlays[0].code == ovl_code
    assert overlays[0].entry_points == [0x0000, 0x0008]
    assert len(overlays[0].relocations) == 1
    assert overlays[0].relocations[0].offset == 4
    assert len(thunks) == 2
    assert [t.target_offset for t in thunks] == [0x0000, 0x0008]
    assert all(t.pattern_name == "borland_vroomm_fbov" for t in thunks)

