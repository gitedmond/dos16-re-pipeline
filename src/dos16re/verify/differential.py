"""Differential verification harness comparing decompiled C code against the 16-bit Unicorn oracle."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from dos16re.decompile import DecompiledFunction
from dos16re.emu.oracle import Dos16Oracle
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.verify.c_eval import CEvaluator, FpuTrapError


@dataclass
class TestVector:
    """Single differential test vector for a 16-bit function."""

    __test__ = False

    args: list[tuple[int, int]]  # [(value, byte_size), ...] in Pascal left-to-right order
    initial_regs: dict[str, int] = field(default_factory=dict)
    data_overrides: dict[int, bytes] = field(default_factory=dict)
    watch_data_offsets: list[tuple[int, int]] = field(default_factory=list)  # [(offset, size)]
    label: str = ""


@dataclass
class FunctionVerifyReport:
    """Decompiler fidelity verification result for one function (emitted C vs. Unicorn 16-bit execution)."""

    func_name: str
    flat_addr: int
    total_cases: int
    passed_cases: int
    failed_cases: int
    trapped_cases: int = 0
    verification_kind: str = "decompiler_fidelity"
    mismatches: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.failed_cases == 0 and self.total_cases > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification_kind": self.verification_kind,
            "func_name": self.func_name,
            "flat_addr": f"0x{self.flat_addr:08X}",
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "failed_cases": self.failed_cases,
            "trapped_cases": self.trapped_cases,
            "passed": self.passed,
            "mismatches": self.mismatches,
        }


def verify_function_differential(
    program: FlattenedProgram,
    decompiled_map: dict[int, DecompiledFunction],
    target_flat_addr: int,
    vectors: list[TestVector],
) -> FunctionVerifyReport:
    """Run differential verification comparing 16-bit Unicorn execution vs. emitted C source code."""
    df = decompiled_map[target_flat_addr]
    info = df.info
    oracle = Dos16Oracle(program)
    all_c_sources = [d.c_code for d in decompiled_map.values()]

    passed = 0
    failed = 0
    trapped = 0
    mismatches: list[dict[str, Any]] = []

    for idx, vec in enumerate(vectors):
        # 1. Execute real 16-bit machine code on Unicorn (Pascal pushes left-to-right; cdecl pushes right-to-left)
        emu_args = list(reversed(vec.args)) if info.calling_convention == "cdecl" else vec.args
        emu_res = oracle.call_function(
            target_flat_addr,
            args=emu_args,
            is_far=info.is_far,
            initial_regs=vec.initial_regs,
            data_overrides=vec.data_overrides,
            record_trace=False,
        )

        # 2. Prepare identical initial data segment for C evaluator
        init_data = bytearray(program.data_region.data)
        for off, patch in vec.data_overrides.items():
            if off + len(patch) > len(init_data):
                init_data.extend(b"\x00" * (off + len(patch) - len(init_data)))
            init_data[off : off + len(patch)] = patch

        # Prepare C call arguments matching Pascal parameter layout
        c_args: list[int] = []
        for val, sz in vec.args:
            if sz == 4:
                if len(df.ir.param_names) > len(vec.args):
                    c_args.append((val >> 16) & 0xFFFF)
                    c_args.append(val & 0xFFFF)
                else:
                    c_args.append(val & 0xFFFFFFFF)
            else:
                c_args.append(val & 0xFFFF)

        c_eval = CEvaluator(all_c_sources, data_memory=bytes(init_data))
        c_trapped = False
        c_trap_kind: str | None = None
        c_ret: Any = 0
        try:
            c_ret = c_eval.call(info.name, c_args, initial_regs=vec.initial_regs)
        except FpuTrapError as trap_exc:
            c_trapped = True
            c_trap_kind = trap_exc.trap_kind

        # Handle INT 75h FPU trap parity cleanly
        if emu_res.trapped or c_trapped:
            if emu_res.trapped and c_trapped and emu_res.trap_kind == c_trap_kind:
                passed += 1
                trapped += 1
            else:
                failed += 1
                mismatches.append(
                    {
                        "case_index": idx,
                        "label": vec.label,
                        "args": vec.args,
                        "emu_trapped": emu_res.trapped,
                        "emu_trap_kind": emu_res.trap_kind,
                        "c_trapped": c_trapped,
                        "c_trap_kind": c_trap_kind,
                    }
                )
            continue

        # Compare return value according to function's return type
        ret_ok = True
        if info.return_type == "void":
            emu_cmp: Any = None
            c_cmp: Any = None
        elif info.return_type in ("int32_t", "float"):
            emu_cmp = emu_res.dx_ax_u32
            c_cmp = int(c_ret) & 0xFFFFFFFF
            ret_ok = emu_cmp == c_cmp
        else:
            emu_cmp = emu_res.ax_i16
            c_cmp = struct.unpack("<h", struct.pack("<H", int(c_ret) & 0xFFFF))[0]
            ret_ok = emu_cmp == c_cmp

        # Compare watched data-segment memory side effects (e.g., indirect [di+0x20] flag writes!)
        mem_diffs: list[dict[str, Any]] = []
        for off, sz in vec.watch_data_offsets:
            emu_slice = emu_res.data_bytes[off : off + sz]
            c_slice = bytes(c_eval.data_mem[off : off + sz])
            if emu_slice != c_slice:
                mem_diffs.append(
                    {
                        "offset": f"0x{off:04X}",
                        "size": sz,
                        "emu_hex": emu_slice.hex(),
                        "c_hex": c_slice.hex(),
                    }
                )

        if ret_ok and not mem_diffs:
            passed += 1
        else:
            failed += 1
            mismatches.append(
                {
                    "case_index": idx,
                    "label": vec.label,
                    "args": vec.args,
                    "emu_return": emu_cmp,
                    "c_return": c_cmp,
                    "mem_diffs": mem_diffs,
                }
            )

    return FunctionVerifyReport(
        func_name=info.name,
        flat_addr=target_flat_addr,
        total_cases=len(vectors),
        passed_cases=passed,
        failed_cases=failed,
        trapped_cases=trapped,
        verification_kind="decompiler_fidelity",
        mismatches=mismatches,
    )
