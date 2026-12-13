"""Property-based fuzzer with denormal/boundary REAL generation and minimal counterexample shrinking."""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from typing import Any

from dos16re.decompile import DecompiledFunction
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.verify.differential import TestVector, verify_function_differential

# Boundary & pathological IEEE-754 float64 test inputs (denormals, NaNs, rounding edges)
BOUNDARY_F64_BYTES: list[tuple[str, bytes]] = [
    ("pos_zero", struct.pack("<d", 0.0)),
    ("neg_zero", struct.pack("<d", -0.0)),
    ("denormal_min", struct.pack("<Q", 0x0000_0000_0000_0001)),
    ("denormal_mid", struct.pack("<Q", 0x0008_0000_0000_0000)),
    ("qnan", struct.pack("<Q", 0x7FF8_0000_0000_0001)),
    ("pos_inf", struct.pack("<Q", 0x7FF0_0000_0000_0000)),
    ("round_0_498", struct.pack("<d", 0.498)),
    ("round_0_499", struct.pack("<d", 0.499)),
    ("round_0_4995", struct.pack("<d", 0.4995)),
    ("round_0_5", struct.pack("<d", 0.5)),
    ("round_0_5001", struct.pack("<d", 0.5001)),
    ("round_0_501", struct.pack("<d", 0.501)),
    ("round_10_4995", struct.pack("<d", 10.4995)),
    ("round_neg_5_5", struct.pack("<d", -5.5)),
]

BOUNDARY_I16: list[int] = [0, 1, -1, 2, -2, 3, 4, 5, 10, 50, 100, 199, 200, 255, 4999, 5000, 10000, -32768, 32767]


@dataclass
class FuzzReport:
    """Result of property-based fuzzing a lifted function against the Unicorn 16-bit emulator."""

    func_name: str
    flat_addr: int
    trials_run: int
    passed_trials: int
    trapped_trials: int
    failed: bool
    original_counterexample: dict[str, Any] | None = None
    shrunk_counterexample: dict[str, Any] | None = None
    shrink_steps: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification_kind": "property_fuzz_fidelity",
            "func_name": self.func_name,
            "flat_addr": f"0x{self.flat_addr:08X}",
            "trials_run": self.trials_run,
            "passed_trials": self.passed_trials,
            "trapped_trials": self.trapped_trials,
            "failed": self.failed,
            "original_counterexample": self.original_counterexample,
            "shrunk_counterexample": self.shrunk_counterexample,
            "shrink_steps": self.shrink_steps,
        }


def _vector_summary(vec: TestVector) -> dict[str, Any]:
    return {
        "label": vec.label,
        "args": [[v, sz] for v, sz in vec.args],
        "initial_regs": dict(vec.initial_regs),
        "data_overrides": {f"0x{k:04X}": v.hex() for k, v in vec.data_overrides.items()},
    }


def shrink_counterexample(
    program: FlattenedProgram,
    decompiled_map: dict[int, DecompiledFunction],
    target_flat_addr: int,
    failing_vec: TestVector,
) -> tuple[TestVector, int]:
    """Shrink a failing TestVector toward minimal integer/float magnitudes while preserving failure."""
    cur = failing_vec
    steps = 0

    def _still_fails(cand: TestVector) -> bool:
        rep = verify_function_differential(program, decompiled_map, target_flat_addr, [cand])
        return not rep.passed

    # 1. Shrink each 16-bit integer argument via binary search toward 0
    for idx in range(len(cur.args)):
        val, sz = cur.args[idx]
        if sz != 2:
            continue
        sval = struct.unpack("<h", struct.pack("<H", val & 0xFFFF))[0]
        lo, hi = 0, abs(sval)
        sign = -1 if sval < 0 else 1

        # Quick test at 0 first
        if sval != 0:
            zero_args = list(cur.args)
            zero_args[idx] = (0, 2)
            cand0 = TestVector(zero_args, cur.initial_regs, cur.data_overrides, cur.watch_data_offsets, cur.label)
            steps += 1
            if _still_fails(cand0):
                cur = cand0
                continue

        # Binary search minimal magnitude preserving failure
        best_mag = hi
        while lo < hi and steps < 64:
            mid = (lo + hi) // 2
            test_args = list(cur.args)
            test_args[idx] = ((sign * mid) & 0xFFFF, 2)
            cand = TestVector(test_args, cur.initial_regs, cur.data_overrides, cur.watch_data_offsets, cur.label)
            steps += 1
            if _still_fails(cand):
                best_mag = mid
                hi = mid
            else:
                lo = mid + 1
        final_args = list(cur.args)
        final_args[idx] = ((sign * best_mag) & 0xFFFF, 2)
        cur = TestVector(final_args, cur.initial_regs, cur.data_overrides, cur.watch_data_offsets, cur.label)

    # 2. Shrink any 8-byte float64 memory override toward simpler round numbers
    for off, raw in list(cur.data_overrides.items()):
        if len(raw) != 8:
            continue
        for simple_v in (0.0, 1.0, 0.5, 0.501, 1.5, 2.0):
            cand_ov = dict(cur.data_overrides)
            cand_ov[off] = struct.pack("<d", simple_v)
            cand = TestVector(cur.args, cur.initial_regs, cand_ov, cur.watch_data_offsets, cur.label)
            steps += 1
            if _still_fails(cand):
                cur = cand
                break

    return cur, steps


def fuzz_function_against_oracle(
    program: FlattenedProgram,
    decompiled_map: dict[int, DecompiledFunction],
    target_flat_addr: int,
    *,
    trials: int = 30,
    seed: int = 1988,
    f64_input_offset: int | None = None,
    initial_regs: dict[str, int] | None = None,
) -> FuzzReport:
    """Property-based fuzz a lifted function against Unicorn, including denormal/boundary REAL inputs."""
    df = decompiled_map[target_flat_addr]
    info = df.info
    rng = random.Random(seed)

    # Auto-detect float64 memory input offset if present in lifted C (`mem_f64(0x...)`)
    if f64_input_offset is None and "mem_f64(0x" in df.c_code:
        import re

        m = re.search(r"mem_f64\(0x([0-9a-fA-F]+)\)", df.c_code)
        if m:
            f64_input_offset = int(m.group(1), 16)

    n_words = info.stack_cleanup_bytes // 2 if info.stack_cleanup_bytes > 0 else len(info.params)
    is_real4 = "real4" in info.name.lower() and n_words == 4

    vectors: list[TestVector] = []
    for t in range(trials):
        ov: dict[int, bytes] = {}
        if f64_input_offset is not None:
            if t < len(BOUNDARY_F64_BYTES):
                lbl, raw8 = BOUNDARY_F64_BYTES[t]
                ov[f64_input_offset] = raw8
            else:
                val = rng.uniform(-200.0, 200.0)
                lbl = f"rand_f64_{t}"
                ov[f64_input_offset] = struct.pack("<d", val)
            vectors.append(TestVector([], dict(initial_regs or {}), ov, label=lbl))
            continue

        if is_real4:
            a = rng.choice([0.0, -0.0, 0.5, 1.5, 100.0, rng.uniform(-100.0, 300.0)])
            b = rng.choice([0.0, 0.5, 1.0, 1.15, rng.uniform(-5.0, 5.0)])
            fa = struct.unpack("<I", struct.pack("<f", a))[0]
            fb = struct.unpack("<I", struct.pack("<f", b))[0]
            vectors.append(TestVector([(fa, 4), (fb, 4)], dict(initial_regs or {}), label=f"fuzz_r4_{t}"))
            continue

        args_list: list[tuple[int, int]] = []
        for _ in range(n_words):
            if t < len(BOUNDARY_I16):
                v = BOUNDARY_I16[t]
            else:
                v = rng.randint(-1000, 10000)
            args_list.append((v & 0xFFFF, 2))
        regs = dict(initial_regs or {})
        if not regs and info.indirect_accesses:
            for ia in info.indirect_accesses:
                if ia.get("base_reg"):
                    regs[ia["base_reg"]] = ia["base_value"]
        vectors.append(TestVector(args_list, regs, label=f"fuzz_i16_{t}"))

    passed = 0
    trapped = 0
    for idx, vec in enumerate(vectors):
        rep = verify_function_differential(program, decompiled_map, target_flat_addr, [vec])
        if rep.passed:
            passed += 1
            trapped += rep.trapped_cases
        else:
            shrunk, s_steps = shrink_counterexample(program, decompiled_map, target_flat_addr, vec)
            return FuzzReport(
                func_name=info.name,
                flat_addr=target_flat_addr,
                trials_run=idx + 1,
                passed_trials=passed,
                trapped_trials=trapped,
                failed=True,
                original_counterexample={**_vector_summary(vec), "mismatch": rep.mismatches[0]},
                shrunk_counterexample=_vector_summary(shrunk),
                shrink_steps=s_steps,
            )

    return FuzzReport(
        func_name=info.name,
        flat_addr=target_flat_addr,
        trials_run=len(vectors),
        passed_trials=passed,
        trapped_trials=trapped,
        failed=False,
    )
