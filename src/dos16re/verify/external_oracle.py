"""External oracle verification: validates lifted C + user harness against real-application I/O captures."""

from __future__ import annotations

import importlib.util
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from dos16re.decompile import DecompiledFunction
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.verify.c_eval import CEvaluator
from dos16re.verify.native_c_backend import NativeCCompiledLibrary, NativeCEvaluator

HarnessFn = Callable[[Any, dict[str, Any]], dict[str, Any]]


@dataclass
class ExternalOracleReport:
    """Result of verifying lifted functions + user harness against captured real-application I/O pairs."""

    verification_kind: str = "external_oracle"
    backend: str = "python"
    compiler: str | None = None
    total_cases: int = 0
    passed_cases: int = 0
    failed_cases: int = 0
    mismatches: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.failed_cases == 0 and self.total_cases > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification_kind": self.verification_kind,
            "backend": self.backend,
            "compiler": self.compiler,
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "failed_cases": self.failed_cases,
            "passed": self.passed,
            "mismatches": self.mismatches,
        }


def load_harness_callable(harness_path: str | Path, func_name: str = "run_case") -> HarnessFn:
    """Dynamically load a user-supplied Python harness file exposing `run_case(evaluator, case_input) -> dict`."""
    hp = Path(harness_path)
    spec = importlib.util.spec_from_file_location("dos16re_user_harness", hp)
    if spec is None or spec.loader is None:
        raise ValueError(f"Could not load harness module from {hp}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        raise ValueError(f"Harness {hp} must define callable `{func_name}(evaluator, case_input) -> dict`")
    return fn


def verify_external_oracle(
    program: FlattenedProgram,
    decompiled_map: dict[int, DecompiledFunction],
    cases: list[dict[str, Any]],
    harness: HarnessFn,
    *,
    backend: str = "python",
    compiler: str | None = None,
) -> ExternalOracleReport:
    """Run captured real-app `(input, expected)` pairs through lifted C code + user harness.

    `backend="python"` uses the pure-Python `CEvaluator`.
    `backend="native"` compiles the lifted C with `gcc`/`clang` into a shared library and runs natively.
    """
    if backend not in ("python", "native"):
        raise ValueError(f"Unsupported external-oracle backend: {backend!r} (expected 'python' or 'native')")

    all_c_sources = [d.c_code for d in decompiled_map.values()]
    passed = 0
    failed = 0
    mismatches: list[dict[str, Any]] = []

    native_lib: NativeCCompiledLibrary | None = None
    used_compiler: str | None = None
    if backend == "native":
        native_lib = NativeCCompiledLibrary(all_c_sources, compiler=compiler)
        used_compiler = native_lib.compiler

    try:
        for idx, case in enumerate(cases):
            case_id = str(case.get("id", f"case_{idx}"))
            inp = dict(case.get("input", {}))
            expected = dict(case.get("expected", {}))

            if native_lib is not None:
                ev: Any = NativeCEvaluator(native_lib, data_memory=bytes(program.data_region.data))
            else:
                ev = CEvaluator(all_c_sources, data_memory=bytes(program.data_region.data))
            observed = harness(ev, inp)

            diffs: dict[str, Any] = {}
            for k, exp_v in expected.items():
                obs_v = observed.get(k)
                if obs_v != exp_v:
                    diffs[k] = {"expected": exp_v, "observed": obs_v}

            if not diffs:
                passed += 1
            else:
                failed += 1
                mismatches.append(
                    {
                        "case_id": case_id,
                        "input": inp,
                        "diffs": diffs,
                    }
                )
    finally:
        if native_lib is not None:
            native_lib.close()

    return ExternalOracleReport(
        backend=backend,
        compiler=used_compiler,
        total_cases=len(cases),
        passed_cases=passed,
        failed_cases=failed,
        mismatches=mismatches,
    )


def load_external_oracle_cases(path: str | Path) -> list[dict[str, Any]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        return list(raw.get("cases", []))
    return list(raw)
