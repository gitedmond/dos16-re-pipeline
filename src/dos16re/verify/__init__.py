"""Honest verification exports: decompiler fidelity, external oracle, and property-based fuzzer."""

from dos16re.verify.c_eval import CEvaluator, CParser, FpuTrapError, tokenize_c
from dos16re.verify.differential import (
    FunctionVerifyReport,
    TestVector,
    verify_function_differential,
)
from dos16re.verify.external_oracle import (
    ExternalOracleReport,
    load_external_oracle_cases,
    load_harness_callable,
    verify_external_oracle,
)
from dos16re.verify.fuzzer import (
    FuzzReport,
    fuzz_function_against_oracle,
    shrink_counterexample,
)

__all__ = [
    "CEvaluator",
    "CParser",
    "FpuTrapError",
    "tokenize_c",
    "FunctionVerifyReport",
    "TestVector",
    "verify_function_differential",
    "ExternalOracleReport",
    "load_external_oracle_cases",
    "load_harness_callable",
    "verify_external_oracle",
    "FuzzReport",
    "fuzz_function_against_oracle",
    "shrink_counterexample",
]
