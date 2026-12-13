"""High-level decompiler facade: lifts, optimizes, structures, and emits C/Pascal-like code."""

from __future__ import annotations

from dataclasses import dataclass

from dos16re.abi.runtime_sigs import RuntimeSignatureMatcher
from dos16re.decompile.emitter import emit_c_function, emit_pascal_function
from dos16re.decompile.ir import IRFunction
from dos16re.decompile.lifter import lift_function
from dos16re.decompile.optimize import optimize_ir
from dos16re.decompile.structuring import StructNode, structure_cfg
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo


@dataclass
class DecompiledFunction:
    """Complete decompilation artifact for a single 16-bit function."""

    info: FunctionInfo
    ir: IRFunction
    structured: StructNode
    c_code: str
    pascal_code: str | None = None


def decompile_function(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    func: FunctionInfo,
    *,
    style: str = "c",
    sig_matcher: RuntimeSignatureMatcher | None = None,
) -> DecompiledFunction:
    """Run the full static lifting -> optimization -> CFG structuring -> code emission pipeline."""
    ir_func = lift_function(program, xref_db, functions, func, sig_matcher=sig_matcher)
    optimize_ir(ir_func)
    structured = structure_cfg(ir_func)
    c_code = emit_c_function(ir_func, structured, xref_db=xref_db)
    pascal_code = emit_pascal_function(ir_func, structured) if style == "pascal" else None
    return DecompiledFunction(
        info=func,
        ir=ir_func,
        structured=structured,
        c_code=c_code,
        pascal_code=pascal_code,
    )


def decompile_program(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    *,
    style: str = "c",
    overlay_filter: int | None = None,
    sig_matcher: RuntimeSignatureMatcher | None = None,
) -> dict[int, DecompiledFunction]:
    """Decompile all discovered functions (optionally filtered to a single overlay_id)."""
    matcher = sig_matcher or RuntimeSignatureMatcher()
    results: dict[int, DecompiledFunction] = {}
    for faddr in sorted(functions.keys()):
        func = functions[faddr]
        if overlay_filter is not None and func.overlay_id != overlay_filter:
            continue
        results[faddr] = decompile_function(
            program,
            xref_db,
            functions,
            func,
            style=style,
            sig_matcher=matcher,
        )
    return results


__all__ = [
    "DecompiledFunction",
    "decompile_function",
    "decompile_program",
    "lift_function",
    "optimize_ir",
    "structure_cfg",
    "emit_c_function",
    "emit_pascal_function",
]
