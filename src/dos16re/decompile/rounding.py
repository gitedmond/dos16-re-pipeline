"""Microsoft Pascal rounding idiom recognizer (`trunc(x * 10^n + 0.5001)`, `trunc(x + 0.501)`, `floor(x + 0.5)`)."""

from __future__ import annotations

import math
from dataclasses import dataclass

from dos16re.decompile.ir import BinOp, CallExpr, Const, Expr


@dataclass(frozen=True)
class RecognizedRounding:
    """Metadata describing a recognized business-logic rounding idiom."""

    idiom_name: str
    formula: str
    replacement: CallExpr


def _as_float(expr: Expr) -> float | None:
    if isinstance(expr, Const) and expr.is_float and expr.float_val is not None:
        return float(expr.float_val)
    return None


def _power_of_10(val: float) -> int | None:
    if val <= 1.0:
        return None
    exp = round(math.log10(val))
    if exp >= 1 and abs(val - (10.0**exp)) <= 1e-6 * (10.0**exp):
        return int(exp)
    return None


def recognize_rounding_idiom(expr: Expr) -> RecognizedRounding | None:
    """Detect common MS Pascal / DOS financial rounding idioms in a lifted IR expression."""
    if not isinstance(expr, CallExpr):
        return None
    if expr.semantic_op not in ("fpu_trunc", "fpu_floor", "pas_trunc", "pas_floor"):
        return None
    if len(expr.args) != 1:
        return None

    inner = expr.args[0]
    if not isinstance(inner, BinOp) or inner.op != "+":
        return None

    # Normalize `addend + const` (commutatively)
    l_f = _as_float(inner.left)
    r_f = _as_float(inner.right)
    if r_f is not None:
        base_expr, bias = inner.left, r_f
    elif l_f is not None:
        base_expr, bias = inner.right, l_f
    else:
        return None

    # 1. `trunc(x * 10^n + 0.5001)` (scaled decimal half-up with 0.0001 bias)
    if expr.semantic_op in ("fpu_trunc", "pas_trunc") and isinstance(base_expr, BinOp) and base_expr.op == "*":
        ml = _as_float(base_expr.left)
        mr = _as_float(base_expr.right)
        scale_val = mr if mr is not None else ml
        x_expr = base_expr.left if mr is not None else base_expr.right
        if scale_val is not None:
            n_digits = _power_of_10(scale_val)
            if n_digits is not None and abs(bias - 0.5001) <= 1e-5:
                return RecognizedRounding(
                    idiom_name="trunc_scaled_05001",
                    formula=f"trunc(x * 10^{n_digits} + 0.5001)",
                    replacement=CallExpr(
                        target_name="round_decimal_half_up_bias",
                        target_flat_addr=None,
                        args=(x_expr, Const(n_digits, size=2), Const(0, size=8, is_float=True, float_val=bias)),
                        return_type="int16_t",
                        semantic_op="idiom_round_scaled_05001",
                    ),
                )

    # 2. `trunc(x + 0.501)` (half-up integer rounding with 0.001 bias)
    if expr.semantic_op in ("fpu_trunc", "pas_trunc") and abs(bias - 0.501) <= 1e-4:
        return RecognizedRounding(
            idiom_name="trunc_0501",
            formula="trunc(x + 0.501)",
            replacement=CallExpr(
                target_name="round_half_up_bias",
                target_flat_addr=None,
                args=(base_expr, Const(0, size=8, is_float=True, float_val=bias)),
                return_type="int16_t",
                semantic_op="idiom_round_0501",
            ),
        )

    # 3. `floor(x + 0.5)` or `trunc(x + 0.5)`
    if abs(bias - 0.5) <= 1e-6:
        fn_tag = "floor" if "floor" in (expr.semantic_op or "") else "trunc"
        return RecognizedRounding(
            idiom_name=f"{fn_tag}_05",
            formula=f"{fn_tag}(x + 0.5)",
            replacement=CallExpr(
                target_name="round_half_up",
                target_flat_addr=None,
                args=(base_expr,),
                return_type="int16_t",
                semantic_op="idiom_round_05",
            ),
        )

    return None
