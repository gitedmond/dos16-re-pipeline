"""Pure-Python 16-bit symbolic path explorer, constraint solver, and decision-table extractor."""

from __future__ import annotations

import csv
import io
import math
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from dos16re.decompile.ir import (
    Assign,
    BasicBlock,
    BinOp,
    CallExpr,
    CallStmt,
    CommentStmt,
    CondJump,
    Const,
    Expr,
    IRFunction,
    Jump,
    MemLoad,
    MemStore,
    RegPair,
    ReturnStmt,
    SwitchJump,
    UnaryOp,
    Var,
)
from dos16re.decompile.lifter import lift_function
from dos16re.decompile.optimize import optimize_ir
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo

# ---------------------------------------------------------------------------
# 1. Pure-Python 16-bit Symbolic Expression IR
# ---------------------------------------------------------------------------


def _to_u8(v: int) -> int:
    return v & 0xFF


def _to_i8(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v >= 0x80 else v


def _to_u16(v: int) -> int:
    return v & 0xFFFF


def _to_i16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


def _to_u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _to_i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x1_0000_0000 if v >= 0x8000_0000 else v


class SymExpr:
    """Base class for pure-Python 16-bit symbolic expressions."""


@dataclass(frozen=True)
class SymConst(SymExpr):
    value: int
    size: int = 2
    is_float: bool = False
    float_val: float | None = None


@dataclass(frozen=True)
class SymVar(SymExpr):
    name: str
    size: int = 2
    signed: bool = True
    source_kind: str = "arg"  # "arg" | "ds" | "reg"
    mem_offset: int | None = None


@dataclass(frozen=True)
class SymUnary(SymExpr):
    op: str
    operand: SymExpr


@dataclass(frozen=True)
class SymBin(SymExpr):
    op: str
    left: SymExpr
    right: SymExpr
    signed: bool = True


@dataclass(frozen=True)
class SymCall(SymExpr):
    name: str
    args: tuple[SymExpr, ...]
    size: int = 2
    semantic_op: str | None = None


@dataclass(frozen=True)
class SymMem(SymExpr):
    seg: str
    addr: SymExpr
    size: int = 2
    annotation: str = ""


@dataclass(frozen=True)
class SymRegPair(SymExpr):
    high: SymExpr
    low: SymExpr


@dataclass(frozen=True)
class SymStringConstraint:
    var_name: str
    ds_offset: int | None
    expected: str
    negated: bool = False


_CMP_INV = {
    "==": "!=",
    "!=": "==",
    "<": ">=",
    ">=": "<",
    "<=": ">",
    ">": "<=",
    "u<": "u>=",
    "u>=": "u<",
    "u<=": "u>",
    "u>": "u<=",
}

_CMP_FLIP = {
    "==": "==",
    "!=": "!=",
    "<": ">",
    ">": "<",
    "<=": ">=",
    ">=": "<=",
    "u<": "u>",
    "u>": "u<",
    "u<=": "u>=",
    "u>=": "u<=",
}

_REL_OPS = frozenset(_CMP_INV.keys())
_UNSIGNED_REL_OPS = frozenset({"u<", "u<=", "u>", "u>="})
_SIGNED_REL_OPS = frozenset({"<", "<=", ">", ">="})


def _expr_size(e: SymExpr) -> int:
    if isinstance(e, SymConst):
        return e.size
    if isinstance(e, SymVar):
        return e.size
    if isinstance(e, SymUnary):
        if e.op in ("sext16", "zext16"):
            return 2
        if e.op == "sext32":
            return 4
        return _expr_size(e.operand)
    if isinstance(e, SymBin):
        if e.op in _REL_OPS or e.op in ("&&", "||"):
            return 2
        return max(_expr_size(e.left), _expr_size(e.right))
    if isinstance(e, (SymCall, SymMem)):
        return e.size
    if isinstance(e, SymRegPair):
        return 4
    return 2


def format_sym_expr(e: SymExpr, *, _top: bool = True) -> str:
    """Format a SymExpr into a clean, human-readable expression string."""
    if isinstance(e, SymConst):
        if e.is_float and e.float_val is not None:
            return f"{e.float_val:.6g}"
        return str(e.value)

    if isinstance(e, SymVar):
        return e.name

    if isinstance(e, SymUnary):
        inner = format_sym_expr(e.operand, _top=False)
        if e.op in ("-", "~", "!"):
            if isinstance(e.operand, (SymVar, SymConst, SymCall, SymMem)):
                return f"{e.op}{inner}"
            return f"{e.op}({inner})"
        return f"{e.op}({inner})"

    if isinstance(e, SymBin):
        l_str = format_sym_expr(e.left, _top=False)
        r_str = format_sym_expr(e.right, _top=False)
        op_str = e.op
        if op_str == ">>" and not e.signed:
            txt = f"(u16({l_str}) >> {r_str})"
        else:
            txt = f"{l_str} {op_str} {r_str}"
        return txt if _top else f"({txt})"

    if isinstance(e, SymCall):
        args_s = ", ".join(format_sym_expr(a, _top=True) for a in e.args)
        return f"{e.name}({args_s})"

    if isinstance(e, SymMem):
        if e.annotation and e.annotation.startswith("parent:"):
            return e.annotation
        addr_s = format_sym_expr(e.addr, _top=True)
        return f"{e.seg.upper()}:[{addr_s}]"

    if isinstance(e, SymRegPair):
        h_s = format_sym_expr(e.high, _top=True)
        l_s = format_sym_expr(e.low, _top=True)
        return f"make_u32({h_s}, {l_s})"

    return "0"


def format_str_constraint(sc: SymStringConstraint) -> str:
    op = "!=" if sc.negated else "=="
    escaped = sc.expected.replace('"', '\\"')
    return f'{sc.var_name} {op} "{escaped}"'


def negate_sym_expr(e: SymExpr) -> SymExpr:
    """Return the logical negation of a symbolic predicate."""
    if isinstance(e, SymBin) and e.op in _CMP_INV:
        return SymBin(_CMP_INV[e.op], e.left, e.right, signed=e.signed)
    if isinstance(e, SymBin) and e.op == "&&":
        return SymBin("||", negate_sym_expr(e.left), negate_sym_expr(e.right), signed=e.signed)
    if isinstance(e, SymBin) and e.op == "||":
        return SymBin("&&", negate_sym_expr(e.left), negate_sym_expr(e.right), signed=e.signed)
    if isinstance(e, SymUnary) and e.op == "!":
        return e.operand
    if isinstance(e, SymConst):
        return SymConst(0 if e.value != 0 else 1, size=2)
    return SymUnary("!", e)


def eval_sym_expr(e: SymExpr, env: dict[str, int]) -> int:
    """Evaluate a SymExpr concretely under `env` with 16-bit/8-bit wrap-around semantics."""
    if isinstance(e, SymConst):
        return e.value

    if isinstance(e, SymVar):
        raw = int(env.get(e.name, 0))
        if e.size == 1:
            return _to_i8(raw) if e.signed else _to_u8(raw)
        if e.size == 4:
            return _to_i32(raw) if e.signed else _to_u32(raw)
        return _to_i16(raw) if e.signed else _to_u16(raw)

    if isinstance(e, SymUnary):
        v = eval_sym_expr(e.operand, env)
        if e.op == "-":
            return _to_i16(-_to_i16(v))
        if e.op == "~":
            return _to_i16(~_to_i16(v))
        if e.op == "!":
            return 0 if v != 0 else 1
        if e.op == "sext16":
            return _to_i8(v)
        if e.op == "zext16":
            return _to_u8(v)
        if e.op == "sext32":
            return _to_i16(v)
        raise ValueError(f"Unsupported unary op: {e.op!r}")

    if isinstance(e, SymBin):
        lv = eval_sym_expr(e.left, env)
        rv = eval_sym_expr(e.right, env)
        op = e.op

        if op == "+":
            return _to_i16(lv + rv)
        if op == "-":
            return _to_i16(lv - rv)
        if op == "*":
            return _to_i16(lv * rv)
        if op == "/":
            if rv == 0:
                return 0
            if e.signed:
                l_s, r_s = _to_i16(lv), _to_i16(rv)
                if r_s == 0:
                    return 0
                return _to_i16(int(math.trunc(l_s / r_s)))
            l_u, r_u = _to_u16(lv), _to_u16(rv)
            return _to_u16(l_u // r_u) if r_u != 0 else 0
        if op == "%":
            if rv == 0:
                return 0
            if e.signed:
                l_s, r_s = _to_i16(lv), _to_i16(rv)
                if r_s == 0:
                    return 0
                q = int(math.trunc(l_s / r_s))
                return _to_i16(l_s - q * r_s)
            l_u, r_u = _to_u16(lv), _to_u16(rv)
            return _to_u16(l_u % r_u) if r_u != 0 else 0
        if op == "&":
            return _to_i16(_to_u16(lv) & _to_u16(rv))
        if op == "|":
            return _to_i16(_to_u16(lv) | _to_u16(rv))
        if op == "^":
            return _to_i16(_to_u16(lv) ^ _to_u16(rv))
        if op == "<<":
            return _to_i16(_to_u16(lv) << (rv & 15))
        if op == ">>":
            if e.signed:
                return _to_i16(_to_i16(lv) >> (rv & 15))
            if _expr_size(e.left) == 4:
                return _to_u32(lv) >> (rv & 31)
            return _to_u16(lv) >> (rv & 15)
        if op == "==":
            return 1 if _to_u16(lv) == _to_u16(rv) else 0
        if op == "!=":
            return 1 if _to_u16(lv) != _to_u16(rv) else 0
        if op in ("u<", "u<=", "u>", "u>=") or (op in _SIGNED_REL_OPS and not e.signed):
            l_u = _to_u8(lv) if _expr_size(e.left) == 1 and isinstance(e.left, SymVar) and not e.left.signed else _to_u16(lv)
            r_u = _to_u8(rv) if _expr_size(e.right) == 1 and isinstance(e.right, SymVar) and not e.right.signed else _to_u16(rv)
            base_op = op[1:] if op.startswith("u") else op
            if base_op == "<":
                return 1 if l_u < r_u else 0
            if base_op == "<=":
                return 1 if l_u <= r_u else 0
            if base_op == ">":
                return 1 if l_u > r_u else 0
            if base_op == ">=":
                return 1 if l_u >= r_u else 0
        if op in _SIGNED_REL_OPS:
            l_s = _to_i16(lv)
            r_s = _to_i16(rv)
            if op == "<":
                return 1 if l_s < r_s else 0
            if op == "<=":
                return 1 if l_s <= r_s else 0
            if op == ">":
                return 1 if l_s > r_s else 0
            if op == ">=":
                return 1 if l_s >= r_s else 0
        if op == "&&":
            return 1 if (lv != 0 and rv != 0) else 0
        if op == "||":
            return 1 if (lv != 0 or rv != 0) else 0
        raise ValueError(f"Unsupported binary op: {op!r}")

    if isinstance(e, SymRegPair):
        hi = _to_u16(eval_sym_expr(e.high, env))
        lo = _to_u16(eval_sym_expr(e.low, env))
        return ((hi << 16) | lo) & 0xFFFFFFFF

    if isinstance(e, (SymCall, SymMem)):
        return int(env.get(format_sym_expr(e), 0))

    raise ValueError(f"Unknown SymExpr node: {e!r}")


def collect_sym_vars(e: SymExpr) -> list[SymVar]:
    """Collect distinct SymVars in deterministic traversal order."""
    seen: dict[str, SymVar] = {}

    def _walk(node: SymExpr) -> None:
        if isinstance(node, SymVar):
            if node.name not in seen:
                seen[node.name] = node
        elif isinstance(node, SymUnary):
            _walk(node.operand)
        elif isinstance(node, SymBin):
            _walk(node.left)
            _walk(node.right)
        elif isinstance(node, SymCall):
            for a in node.args:
                _walk(a)
        elif isinstance(node, SymMem):
            _walk(node.addr)
        elif isinstance(node, SymRegPair):
            _walk(node.high)
            _walk(node.low)

    _walk(e)
    return list(seen.values())


# ---------------------------------------------------------------------------
# 2. Symbolic Simplification & Bounded Path Explorer
# ---------------------------------------------------------------------------


def _simplify_sym_unary(op: str, operand: SymExpr) -> SymExpr:
    if isinstance(operand, SymConst) and not operand.is_float:
        if op == "-":
            return SymConst(_to_i16(-operand.value), size=operand.size)
        if op == "~":
            return SymConst(_to_i16(~operand.value), size=operand.size)
        if op == "!":
            return SymConst(0 if operand.value != 0 else 1, size=2)
        if op == "sext16":
            return SymConst(_to_i8(operand.value), size=2)
        if op == "zext16":
            return SymConst(_to_u8(operand.value), size=2)
    if op == "!" and isinstance(operand, SymUnary) and operand.op == "!":
        return operand.operand
    if op == "!" and isinstance(operand, SymBin) and operand.op in _CMP_INV:
        return SymBin(_CMP_INV[operand.op], operand.left, operand.right, signed=operand.signed)
    return SymUnary(op, operand)


def _simplify_sym_bin(op: str, left: SymExpr, right: SymExpr, *, signed: bool = True) -> SymExpr:
    if isinstance(left, SymConst) and isinstance(right, SymConst) and not left.is_float and not right.is_float:
        if op in ("+", "-", "*", "&", "|", "^", "<<", ">>") or op in _REL_OPS:
            val = eval_sym_expr(SymBin(op, left, right, signed=signed), {})
            return SymConst(val, size=max(left.size, right.size))
    if not isinstance(left, SymConst) or not left.is_float:
        if isinstance(right, SymConst) and not right.is_float:
            rv = right.value
            if op == "+" and rv == 0:
                return left
            if op == "-" and rv == 0:
                return left
            if op == "*" and rv == 1:
                return left
            if op == "*" and rv == 0:
                return SymConst(0, size=max(_expr_size(left), right.size))
            if op == "|" and rv == 0:
                return left
            if op == "^" and rv == 0:
                return left
            if op == "&" and rv == 0:
                return SymConst(0, size=_expr_size(left))
        if isinstance(left, SymConst) and not left.is_float:
            lv = left.value
            if op == "+" and lv == 0:
                return right
            if op == "*" and lv == 1:
                return right
            if op == "*" and lv == 0:
                return SymConst(0, size=max(left.size, _expr_size(right)))
            if op == "|" and lv == 0:
                return right
            if op == "^" and lv == 0:
                return right
    if op in ("&", "|") and left == right:
        return left
    if op in ("-", "^") and left == right:
        return SymConst(0, size=_expr_size(left))
    # Fold `(x + c1) + c2` -> `x + (c1 + c2)`
    if op == "+" and isinstance(left, SymBin) and left.op in ("+", "-") and isinstance(left.right, SymConst) and isinstance(right, SymConst) and not left.right.is_float and not right.is_float:
        c1 = left.right.value if left.op == "+" else -left.right.value
        total = _to_i16(c1 + right.value)
        if total == 0:
            return left.left
        return SymBin("+", left.left, SymConst(total, size=2), signed=signed)
    return SymBin(op, left, right, signed=signed)


def _ds_symbol_map(program: FlattenedProgram) -> dict[int, str]:
    out: dict[int, str] = {}
    for sym_name, sym_info in program.image.symbols.items():
        if sym_info.get("kind") == "data":
            off_r = sym_info.get("offset", 0)
            off = int(off_r, 16) if isinstance(off_r, str) else int(off_r)
            out[off & 0xFFFF] = sym_name
    return out


def _written_data_offsets(xref_db: XRefDatabase, program: FlattenedProgram) -> set[int]:
    written: set[int] = set()
    base = program.data_region.flat_base
    for xr in xref_db.xrefs:
        if xr.kind in ("data_write", "indirect_write") and xr.to_addr >= base:
            written.add((xr.to_addr - base) & 0xFFFF)
    return written


def _resolve_call_name(call: CallExpr, functions: dict[int, FunctionInfo]) -> str:
    if call.target_flat_addr is not None and call.target_flat_addr in functions:
        return functions[call.target_flat_addr].name
    return call.target_name


def _is_lstr_compare_call(call: CallExpr, functions: dict[int, FunctionInfo]) -> str | None:
    """Return 'lstr_eq' or 'lstr_cmp' if `call` is an MS Pascal LSTRING compare/eq helper, else None."""
    resolved_name = _resolve_call_name(call, functions).upper()
    if call.target_flat_addr is not None and call.target_flat_addr in functions:
        fn = functions[call.target_flat_addr]
        # Guard against misclassified user/overlay functions whose name is not a runtime LSTRING helper
        if not (
            resolved_name.startswith("PAS_LSTR")
            or resolved_name in ("LSTR_EQ", "LSTR_CMP")
            or (fn.runtime_helper in ("PAS_LSTR_EQ", "PAS_LSTR_CMP") and fn.overlay_id is None)
        ):
            return None
    if resolved_name in ("PAS_LSTR_EQ", "LSTR_EQ") or call.semantic_op == "lstr_eq":
        return "lstr_eq"
    if resolved_name in ("PAS_LSTR_CMP", "LSTR_CMP") or call.semantic_op == "lstr_cmp":
        return "lstr_cmp"
    return None


@dataclass
class SymbolicState:
    """Per-path symbolic register, memory, side-effect, and constraint state."""

    regs: dict[str, SymExpr] = field(default_factory=dict)
    written_regs: set[str] = field(default_factory=set)
    mem: dict[tuple[Any, ...], SymExpr] = field(default_factory=dict)
    input_ds_vars: dict[int, SymVar] = field(default_factory=dict)
    ds_writes: list[tuple[str, str]] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    path_preds: list[SymExpr] = field(default_factory=list)
    str_constraints: list[SymStringConstraint] = field(default_factory=list)
    conditions_log: list[str] = field(default_factory=list)
    visited_blocks: dict[int, int] = field(default_factory=dict)

    def clone(self) -> SymbolicState:
        return SymbolicState(
            regs=dict(self.regs),
            written_regs=set(self.written_regs),
            mem=dict(self.mem),
            input_ds_vars=dict(self.input_ds_vars),
            ds_writes=list(self.ds_writes),
            calls=list(self.calls),
            path_preds=list(self.path_preds),
            str_constraints=list(self.str_constraints),
            conditions_log=list(self.conditions_log),
            visited_blocks=dict(self.visited_blocks),
        )


def _init_state_for_function(ir_func: IRFunction) -> SymbolicState:
    state = SymbolicState()
    param_info_by_name = {p.name: p for p in ir_func.info.params}
    for pname, ptype in ir_func.param_names:
        pinfo = param_info_by_name.get(pname)
        sz = pinfo.size if pinfo else (1 if "uint8" in ptype or "int8" in ptype else (4 if "32" in ptype else 2))
        signed = not ptype.startswith("uint") and ptype != "void*"
        state.regs[pname] = SymVar(pname, size=sz, signed=signed, source_kind="arg")
    return state


def _sync_subregs_sym(target: str, val: SymExpr, state: SymbolicState) -> None:
    state.regs[target] = val
    state.written_regs.add(target)
    pairs = [("ax", "al", "ah"), ("bx", "bl", "bh"), ("cx", "cl", "ch"), ("dx", "dl", "dh")]
    for r16, rlo, rhi in pairs:
        if target == r16:
            if isinstance(val, SymConst) and not val.is_float:
                state.regs[rlo] = SymConst(val.value & 0xFF, size=1)
                state.regs[rhi] = SymConst((val.value >> 8) & 0xFF, size=1)
            elif isinstance(val, SymVar) and val.size == 1:
                state.regs[rlo] = val
                state.regs[rhi] = SymConst(0, size=1)
            else:
                state.regs[rlo] = _simplify_sym_bin("&", val, SymConst(0xFF, size=2), signed=False)
                state.regs[rhi] = _simplify_sym_bin(
                    "&",
                    _simplify_sym_bin(">>", val, SymConst(8, size=2), signed=False),
                    SymConst(0xFF, size=2),
                    signed=False,
                )
            state.written_regs.update({rlo, rhi})
            break
        if target == rlo:
            if rhi in state.regs:
                hi_v = state.regs[rhi]
                if isinstance(hi_v, SymConst) and hi_v.value == 0:
                    state.regs[r16] = val
                elif isinstance(hi_v, SymConst) and isinstance(val, SymConst) and not val.is_float:
                    state.regs[r16] = SymConst(((hi_v.value & 0xFF) << 8) | (val.value & 0xFF), size=2)
                elif rhi in state.written_regs:
                    state.regs[r16] = _simplify_sym_bin(
                        "|",
                        _simplify_sym_bin("<<", hi_v, SymConst(8, 2), signed=False),
                        _simplify_sym_bin("&", val, SymConst(0xFF, 2), signed=False),
                        signed=False,
                    )
                else:
                    state.regs[r16] = val
            else:
                state.regs[r16] = val
            break
        if target == rhi:
            if rlo in state.regs:
                lo_v = state.regs[rlo]
                if isinstance(val, SymConst) and val.value == 0:
                    if isinstance(lo_v, SymConst) and not lo_v.is_float:
                        state.regs[r16] = SymConst(lo_v.value & 0xFF, size=2)
                    elif _expr_size(lo_v) == 1:
                        state.regs[r16] = lo_v
                    else:
                        state.regs[r16] = _simplify_sym_bin("&", lo_v, SymConst(0xFF, 2), signed=False)
                elif isinstance(val, SymConst) and isinstance(lo_v, SymConst) and not lo_v.is_float:
                    state.regs[r16] = SymConst(((val.value & 0xFF) << 8) | (lo_v.value & 0xFF), size=2)
                else:
                    state.regs[r16] = _simplify_sym_bin(
                        "|",
                        _simplify_sym_bin("<<", val, SymConst(8, 2), signed=False),
                        _simplify_sym_bin("&", lo_v, SymConst(0xFF, 2), signed=False),
                        signed=False,
                    )
            break


def _expr_to_sym(
    expr: Expr,
    state: SymbolicState,
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    ds_sym_map: dict[int, str],
) -> SymExpr:
    if isinstance(expr, Const):
        return SymConst(expr.value, size=expr.size, is_float=expr.is_float, float_val=expr.float_val)

    if isinstance(expr, Var):
        if expr.name in state.regs:
            return state.regs[expr.name]
        signed = not expr.var_type.startswith("uint") and expr.var_type != "void*"
        sv = SymVar(expr.name, size=expr.size, signed=signed, source_kind="reg")
        state.regs[expr.name] = sv
        return sv

    if isinstance(expr, UnaryOp):
        inner = _expr_to_sym(expr.operand, state, program, xref_db, functions, ds_sym_map)
        return _simplify_sym_unary(expr.op, inner)

    if isinstance(expr, BinOp):
        l_s = _expr_to_sym(expr.left, state, program, xref_db, functions, ds_sym_map)
        r_s = _expr_to_sym(expr.right, state, program, xref_db, functions, ds_sym_map)
        return _simplify_sym_bin(expr.op, l_s, r_s, signed=expr.signed)

    if isinstance(expr, MemLoad):
        addr_s = _expr_to_sym(expr.addr, state, program, xref_db, functions, ds_sym_map)
        if expr.seg == "ds" and isinstance(addr_s, SymConst) and not addr_s.is_float:
            off = addr_s.value & 0xFFFF
            if ("ds", off) in state.mem:
                return state.mem[("ds", off)]
            if off in state.input_ds_vars:
                return state.input_ds_vars[off]
            vname = ds_sym_map.get(off, f"DS:0x{off:04X}")
            signed = expr.size >= 2
            sv = SymVar(vname, size=expr.size, signed=signed, source_kind="ds", mem_offset=off)
            state.input_ds_vars[off] = sv
            return sv
        if isinstance(addr_s, SymConst) and not addr_s.is_float:
            off = addr_s.value & 0xFFFF
            if (expr.seg, off) in state.mem:
                return state.mem[(expr.seg, off)]
        else:
            key = (expr.seg, format_sym_expr(addr_s))
            if key in state.mem:
                return state.mem[key]
        return SymMem(expr.seg, addr_s, size=expr.size, annotation=expr.annotation)

    if isinstance(expr, RegPair):
        hi_s = _expr_to_sym(expr.high, state, program, xref_db, functions, ds_sym_map)
        lo_s = _expr_to_sym(expr.low, state, program, xref_db, functions, ds_sym_map)
        return SymRegPair(hi_s, lo_s)

    if isinstance(expr, CallExpr):
        args_s = tuple(
            _expr_to_sym(a, state, program, xref_db, functions, ds_sym_map)
            for a in expr.args
        )
        lstr_kind = _is_lstr_compare_call(expr, functions)
        cname = lstr_kind if lstr_kind else _resolve_call_name(expr, functions)
        sem = lstr_kind if lstr_kind else expr.semantic_op
        sz = 1 if expr.return_type in ("uint8_t", "int8_t") else (4 if expr.return_type in ("int32_t", "uint32_t", "float") else 2)
        return SymCall(cname, args_s, size=sz, semantic_op=sem)

    return SymConst(0, size=2)


def _try_extract_string_constraint(
    pred: SymExpr,
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    ds_sym_map: dict[int, str],
    written_offs: set[int],
) -> SymStringConstraint | None:
    """Recognize lstr_eq / lstr_cmp predicates against known strings in `xref_db.strings`."""
    call: SymCall | None = None
    negated: bool | None = None

    def _is_lstr_call(e: SymExpr) -> bool:
        return isinstance(e, SymCall) and (
            e.semantic_op in ("lstr_eq", "lstr_cmp")
            or e.name in ("lstr_eq", "lstr_cmp", "PAS_LSTR_EQ", "PAS_LSTR_CMP")
        )

    def _is_cmp_op(kind: str, cmp_op: str, val: int) -> bool | None:
        is_cmp = kind == "lstr_cmp"
        if not is_cmp:
            if (cmp_op == "==" and val == 1) or (cmp_op == "!=" and val == 0):
                return False
            if (cmp_op == "!=" and val == 1) or (cmp_op == "==" and val == 0):
                return True
        else:
            if cmp_op == "==" and val == 0:
                return False
            if cmp_op == "!=" and val == 0:
                return True
        return None

    if _is_lstr_call(pred):
        assert isinstance(pred, SymCall)
        call = pred
        negated = (call.semantic_op == "lstr_cmp" or "CMP" in call.name.upper())
    elif isinstance(pred, SymUnary) and pred.op == "!" and _is_lstr_call(pred.operand):
        assert isinstance(pred.operand, SymCall)
        call = pred.operand
        negated = not (call.semantic_op == "lstr_cmp" or "CMP" in call.name.upper())
    elif isinstance(pred, SymBin) and pred.op in ("==", "!="):
        if _is_lstr_call(pred.left) and isinstance(pred.right, SymConst) and not pred.right.is_float:
            assert isinstance(pred.left, SymCall)
            call = pred.left
            kind = "lstr_cmp" if (call.semantic_op == "lstr_cmp" or "CMP" in call.name.upper()) else "lstr_eq"
            negated = _is_cmp_op(kind, pred.op, pred.right.value)
        elif _is_lstr_call(pred.right) and isinstance(pred.left, SymConst) and not pred.left.is_float:
            assert isinstance(pred.right, SymCall)
            call = pred.right
            kind = "lstr_cmp" if (call.semantic_op == "lstr_cmp" or "CMP" in call.name.upper()) else "lstr_eq"
            negated = _is_cmp_op(kind, pred.op, pred.left.value)

    if call is None or negated is None or len(call.args) < 2:
        return None

    def _inspect_arg(arg: SymExpr) -> tuple[str, int | None, str | None, str | None]:
        if isinstance(arg, SymConst) and not arg.is_float:
            off = arg.value & 0xFFFF
            sym_n = ds_sym_map.get(off)
            s_obj = xref_db.strings.get(program.data_region.flat_base + off)
            return ("const_off", off, sym_n, s_obj.value if s_obj else None)
        if isinstance(arg, SymVar):
            return ("var", arg.mem_offset, arg.name, None)
        return ("expr", None, format_sym_expr(arg), None)

    a0_kind, a0_off, a0_name, a0_str = _inspect_arg(call.args[0])
    a1_kind, a1_off, a1_name, a1_str = _inspect_arg(call.args[1])

    var_name: str | None = None
    var_off: int | None = None
    expected: str | None = None

    # Prefer non-symbol string literal as `expected`, and symbol/var/written DS offset as `var_name`
    a0_is_lit = a0_str is not None and a0_name is None and (a0_off not in written_offs)
    a1_is_lit = a1_str is not None and a1_name is None and (a1_off not in written_offs)

    if a1_is_lit and not a0_is_lit:
        expected = a1_str
        var_off = a0_off
        var_name = a0_name or (f"DS:0x{a0_off:04X}" if a0_off is not None else format_sym_expr(call.args[0]))
    elif a0_is_lit and not a1_is_lit:
        expected = a0_str
        var_off = a1_off
        var_name = a1_name or (f"DS:0x{a1_off:04X}" if a1_off is not None else format_sym_expr(call.args[1]))
    elif a1_str is not None and a0_name is not None:
        expected = a1_str
        var_off = a0_off
        var_name = a0_name
    elif a0_str is not None and a1_name is not None:
        expected = a0_str
        var_off = a1_off
        var_name = a1_name
    elif a1_str is not None:
        expected = a1_str
        var_off = a0_off
        var_name = a0_name or (f"DS:0x{a0_off:04X}" if a0_off is not None else format_sym_expr(call.args[0]))
    elif a0_str is not None:
        expected = a0_str
        var_off = a1_off
        var_name = a1_name or (f"DS:0x{a1_off:04X}" if a1_off is not None else format_sym_expr(call.args[1]))

    if var_name is None or expected is None:
        return None
    return SymStringConstraint(var_name=var_name, ds_offset=var_off, expected=expected, negated=negated)


def _add_branch_predicate(
    state: SymbolicState,
    pred: SymExpr,
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    ds_sym_map: dict[int, str],
    written_offs: set[int],
) -> None:
    sc = _try_extract_string_constraint(pred, program, xref_db, ds_sym_map, written_offs)
    if sc is not None:
        state.str_constraints.append(sc)
        state.conditions_log.append(format_str_constraint(sc))
        return
    state.path_preds.append(pred)
    state.conditions_log.append(format_sym_expr(pred))


def _record_calls_in_expr(expr: Expr, state: SymbolicState, functions: dict[int, FunctionInfo]) -> None:
    if isinstance(expr, CallExpr):
        for a in expr.args:
            _record_calls_in_expr(a, state, functions)
        cname = _resolve_call_name(expr, functions)
        state.calls.append(cname)
    elif isinstance(expr, UnaryOp):
        _record_calls_in_expr(expr.operand, state, functions)
    elif isinstance(expr, BinOp):
        _record_calls_in_expr(expr.left, state, functions)
        _record_calls_in_expr(expr.right, state, functions)
    elif isinstance(expr, MemLoad):
        _record_calls_in_expr(expr.addr, state, functions)
    elif isinstance(expr, RegPair):
        _record_calls_in_expr(expr.high, state, functions)
        _record_calls_in_expr(expr.low, state, functions)


def _exec_non_terminal_stmt(
    st: Any,
    state: SymbolicState,
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    ds_sym_map: dict[int, str],
) -> None:
    if isinstance(st, Assign):
        _record_calls_in_expr(st.expr, state, functions)
        sym_val = _expr_to_sym(st.expr, state, program, xref_db, functions, ds_sym_map)
        _sync_subregs_sym(st.target, sym_val, state)
    elif isinstance(st, MemStore):
        _record_calls_in_expr(st.addr, state, functions)
        _record_calls_in_expr(st.value, state, functions)
        sym_addr = _expr_to_sym(st.addr, state, program, xref_db, functions, ds_sym_map)
        sym_val = _expr_to_sym(st.value, state, program, xref_db, functions, ds_sym_map)
        if st.seg == "ds":
            if isinstance(sym_addr, SymConst) and not sym_addr.is_float:
                off = sym_addr.value & 0xFFFF
                state.mem[("ds", off)] = sym_val
                label = ds_sym_map.get(off, f"DS:0x{off:04X}")
                state.ds_writes.append((label, format_sym_expr(sym_val)))
            else:
                addr_str = format_sym_expr(sym_addr)
                state.mem[("ds", addr_str)] = sym_val
                state.ds_writes.append((f"DS:[{addr_str}]", format_sym_expr(sym_val)))
        else:
            if isinstance(sym_addr, SymConst) and not sym_addr.is_float:
                state.mem[(st.seg, sym_addr.value & 0xFFFF)] = sym_val
            else:
                state.mem[(st.seg, format_sym_expr(sym_addr))] = sym_val
    elif isinstance(st, CallStmt):
        _record_calls_in_expr(st.call, state, functions)
        # Materialize any DS MemLoads inside call arguments
        for a in st.call.args:
            _expr_to_sym(a, state, program, xref_db, functions, ds_sym_map)
    elif isinstance(st, CommentStmt):
        pass


def explore_function_paths(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    ir_func: IRFunction,
    *,
    max_loop_visits: int = 2,
    max_paths: int = 64,
) -> tuple[list[tuple[SymbolicState, SymExpr | None]], int, bool]:
    """Symbolically explore all paths in `ir_func` to returns/exits, pruning infeasible branches."""
    ds_sym_map = _ds_symbol_map(program)
    written_offs = _written_data_offsets(xref_db, program)
    results: list[tuple[SymbolicState, SymExpr | None]] = []
    infeasible_pruned = 0
    truncated = False

    if not ir_func.blocks or ir_func.entry_addr not in ir_func.blocks:
        return results, infeasible_pruned, truncated

    init_state = _init_state_for_function(ir_func)
    work: deque[tuple[int, SymbolicState]] = deque([(ir_func.entry_addr, init_state)])
    total_explored = 0

    while work:
        if len(results) >= max_paths or total_explored >= max_paths * 4:
            truncated = True
            break
        block_addr, state = work.popleft()
        if block_addr not in ir_func.blocks:
            continue
        visits = state.visited_blocks.get(block_addr, 0)
        if visits >= max_loop_visits:
            continue

        total_explored += 1
        cur_state = state.clone()
        cur_state.visited_blocks[block_addr] = visits + 1
        bb = ir_func.blocks[block_addr]

        terminated = False
        for st in bb.stmts:
            if isinstance(st, ReturnStmt):
                ret_sym = (
                    _expr_to_sym(st.value, cur_state, program, xref_db, functions, ds_sym_map)
                    if st.value is not None
                    else None
                )
                results.append((cur_state, ret_sym))
                terminated = True
                break

            if isinstance(st, Jump):
                work.append((st.target, cur_state))
                terminated = True
                break

            if isinstance(st, CondJump):
                sym_cond = _expr_to_sym(st.cond, cur_state, program, xref_db, functions, ds_sym_map)
                t_state = cur_state.clone()
                _add_branch_predicate(t_state, sym_cond, program, xref_db, ds_sym_map, written_offs)
                if solve_constraints(t_state.path_preds, t_state.str_constraints) is None:
                    infeasible_pruned += 1
                else:
                    work.append((st.true_target, t_state))

                f_state = cur_state.clone()
                _add_branch_predicate(f_state, negate_sym_expr(sym_cond), program, xref_db, ds_sym_map, written_offs)
                if solve_constraints(f_state.path_preds, f_state.str_constraints) is None:
                    infeasible_pruned += 1
                else:
                    work.append((st.false_target, f_state))

                terminated = True
                break

            if isinstance(st, SwitchJump):
                sym_sw = _expr_to_sym(st.expr, cur_state, program, xref_db, functions, ds_sym_map)
                for cval, tgt in st.cases:
                    c_state = cur_state.clone()
                    _add_branch_predicate(
                        c_state,
                        _simplify_sym_bin("==", sym_sw, SymConst(cval, size=2), signed=True),
                        program,
                        xref_db,
                        ds_sym_map,
                        written_offs,
                    )
                    if solve_constraints(c_state.path_preds, c_state.str_constraints) is None:
                        infeasible_pruned += 1
                    else:
                        work.append((tgt, c_state))

                if st.default_target is not None:
                    d_state = cur_state.clone()
                    for cval, _ in st.cases:
                        _add_branch_predicate(
                            d_state,
                            _simplify_sym_bin("!=", sym_sw, SymConst(cval, size=2), signed=True),
                            program,
                            xref_db,
                            ds_sym_map,
                            written_offs,
                        )
                    if solve_constraints(d_state.path_preds, d_state.str_constraints) is None:
                        infeasible_pruned += 1
                    else:
                        work.append((st.default_target, d_state))

                terminated = True
                break

            _exec_non_terminal_stmt(st, cur_state, program, xref_db, functions, ds_sym_map)

        if not terminated:
            if bb.succs:
                work.append((bb.succs[0], cur_state))
            else:
                results.append((cur_state, None))

    if work:
        truncated = True
    return results, infeasible_pruned, truncated


# ---------------------------------------------------------------------------
# 3. Pure-Python 16-Bit Constraint Solver
# ---------------------------------------------------------------------------


def _solve_string_constraints(str_constraints: list[SymStringConstraint] | None) -> dict[str, str] | None:
    if not str_constraints:
        return {}
    eq_by_var: dict[str, set[str]] = {}
    neq_by_var: dict[str, set[str]] = {}
    order: list[str] = []

    for sc in str_constraints:
        if sc.var_name not in order:
            order.append(sc.var_name)
        if sc.negated:
            neq_by_var.setdefault(sc.var_name, set()).add(sc.expected)
        else:
            eq_by_var.setdefault(sc.var_name, set()).add(sc.expected)

    witness: dict[str, str] = {}
    for vname in order:
        eqs = eq_by_var.get(vname, set())
        neqs = neq_by_var.get(vname, set())
        if len(eqs) > 1:
            return None
        if eqs:
            val = next(iter(eqs))
            if val in neqs:
                return None
            witness[vname] = val
        else:
            cand = "OTHER"
            idx = 1
            while cand in neqs:
                cand = f"OTHER_{idx}"
                idx += 1
            witness[vname] = cand
    return witness


def _flatten_and_normalize_preds(preds: list[SymExpr]) -> list[SymExpr]:
    out: list[SymExpr] = []
    queue = deque(preds)
    while queue:
        p = queue.popleft()
        if isinstance(p, SymBin) and p.op == "&&":
            queue.append(p.left)
            queue.append(p.right)
            continue
        if isinstance(p, SymUnary) and p.op == "!":
            p = negate_sym_expr(p.operand)
        if isinstance(p, SymBin) and p.op in _CMP_FLIP and isinstance(p.left, SymConst) and not isinstance(p.right, SymConst):
            p = SymBin(_CMP_FLIP[p.op], p.right, p.left, signed=p.signed)
        out.append(p)
    return out


def _collect_all_consts(preds: list[SymExpr]) -> list[int]:
    vals: list[int] = []

    def _walk(e: SymExpr) -> None:
        if isinstance(e, SymConst) and not e.is_float:
            vals.append(e.value)
        elif isinstance(e, SymUnary):
            _walk(e.operand)
        elif isinstance(e, SymBin):
            _walk(e.left)
            _walk(e.right)
        elif isinstance(e, SymCall):
            for a in e.args:
                _walk(a)
        elif isinstance(e, SymMem):
            _walk(e.addr)
        elif isinstance(e, SymRegPair):
            _walk(e.high)
            _walk(e.low)

    for p in preds:
        _walk(p)
    return vals


def _extract_affine_single_var(e: SymExpr) -> tuple[str, int, int] | None:
    """If `e` is `a * var + b` over a single SymVar, return `(var_name, a, b)`."""
    if isinstance(e, SymVar):
        return (e.name, 1, 0)
    if isinstance(e, SymUnary) and e.op == "-":
        sub = _extract_affine_single_var(e.operand)
        if sub is not None:
            return (sub[0], -sub[1], -sub[2])
    if isinstance(e, SymBin) and e.op in ("+", "-", "*"):
        if e.op in ("+", "-") and isinstance(e.right, SymConst) and not e.right.is_float:
            sub = _extract_affine_single_var(e.left)
            if sub is not None:
                c = e.right.value if e.op == "+" else -e.right.value
                return (sub[0], sub[1], sub[2] + c)
        if e.op == "+" and isinstance(e.left, SymConst) and not e.left.is_float:
            sub = _extract_affine_single_var(e.right)
            if sub is not None:
                return (sub[0], sub[1], sub[2] + e.left.value)
        if e.op == "*" and isinstance(e.right, SymConst) and not e.right.is_float:
            sub = _extract_affine_single_var(e.left)
            if sub is not None:
                return (sub[0], sub[1] * e.right.value, sub[2] * e.right.value)
        if e.op == "*" and isinstance(e.left, SymConst) and not e.left.is_float:
            sub = _extract_affine_single_var(e.right)
            if sub is not None:
                return (sub[0], sub[1] * e.left.value, sub[2] * e.left.value)
    return None


def solve_constraints(
    preds: list[SymExpr],
    str_constraints: list[SymStringConstraint] | None = None,
    vars_hint: list[SymVar] | None = None,
) -> dict[str, Any] | None:
    """Solve 16-bit integer predicates + string constraints, returning a concrete witness or None."""
    str_witness = _solve_string_constraints(str_constraints)
    if str_witness is None:
        return None

    norm_preds = _flatten_and_normalize_preds(preds)

    # Collect free variables and signed/unsigned usage context
    var_map: dict[str, SymVar] = {}
    pred_vars_map: list[tuple[SymExpr, set[str]]] = []
    saw_signed_rel: set[str] = set()
    saw_unsigned_rel: set[str] = set()

    def _scan_rel_modes(e: SymExpr) -> None:
        if isinstance(e, SymBin):
            if e.op in _UNSIGNED_REL_OPS or (e.op in _SIGNED_REL_OPS and not e.signed):
                for sv in collect_sym_vars(e):
                    saw_unsigned_rel.add(sv.name)
            elif e.op in _SIGNED_REL_OPS and e.signed:
                for sv in collect_sym_vars(e):
                    saw_signed_rel.add(sv.name)
            _scan_rel_modes(e.left)
            _scan_rel_modes(e.right)
        elif isinstance(e, SymUnary):
            _scan_rel_modes(e.operand)

    for p in norm_preds:
        _scan_rel_modes(p)
        pvars = collect_sym_vars(p)
        for sv in pvars:
            if sv.name not in var_map:
                var_map[sv.name] = sv
        pred_vars_map.append((p, {sv.name for sv in pvars}))

    # Evaluate 0-variable predicates immediately
    for p, pvar_names in pred_vars_map:
        if not pvar_names:
            if eval_sym_expr(p, {}) == 0:
                return None

    if vars_hint:
        for hv in vars_hint:
            if hv.name not in var_map:
                var_map[hv.name] = hv

    if not var_map:
        return dict(str_witness)

    # Determine per-variable intervals
    s_lo: dict[str, int] = {}
    s_hi: dict[str, int] = {}
    u_lo: dict[str, int] = {}
    u_hi: dict[str, int] = {}
    forbidden: dict[str, set[int]] = {vn: set() for vn in var_map}
    extra_cands: dict[str, list[int]] = {vn: [] for vn in var_map}

    for vn, sv in var_map.items():
        if sv.size == 1:
            if sv.signed:
                s_lo[vn], s_hi[vn] = -128, 127
                u_lo[vn], u_hi[vn] = 0, 255
            else:
                s_lo[vn], s_hi[vn] = 0, 255
                u_lo[vn], u_hi[vn] = 0, 255
        else:
            s_lo[vn], s_hi[vn] = -32768, 32767
            u_lo[vn], u_hi[vn] = 0, 65535

    # Extract atomic bounds and linear/bitwise hint values
    for p, _pnames in pred_vars_map:
        if isinstance(p, SymVar):
            forbidden[p.name].add(0)
            continue
        if isinstance(p, SymBin) and p.op in _REL_OPS:
            if isinstance(p.left, SymVar) and isinstance(p.right, SymConst) and not p.right.is_float:
                vn = p.left.name
                sv = var_map[vn]
                c_raw = p.right.value
                is_u = p.op in _UNSIGNED_REL_OPS or (not p.signed and p.op in _SIGNED_REL_OPS) or (sv.size == 1 and not sv.signed)
                base_op = p.op[1:] if p.op.startswith("u") else p.op

                if is_u:
                    c_u = _to_u16(c_raw)
                    if sv.size == 1 and not sv.signed:
                        # 8-bit unsigned variable compared to constant c_raw
                        if c_raw < 0 or c_raw > 255:
                            if base_op == "==" or (base_op == "<" and c_raw <= 0) or (base_op == "<=" and c_raw < 0) or (base_op == ">" and c_raw >= 255) or (base_op == ">=" and c_raw > 255):
                                return None
                            continue
                        c_u = c_raw
                    if base_op == "==":
                        u_lo[vn] = max(u_lo[vn], c_u)
                        u_hi[vn] = min(u_hi[vn], c_u)
                        if sv.size == 1 or vn not in saw_unsigned_rel:
                            c_s = _to_i8(c_raw) if (sv.size == 1 and sv.signed) else (c_u if sv.size == 1 else _to_i16(c_raw))
                            s_lo[vn] = max(s_lo[vn], c_s)
                            s_hi[vn] = min(s_hi[vn], c_s)
                    elif base_op == "!=":
                        forbidden[vn].add(c_u)
                        if sv.size >= 2:
                            forbidden[vn].add(_to_i16(c_u))
                    elif base_op == "<":
                        u_hi[vn] = min(u_hi[vn], c_u - 1)
                    elif base_op == "<=":
                        u_hi[vn] = min(u_hi[vn], c_u)
                    elif base_op == ">":
                        u_lo[vn] = max(u_lo[vn], c_u + 1)
                    elif base_op == ">=":
                        u_lo[vn] = max(u_lo[vn], c_u)
                else:
                    c_s = _to_i16(c_raw)
                    if base_op == "==":
                        s_lo[vn] = max(s_lo[vn], c_s)
                        s_hi[vn] = min(s_hi[vn], c_s)
                    elif base_op == "!=":
                        forbidden[vn].add(c_s)
                        forbidden[vn].add(_to_u16(c_s))
                    elif base_op == "<":
                        s_hi[vn] = min(s_hi[vn], c_s - 1)
                    elif base_op == "<=":
                        s_hi[vn] = min(s_hi[vn], c_s)
                    elif base_op == ">":
                        s_lo[vn] = max(s_lo[vn], c_s + 1)
                    elif base_op == ">=":
                        s_lo[vn] = max(s_lo[vn], c_s)
            elif isinstance(p.left, SymBin) and p.left.op == "&" and isinstance(p.left.left, SymVar) and isinstance(p.left.right, SymConst) and isinstance(p.right, SymConst) and not p.left.right.is_float and not p.right.is_float:
                vn = p.left.left.name
                mask = p.left.right.value & 0xFFFF
                target_v = p.right.value & 0xFFFF
                if (target_v & mask) == target_v:
                    extra_cands[vn].extend([target_v, (s_lo[vn] & ~mask) | target_v, ((u_lo[vn] + mask + 1) & ~mask) | target_v])
            elif isinstance(p.right, SymConst) and not p.right.is_float:
                aff = _extract_affine_single_var(p.left)
                if aff is not None:
                    vn, a, b = aff
                    if a != 0:
                        target_c = p.right.value
                        root = (target_c - b) // a
                        extra_cands[vn].extend([root - 1, root, root + 1])

    # Determine unified working [lo, hi] per variable and detect immediate UNSAT
    eff_lo: dict[str, int] = {}
    eff_hi: dict[str, int] = {}
    use_unsigned_domain: dict[str, bool] = {}

    for vn, sv in var_map.items():
        if s_lo[vn] > s_hi[vn] or u_lo[vn] > u_hi[vn]:
            return None

        unsigned_only = (
            (sv.size == 1 and not sv.signed)
            or (vn in saw_unsigned_rel and vn not in saw_signed_rel)
            or (not sv.signed and vn not in saw_signed_rel)
        )
        use_unsigned_domain[vn] = unsigned_only

        if unsigned_only:
            lo = max(u_lo[vn], 0)
            hi = min(u_hi[vn], 255 if sv.size == 1 else 65535)
        else:
            # Intersect signed [s_lo, s_hi] with bit-vector unsigned [u_lo, u_hi]
            valid_ranges: list[tuple[int, int]] = []
            if u_lo[vn] <= 32767:
                pos_lo = max(s_lo[vn], u_lo[vn])
                pos_hi = min(s_hi[vn], min(u_hi[vn], 32767))
                if pos_lo <= pos_hi:
                    valid_ranges.append((pos_lo, pos_hi))
            if u_hi[vn] >= 32768:
                neg_u_lo = max(u_lo[vn], 32768) - 65536
                neg_u_hi = u_hi[vn] - 65536
                neg_lo = max(s_lo[vn], neg_u_lo)
                neg_hi = min(s_hi[vn], neg_u_hi)
                if neg_lo <= neg_hi:
                    valid_ranges.append((neg_lo, neg_hi))
            if not valid_ranges:
                return None
            lo = min(r[0] for r in valid_ranges)
            hi = max(r[1] for r in valid_ranges)

        if lo > hi:
            return None
        if hi - lo <= 512:
            if all(v in forbidden[vn] for v in range(lo, hi + 1)):
                return None
        eff_lo[vn] = lo
        eff_hi[vn] = hi

    # Build candidate sets per variable
    all_consts = _collect_all_consts(norm_preds)
    base_seeds = [0, 1, -1, 2, -2, 3, 5, 10, 16, 50, 100, 127, 128, 255, 256]
    const_neighbors: list[int] = []
    for c in all_consts:
        const_neighbors.extend([c, c + 1, c - 1, -c, -c + 1, -c - 1])

    candidates: dict[str, list[int]] = {}
    for vn in var_map:
        lo, hi = eff_lo[vn], eff_hi[vn]
        is_u = use_unsigned_domain[vn]
        u_bound_lo, u_bound_hi = u_lo[vn], u_hi[vn]
        s_bound_lo, s_bound_hi = s_lo[vn], s_hi[vn]
        forb = forbidden[vn]

        def _valid_val(val: int) -> bool:
            if val < lo or val > hi or val in forb:
                return False
            if is_u:
                return u_bound_lo <= val <= u_bound_hi
            return s_bound_lo <= val <= s_bound_hi and u_bound_lo <= _to_u16(val) <= u_bound_hi

        seen_v: set[int] = set()
        cands: list[int] = []

        def _add(v: int) -> None:
            if v not in seen_v and _valid_val(v):
                seen_v.add(v)
                cands.append(v)

        if lo == hi:
            _add(lo)
        else:
            for v in base_seeds:
                _add(v)
            for v in extra_cands[vn]:
                _add(v)
            for v in const_neighbors:
                _add(v)
                if not is_u:
                    _add(_to_i16(v))
                else:
                    _add(_to_u16(v))
            _add((lo + hi) // 2)
            _add(lo)
            _add(hi)
            if hi - lo <= 256:
                for v in range(lo, hi + 1):
                    _add(v)
            elif len(cands) < 16:
                step = max(1, (hi - lo) // 32)
                for v in range(lo, hi + 1, step):
                    _add(v)

        if not cands:
            return None
        max_c = 257 if (hi - lo <= 256) else 64
        candidates[vn] = cands[:max_c]

    # Collect equality & affine-inversion propagation rules: `(var_name, coeff_a, offset_b, other_expr, other_vars)`
    eq_rules: list[tuple[str, int, int, SymExpr, set[str]]] = []
    rel_rules: list[tuple[str, SymExpr, set[str]]] = []
    for p, _pnames in pred_vars_map:
        if isinstance(p, SymBin) and p.op == "==":
            rnames = {sv.name for sv in collect_sym_vars(p.right)}
            lnames = {sv.name for sv in collect_sym_vars(p.left)}
            aff_l = _extract_affine_single_var(p.left)
            if aff_l is not None and aff_l[1] != 0 and rnames and aff_l[0] not in rnames:
                eq_rules.append((aff_l[0], aff_l[1], aff_l[2], p.right, rnames))
            aff_r = _extract_affine_single_var(p.right)
            if aff_r is not None and aff_r[1] != 0 and lnames and aff_r[0] not in lnames:
                eq_rules.append((aff_r[0], aff_r[1], aff_r[2], p.left, lnames))
        elif isinstance(p, SymBin) and p.op in _REL_OPS:
            if isinstance(p.left, SymVar):
                rnames = {sv.name for sv in collect_sym_vars(p.right)} - {p.left.name}
                if rnames:
                    rel_rules.append((p.left.name, p.right, rnames))
            if isinstance(p.right, SymVar):
                lnames = {sv.name for sv in collect_sym_vars(p.left)} - {p.right.name}
                if lnames:
                    rel_rules.append((p.right.name, p.left, lnames))

    all_var_names = list(var_map.keys())
    budget = [50_000]

    def _check_partial(assign: dict[str, int]) -> bool:
        assigned_keys = assign.keys()
        for p, pnames in pred_vars_map:
            if pnames <= assigned_keys:
                if eval_sym_expr(p, assign) == 0:
                    return False
        return True

    def _cands_for_var(vn: str, assign: dict[str, int]) -> list[int]:
        assigned_keys = assign.keys()
        is_u = use_unsigned_domain[vn]
        # Unit / affine equality propagation when other side is completely bound
        for target_v, coeff_a, off_b, other_e, other_vars in eq_rules:
            if target_v == vn and other_vars <= assigned_keys:
                raw_val = eval_sym_expr(other_e, assign)
                num = raw_val - off_b
                matched: list[int] = []
                if abs(coeff_a) == 1:
                    cand_raws = [num * coeff_a]
                else:
                    cand_raws = []
                    for k in (-1, 0, 1):
                        adj = num + k * 65536
                        if adj % coeff_a == 0:
                            cand_raws.append(adj // coeff_a)
                for cr in cand_raws:
                    forced = (
                        _to_u8(cr)
                        if (var_map[vn].size == 1 and not var_map[vn].signed)
                        else (_to_u16(cr) if is_u else _to_i16(cr))
                    )
                    if eff_lo[vn] <= forced <= eff_hi[vn] and forced not in forbidden[vn] and forced not in matched:
                        matched.append(forced)
                return matched

        dyn: list[int] = []
        for target_v, other_e, other_vars in rel_rules:
            if target_v == vn and other_vars <= assigned_keys:
                raw_val = eval_sym_expr(other_e, assign)
                base_v = _to_u16(raw_val) if is_u else _to_i16(raw_val)
                for dv in (base_v - 1, base_v, base_v + 1):
                    if eff_lo[vn] <= dv <= eff_hi[vn] and dv not in forbidden[vn] and dv not in dyn:
                        dyn.append(dv)

        base_list = candidates[vn]
        if not dyn:
            return base_list
        merged = list(dyn)
        seen_d = set(dyn)
        for v in base_list:
            if v not in seen_d:
                merged.append(v)
        return merged

    def _backtrack(assign: dict[str, int]) -> dict[str, int] | None:
        if budget[0] <= 0:
            return None
        budget[0] -= 1

        remaining = [vn for vn in all_var_names if vn not in assign]
        if not remaining:
            if all(eval_sym_expr(p, assign) != 0 for p, _ in pred_vars_map):
                return dict(assign)
            return None

        # MRV heuristic: pick variable with fewest candidates given current assignment
        best_vn = remaining[0]
        best_cands = _cands_for_var(best_vn, assign)
        for vn in remaining[1:]:
            c = _cands_for_var(vn, assign)
            if len(c) < len(best_cands):
                best_vn = vn
                best_cands = c
            if len(best_cands) == 0:
                return None

        for val in best_cands:
            assign[best_vn] = val
            if _check_partial(assign):
                res = _backtrack(assign)
                if res is not None:
                    return res
            del assign[best_vn]
        return None

    int_witness = _backtrack({})
    if int_witness is None:
        return None

    combined: dict[str, Any] = dict(int_witness)
    combined.update(str_witness)
    return combined


# ---------------------------------------------------------------------------
# 4. Public Path-Solving & Decision-Table APIs
# ---------------------------------------------------------------------------


def _containing_function(flat_addr: int, functions: dict[int, FunctionInfo]) -> FunctionInfo | None:
    for f in functions.values():
        if f.flat_addr <= flat_addr < f.flat_addr + f.size:
            return f
    return None


def _parse_seg_off(s: str) -> tuple[int, int] | None:
    st = s.strip()
    if ":" not in st:
        return None
    lhs, rhs = st.split(":", 1)
    lhs = lhs.strip()
    rhs = rhs.strip()
    if not lhs or not rhs or lhs.upper() == "DS":
        return None
    try:
        return int(lhs, 16) & 0xFFFF, int(rhs, 16) & 0xFFFF
    except ValueError:
        return None


def _resolve_func_selector(
    program: FlattenedProgram,
    functions: dict[int, FunctionInfo],
    selector: str,
) -> FunctionInfo | None:
    s = selector.strip()
    segoff = _parse_seg_off(s)
    if segoff is not None:
        faddr, _kind = program.resolve_seg_off_to_flat(segoff[0], segoff[1])
        if faddr is not None:
            if faddr in functions:
                return functions[faddr]
            fn = _containing_function(faddr, functions)
            if fn is not None:
                return fn

    try:
        addr = int(s, 16) if s.lower().startswith("0x") else int(s)
        if addr in functions:
            return functions[addr]
        fn = _containing_function(addr, functions)
        if fn is not None:
            return fn
    except ValueError:
        pass

    s_low = s.lower()
    for f in functions.values():
        if f.name.lower() == s_low:
            return f
    for sym_name, sym_addr in program.flat_addr_by_symbol.items():
        if sym_name.lower() == s_low and sym_addr in functions:
            return functions[sym_addr]
    return None


def _resolve_addr_selector(
    program: FlattenedProgram,
    functions: dict[int, FunctionInfo],
    selector: str,
) -> int | None:
    s = selector.strip()
    segoff = _parse_seg_off(s)
    if segoff is not None:
        faddr, _ = program.resolve_seg_off_to_flat(segoff[0], segoff[1])
        if faddr is not None:
            return faddr
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        pass
    fn = _resolve_func_selector(program, functions, selector)
    return fn.flat_addr if fn is not None else None


def _build_call_graph(
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
) -> tuple[dict[int, set[int]], dict[int, set[int]]]:
    callees_of: dict[int, set[int]] = {fa: set() for fa in functions}
    callers_of: dict[int, set[int]] = {fa: set() for fa in functions}

    for xr in xref_db.xrefs:
        if xr.kind in ("call", "thunk_call", "jump") and xr.to_addr in functions:
            caller_fn = _containing_function(xr.from_addr, functions)
            if caller_fn is None:
                continue
            if xr.kind == "jump" and xr.to_addr == caller_fn.flat_addr:
                continue
            callees_of[caller_fn.flat_addr].add(xr.to_addr)
            callers_of[xr.to_addr].add(caller_fn.flat_addr)

    for fa, fn in functions.items():
        for callee_fa in fn.callees:
            if callee_fa in functions:
                callees_of[fa].add(callee_fa)
                callers_of[callee_fa].add(fa)

    return callees_of, callers_of


def _find_root_callers(
    target_addrs: set[int],
    callers_of: dict[int, set[int]],
    ep_flat: int | None,
    *,
    max_hops: int = 3,
    include_self_if_no_callers: bool = False,
) -> list[int]:
    roots: list[int] = []
    seen_roots: set[int] = set()

    def _add_root(addr: int) -> None:
        if addr not in seen_roots:
            seen_roots.add(addr)
            roots.append(addr)

    def _walk_up(cur: int, depth: int, path: set[int]) -> None:
        callers = sorted(callers_of.get(cur, set()))
        if not callers:
            if depth > 0 or include_self_if_no_callers or (ep_flat is not None and cur == ep_flat):
                _add_root(cur)
            return
        if depth >= max_hops or (ep_flat is not None and cur == ep_flat and depth > 0):
            _add_root(cur)
            return
        progressed = False
        for c in callers:
            if c not in path:
                progressed = True
                _walk_up(c, depth + 1, path | {c})
        if not progressed and depth > 0:
            _add_root(cur)

    for t in sorted(target_addrs):
        _walk_up(t, 0, {t})

    if ep_flat is not None and ep_flat in seen_roots:
        roots = [ep_flat] + [r for r in roots if r != ep_flat]
    return roots


def _expr_contains_const_any(expr: Expr, const_vals: set[int]) -> bool:
    if isinstance(expr, Const):
        return (expr.value & 0xFFFF) in const_vals
    if isinstance(expr, UnaryOp):
        return _expr_contains_const_any(expr.operand, const_vals)
    if isinstance(expr, BinOp):
        return _expr_contains_const_any(expr.left, const_vals) or _expr_contains_const_any(expr.right, const_vals)
    if isinstance(expr, MemLoad):
        return _expr_contains_const_any(expr.addr, const_vals)
    if isinstance(expr, RegPair):
        return _expr_contains_const_any(expr.high, const_vals) or _expr_contains_const_any(expr.low, const_vals)
    if isinstance(expr, CallExpr):
        return any(_expr_contains_const_any(a, const_vals) for a in expr.args)
    return False


def _stmt_references_const(st: Any, const_vals: set[int]) -> bool:
    if isinstance(st, Assign):
        return _expr_contains_const_any(st.expr, const_vals)
    if isinstance(st, MemStore):
        return _expr_contains_const_any(st.addr, const_vals) or _expr_contains_const_any(st.value, const_vals)
    if isinstance(st, CallStmt):
        return _expr_contains_const_any(st.call, const_vals)
    if isinstance(st, ReturnStmt) and st.value is not None:
        return _expr_contains_const_any(st.value, const_vals)
    if isinstance(st, CondJump):
        return _expr_contains_const_any(st.cond, const_vals)
    if isinstance(st, SwitchJump):
        return _expr_contains_const_any(st.expr, const_vals)
    return False


def solve_path_to_target(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    target_selector: str,
    *,
    entry_selector: str | None = None,
    max_paths: int = 64,
) -> dict[str, Any]:
    """Solve inter-procedural symbolic path constraints from entry to `target_selector`."""
    ds_sym_map = _ds_symbol_map(program)
    written_offs = _written_data_offsets(xref_db, program)
    ir_cache: dict[int, IRFunction] = {}

    def _get_ir(fa: int) -> IRFunction:
        if fa not in ir_cache:
            ir_cache[fa] = optimize_ir(lift_function(program, xref_db, functions, functions[fa]))
        return ir_cache[fa]

    # 1. Resolve target specification
    target_label = target_selector
    target_func_addr: int | None = None
    target_sites: dict[int, set[int]] = {}  # fn_flat -> set of target block_addrs
    target_const_offs: set[int] = set()

    if target_selector.strip().lower().startswith("string:"):
        substr = target_selector.split(":", 1)[1].strip()
        sub_low = substr.lower()
        matched_strs = [s for s in xref_db.strings.values() if sub_low in s.value.lower()]
        if not matched_strs:
            raise ValueError(f"No string matching {substr!r} found in XRefDatabase")
        target_label = f'string:"{matched_strs[0].value}"'
        target_const_offs = {s.data_offset & 0xFFFF for s in matched_strs}
        for s in matched_strs:
            for xr in xref_db.xrefs_to(s.flat_addr):
                fn = _containing_function(xr.from_addr, functions)
                if fn is None:
                    continue
                ir_fn = _get_ir(fn.flat_addr)
                cand_blocks = [b for b in ir_fn.ordered_addrs if b <= xr.from_addr]
                b_addr = cand_blocks[-1] if cand_blocks else ir_fn.entry_addr
                target_sites.setdefault(fn.flat_addr, set()).add(b_addr)
        # Also scan IR statements in case strings were loaded via folded Const without direct xref
        if not target_sites:
            for fa in functions:
                ir_fn = _get_ir(fa)
                for b_addr, bb in ir_fn.blocks.items():
                    if any(_stmt_references_const(st, target_const_offs) for st in bb.stmts):
                        target_sites.setdefault(fa, set()).add(b_addr)
    else:
        resolved_addr = _resolve_addr_selector(program, functions, target_selector)
        if resolved_addr is None:
            raise ValueError(f"Target {target_selector!r} not found")
        if resolved_addr in functions:
            target_func_addr = resolved_addr
            target_label = functions[resolved_addr].name
        else:
            fn = _containing_function(resolved_addr, functions)
            if fn is None:
                raise ValueError(f"Target address 0x{resolved_addr:08X} does not belong to any known function")
            ir_fn = _get_ir(fn.flat_addr)
            cand_blocks = [b for b in ir_fn.ordered_addrs if b <= resolved_addr]
            b_addr = cand_blocks[-1] if cand_blocks else ir_fn.entry_addr
            target_sites.setdefault(fn.flat_addr, set()).add(b_addr)
            target_label = f"{fn.name}@0x{resolved_addr:08X}"

    # 2. Build call graph & determine reachable roots
    callees_of, callers_of = _build_call_graph(xref_db, functions)
    ep_flat = program.overlay_flat_addr(None, program.image.entry_point.offset)
    if ep_flat not in functions:
        ep_flat = None

    seed_fns = {target_func_addr} if target_func_addr is not None else set(target_sites.keys())
    can_reach_target: set[int] = set(seed_fns)
    rev_q = deque(seed_fns)
    while rev_q:
        cur = rev_q.popleft()
        for caller in callers_of.get(cur, set()):
            if caller not in can_reach_target:
                can_reach_target.add(caller)
                rev_q.append(caller)

    entry_fn: FunctionInfo | None = None
    if entry_selector is not None:
        entry_fn = _resolve_func_selector(program, functions, entry_selector)
        if entry_fn is None:
            raise ValueError(f"Entry function {entry_selector!r} not found")
        entry_label: str | None = entry_fn.name
        root_addrs = [entry_fn.flat_addr] if entry_fn.flat_addr in can_reach_target else []
    else:
        allow_self = (target_func_addr is None) and (ep_flat is None or len(functions) == 1)
        root_addrs = _find_root_callers(
            seed_fns,
            callers_of,
            ep_flat,
            max_hops=3,
            include_self_if_no_callers=allow_self,
        )
        if not root_addrs and target_func_addr is not None and len(functions) == 1 and ep_flat is None:
            root_addrs = [target_func_addr]
        entry_label = ", ".join(functions[r].name for r in root_addrs) if root_addrs else None

    if not root_addrs:
        return {
            "target": target_label,
            "entry": entry_label,
            "reachable_symbolically": False,
            "feasible_count": 0,
            "infeasible_paths_pruned": 0,
            "feasible_paths": [],
        }

    # Precompute blocks inside each function in `can_reach_target` that can reach target calls/sites
    name_to_addr: dict[str, int] = {fn.name.lower(): fa for fa, fn in functions.items()}

    def _call_target_addr(call: CallExpr) -> int | None:
        if call.target_flat_addr is not None:
            return call.target_flat_addr
        return name_to_addr.get(call.target_name.lower())

    can_reach_blocks_cache: dict[int, set[int]] = {}

    def _blocks_reaching_target(fn_addr: int) -> set[int]:
        if fn_addr in can_reach_blocks_cache:
            return can_reach_blocks_cache[fn_addr]
        ir_fn = _get_ir(fn_addr)
        goal_blocks: set[int] = set(target_sites.get(fn_addr, set()))
        for b_addr, bb in ir_fn.blocks.items():
            for st in bb.stmts:
                calls_here: list[CallExpr] = []
                if isinstance(st, CallStmt):
                    calls_here.append(st.call)
                elif isinstance(st, Assign) and isinstance(st.expr, CallExpr):
                    calls_here.append(st.expr)
                for c in calls_here:
                    ca = _call_target_addr(c)
                    if ca is not None and ca in can_reach_target:
                        goal_blocks.add(b_addr)
        reach = set(goal_blocks)
        bq = deque(goal_blocks)
        while bq:
            cur_b = bq.popleft()
            bb = ir_fn.blocks.get(cur_b)
            if bb is None:
                continue
            for p_b in bb.preds:
                if p_b not in reach:
                    reach.add(p_b)
                    bq.append(p_b)
        can_reach_blocks_cache[fn_addr] = reach
        return reach

    # 3. Inter-procedural bounded symbolic search
    feasible_paths: list[dict[str, Any]] = []
    seen_path_sigs: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    infeasible_pruned = 0
    max_call_depth = 12
    max_loop_visits = 2

    def _explore_from_block(
        fn_addr: int,
        block_addr: int,
        stmt_idx: int,
        state: SymbolicState,
        call_chain: list[str],
        call_stack_addrs: list[int],
        cont_stack: list[tuple[int, int, int, dict[str, SymExpr], str | None]],
    ) -> None:
        """Explore inter-procedurally toward target.

        `cont_stack` entries: `(caller_fn_addr, ret_block_addr, next_stmt_idx, saved_frame_bindings, assign_target)`
        """
        nonlocal infeasible_pruned
        if len(feasible_paths) >= max_paths:
            return

        ir_fn = _get_ir(fn_addr)
        if block_addr not in ir_fn.blocks:
            return

        # Track per-frame block visits on a fresh key `(len(call_stack_addrs), block_addr)` or local counter
        if stmt_idx == 0:
            visit_key = (len(call_stack_addrs) << 32) | (block_addr & 0xFFFFFFFF)
            visits = state.visited_blocks.get(visit_key, 0)
            if visits >= max_loop_visits:
                return
            state = state.clone()
            state.visited_blocks[visit_key] = visits + 1
        else:
            state = state.clone()

        bb = ir_fn.blocks[block_addr]

        # Check block-level site targets (e.g. "string:...")
        is_site_block = (
            target_func_addr is None
            and fn_addr in target_sites
            and block_addr in target_sites[fn_addr]
        )

        # If target is the entry function itself (`call_chain == [target]` on initial block)
        if target_func_addr is not None and fn_addr == target_func_addr and stmt_idx == 0 and len(call_chain) == 1:
            witness = solve_constraints(state.path_preds, state.str_constraints)
            if witness is not None:
                sig = (tuple(call_chain), tuple(state.conditions_log))
                if sig not in seen_path_sigs:
                    seen_path_sigs.add(sig)
                    feasible_paths.append(
                        {
                            "call_chain": list(call_chain),
                            "conditions": list(state.conditions_log),
                            "witness_inputs": witness,
                        }
                    )
            else:
                infeasible_pruned += 1
            return

        reach_blocks = _blocks_reaching_target(fn_addr)
        if block_addr not in reach_blocks and not cont_stack:
            return

        for idx in range(stmt_idx, len(bb.stmts)):
            if len(feasible_paths) >= max_paths:
                return
            st = bb.stmts[idx]

            # If this is a string/address site block, check if this statement hits the site (or end of non-branch stmts)
            if is_site_block and (
                (target_const_offs and _stmt_references_const(st, target_const_offs))
                or (not target_const_offs and idx == 0)
            ):
                witness = solve_constraints(state.path_preds, state.str_constraints)
                if witness is not None:
                    sig = (tuple(call_chain), tuple(state.conditions_log))
                    if sig not in seen_path_sigs:
                        seen_path_sigs.add(sig)
                        feasible_paths.append(
                            {
                                "call_chain": list(call_chain),
                                "conditions": list(state.conditions_log),
                                "witness_inputs": witness,
                            }
                        )
                else:
                    infeasible_pruned += 1
                return

            if isinstance(st, ReturnStmt):
                ret_sym = (
                    _expr_to_sym(st.value, state, program, xref_db, functions, ds_sym_map)
                    if st.value is not None
                    else None
                )
                if cont_stack:
                    caller_fa, ret_b, ret_sidx, saved_frame, dst_reg = cont_stack[-1]
                    # Restore caller's local/arg bindings and propagate callee return value
                    for k in list(state.regs.keys()):
                        if k.startswith(("arg_", "local_", "static_link")):
                            del state.regs[k]
                    state.regs.update(saved_frame)
                    if dst_reg is not None and ret_sym is not None:
                        _sync_subregs_sym(dst_reg, ret_sym, state)
                    _explore_from_block(
                        caller_fa,
                        ret_b,
                        ret_sidx,
                        state,
                        call_chain[:-1],
                        call_stack_addrs[:-1],
                        cont_stack[:-1],
                    )
                return

            if isinstance(st, Jump):
                _explore_from_block(
                    fn_addr, st.target, 0, state, call_chain, call_stack_addrs, cont_stack
                )
                return

            if isinstance(st, CondJump):
                sym_cond = _expr_to_sym(st.cond, state, program, xref_db, functions, ds_sym_map)
                # True branch
                if st.true_target in reach_blocks or cont_stack:
                    t_state = state.clone()
                    _add_branch_predicate(t_state, sym_cond, program, xref_db, ds_sym_map, written_offs)
                    if solve_constraints(t_state.path_preds, t_state.str_constraints) is None:
                        if st.true_target in reach_blocks:
                            infeasible_pruned += 1
                    else:
                        _explore_from_block(
                            fn_addr, st.true_target, 0, t_state, call_chain, call_stack_addrs, cont_stack
                        )

                # False branch
                if st.false_target in reach_blocks or cont_stack:
                    f_state = state.clone()
                    _add_branch_predicate(f_state, negate_sym_expr(sym_cond), program, xref_db, ds_sym_map, written_offs)
                    if solve_constraints(f_state.path_preds, f_state.str_constraints) is None:
                        if st.false_target in reach_blocks:
                            infeasible_pruned += 1
                    else:
                        _explore_from_block(
                            fn_addr, st.false_target, 0, f_state, call_chain, call_stack_addrs, cont_stack
                        )
                return

            if isinstance(st, SwitchJump):
                sym_sw = _expr_to_sym(st.expr, state, program, xref_db, functions, ds_sym_map)
                for cval, tgt in st.cases:
                    if tgt not in reach_blocks and not cont_stack:
                        continue
                    c_state = state.clone()
                    _add_branch_predicate(
                        c_state,
                        _simplify_sym_bin("==", sym_sw, SymConst(cval, size=2), signed=True),
                        program,
                        xref_db,
                        ds_sym_map,
                        written_offs,
                    )
                    if solve_constraints(c_state.path_preds, c_state.str_constraints) is None:
                        if tgt in reach_blocks:
                            infeasible_pruned += 1
                    else:
                        _explore_from_block(
                            fn_addr, tgt, 0, c_state, call_chain, call_stack_addrs, cont_stack
                        )
                if st.default_target is not None and (st.default_target in reach_blocks or cont_stack):
                    d_state = state.clone()
                    for cval, _ in st.cases:
                        _add_branch_predicate(
                            d_state,
                            _simplify_sym_bin("!=", sym_sw, SymConst(cval, size=2), signed=True),
                            program,
                            xref_db,
                            ds_sym_map,
                            written_offs,
                        )
                    if solve_constraints(d_state.path_preds, d_state.str_constraints) is None:
                        if st.default_target in reach_blocks:
                            infeasible_pruned += 1
                    else:
                        _explore_from_block(
                            fn_addr, st.default_target, 0, d_state, call_chain, call_stack_addrs, cont_stack
                        )
                return

            # Check CallStmt / Assign(..., CallExpr) for reaching target or stepping into intermediate callee
            call_expr: CallExpr | None = None
            assign_target: str | None = None
            if isinstance(st, CallStmt):
                call_expr = st.call
            elif isinstance(st, Assign) and isinstance(st.expr, CallExpr):
                call_expr = st.expr
                assign_target = st.target

            if call_expr is not None:
                c_addr = _call_target_addr(call_expr)
                if target_func_addr is not None and c_addr == target_func_addr:
                    witness = solve_constraints(state.path_preds, state.str_constraints)
                    if witness is not None:
                        new_chain = [*call_chain, functions[target_func_addr].name]
                        sig = (tuple(new_chain), tuple(state.conditions_log))
                        if sig not in seen_path_sigs:
                            seen_path_sigs.add(sig)
                            feasible_paths.append(
                                {
                                    "call_chain": new_chain,
                                    "conditions": list(state.conditions_log),
                                    "witness_inputs": witness,
                                }
                            )
                    else:
                        infeasible_pruned += 1
                    # Continue along caller in case later statements also matter
                    _exec_non_terminal_stmt(st, state, program, xref_db, functions, ds_sym_map)
                    continue

                if (
                    c_addr is not None
                    and c_addr in can_reach_target
                    and c_addr in functions
                    and c_addr not in call_stack_addrs
                    and len(call_stack_addrs) < max_call_depth
                ):
                    callee_fn = functions[c_addr]
                    callee_ir = _get_ir(c_addr)
                    arg_syms = [
                        _expr_to_sym(a, state, program, xref_db, functions, ds_sym_map)
                        for a in call_expr.args
                    ]
                    saved_frame = {
                        k: v for k, v in state.regs.items() if k.startswith(("arg_", "local_", "static_link"))
                    }
                    in_state = state.clone()
                    for k in list(in_state.regs.keys()):
                        if k.startswith(("arg_", "local_", "static_link")):
                            del in_state.regs[k]
                    param_info_by_name = {p.name: p for p in callee_fn.params}
                    for p_idx, (pname, ptype) in enumerate(callee_ir.param_names):
                        if p_idx < len(arg_syms):
                            in_state.regs[pname] = arg_syms[p_idx]
                        else:
                            pinfo = param_info_by_name.get(pname)
                            sz = pinfo.size if pinfo else 2
                            in_state.regs[pname] = SymVar(pname, size=sz, signed=not ptype.startswith("uint"), source_kind="arg")

                    _explore_from_block(
                        c_addr,
                        callee_ir.entry_addr,
                        0,
                        in_state,
                        [*call_chain, callee_fn.name],
                        [*call_stack_addrs, c_addr],
                        [*cont_stack, (fn_addr, block_addr, idx + 1, saved_frame, assign_target)],
                    )
                    return

            _exec_non_terminal_stmt(st, state, program, xref_db, functions, ds_sym_map)

        # If site block didn't match an individual statement (e.g. XREF inside block without matching Const)
        if is_site_block:
            witness = solve_constraints(state.path_preds, state.str_constraints)
            if witness is not None:
                sig = (tuple(call_chain), tuple(state.conditions_log))
                if sig not in seen_path_sigs:
                    seen_path_sigs.add(sig)
                    feasible_paths.append(
                        {
                            "call_chain": list(call_chain),
                            "conditions": list(state.conditions_log),
                            "witness_inputs": witness,
                        }
                    )
            else:
                infeasible_pruned += 1
            return

        if bb.succs:
            _explore_from_block(
                fn_addr, bb.succs[0], 0, state, call_chain, call_stack_addrs, cont_stack
            )
        elif cont_stack:
            caller_fa, ret_b, ret_sidx, saved_frame, dst_reg = cont_stack[-1]
            for k in list(state.regs.keys()):
                if k.startswith(("arg_", "local_", "static_link")):
                    del state.regs[k]
            state.regs.update(saved_frame)
            if dst_reg is not None and "ax" in state.regs:
                _sync_subregs_sym(dst_reg, state.regs["ax"], state)
            _explore_from_block(
                caller_fa,
                ret_b,
                ret_sidx,
                state,
                call_chain[:-1],
                call_stack_addrs[:-1],
                cont_stack[:-1],
            )

    for root_fa in root_addrs:
        if len(feasible_paths) >= max_paths:
            break
        root_ir = _get_ir(root_fa)
        init_s = _init_state_for_function(root_ir)
        _explore_from_block(
            root_fa,
            root_ir.entry_addr,
            0,
            init_s,
            [functions[root_fa].name],
            [root_fa],
            [],
        )

    return {
        "target": target_label,
        "entry": entry_label,
        "reachable_symbolically": len(feasible_paths) > 0,
        "feasible_count": len(feasible_paths),
        "infeasible_paths_pruned": infeasible_pruned,
        "feasible_paths": feasible_paths,
    }


def _has_opaque_call_or_mem(e: SymExpr) -> bool:
    if isinstance(e, (SymCall, SymMem)):
        return True
    if isinstance(e, SymUnary):
        return _has_opaque_call_or_mem(e.operand)
    if isinstance(e, SymBin):
        return _has_opaque_call_or_mem(e.left) or _has_opaque_call_or_mem(e.right)
    if isinstance(e, SymRegPair):
        return _has_opaque_call_or_mem(e.high) or _has_opaque_call_or_mem(e.low)
    return False


def _coerce_return(val: int, return_type: str) -> int:
    if return_type == "uint8_t":
        return _to_u8(val)
    if return_type == "int8_t":
        return _to_i8(val)
    if return_type == "uint16_t":
        return _to_u16(val)
    if return_type == "int32_t":
        return _to_i32(val)
    if return_type == "uint32_t":
        return _to_u32(val)
    return _to_i16(val)


def extract_decision_table(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    func_selector: str,
    *,
    max_paths: int = 64,
) -> dict[str, Any]:
    """Symbolically extract a complete, feasibility-pruned business decision table for `func_selector`."""
    fn = _resolve_func_selector(program, functions, func_selector)
    if fn is None:
        raise ValueError(f"Function {func_selector!r} not found")

    ir_func = optimize_ir(lift_function(program, xref_db, functions, fn))
    path_results, infeasible_pruned, truncated = explore_function_paths(
        program,
        xref_db,
        functions,
        ir_func,
        max_loop_visits=2,
        max_paths=max_paths,
    )

    rules: list[dict[str, Any]] = []
    for state, ret_sym in path_results:
        hint_vars = collect_sym_vars(ret_sym) if ret_sym is not None else []
        witness = solve_constraints(state.path_preds, state.str_constraints, vars_hint=hint_vars)
        if witness is None:
            infeasible_pruned += 1
            continue

        int_env = {k: v for k, v in witness.items() if isinstance(v, int)}
        if ret_sym is None:
            ret_formula = "void"
            witness_ret: int | str | None = None
        else:
            ret_formula = format_sym_expr(ret_sym)
            if not _has_opaque_call_or_mem(ret_sym):
                raw_ret = eval_sym_expr(ret_sym, int_env)
                witness_ret = _coerce_return(raw_ret, fn.return_type)
            else:
                witness_ret = ret_formula

        rules.append(
            {
                "rule_id": len(rules) + 1,
                "conditions": list(state.conditions_log),
                "ds_writes": list(state.ds_writes),
                "calls": list(state.calls),
                "return_formula": ret_formula,
                "witness_inputs": witness,
                "witness_return": witness_ret,
            }
        )

    return {
        "function": fn.name,
        "flat_addr": f"0x{fn.flat_addr:08X}",
        "provenance": fn.provenance(),
        "rule_count": len(rules),
        "infeasible_paths_pruned": infeasible_pruned,
        "truncated": truncated,
        "rules": rules,
    }


def render_decision_table_markdown(report: dict[str, Any]) -> str:
    """Render an extracted decision table report as a Markdown table."""
    lines = [
        f"# Decision Table: `{report['function']}`",
        "",
        f"- **Flat Address:** `{report.get('flat_addr', '')}`",
        f"- **Provenance:** `{report.get('provenance', '')}`",
        f"- **Rules:** `{report['rule_count']}` (infeasible paths pruned: `{report['infeasible_paths_pruned']}`)",
        "",
        "| Rule | Conditions | DS Writes | Calls | Return Formula | Witness Inputs | Witness Return |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    def _esc(s: str) -> str:
        return s.replace("|", "\\|")

    for rule in report.get("rules", []):
        conds = " AND ".join(rule["conditions"]) if rule.get("conditions") else "unconditional"
        writes = "; ".join(f"{dst} = {val}" for dst, val in rule.get("ds_writes", [])) or "-"
        calls = ", ".join(rule.get("calls", [])) or "-"
        ret_f = str(rule.get("return_formula", ""))
        w_in = ", ".join(f"{k}={v}" for k, v in rule.get("witness_inputs", {}).items()) or "-"
        w_ret = "void" if rule.get("witness_return") is None else str(rule["witness_return"])
        lines.append(
            f"| {rule['rule_id']} | {_esc(conds)} | {_esc(writes)} | {_esc(calls)} | {_esc(ret_f)} | {_esc(w_in)} | {_esc(w_ret)} |"
        )
    return "\n".join(lines) + "\n"


def render_decision_table_csv(report: dict[str, Any]) -> str:
    """Render an extracted decision table report as CSV text."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        ["rule_id", "conditions", "ds_writes", "calls", "return_formula", "witness_inputs", "witness_return"]
    )
    for rule in report.get("rules", []):
        conds = " AND ".join(rule["conditions"]) if rule.get("conditions") else "unconditional"
        writes = "; ".join(f"{dst} = {val}" for dst, val in rule.get("ds_writes", []))
        calls = ", ".join(rule.get("calls", []))
        w_in = ", ".join(f"{k}={v}" for k, v in rule.get("witness_inputs", {}).items())
        w_ret = "" if rule.get("witness_return") is None else str(rule["witness_return"])
        writer.writerow(
            [
                rule["rule_id"],
                conds,
                writes,
                calls,
                rule.get("return_formula", ""),
                w_in,
                w_ret,
            ]
        )
    return buf.getvalue()
