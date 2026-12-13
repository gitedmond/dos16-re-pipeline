"""16-bit x86 / MS Pascal Intermediate Representation (IR) data structures."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dos16re.models import FunctionInfo


# --- IR Expressions ---

class Expr:
    """Base class for IR expressions."""


@dataclass(frozen=True)
class Const(Expr):
    value: int
    size: int = 2  # bytes: 1, 2, 4
    is_float: bool = False
    float_val: float | None = None


@dataclass(frozen=True)
class Var(Expr):
    name: str
    size: int = 2
    var_type: str = "int16_t"


@dataclass(frozen=True)
class UnaryOp(Expr):
    op: str  # "-", "~", "!", "sext16", "zext16", "sext32"
    operand: Expr


@dataclass(frozen=True)
class BinOp(Expr):
    op: str  # "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", "<=", ">", ">=", "u<", "u<=", "u>", "u>="
    left: Expr
    right: Expr
    signed: bool = True


@dataclass(frozen=True)
class MemLoad(Expr):
    seg: str  # "ds", "es", "ss", "cs"
    addr: Expr
    size: int = 2  # 1, 2, 4
    annotation: str = ""


@dataclass(frozen=True)
class CallExpr(Expr):
    target_name: str
    target_flat_addr: int | None
    args: tuple[Expr, ...]
    return_type: str = "int16_t"
    semantic_op: str | None = None
    via_thunk: bool = False


@dataclass(frozen=True)
class RegPair(Expr):
    """Explicit 32-bit 16:16 register pair (e.g., DX:AX or ES:DI)."""

    high: Expr
    low: Expr


# --- IR Statements ---

class Stmt:
    """Base class for IR statements."""


@dataclass
class Assign(Stmt):
    target: str
    expr: Expr
    size: int = 2
    comment: str = ""


@dataclass
class MemStore(Stmt):
    seg: str
    addr: Expr
    value: Expr
    size: int = 2
    annotation: str = ""


@dataclass
class CallStmt(Stmt):
    call: CallExpr
    comment: str = ""


@dataclass
class CondJump(Stmt):
    cond: Expr
    true_target: int
    false_target: int


@dataclass
class Jump(Stmt):
    target: int


@dataclass
class SwitchJump(Stmt):
    expr: Expr
    cases: list[tuple[int, int]]  # (case_value, target_flat_addr)
    default_target: int | None = None
    table_addr: int | None = None
    table_seg: str = "cs"


@dataclass
class ReturnStmt(Stmt):
    value: Expr | None = None


@dataclass
class CommentStmt(Stmt):
    text: str


# --- CFG / Function IR ---

@dataclass
class BasicBlock:
    start_addr: int
    stmts: list[Stmt] = field(default_factory=list)
    succs: list[int] = field(default_factory=list)
    preds: list[int] = field(default_factory=list)
    is_return: bool = False


@dataclass
class IRFunction:
    info: FunctionInfo
    entry_addr: int
    blocks: dict[int, BasicBlock] = field(default_factory=dict)
    ordered_addrs: list[int] = field(default_factory=list)
    used_regs: set[str] = field(default_factory=set)
    used_locals: dict[str, str] = field(default_factory=dict)  # name -> C type
    param_names: list[tuple[str, str]] = field(default_factory=list)  # (name, C type)
    extra_metadata: dict[str, Any] = field(default_factory=dict)
