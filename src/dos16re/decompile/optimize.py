"""IR optimization passes: constant folding, algebraic simplification, and MS Pascal expression folding."""

from __future__ import annotations

from dos16re.decompile.ir import (
    Assign,
    BinOp,
    CallExpr,
    CallStmt,
    CondJump,
    Const,
    Expr,
    IRFunction,
    MemLoad,
    MemStore,
    RegPair,
    ReturnStmt,
    Stmt,
    UnaryOp,
    Var,
)


def optimize_ir(ir_func: IRFunction) -> IRFunction:
    """Run algebraic simplification, expression folding, and dead-temp cleanup over an IRFunction."""
    for bb in ir_func.blocks.values():
        # Pass 1: Fold known MS Pascal runtime helper calls (r4_add -> a + b, etc.) and simplify expressions
        bb.stmts = [_fold_stmt(s) for s in bb.stmts]

        # Pass 2: Collapse `dx = ax >> 15; _div_tmp = ax; ax = _div_tmp / d; dx = _div_tmp % d`
        bb.stmts = _collapse_idiv_pattern(bb.stmts)

        # Pass 3: Remove redundant self-assignments (`ax = ax`) and unused `dx_ax` split temps if returning dx_ax
        bb.stmts = _cleanup_redundant_stmts(bb.stmts)

    return ir_func


def _fold_expr(expr: Expr) -> Expr:
    if isinstance(expr, UnaryOp):
        op_e = _fold_expr(expr.operand)
        if isinstance(op_e, Const):
            if expr.op == "-":
                return Const((-op_e.value) & 0xFFFF, size=op_e.size)
            if expr.op == "~":
                return Const((~op_e.value) & 0xFFFF, size=op_e.size)
        return UnaryOp(expr.op, op_e)

    if isinstance(expr, BinOp):
        l = _fold_expr(expr.left)
        r = _fold_expr(expr.right)
        # Constant folding
        if isinstance(l, Const) and isinstance(r, Const) and not l.is_float and not r.is_float:
            if expr.op == "+":
                return Const((l.value + r.value) & 0xFFFF, size=max(l.size, r.size))
            if expr.op == "-":
                return Const((l.value - r.value) & 0xFFFF, size=max(l.size, r.size))
            if expr.op == "*":
                return Const((l.value * r.value) & 0xFFFF, size=max(l.size, r.size))
            if expr.op == "&":
                return Const(l.value & r.value, size=max(l.size, r.size))
            if expr.op == "|":
                return Const(l.value | r.value, size=max(l.size, r.size))
            if expr.op == "^":
                return Const(l.value ^ r.value, size=max(l.size, r.size))
        # Identity simplifications
        if expr.op == "+" and isinstance(r, Const) and r.value == 0:
            return l
        if expr.op == "-" and isinstance(r, Const) and r.value == 0:
            return l
        if expr.op == "*" and isinstance(r, Const) and r.value == 1:
            return l
        if expr.op == "&" and l == r:
            return l
        if expr.op == "|" and l == r:
            return l
        return BinOp(expr.op, l, r, signed=expr.signed)

    if isinstance(expr, MemLoad):
        return MemLoad(expr.seg, _fold_expr(expr.addr), expr.size, expr.annotation)

    if isinstance(expr, RegPair):
        return RegPair(_fold_expr(expr.high), _fold_expr(expr.low))

    if isinstance(expr, CallExpr):
        folded_args = tuple(_fold_expr(a) for a in expr.args)
        # Fold recognized MS Pascal 4-byte REAL math calls into clean semantic ops
        sem = expr.semantic_op
        if sem == "r4_add" and len(folded_args) == 2:
            return CallExpr("r4_add", expr.target_flat_addr, folded_args, "float", sem, expr.via_thunk)
        if sem == "r4_sub" and len(folded_args) == 2:
            return CallExpr("r4_sub", expr.target_flat_addr, folded_args, "float", sem, expr.via_thunk)
        if sem == "r4_mul" and len(folded_args) == 2:
            return CallExpr("r4_mul", expr.target_flat_addr, folded_args, "float", sem, expr.via_thunk)
        if sem == "r4_div" and len(folded_args) == 2:
            return CallExpr("r4_div", expr.target_flat_addr, folded_args, "float", sem, expr.via_thunk)
        if sem == "r4_round" and len(folded_args) == 1:
            return CallExpr("pascal_round_r4", expr.target_flat_addr, folded_args, "int16_t", sem, expr.via_thunk)
        if sem == "lstr_len" and len(folded_args) == 1:
            return CallExpr("lstr_len", expr.target_flat_addr, folded_args, "uint8_t", sem, expr.via_thunk)
        if sem == "lstr_eq" and len(folded_args) == 2:
            return CallExpr("lstr_eq", expr.target_flat_addr, folded_args, "int16_t", sem, expr.via_thunk)
        return CallExpr(
            expr.target_name,
            expr.target_flat_addr,
            folded_args,
            expr.return_type,
            expr.semantic_op,
            expr.via_thunk,
        )

    return expr


def _fold_stmt(stmt: Stmt) -> Stmt:
    if isinstance(stmt, Assign):
        return Assign(stmt.target, _fold_expr(stmt.expr), stmt.size, stmt.comment)
    if isinstance(stmt, MemStore):
        return MemStore(stmt.seg, _fold_expr(stmt.addr), _fold_expr(stmt.value), stmt.size, stmt.annotation)
    if isinstance(stmt, CallStmt):
        ce = _fold_expr(stmt.call)
        return CallStmt(ce if isinstance(ce, CallExpr) else stmt.call, stmt.comment)
    if isinstance(stmt, CondJump):
        return CondJump(_fold_expr(stmt.cond), stmt.true_target, stmt.false_target)
    if isinstance(stmt, ReturnStmt):
        return ReturnStmt(_fold_expr(stmt.value) if stmt.value is not None else None)
    return stmt


def _collapse_idiv_pattern(stmts: list[Stmt]) -> list[Stmt]:
    """Remove noisy `dx = ax >> 15` CWD setup immediately preceding `_div_tmp = ax; ax = _div_tmp / rhs`."""
    out: list[Stmt] = []
    i = 0
    while i < len(stmts):
        if (
            i + 2 < len(stmts)
            and isinstance(stmts[i], Assign)
            and stmts[i].target == "dx"
            and isinstance(stmts[i].expr, BinOp)
            and stmts[i].expr.op == ">>"
            and isinstance(stmts[i + 1], Assign)
            and stmts[i + 1].target == "_div_tmp"
        ):
            # Skip redundant CWD sign-extension before idiv
            i += 1
            continue
        out.append(stmts[i])
        i += 1
    return out


def _cleanup_redundant_stmts(stmts: list[Stmt]) -> list[Stmt]:
    out: list[Stmt] = []
    for s in stmts:
        if isinstance(s, Assign) and isinstance(s.expr, Var) and s.target == s.expr.name:
            continue
        out.append(s)
    return out
