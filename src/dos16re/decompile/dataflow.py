"""Intra-block register dataflow cleanup and dead-register pruning for lifted IR."""

from __future__ import annotations

from dos16re.decompile.ir import (
    Assign,
    BinOp,
    CallExpr,
    CallStmt,
    CondJump,
    Expr,
    IRFunction,
    Jump,
    MemLoad,
    MemStore,
    RegPair,
    ReturnStmt,
    Stmt,
    SwitchJump,
    UnaryOp,
    Var,
)

_ELIMINABLE_REGS: frozenset[str] = frozenset(
    {"ax", "bx", "cx", "dx", "si", "di", "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"}
)

# Registers implicitly read by CEvaluator call sites (`pass_regs` passes di/si/bx; bl/bh sync to bx).
_IMPLICIT_CALL_REGS: frozenset[str] = frozenset({"di", "si", "bx", "bl", "bh"})

_REG_ALIASES: dict[str, frozenset[str]] = {
    "ax": frozenset({"ax", "al", "ah", "dx_ax"}),
    "al": frozenset({"ax", "al", "ah", "dx_ax"}),
    "ah": frozenset({"ax", "al", "ah", "dx_ax"}),
    "dx_ax": frozenset({"ax", "al", "ah", "dx", "dl", "dh", "dx_ax"}),
    "bx": frozenset({"bx", "bl", "bh"}),
    "bl": frozenset({"bx", "bl", "bh"}),
    "bh": frozenset({"bx", "bl", "bh"}),
    "cx": frozenset({"cx", "cl", "ch"}),
    "cl": frozenset({"cx", "cl", "ch"}),
    "ch": frozenset({"cx", "cl", "ch"}),
    "dx": frozenset({"dx", "dl", "dh", "dx_ax"}),
    "dl": frozenset({"dx", "dl", "dh", "dx_ax"}),
    "dh": frozenset({"dx", "dl", "dh", "dx_ax"}),
    "si": frozenset({"si"}),
    "di": frozenset({"di"}),
}

_KNOWN_REGS: frozenset[str] = frozenset(
    {
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
        "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh",
        "dx_ax",
        "ds", "es", "ss", "cs", "fs", "gs",
        "st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7",
    }
)

_RETURN_REGS: tuple[str, ...] = ("ax", "dx_ax", "dx")


def _vars_read_in_expr(expr: Expr | None) -> set[str]:
    if expr is None:
        return set()
    if isinstance(expr, Var):
        return {expr.name}
    if isinstance(expr, UnaryOp):
        return _vars_read_in_expr(expr.operand)
    if isinstance(expr, BinOp):
        return _vars_read_in_expr(expr.left) | _vars_read_in_expr(expr.right)
    if isinstance(expr, MemLoad):
        return _vars_read_in_expr(expr.addr)
    if isinstance(expr, RegPair):
        return _vars_read_in_expr(expr.high) | _vars_read_in_expr(expr.low)
    if isinstance(expr, CallExpr):
        found: set[str] = set()
        for arg in expr.args:
            found |= _vars_read_in_expr(arg)
        return found
    return set()


def _vars_read_in_stmt(stmt: Stmt) -> set[str]:
    if isinstance(stmt, Assign):
        return _vars_read_in_expr(stmt.expr)
    if isinstance(stmt, MemStore):
        return _vars_read_in_expr(stmt.addr) | _vars_read_in_expr(stmt.value)
    if isinstance(stmt, CallStmt):
        return _vars_read_in_expr(stmt.call)
    if isinstance(stmt, CondJump):
        return _vars_read_in_expr(stmt.cond)
    if isinstance(stmt, SwitchJump):
        return _vars_read_in_expr(stmt.expr)
    if isinstance(stmt, ReturnStmt):
        return _vars_read_in_expr(stmt.value)
    return set()


def _vars_assigned_and_read_in_stmt(stmt: Stmt) -> set[str]:
    found = _vars_read_in_stmt(stmt)
    if isinstance(stmt, Assign):
        found.add(stmt.target)
    return found


def _expr_has_call(expr: Expr | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, CallExpr):
        return True
    if isinstance(expr, UnaryOp):
        return _expr_has_call(expr.operand)
    if isinstance(expr, BinOp):
        return _expr_has_call(expr.left) or _expr_has_call(expr.right)
    if isinstance(expr, MemLoad):
        return _expr_has_call(expr.addr)
    if isinstance(expr, RegPair):
        return _expr_has_call(expr.high) or _expr_has_call(expr.low)
    return False


def _stmt_has_call(stmt: Stmt) -> bool:
    if isinstance(stmt, CallStmt):
        return True
    if isinstance(stmt, Assign):
        return _expr_has_call(stmt.expr)
    if isinstance(stmt, MemStore):
        return _expr_has_call(stmt.addr) or _expr_has_call(stmt.value)
    if isinstance(stmt, CondJump):
        return _expr_has_call(stmt.cond)
    if isinstance(stmt, SwitchJump):
        return _expr_has_call(stmt.expr)
    if isinstance(stmt, ReturnStmt):
        return _expr_has_call(stmt.value)
    return False


def _expr_has_trapping_memload(expr: Expr | None) -> bool:
    """Return True if expr performs an 8-byte float64 MemLoad that may raise FpuTrapError."""
    if expr is None:
        return False
    if isinstance(expr, MemLoad):
        return expr.size == 8 or _expr_has_trapping_memload(expr.addr)
    if isinstance(expr, UnaryOp):
        return _expr_has_trapping_memload(expr.operand)
    if isinstance(expr, BinOp):
        return _expr_has_trapping_memload(expr.left) or _expr_has_trapping_memload(expr.right)
    if isinstance(expr, RegPair):
        return _expr_has_trapping_memload(expr.high) or _expr_has_trapping_memload(expr.low)
    if isinstance(expr, CallExpr):
        return any(_expr_has_trapping_memload(a) for a in expr.args)
    return False


def _clean_block_stmts(stmts: list[Stmt]) -> list[Stmt]:
    cur = list(stmts)
    while True:
        changed = False
        next_stmts: list[Stmt] = []
        n = len(cur)
        i = 0
        while i < n:
            st = cur[i]
            if isinstance(st, Assign) and st.target in _ELIMINABLE_REGS:
                # Drop redundant self-assignments (`r = r`)
                if isinstance(st.expr, Var) and st.expr.name == st.target:
                    changed = True
                    i += 1
                    continue

                aliases = _REG_ALIASES.get(st.target, frozenset({st.target}))
                dead_overwritten = False

                for j in range(i + 1, n):
                    sj = cur[j]
                    # Control-flow terminators leave the block, so register may be read downstream
                    if isinstance(sj, (CondJump, Jump, SwitchJump, ReturnStmt)):
                        break

                    if isinstance(sj, Assign) and sj.target == st.target:
                        sj_reads = _vars_read_in_expr(sj.expr)
                        if sj_reads & aliases:
                            break
                        if _expr_has_call(sj.expr) and st.target in _IMPLICIT_CALL_REGS:
                            break
                        dead_overwritten = True
                        break

                    # Intervening call may implicitly inspect/clobber registers via initial_regs
                    if _stmt_has_call(sj):
                        break

                    # Any read of any alias of st.target keeps st live
                    if _vars_read_in_stmt(sj) & aliases:
                        break

                if dead_overwritten:
                    if isinstance(st.expr, CallExpr):
                        next_stmts.append(CallStmt(st.expr, comment=st.comment))
                        changed = True
                        i += 1
                        continue
                    if not _expr_has_call(st.expr) and not _expr_has_trapping_memload(st.expr):
                        changed = True
                        i += 1
                        continue

            next_stmts.append(st)
            i += 1

        cur = next_stmts
        if not changed:
            break
    return cur


def clean_ir_dataflow(ir_func: IRFunction) -> IRFunction:
    """Eliminate intra-block dead register definitions and prune unused scratch registers."""
    orig_used_regs = set(ir_func.used_regs)

    for bb in ir_func.blocks.values():
        bb.stmts = _clean_block_stmts(bb.stmts)

    # Recompute used_regs from all surviving statements across all blocks
    param_names_set = {pname for pname, _ in ir_func.param_names}
    local_names_set = set(ir_func.used_locals.keys())
    declared_non_regs = param_names_set | local_names_set

    surviving_vars: set[str] = set()
    ret_vars: set[str] = set()
    for bb in ir_func.blocks.values():
        for st in bb.stmts:
            surviving_vars |= _vars_assigned_and_read_in_stmt(st)
            if isinstance(st, ReturnStmt) and st.value is not None:
                ret_vars |= _vars_read_in_expr(st.value)

    allowed_reg_names = orig_used_regs | _KNOWN_REGS
    new_used_regs = (surviving_vars & allowed_reg_names) - declared_non_regs

    if ir_func.info.return_type != "void":
        for r in _RETURN_REGS:
            if (r in orig_used_regs or r in ret_vars) and r not in declared_non_regs:
                new_used_regs.add(r)

    ir_func.used_regs = new_used_regs
    return ir_func
