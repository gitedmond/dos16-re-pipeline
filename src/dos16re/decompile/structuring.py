"""Control-flow graph (CFG) structuring into high-level if/else, while/do-while, and switch constructs."""

from __future__ import annotations

from dataclasses import dataclass, field

from dos16re.decompile.ir import (
    BasicBlock,
    BinOp,
    CondJump,
    Const,
    Expr,
    IRFunction,
    Jump,
    Stmt,
    SwitchJump,
    UnaryOp,
)


class StructNode:
    """Base class for structured high-level control-flow AST nodes."""


@dataclass
class SeqNode(StructNode):
    nodes: list[StructNode] = field(default_factory=list)


@dataclass
class StmtNode(StructNode):
    stmt: Stmt


@dataclass
class IfNode(StructNode):
    cond: Expr
    then_body: StructNode
    else_body: StructNode | None = None


@dataclass
class WhileNode(StructNode):
    cond: Expr
    body: StructNode


@dataclass
class DoWhileNode(StructNode):
    body: StructNode
    cond: Expr


@dataclass
class SwitchCase:
    value: int
    body: StructNode


@dataclass
class SwitchNode(StructNode):
    expr: Expr
    cases: list[SwitchCase]
    default_body: StructNode | None = None


@dataclass
class LabelNode(StructNode):
    addr: int


@dataclass
class GotoNode(StructNode):
    target: int


@dataclass
class BreakNode(StructNode):
    pass


def negate_cond(expr: Expr) -> Expr:
    """Return the logical negation of a comparison condition."""
    inv = {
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
    if isinstance(expr, BinOp) and expr.op in inv:
        return BinOp(inv[expr.op], expr.left, expr.right, signed=expr.signed)
    if isinstance(expr, UnaryOp) and expr.op == "!":
        return expr.operand
    return UnaryOp("!", expr)


def structure_cfg(ir_func: IRFunction) -> StructNode:
    """Structure an IRFunction CFG into high-level if/else, while, do-while, and switch nodes."""
    if not ir_func.ordered_addrs:
        return SeqNode([])

    blocks = ir_func.blocks
    order = ir_func.ordered_addrs
    pos_map = {addr: idx for idx, addr in enumerate(order)}

    # Identify back-edges (loop headers)
    loop_headers: set[int] = set()
    back_edges: dict[int, list[int]] = {}  # header -> [latch blocks]
    for addr in order:
        bb = blocks[addr]
        for s in bb.succs:
            if s in pos_map and pos_map[s] <= pos_map[addr]:
                loop_headers.add(s)
                back_edges.setdefault(s, []).append(addr)

    visited: set[int] = set()

    def _non_term_stmts(bb: BasicBlock) -> list[StructNode]:
        return [
            StmtNode(st)
            for st in bb.stmts
            if not isinstance(st, (CondJump, Jump, SwitchJump))
        ]

    def _emit_arm(arm_addr: int, arm_stop: set[int], outer_stop: set[int], *, loop_exit: int | None, loop_header: int | None) -> StructNode:
        """Emit one branch arm; if it jumps directly to an *outer* stop_at target (early exit), inline short return tail."""
        if arm_addr in outer_stop:
            tail = _try_inline_return_tail(arm_addr, blocks)
            if tail is not None:
                return tail
            return GotoNode(arm_addr)
        return _emit_region(arm_addr, arm_stop, loop_exit=loop_exit, loop_header=loop_header)

    def _emit_region(
        start_addr: int,
        stop_at: set[int],
        *,
        loop_exit: int | None = None,
        loop_header: int | None = None,
    ) -> StructNode:
        seq: list[StructNode] = []
        cur: int | None = start_addr

        while cur is not None and cur not in stop_at:
            if cur in visited:
                # Inline tiny shared epilogue/return blocks instead of emitting `goto`
                if cur in blocks and blocks[cur].is_return and len(blocks[cur].stmts) <= 2:
                    seq.extend(_non_term_stmts(blocks[cur]))
                    break
                seq.append(GotoNode(cur))
                break
            if cur not in blocks:
                break

            bb = blocks[cur]
            seq.append(LabelNode(cur))

            # 1. Check for `do { ... } while (cond)` self-loop or small backward-latch loop
            if cur in loop_headers and _is_do_while_loop(cur, blocks, pos_map):
                visited.add(cur)
                cond_j = bb.stmts[-1] if bb.stmts and isinstance(bb.stmts[-1], CondJump) else None
                if cond_j and cond_j.true_target == cur:
                    body = SeqNode(_non_term_stmts(bb))
                    seq.append(DoWhileNode(body=body, cond=cond_j.cond))
                    cur = cond_j.false_target
                    continue
                # Multi-block do-while whose latch jumps back to `cur`
                latch = back_edges[cur][0]
                latch_bb = blocks[latch]
                latch_cj = latch_bb.stmts[-1] if latch_bb.stmts and isinstance(latch_bb.stmts[-1], CondJump) else None
                if latch_cj and latch_cj.true_target == cur:
                    body_nodes: list[StructNode] = _non_term_stmts(bb)
                    if bb.succs:
                        nxt = bb.succs[0]
                        if nxt != cur and nxt != latch_cj.false_target:
                            body_nodes.append(
                                _emit_region(
                                    nxt,
                                    stop_at | {cur, latch_cj.false_target},
                                    loop_exit=latch_cj.false_target,
                                    loop_header=cur,
                                )
                            )
                    seq.append(DoWhileNode(body=SeqNode(body_nodes), cond=latch_cj.cond))
                    cur = latch_cj.false_target
                    continue

            # 2. Check for `while (cond) { ... }` header: CondJump exiting forward, latch jumping back to `cur`
            if cur in loop_headers and bb.stmts and isinstance(bb.stmts[-1], CondJump):
                cj = bb.stmts[-1]
                latches = set(back_edges.get(cur, []))
                t_in = _reaches_any(cj.true_target, latches, blocks, stop_at | {cur})
                f_in = _reaches_any(cj.false_target, latches, blocks, stop_at | {cur})
                if t_in != f_in:
                    visited.add(cur)
                    header_stmts = _non_term_stmts(bb)
                    if t_in:
                        loop_cond = cj.cond
                        body_start = cj.true_target
                        exit_addr = cj.false_target
                    else:
                        loop_cond = negate_cond(cj.cond)
                        body_start = cj.false_target
                        exit_addr = cj.true_target
                    body_node = _emit_region(
                        body_start,
                        stop_at | {cur, exit_addr},
                        loop_exit=exit_addr,
                        loop_header=cur,
                    )
                    if header_stmts:
                        # Header computes condition operands on every iteration -> `while (1) { header; if (!cond) break; body; }`
                        loop_body = SeqNode(
                            [
                                *header_stmts,
                                IfNode(cond=negate_cond(loop_cond), then_body=BreakNode(), else_body=None),
                                body_node,
                            ]
                        )
                        seq.append(WhileNode(cond=Const(1, size=2), body=loop_body))
                    else:
                        seq.append(WhileNode(cond=loop_cond, body=body_node))
                    cur = exit_addr
                    continue

            # 3a. Check for recovered jump-table switch (either bounds-check -> SwitchJump or direct SwitchJump)
            jt_res = _try_structure_jump_table_switch(cur, blocks, stop_at, visited, _emit_region)
            if jt_res is not None:
                prefix_stmts, sw_node, merge_addr = jt_res
                seq.extend(prefix_stmts)
                seq.append(sw_node)
                cur = merge_addr
                continue

            # 3b. Check for multi-way switch cascade (`cmp x, c1; je L1; cmp x, c2; je L2; ...`)
            sw_res = _try_structure_switch(cur, blocks, stop_at, visited, _emit_region)
            if sw_res is not None:
                prefix_stmts, sw_node, merge_addr = sw_res
                seq.extend(prefix_stmts)
                seq.append(sw_node)
                cur = merge_addr
                continue

            # 4. Normal block: emit statements
            visited.add(cur)
            seq.extend(_non_term_stmts(bb))

            if bb.is_return or not bb.stmts:
                if not bb.is_return and len(bb.succs) == 1:
                    nxt = bb.succs[0]
                    if nxt == loop_exit and loop_exit is not None:
                        seq.append(BreakNode())
                        break
                    cur = nxt
                    continue
                break

            last = bb.stmts[-1]
            if isinstance(last, Jump):
                tgt = last.target
                if tgt == loop_exit and loop_exit is not None:
                    seq.append(BreakNode())
                    break
                if tgt in stop_at:
                    break
                cur = tgt
                continue

            if isinstance(last, CondJump):
                t_addr = last.true_target
                f_addr = last.false_target

                merge = _find_merge_point(t_addr, f_addr, blocks, pos_map, stop_at)

                if merge == f_addr:
                    then_node = _emit_arm(t_addr, stop_at | {f_addr}, stop_at, loop_exit=loop_exit, loop_header=loop_header)
                    seq.append(IfNode(cond=last.cond, then_body=then_node, else_body=None))
                    cur = f_addr
                    continue
                elif merge == t_addr:
                    then_node = _emit_arm(f_addr, stop_at | {t_addr}, stop_at, loop_exit=loop_exit, loop_header=loop_header)
                    seq.append(IfNode(cond=negate_cond(last.cond), then_body=then_node, else_body=None))
                    cur = t_addr
                    continue
                elif merge is not None:
                    then_node = _emit_arm(t_addr, stop_at | {merge}, stop_at, loop_exit=loop_exit, loop_header=loop_header)
                    else_node = _emit_arm(f_addr, stop_at | {merge}, stop_at, loop_exit=loop_exit, loop_header=loop_header)
                    seq.append(IfNode(cond=last.cond, then_body=then_node, else_body=else_node))
                    cur = merge
                    continue
                else:
                    then_node = _emit_arm(t_addr, stop_at, stop_at, loop_exit=loop_exit, loop_header=loop_header)
                    else_node = _emit_arm(f_addr, stop_at, stop_at, loop_exit=loop_exit, loop_header=loop_header)
                    seq.append(IfNode(cond=last.cond, then_body=then_node, else_body=else_node))
                    break

            # Fallthrough single successor
            if len(bb.succs) == 1:
                nxt = bb.succs[0]
                if nxt == loop_exit and loop_exit is not None:
                    seq.append(BreakNode())
                    break
                cur = nxt
            else:
                break

        return SeqNode(seq) if len(seq) != 1 else seq[0]

    # Emit entry region and any unvisited blocks
    root = _emit_region(ir_func.entry_addr, set())

    # Emit any unvisited reachable/orphan blocks with explicit labels so nothing is silently dropped
    unvisited = [a for a in order if a not in visited]
    if unvisited:
        all_nodes: list[StructNode] = [root]
        for ua in unvisited:
            if ua not in visited:
                all_nodes.append(LabelNode(ua))
                all_nodes.append(_emit_region(ua, set()))
        root = SeqNode(all_nodes)

    # Guarantee every GotoNode target has a defined LabelNode (eliminating C99 undefined-label errors)
    return _ensure_goto_labels(root, ir_func)


def _try_inline_return_tail(start: int, blocks: dict[int, BasicBlock]) -> StructNode | None:
    """If `start` is a short straight-line tail (<= 2 blocks, <= 4 stmts) ending in Return, return its SeqNode."""
    nodes: list[StructNode] = []
    cur: int | None = start
    seen: set[int] = set()
    while cur is not None and len(seen) < 3:
        if cur in seen or cur not in blocks:
            return None
        seen.add(cur)
        bb = blocks[cur]
        if bb.stmts and isinstance(bb.stmts[-1], CondJump):
            return None
        for st in bb.stmts:
            if not isinstance(st, (CondJump, Jump)):
                nodes.append(StmtNode(st))
        if bb.is_return:
            return SeqNode(nodes) if len(nodes) != 1 else nodes[0]
        if len(bb.succs) == 1:
            cur = bb.succs[0]
        else:
            return None
    return None


def _is_do_while_loop(header: int, blocks: dict[int, BasicBlock], pos_map: dict[int, int]) -> bool:
    bb = blocks[header]
    if bb.stmts and isinstance(bb.stmts[-1], CondJump) and bb.stmts[-1].true_target == header:
        return True
    # Header has no conditional exit of its own, and a later block conditionally jumps back to header
    if not (bb.stmts and isinstance(bb.stmts[-1], CondJump)):
        for addr, cand in blocks.items():
            if pos_map.get(addr, -1) > pos_map.get(header, -1):
                if cand.stmts and isinstance(cand.stmts[-1], CondJump) and cand.stmts[-1].true_target == header:
                    return True
    return False


def _reaches_any(
    start: int,
    targets: set[int],
    blocks: dict[int, BasicBlock],
    blocked: set[int],
) -> bool:
    stack = [start]
    seen: set[int] = set()
    while stack:
        node = stack.pop()
        if node in targets:
            return True
        if node in seen or node in blocked or node not in blocks:
            continue
        seen.add(node)
        for s in blocks[node].succs:
            stack.append(s)
    return False


def _find_merge_point(
    a: int,
    b: int,
    blocks: dict[int, BasicBlock],
    pos_map: dict[int, int],
    stop_at: set[int],
) -> int | None:
    """Find the earliest common reachable block between two branch targets."""
    if a == b:
        return a

    def _reachable(start: int) -> set[int]:
        res: set[int] = set()
        stack = [start]
        while stack:
            n = stack.pop()
            if n in res or n not in blocks:
                continue
            res.add(n)
            if n in stop_at:
                continue
            for s in blocks[n].succs:
                if pos_map.get(s, -1) > pos_map.get(n, -1):
                    stack.append(s)
        return res

    ra = _reachable(a)
    rb = _reachable(b)
    common = ra & rb
    if not common:
        return None
    return min(common, key=lambda x: pos_map.get(x, 10**9))


def _try_structure_switch(
    start: int,
    blocks: dict[int, BasicBlock],
    stop_at: set[int],
    visited: set[int],
    emit_region_fn,
) -> tuple[SwitchNode, int | None] | None:
    """Detect a 3+ branch equality dispatch cascade on the same expression and lift it into a `switch`."""
    chain: list[tuple[int, int, int]] = []  # (cmp_block_addr, case_val, case_target)
    cur = start
    switch_expr: Expr | None = None
    default_block: int | None = None
    chain_blocks: list[int] = []

    while cur in blocks and cur not in visited and cur not in stop_at:
        bb = blocks[cur]
        non_term = [s for s in bb.stmts if not isinstance(s, (CondJump, Jump))]
        # First block may have setup statements, subsequent cascade blocks must only test
        if chain and non_term:
            break
        if not bb.stmts or not isinstance(bb.stmts[-1], CondJump):
            break
        cj = bb.stmts[-1]
        if not (
            isinstance(cj.cond, BinOp)
            and cj.cond.op == "=="
            and isinstance(cj.cond.right, Const)
        ):
            break
        if switch_expr is None:
            switch_expr = cj.cond.left
        elif cj.cond.left != switch_expr:
            break
        chain.append((cur, cj.cond.right.value, cj.true_target))
        chain_blocks.append(cur)
        cur = cj.false_target
        default_block = cur

    if len(chain) < 3 or switch_expr is None:
        return None

    prefix_nodes = [
        StmtNode(s) for s in blocks[start].stmts if not isinstance(s, (CondJump, Jump))
    ]

    # Determine common merge target across cases (if they jump to a shared exit rather than returning)
    case_targets = [t for _, _, t in chain]
    all_targets = case_targets + ([default_block] if default_block is not None else [])
    exit_candidates: set[int] = set()
    for t in all_targets:
        if t in blocks and blocks[t].succs:
            for s in blocks[t].succs:
                exit_candidates.add(s)
    merge_addr = None
    if len(exit_candidates) == 1:
        merge_addr = next(iter(exit_candidates))

    for cb in chain_blocks:
        visited.add(cb)

    cases: list[SwitchCase] = []
    case_stop = stop_at | ({merge_addr} if merge_addr is not None else set())
    for _, val, tgt in chain:
        body = emit_region_fn(tgt, case_stop)
        cases.append(SwitchCase(value=val, body=body))

    def_body = None
    if default_block is not None and default_block != merge_addr and default_block not in stop_at:
        def_body = emit_region_fn(default_block, case_stop)

    return prefix_nodes, SwitchNode(expr=switch_expr, cases=cases, default_body=def_body), merge_addr


def _try_structure_jump_table_switch(
    start: int,
    blocks: dict[int, BasicBlock],
    stop_at: set[int],
    visited: set[int],
    emit_region_fn,
) -> tuple[list[StructNode], SwitchNode, int | None] | None:
    """Structure a SwitchJump (or bounds-check CondJump -> SwitchJump) into a SwitchNode."""
    if start not in blocks or start in visited or start in stop_at:
        return None
    bb = blocks[start]
    if not bb.stmts:
        return None

    sw_bb_addr: int | None = None
    sw_jump: SwitchJump | None = None
    default_block: int | None = None
    prefix_blocks: list[int] = [start]

    last = bb.stmts[-1]
    if isinstance(last, SwitchJump):
        sw_bb_addr = start
        sw_jump = last
        default_block = last.default_target
    elif isinstance(last, CondJump):
        # Pattern: Block A checks `sel > max -> default`, falls through to Block B ending in SwitchJump
        ft = last.false_target
        if (
            ft in blocks
            and ft not in visited
            and ft not in stop_at
            and blocks[ft].stmts
            and isinstance(blocks[ft].stmts[-1], SwitchJump)
        ):
            cand_sw = blocks[ft].stmts[-1]
            if cand_sw.default_target is None or cand_sw.default_target == last.true_target:
                sw_bb_addr = ft
                sw_jump = cand_sw
                default_block = last.true_target
                prefix_blocks.append(ft)

    if sw_jump is None or sw_bb_addr is None or not sw_jump.cases:
        return None

    # Keep only non-dispatch setup statements from the entry block (skip index-scaling scratch ops in dispatch block)
    prefix_nodes = [
        StmtNode(s)
        for s in blocks[start].stmts
        if not isinstance(s, (CondJump, Jump, SwitchJump))
    ]

    for pb in prefix_blocks:
        visited.add(pb)

    # Determine common merge target across case targets (and default)
    all_targets = [tgt for _val, tgt in sw_jump.cases]
    if default_block is not None:
        all_targets.append(default_block)
    exit_candidates: set[int] = set()
    for t in all_targets:
        if t in blocks and blocks[t].succs:
            for s in blocks[t].succs:
                exit_candidates.add(s)
    merge_addr = next(iter(exit_candidates)) if len(exit_candidates) == 1 else None

    case_stop = stop_at | ({merge_addr} if merge_addr is not None else set())
    cases: list[SwitchCase] = []
    # Emit each case target; if multiple case values share one target, emit each cleanly
    target_bodies: dict[int, StructNode] = {}
    for val, tgt in sw_jump.cases:
        if tgt not in target_bodies:
            target_bodies[tgt] = emit_region_fn(tgt, case_stop)
        cases.append(SwitchCase(value=val, body=target_bodies[tgt]))

    def_body = None
    if default_block is not None and default_block != merge_addr and default_block not in stop_at:
        def_body = emit_region_fn(default_block, case_stop)

    return prefix_nodes, SwitchNode(expr=sw_jump.expr, cases=cases, default_body=def_body), merge_addr


def _ensure_goto_labels(root: StructNode, ir_func: IRFunction) -> StructNode:
    """Prune unreferenced provisional labels, deduplicate labels, and append any missing GotoNode targets."""
    goto_targets: set[int] = set()

    def _collect_gotos(node: StructNode) -> None:
        if isinstance(node, GotoNode):
            goto_targets.add(node.target)
        elif isinstance(node, SeqNode):
            for c in node.nodes:
                _collect_gotos(c)
        elif isinstance(node, IfNode):
            _collect_gotos(node.then_body)
            if node.else_body is not None:
                _collect_gotos(node.else_body)
        elif isinstance(node, (WhileNode, DoWhileNode)):
            _collect_gotos(node.body)
        elif isinstance(node, SwitchNode):
            for c in node.cases:
                _collect_gotos(c.body)
            if node.default_body is not None:
                _collect_gotos(node.default_body)

    _collect_gotos(root)

    defined_labels: set[int] = set()

    def _prune(node: StructNode) -> StructNode | None:
        if isinstance(node, LabelNode):
            if node.addr in goto_targets and node.addr not in defined_labels:
                defined_labels.add(node.addr)
                return node
            return None
        if isinstance(node, SeqNode):
            kept: list[StructNode] = []
            for c in node.nodes:
                res = _prune(c)
                if res is not None:
                    kept.append(res)
            return SeqNode(kept)
        if isinstance(node, IfNode):
            t = _prune(node.then_body) or SeqNode([])
            e = _prune(node.else_body) if node.else_body is not None else None
            return IfNode(cond=node.cond, then_body=t, else_body=e)
        if isinstance(node, WhileNode):
            return WhileNode(cond=node.cond, body=_prune(node.body) or SeqNode([]))
        if isinstance(node, DoWhileNode):
            return DoWhileNode(body=_prune(node.body) or SeqNode([]), cond=node.cond)
        if isinstance(node, SwitchNode):
            new_cases = [
                SwitchCase(value=c.value, body=_prune(c.body) or SeqNode([]))
                for c in node.cases
            ]
            new_def = _prune(node.default_body) if node.default_body is not None else None
            return SwitchNode(expr=node.expr, cases=new_cases, default_body=new_def)
        return node

    pruned = _prune(root) or SeqNode([])
    missing = sorted(goto_targets - defined_labels)
    if not missing:
        return pruned

    tail: list[StructNode] = [LabelNode(addr) for addr in missing]
    if isinstance(pruned, SeqNode):
        return SeqNode(pruned.nodes + tail)
    return SeqNode([pruned] + tail)


