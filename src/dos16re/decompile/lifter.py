"""Lifts 16-bit x86 Capstone disassembly + MS Pascal ABI + dynamic trace facts into IR."""

from __future__ import annotations

import re
import struct
from typing import Any

from dos16re.abi.runtime_sigs import RuntimeSignature, RuntimeSignatureMatcher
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
    Stmt,
    SwitchJump,
    UnaryOp,
    Var,
)
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import DisasmInsn, XRefDatabase
from dos16re.models import FunctionInfo

_BP_RE = re.compile(r"(byte|word|dword)?\s*(?:ptr\s+)?(?:ss:)?\[bp\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)
_MEM_RE = re.compile(
    r"(byte|word|dword|qword|tbyte|fword|xword)?\s*(?:ptr\s+)?(?:(ds|es|ss|cs|fs|gs):)?\[([^\]]+)\]",
    re.IGNORECASE,
)
_SIZE_WORDS = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "tbyte": 10, "fword": 6, "xword": 10}
_REGS_16 = {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ds", "es", "ss", "cs", "fs", "gs"}
_REGS_8 = {"al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"}

_JCC_COND_MAP: dict[str, tuple[str, bool]] = {
    "je": ("==", True),
    "jz": ("==", True),
    "jne": ("!=", True),
    "jnz": ("!=", True),
    "jl": ("<", True),
    "jnge": ("<", True),
    "jle": ("<=", True),
    "jng": ("<=", True),
    "jg": (">", True),
    "jnle": (">", True),
    "jge": (">=", True),
    "jnl": (">=", True),
    "jb": ("u<", False),
    "jc": ("u<", False),
    "jnae": ("u<", False),
    "jbe": ("u<=", False),
    "jna": ("u<=", False),
    "ja": ("u>", False),
    "jnbe": ("u>", False),
    "jae": ("u>=", False),
    "jnc": ("u>=", False),
    "jnb": ("u>=", False),
    "js": ("<", True),
    "jns": (">=", True),
}

_VALID_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _try_int(s: str) -> int | None:
    s = s.strip()
    if not s:
        return None
    try:
        if s.lower().startswith(("0x", "-0x", "+0x")):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        return None


def _split_ops(op_str: str) -> list[str]:
    if not op_str.strip():
        return []
    return [p.strip() for p in op_str.split(",")]


def _reg_size(r: str) -> int:
    return 1 if r.lower() in _REGS_8 else 2


def lift_function(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    func: FunctionInfo,
    sig_matcher: RuntimeSignatureMatcher | None = None,
) -> IRFunction:
    """Lift a single analyzed 16-bit FunctionInfo into a BasicBlock CFG of IR statements."""
    matcher = sig_matcher or RuntimeSignatureMatcher()
    reg = program.region_for_flat_addr(func.flat_addr)
    if reg is None:
        raise ValueError(f"Function {func.name} at 0x{func.flat_addr:08X} has no flat region")

    region_insns = xref_db.instructions_by_region.get(reg.region_id, [])
    func_insns = [
        ins for ins in region_insns if func.flat_addr <= ins.flat_addr < func.flat_addr + func.size
    ]
    if not func_insns:
        return IRFunction(info=func, entry_addr=func.flat_addr)

    # Index trace-enriched indirect accesses by pc_flat_addr
    trace_by_pc: dict[int, dict[str, Any]] = {}
    for ia in func.indirect_accesses:
        pc_a = int(ia["pc_flat_addr"], 16)
        trace_by_pc[pc_a] = ia

    # Build BP offset -> parameter/local variable lookup
    bp_param_map: dict[int, tuple[str, int, str]] = {}
    for p in func.params:
        bp_param_map[p.bp_offset] = (p.name, p.size, p.type_hint)
    bp_local_map: dict[int, tuple[str, int, str]] = {}
    for lv in func.locals:
        bp_local_map[lv.bp_offset] = (lv.name, lv.size, lv.type_hint)

    # Detect 4-byte REAL4 parameters if function calls PAS_R4_* or reads consecutive [bp+off] / [bp+off+2]
    func_start = func_insns[0].flat_addr
    func_end = func_insns[-1].flat_addr + func_insns[-1].size

    # Discover compiler jump-table switches (`jmp word ptr [bx+table]`, `mov bx, [bx+table]; jmp bx`, etc.)
    jump_tables = _discover_jump_tables(
        func_insns,
        reg.data,
        reg.flat_base,
        program.data_region.data,
        func_start,
        func_end,
    )

    # Filter out inline CS jump-table data bytes from the instruction stream so they do not form bogus blocks
    if jump_tables:
        table_ranges: list[tuple[int, int]] = []
        for jt in jump_tables.values():
            if jt["table_seg"] == "cs" and jt["table_addr"] is not None:
                t_start = reg.flat_base + jt["table_addr"]
                t_end = t_start + len(jt["cases"]) * 2
                table_ranges.append((t_start, t_end))
        if table_ranges:
            func_insns = [
                ins for ins in func_insns
                if not any(ts <= ins.flat_addr < te for ts, te in table_ranges)
            ]

    leaders: set[int] = {func_start}

    for idx, ins in enumerate(func_insns):
        m = ins.mnemonic
        if ins.flat_addr in jump_tables:
            jt = jump_tables[ins.flat_addr]
            for _cv, tgt_flat in jt["cases"]:
                if func_start <= tgt_flat < func_end:
                    leaders.add(tgt_flat)
            def_tgt = jt.get("default_target")
            if def_tgt is not None and func_start <= def_tgt < func_end:
                leaders.add(def_tgt)
            if idx + 1 < len(func_insns):
                leaders.add(func_insns[idx + 1].flat_addr)
        elif m == "jmp" or m in _JCC_COND_MAP or m == "loop":
            tgt_off = _try_int(ins.op_str)
            if tgt_off is not None:
                tgt_flat = reg.flat_base + tgt_off
                if func_start <= tgt_flat < func_end:
                    leaders.add(tgt_flat)
            if idx + 1 < len(func_insns):
                leaders.add(func_insns[idx + 1].flat_addr)
        elif m in ("ret", "retf", "iret"):
            if idx + 1 < len(func_insns):
                leaders.add(func_insns[idx + 1].flat_addr)

    sorted_leaders = sorted(leaders)
    leader_set = set(sorted_leaders)

    # Partition instructions into basic blocks
    raw_blocks: dict[int, list[DisasmInsn]] = {}
    cur_leader = func_start
    for ins in func_insns:
        if ins.flat_addr in leader_set:
            cur_leader = ins.flat_addr
            raw_blocks.setdefault(cur_leader, [])
        raw_blocks[cur_leader].append(ins)

    ir_func = IRFunction(
        info=func,
        entry_addr=func_start,
        ordered_addrs=[a for a in sorted_leaders if a in raw_blocks],
        param_names=[(p.name, p.type_hint) for p in func.params],
    )
    if jump_tables:
        ir_func.extra_metadata["jump_tables"] = [
            {
                "jmp_flat_addr": f"0x{jaddr:08X}",
                "table_seg": jt["table_seg"],
                "table_offset": f"0x{jt['table_addr']:04X}" if jt["table_addr"] is not None else None,
                "case_count": len(jt["cases"]),
                "base_value": jt["base_value"],
                "default_target": f"0x{jt['default_target']:08X}" if jt["default_target"] is not None else None,
            }
            for jaddr, jt in sorted(jump_tables.items())
        ]
    for lv in func.locals:
        ir_func.used_locals[lv.name] = lv.type_hint

    # Identify enclosing parent function for nested procedures so parent-frame accesses show parent variable names
    parent_func: FunctionInfo | None = None
    if func.is_nested:
        for caller_xr in xref_db.xrefs_to(func.flat_addr):
            for cand in functions.values():
                if cand.flat_addr <= caller_xr.from_addr < cand.flat_addr + cand.size and cand.flat_addr != func.flat_addr:
                    parent_func = cand
                    break
            if parent_func is not None:
                break

    # Precompute read-only float constant pool offsets (data offsets never written to)
    written_data_offs: set[int] = set()
    for xr in xref_db.xrefs:
        if xr.kind in ("data_write", "indirect_write") and xr.to_addr >= program.data_region.flat_base:
            written_data_offs.add(xr.to_addr - program.data_region.flat_base)
    mutable_data_offs: set[int] = set()
    for _sname, sinfo in program.image.symbols.items():
        if sinfo.get("kind") == "data":
            off_r = sinfo.get("offset", 0)
            mutable_data_offs.add(int(off_r, 16) if isinstance(off_r, str) else int(off_r))

    def _lift_fpu_operand(op_text: str, ins: DisasmInsn, static_link_reg: str | None) -> Expr:
        op_expr, sz = _lift_operand(op_text, ins, static_link_reg)
        if isinstance(op_expr, MemLoad) and isinstance(op_expr.addr, Const) and op_expr.seg == "ds":
            off = op_expr.addr.value & 0xFFFF
            dbuf = program.data_region.data
            if off not in written_data_offs and off not in mutable_data_offs:
                if sz == 8 and off + 8 <= len(dbuf):
                    val = struct.unpack_from("<d", dbuf, off)[0]
                    return Const(0, size=8, is_float=True, float_val=val)
                if sz == 4 and off + 4 <= len(dbuf):
                    val = struct.unpack_from("<f", dbuf, off)[0]
                    raw_u32 = struct.unpack_from("<I", dbuf, off)[0]
                    return Const(raw_u32, size=4, is_float=True, float_val=val)
        return op_expr

    # Helper to lift a single operand into an IR Expr
    def _lift_operand(
        op_text: str,
        ins: DisasmInsn,
        static_link_reg: str | None,
    ) -> tuple[Expr, int]:
        op_s = op_text.strip()
        op_l = op_s.lower()

        # Immediate literal
        imm = _try_int(op_s)
        if imm is not None:
            return Const(imm, size=2), 2

        # Direct register
        if op_l in _REGS_16:
            ir_func.used_regs.add(op_l)
            return Var(op_l, size=2), 2
        if op_l in _REGS_8:
            ir_func.used_regs.add(op_l)
            return Var(op_l, size=1, var_type="uint8_t"), 1

        # BP-relative parameter or local variable
        bp_m = _BP_RE.fullmatch(op_s)
        if bp_m:
            sz_kw = (bp_m.group(1) or "").lower()
            sign = bp_m.group(2)
            val = _try_int(bp_m.group(3)) or 0
            bp_off = val if sign == "+" else -val
            sz = _SIZE_WORDS.get(sz_kw, 2)
            if bp_off in bp_param_map:
                pname, psz, ptype = bp_param_map[bp_off]
                return Var(pname, size=sz or psz, var_type=ptype), sz
            if bp_off in bp_local_map:
                lname, lsz, ltype = bp_local_map[bp_off]
                ir_func.used_locals.setdefault(lname, ltype)
                return Var(lname, size=sz or lsz, var_type=ltype), sz
            # Unlisted bp slot (e.g. hi word of 4-byte param at [bp+off+2])
            if bp_off > 0:
                vname = f"arg_bp_{bp_off}"
                return Var(vname, size=sz), sz
            vname = f"local_bp_{abs(bp_off)}"
            ir_func.used_locals.setdefault(vname, "int16_t")
            return Var(vname, size=sz), sz

        # General memory expression `[...]`
        mem_m = _MEM_RE.fullmatch(op_s)
        if mem_m:
            sz_kw = (mem_m.group(1) or "").lower()
            seg = (mem_m.group(2) or "ds").lower()
            inner = mem_m.group(3).strip()
            sz = _SIZE_WORDS.get(sz_kw, 2)

            # Check nested-procedure parent frame access via static link register (`ss:[bx - disp]`)
            if static_link_reg and seg == "ss":
                sl_m = re.fullmatch(
                    rf"{static_link_reg}\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)",
                    inner,
                    re.IGNORECASE,
                )
                if sl_m:
                    sign = sl_m.group(1)
                    disp = _try_int(sl_m.group(2)) or 0
                    poff = disp if sign == "+" else -disp
                    addr_expr = BinOp("+", Var("static_link", size=2), Const(poff, size=2))
                    pvar_label = f"parent_frame[{poff:+d}]"
                    if parent_func is not None:
                        for lv in parent_func.locals:
                            if lv.bp_offset == poff:
                                pvar_label = f"parent:{parent_func.name}.{lv.name}"
                                break
                        for pm in parent_func.params:
                            if pm.bp_offset == poff:
                                pvar_label = f"parent:{parent_func.name}.{pm.name}"
                                break
                    return MemLoad(seg="ss", addr=addr_expr, size=sz, annotation=pvar_label), sz

            # Build address expression for `[base + index + disp]`
            addr_expr = _parse_mem_inner(inner, ir_func)
            ann = ""
            if ins.flat_addr in trace_by_pc:
                ia = trace_by_pc[ins.flat_addr]
                ann = f"trace: {ia['label']} @ data+0x{ia['effective_offset']:04X}"
            return MemLoad(seg=seg, addr=addr_expr, size=sz, annotation=ann), sz

        st_m = re.fullmatch(r"st\((\d+)\)", op_l)
        if st_m:
            r = f"st{st_m.group(1)}"
            ir_func.used_regs.add(r)
            return Var(r, size=8), 8
        if _VALID_C_IDENT_RE.fullmatch(op_l):
            ir_func.used_regs.add(op_l)
            return Var(op_l, size=2), 2
        return Const(0, size=2), 2

    # Lift each basic block
    for b_idx, b_addr in enumerate(ir_func.ordered_addrs):
        b_insns = raw_blocks[b_addr]
        bb = BasicBlock(start_addr=b_addr)
        next_block_addr = (
            ir_func.ordered_addrs[b_idx + 1] if b_idx + 1 < len(ir_func.ordered_addrs) else None
        )

        # Per-block local state for flags, pushed Pascal call args, x87 FPU stack, and static-link register
        last_cmp: tuple[Expr, Expr] | None = None
        last_test: tuple[Expr, Expr] | None = None
        arg_stack: list[tuple[Expr, int]] = []  # (expr, byte_size)
        fpu_stack: list[Expr] = []
        static_link_reg: str | None = None
        i = 0

        while i < len(b_insns):
            ins = b_insns[i]
            m = ins.mnemonic
            ops = _split_ops(ins.op_str)

            # Skip standard MS Pascal prologue (`push bp; mov bp, sp; sub sp, N`)
            if (
                b_addr == func_start
                and i == 0
                and m == "push"
                and ops == ["bp"]
                and len(b_insns) >= 2
                and b_insns[1].mnemonic == "mov"
                and b_insns[1].op_str.replace(" ", "").lower() == "bp,sp"
            ):
                i += 2
                if i < len(b_insns) and b_insns[i].mnemonic == "sub" and b_insns[i].op_str.lower().startswith("sp,"):
                    i += 1
                continue

            # Skip saved callee registers at prologue/epilogue (`push si/di` ... `pop di/si; mov sp, bp; pop bp`)
            if m == "mov" and ins.op_str.replace(" ", "").lower() == "sp,bp":
                i += 1
                continue
            if m == "pop" and ops and ops[0].lower() == "bp":
                i += 1
                continue

            # Return instructions (`ret`, `retf`, `iret`)
            if m in ("ret", "retf", "iret"):
                bb.is_return = True
                if func.return_type == "void":
                    bb.stmts.append(ReturnStmt(None))
                elif func.return_type in ("int32_t", "float"):
                    ir_func.used_regs.update({"dx", "ax"})
                    bb.stmts.append(ReturnStmt(RegPair(Var("dx", 2), Var("ax", 2))))
                else:
                    ir_func.used_regs.add("ax")
                    bb.stmts.append(ReturnStmt(Var("ax", 2)))
                i += 1
                continue

            # Push / Pop onto Pascal argument stack (ignore callee-save pushes if immediately matched later)
            if m == "push" and len(ops) == 1:
                expr, sz = _lift_operand(ops[0], ins, static_link_reg)
                arg_stack.append((expr, sz))
                i += 1
                continue

            if m == "pop" and len(ops) == 1:
                dst = ops[0].lower()
                if arg_stack:
                    val_expr, _ = arg_stack.pop()
                    if dst in _REGS_16:
                        ir_func.used_regs.add(dst)
                        bb.stmts.append(Assign(dst, val_expr, size=2))
                i += 1
                continue

            # Skip MS C `cdecl` caller stack cleanup (`add sp, imm`)
            if m == "add" and len(ops) == 2 and ops[0].lower() == "sp":
                i += 1
                continue

            # Calls (near, far, thunk-resolved, inline INT 3Fh)
            if m in ("call", "lcall", "int3f_call"):
                tgt = ins.resolved_target
                callee_info = functions.get(tgt) if tgt is not None else None
                callee_name = callee_info.name if callee_info else (
                    f"sub_{tgt:08X}" if tgt is not None else f"indirect_call_{ins.offset:04X}"
                )
                sig: RuntimeSignature | None = (
                    matcher.get(callee_info.runtime_helper)
                    if callee_info and callee_info.runtime_helper
                    else None
                )
                via_thunk = (
                    m == "int3f_call"
                    or any(
                        x.from_addr == ins.flat_addr and x.kind == "thunk_call"
                        for x in xref_db.xrefs_from(ins.flat_addr)
                    )
                )

                # Pop Pascal arguments pushed left-to-right on arg_stack
                call_args = _pop_pascal_call_args(arg_stack, callee_info, sig)
                ret_type = sig.return_type if sig else (callee_info.return_type if callee_info else "int16_t")
                sem_op = sig.semantic_op if sig else None

                call_expr = CallExpr(
                    target_name=callee_name,
                    target_flat_addr=tgt,
                    args=tuple(call_args),
                    return_type=ret_type,
                    semantic_op=sem_op,
                    via_thunk=via_thunk,
                )

                # Fold recognized MS Pascal runtime calls or assign call result to AX / DX:AX
                if ret_type == "void":
                    bb.stmts.append(CallStmt(call_expr))
                elif ret_type in ("float", "int32_t"):
                    ir_func.used_regs.update({"dx", "ax"})
                    bb.stmts.append(Assign("dx_ax", call_expr, size=4))
                    bb.stmts.append(Assign("ax", BinOp("&", Var("dx_ax", 4), Const(0xFFFF, 2)), size=2))
                    bb.stmts.append(Assign("dx", BinOp(">>", Var("dx_ax", 4), Const(16, 2), signed=False), size=2))
                else:
                    ir_func.used_regs.add("ax")
                    bb.stmts.append(Assign("ax", call_expr, size=2))
                i += 1
                continue

            # Software interrupt (e.g. INT 21h, INT 10h, INT 34h, INT 35h)
            if m == "int" and len(ops) == 1:
                int_n = _try_int(ops[0]) or 0
                if int_n == 0x34:
                    bb.stmts.append(
                        CallStmt(
                            CallExpr(
                                target_name="ms_pascal_fpu_r4",
                                target_flat_addr=None,
                                args=(Var("al", 1),),
                                return_type="float",
                                semantic_op="int34_r4",
                            ),
                            comment="MS Pascal 4-byte REAL emulator interrupt (INT 34h)",
                        )
                    )
                elif int_n == 0x35:
                    bb.stmts.append(
                        CallStmt(
                            CallExpr(
                                target_name="ms_pascal_fpu_r8",
                                target_flat_addr=None,
                                args=(Var("al", 1), Var("si", 2), Var("di", 2), Var("bx", 2)),
                                return_type="double",
                                semantic_op="int35_r8",
                            ),
                            comment="MS Pascal 8-byte REAL8 emulator interrupt (INT 35h)",
                        )
                    )
                else:
                    bb.stmts.append(
                        CallStmt(
                            CallExpr(
                                target_name=f"dos_int_{int_n:02X}h",
                                target_flat_addr=None,
                                args=(Var("ax", 2), Var("dx", 2)),
                                return_type="void",
                                semantic_op=f"int_{int_n:02x}",
                            )
                        )
                    )
                i += 1
                continue

            # Unconditional JMP (direct or recovered jump-table indirect switch)
            if m == "jmp":
                if ins.flat_addr in jump_tables:
                    jt = jump_tables[ins.flat_addr]
                    sel_op = jt.get("selector_operand")
                    if sel_op:
                        sel_expr, _ = _lift_operand(sel_op, ins, static_link_reg)
                    else:
                        idx_reg = jt.get("index_reg", "bx")
                        ir_func.used_regs.add(idx_reg)
                        sel_expr = Var(idx_reg, size=2)
                    valid_cases = [(cv, tf) for cv, tf in jt["cases"] if tf in raw_blocks]
                    def_tgt = jt.get("default_target")
                    if def_tgt not in raw_blocks:
                        def_tgt = None
                    bb.stmts.append(
                        SwitchJump(
                            expr=sel_expr,
                            cases=valid_cases,
                            default_target=def_tgt,
                            table_addr=jt["table_addr"],
                            table_seg=jt["table_seg"],
                        )
                    )
                    seen_succs: set[int] = set()
                    for _cv, tf in valid_cases:
                        if tf not in seen_succs:
                            seen_succs.add(tf)
                            bb.succs.append(tf)
                    if def_tgt is not None and def_tgt not in seen_succs:
                        bb.succs.append(def_tgt)
                    i += 1
                    continue
                tgt_off = _try_int(ops[0]) if ops else None
                if tgt_off is not None:
                    tgt_flat = reg.flat_base + tgt_off
                    if tgt_flat in raw_blocks:
                        bb.stmts.append(Jump(tgt_flat))
                        bb.succs.append(tgt_flat)
                i += 1
                continue

            # Conditional Jump (`Jcc`)
            if m in _JCC_COND_MAP:
                op_sym, is_signed = _JCC_COND_MAP[m]
                tgt_off = _try_int(ops[0]) if ops else None
                tgt_flat = (reg.flat_base + tgt_off) if tgt_off is not None else None
                fallthrough = next_block_addr

                if m in ("js", "jns") and last_cmp is not None:
                    cond_expr: Expr = BinOp(op_sym, BinOp("-", last_cmp[0], last_cmp[1]), Const(0), signed=True)
                elif last_cmp is not None:
                    cond_expr = BinOp(op_sym, last_cmp[0], last_cmp[1], signed=is_signed)
                elif last_test is not None:
                    cond_expr = BinOp(op_sym, BinOp("&", last_test[0], last_test[1]), Const(0), signed=is_signed)
                else:
                    cond_expr = BinOp(op_sym, Var("ax", 2), Const(0), signed=is_signed)

                if tgt_flat is not None and tgt_flat in raw_blocks and fallthrough is not None:
                    bb.stmts.append(CondJump(cond_expr, tgt_flat, fallthrough))
                    bb.succs.extend([tgt_flat, fallthrough])
                i += 1
                continue

            # LOOP rel8 (`cx = cx - 1; if (cx != 0) goto target`)
            if m == "loop":
                ir_func.used_regs.add("cx")
                bb.stmts.append(Assign("cx", BinOp("-", Var("cx", 2), Const(1, 2)), size=2))
                tgt_off = _try_int(ops[0]) if ops else None
                tgt_flat = (reg.flat_base + tgt_off) if tgt_off is not None else None
                if tgt_flat is not None and tgt_flat in raw_blocks and next_block_addr is not None:
                    bb.stmts.append(
                        CondJump(BinOp("!=", Var("cx", 2), Const(0, 2)), tgt_flat, next_block_addr)
                    )
                    bb.succs.extend([tgt_flat, next_block_addr])
                i += 1
                continue

            # CMP / TEST (set flags for upcoming Jcc)
            if m == "cmp" and len(ops) == 2:
                lhs, _ = _lift_operand(ops[0], ins, static_link_reg)
                rhs, _ = _lift_operand(ops[1], ins, static_link_reg)
                last_cmp = (lhs, rhs)
                last_test = None
                i += 1
                continue

            if m == "test" and len(ops) == 2:
                lhs, _ = _lift_operand(ops[0], ins, static_link_reg)
                rhs, _ = _lift_operand(ops[1], ins, static_link_reg)
                last_test = (lhs, rhs)
                last_cmp = None
                i += 1
                continue

            # MOV / LEA
            if m == "mov" and len(ops) == 2:
                dst_s, src_s = ops[0], ops[1]
                src_expr, src_sz = _lift_operand(src_s, ins, static_link_reg)
                # Track static link register load (`mov bx, [bp+4]` / `[bp+6]` / `[bp-2]`)
                if (
                    func.is_nested
                    and isinstance(src_expr, Var)
                    and src_expr.name == "static_link"
                    and dst_s.lower() in ("bx", "si", "di")
                ):
                    static_link_reg = dst_s.lower()
                _emit_store_or_assign(bb, dst_s, src_expr, src_sz, ins, static_link_reg, _lift_operand, ir_func)
                i += 1
                continue

            if m == "lea" and len(ops) == 2:
                dst_s, src_s = ops[0], ops[1]
                src_expr, _ = _lift_operand(src_s, ins, static_link_reg)
                addr_expr = src_expr.addr if isinstance(src_expr, MemLoad) else src_expr
                _emit_store_or_assign(bb, dst_s, addr_expr, 2, ins, static_link_reg, _lift_operand, ir_func)
                i += 1
                continue

            # Arithmetic / Bitwise binary ops
            bin_map = {
                "add": "+",
                "sub": "-",
                "and": "&",
                "or": "|",
                "xor": "^",
                "shl": "<<",
                "sal": "<<",
                "shr": ">>",
                "sar": ">>",
            }
            if m in bin_map and len(ops) == 2:
                dst_s, src_s = ops[0], ops[1]
                lhs, lsz = _lift_operand(dst_s, ins, static_link_reg)
                rhs, _ = _lift_operand(src_s, ins, static_link_reg)
                if m == "xor" and dst_s.lower() == src_s.lower():
                    res_expr: Expr = Const(0, size=lsz)
                else:
                    signed = m != "shr"
                    res_expr = BinOp(bin_map[m], lhs, rhs, signed=signed)
                _emit_store_or_assign(bb, dst_s, res_expr, lsz, ins, static_link_reg, _lift_operand, ir_func)
                last_cmp = (lhs, Const(0, size=lsz)) if m in ("or", "and", "sub", "add", "xor") else None
                # If `or ax, ax` etc., record result comparison against 0
                if m in ("or", "and", "sub", "add", "xor"):
                    new_lhs, _ = _lift_operand(dst_s, ins, static_link_reg)
                    last_cmp = (new_lhs, Const(0, size=lsz))
                i += 1
                continue

            # INC / DEC / NEG / NOT
            if m in ("inc", "dec", "neg", "not") and len(ops) == 1:
                lhs, lsz = _lift_operand(ops[0], ins, static_link_reg)
                if m == "inc":
                    res_expr = BinOp("+", lhs, Const(1, size=lsz))
                elif m == "dec":
                    res_expr = BinOp("-", lhs, Const(1, size=lsz))
                elif m == "neg":
                    res_expr = UnaryOp("-", lhs)
                else:
                    res_expr = UnaryOp("~", lhs)
                _emit_store_or_assign(bb, ops[0], res_expr, lsz, ins, static_link_reg, _lift_operand, ir_func)
                new_lhs, _ = _lift_operand(ops[0], ins, static_link_reg)
                last_cmp = (new_lhs, Const(0, size=lsz))
                i += 1
                continue

            # CWD / CDQ / CBW
            if m in ("cwd", "cdq"):
                ir_func.used_regs.update({"ax", "dx"})
                bb.stmts.append(Assign("dx", BinOp(">>", Var("ax", 2), Const(15, 2), signed=True), size=2))
                i += 1
                continue

            if m == "cbw":
                ir_func.used_regs.update({"ax", "al"})
                bb.stmts.append(Assign("ax", UnaryOp("sext16", Var("al", 1, "uint8_t")), size=2))
                i += 1
                continue

            # IMUL / MUL / IDIV / DIV
            if m in ("imul", "mul"):
                ir_func.used_regs.update({"ax", "dx"})
                if len(ops) == 1:
                    rhs, _ = _lift_operand(ops[0], ins, static_link_reg)
                    prod = BinOp("*", Var("ax", 2), rhs, signed=(m == "imul"))
                    bb.stmts.append(Assign("ax", prod, size=2))
                elif len(ops) == 2:
                    lhs, lsz = _lift_operand(ops[0], ins, static_link_reg)
                    rhs, _ = _lift_operand(ops[1], ins, static_link_reg)
                    _emit_store_or_assign(
                        bb, ops[0], BinOp("*", lhs, rhs, signed=(m == "imul")), lsz, ins, static_link_reg, _lift_operand, ir_func
                    )
                elif len(ops) == 3:
                    lhs, _ = _lift_operand(ops[1], ins, static_link_reg)
                    rhs, _ = _lift_operand(ops[2], ins, static_link_reg)
                    _emit_store_or_assign(
                        bb, ops[0], BinOp("*", lhs, rhs, signed=(m == "imul")), 2, ins, static_link_reg, _lift_operand, ir_func
                    )
                i += 1
                continue

            if m in ("idiv", "div") and len(ops) == 1:
                ir_func.used_regs.update({"ax", "dx"})
                rhs, _ = _lift_operand(ops[0], ins, static_link_reg)
                signed = m == "idiv"
                bb.stmts.append(Assign("_div_tmp", Var("ax", 2), size=2))
                bb.stmts.append(Assign("ax", BinOp("/", Var("_div_tmp", 2), rhs, signed=signed), size=2))
                bb.stmts.append(Assign("dx", BinOp("%", Var("_div_tmp", 2), rhs, signed=signed), size=2))
                i += 1
                continue

            # XCHG
            if m == "xchg" and len(ops) == 2:
                a_expr, asz = _lift_operand(ops[0], ins, static_link_reg)
                b_expr, bsz = _lift_operand(ops[1], ins, static_link_reg)
                bb.stmts.append(Assign("_xchg_tmp", a_expr, size=asz))
                _emit_store_or_assign(bb, ops[0], b_expr, bsz, ins, static_link_reg, _lift_operand, ir_func)
                _emit_store_or_assign(bb, ops[1], Var("_xchg_tmp", asz), asz, ins, static_link_reg, _lift_operand, ir_func)
                i += 1
                continue

            # NOP / CLD / STD / FWAIT / WAIT
            if m in ("nop", "cld", "std", "fwait", "wait", "fnop"):
                i += 1
                continue

            # x87 FPU instructions (decoded identically from unpatched INT 34h-3Dh OR patched 9B D8..DF!)
            if m in ("fld", "fild", "fld1", "fldz"):
                if m == "fld1":
                    fpu_stack.append(Const(0, size=8, is_float=True, float_val=1.0))
                elif m == "fldz":
                    fpu_stack.append(Const(0, size=8, is_float=True, float_val=0.0))
                elif ops:
                    fpu_stack.append(_lift_fpu_operand(ops[0], ins, static_link_reg))
                i += 1
                continue

            if m in ("fadd", "fsub", "fmul", "fdiv", "faddp", "fsubp", "fmulp", "fdivp"):
                op_sym = {"fadd": "+", "faddp": "+", "fsub": "-", "fsubp": "-", "fmul": "*", "fmulp": "*", "fdiv": "/", "fdivp": "/"}[m]
                if m.endswith("p") and len(fpu_stack) >= 2:
                    rhs = fpu_stack.pop()
                    lhs = fpu_stack.pop()
                    fpu_stack.append(BinOp(op_sym, lhs, rhs, signed=True))
                elif ops and fpu_stack:
                    rhs = _lift_fpu_operand(ops[-1], ins, static_link_reg)
                    lhs = fpu_stack.pop()
                    fpu_stack.append(BinOp(op_sym, lhs, rhs, signed=True))
                i += 1
                continue

            if m in ("fchs", "fabs", "frndint") and fpu_stack:
                top = fpu_stack.pop()
                if m == "fchs":
                    fpu_stack.append(UnaryOp("-", top))
                elif m == "fabs":
                    fpu_stack.append(CallExpr("fabs", None, (top,), "double", "fpu_fabs"))
                else:
                    fpu_stack.append(CallExpr("pascal_round_f64", None, (top,), "double", "fpu_round"))
                i += 1
                continue

            if m in ("fist", "fistp", "fst", "fstp") and ops:
                val_e = fpu_stack.pop() if (m.endswith("p") and fpu_stack) else (fpu_stack[-1] if fpu_stack else Const(0, 8, True, 0.0))
                if m in ("fist", "fistp"):
                    val_e = CallExpr("pascal_trunc_f64", None, (val_e,), "int16_t", "fpu_trunc")
                dst_e, dsz = _lift_operand(ops[0], ins, static_link_reg)
                if isinstance(dst_e, MemLoad):
                    bb.stmts.append(MemStore(dst_e.seg, dst_e.addr, val_e, size=dsz, annotation=dst_e.annotation))
                elif isinstance(dst_e, Var):
                    bb.stmts.append(Assign(dst_e.name, val_e, size=dsz))
                elif _VALID_C_IDENT_RE.fullmatch(ops[0].strip().lower()):
                    bb.stmts.append(Assign(ops[0].strip().lower(), val_e, size=dsz))
                else:
                    bb.stmts.append(CommentStmt(f"asm @ 0x{ins.offset:04X}: {ins.mnemonic} {ins.op_str}".strip()))
                i += 1
                continue

            bb.stmts.append(CommentStmt(f"asm @ 0x{ins.offset:04X}: {ins.mnemonic} {ins.op_str}".strip()))
            i += 1

        # Implicit fallthrough edge if block didn't end with jump/return
        if not bb.is_return and not bb.succs and next_block_addr is not None:
            bb.succs.append(next_block_addr)

        ir_func.blocks[b_addr] = bb

    # Populate predecessor lists
    for b_addr, bb in ir_func.blocks.items():
        for s in bb.succs:
            if s in ir_func.blocks and b_addr not in ir_func.blocks[s].preds:
                ir_func.blocks[s].preds.append(b_addr)

    return ir_func


def _parse_mem_inner(inner: str, ir_func: IRFunction) -> Expr:
    """Parse an x86 memory addressing inner expression like `di + 0x20` or `bx + si - 4`."""
    tokens = re.findall(r"[+-]|0x[0-9a-fA-F]+|[a-zA-Z0-9_]+", inner)
    expr: Expr | None = None
    sign = "+"
    for tok in tokens:
        if tok in ("+", "-"):
            sign = tok
            continue
        imm = _try_int(tok)
        term: Expr
        if imm is not None:
            term = Const(imm, size=2)
        else:
            r = tok.lower()
            if _VALID_C_IDENT_RE.fullmatch(r):
                ir_func.used_regs.add(r)
                term = Var(r, size=2)
            else:
                term = Const(0, size=2)
        if expr is None:
            expr = UnaryOp("-", term) if sign == "-" else term
        else:
            expr = BinOp(sign, expr, term)
        sign = "+"
    return expr or Const(0, size=2)


def _emit_store_or_assign(
    bb: BasicBlock,
    dst_text: str,
    val_expr: Expr,
    size: int,
    ins: DisasmInsn,
    static_link_reg: str | None,
    lift_op_fn: Any,
    ir_func: IRFunction,
) -> None:
    dst_expr, dsz = lift_op_fn(dst_text, ins, static_link_reg)
    eff_sz = dsz if dsz else size
    if isinstance(dst_expr, Var):
        bb.stmts.append(Assign(dst_expr.name, val_expr, size=eff_sz))
    elif isinstance(dst_expr, MemLoad):
        bb.stmts.append(
            MemStore(
                seg=dst_expr.seg,
                addr=dst_expr.addr,
                value=val_expr,
                size=eff_sz,
                annotation=dst_expr.annotation,
            )
        )
    else:
        cand = dst_text.strip().lower()
        if _VALID_C_IDENT_RE.fullmatch(cand):
            bb.stmts.append(Assign(cand, val_expr, size=eff_sz))
        else:
            bb.stmts.append(CommentStmt(f"asm @ 0x{ins.offset:04X}: {ins.mnemonic} {ins.op_str}".strip()))


def _pop_pascal_call_args(
    arg_stack: list[tuple[Expr, int]],
    callee_info: FunctionInfo | None,
    sig: RuntimeSignature | None,
) -> list[Expr]:
    """Pop arguments from the simulated 16-bit push stack in Pascal left-to-right order."""
    if sig is not None and sig.arity > 0:
        needed_bytes = 0
        for pt in sig.param_types:
            if pt in ("float", "int32_t", "uint32_t"):
                needed_bytes += 4
            elif pt == "double":
                needed_bytes += 8
            else:
                needed_bytes += 2
        popped = _pop_n_bytes(arg_stack, needed_bytes)
        # Reconstruct 32-bit float/int pairs pushed hi-then-lo
        if any(pt in ("float", "int32_t", "uint32_t") for pt in sig.param_types):
            args = _group_typed_args(popped, sig.param_types)
        else:
            args = [e for e, _ in popped]
        while len(args) < sig.arity:
            args.append(Const(0, size=2))
        return args[: sig.arity]

    if callee_info is not None and callee_info.params:
        expected_arity = len(callee_info.params)
        needed_bytes = (
            callee_info.stack_cleanup_bytes
            if callee_info.stack_cleanup_bytes > 0
            else sum(p.size for p in callee_info.params)
        )
        popped = _pop_n_bytes(arg_stack, needed_bytes)
        if callee_info.calling_convention == "cdecl":
            # cdecl pushes right-to-left, so reverse back to left-to-right source argument order
            args = [e for e, _ in reversed(popped)]
        else:
            args = [e for e, _ in popped]
        while len(args) < expected_arity:
            args.append(Const(0, size=2))
        return args[:expected_arity]

    if callee_info is not None and callee_info.stack_cleanup_bytes > 0:
        # Callee signature has 0 inferred params in C, so consume stack args without passing extra args
        _pop_n_bytes(arg_stack, callee_info.stack_cleanup_bytes)
        return []

    return []


def _pop_n_bytes(arg_stack: list[tuple[Expr, int]], n_bytes: int) -> list[tuple[Expr, int]]:
    items: list[tuple[Expr, int]] = []
    acc = 0
    while arg_stack and acc < n_bytes:
        item = arg_stack.pop()
        items.append(item)
        acc += item[1]
    items.reverse()  # Restore Pascal left-to-right push order
    return items


def _group_typed_args(
    popped: list[tuple[Expr, int]],
    param_types: list[str],
) -> list[Expr]:
    result: list[Expr] = []
    idx = 0
    for pt in param_types:
        if pt in ("float", "int32_t", "uint32_t") and idx + 1 < len(popped):
            hi, _ = popped[idx]
            lo, _ = popped[idx + 1]
            idx += 2
            if isinstance(hi, Const) and isinstance(lo, Const) and pt == "float":
                raw32 = ((hi.value & 0xFFFF) << 16) | (lo.value & 0xFFFF)
                fval = struct.unpack("<f", struct.pack("<I", raw32))[0]
                result.append(Const(raw32, size=4, is_float=True, float_val=fval))
            else:
                result.append(RegPair(hi, lo))
        elif idx < len(popped):
            result.append(popped[idx][0])
            idx += 1
    return result


def _parse_table_mem_operand(op_str: str) -> tuple[str | None, str, int] | None:
    """Parse an indexed jump-table memory operand like `word ptr cs:[bx + 0x120]` -> (seg_or_None, idx_reg, disp)."""
    m = _MEM_RE.fullmatch(op_str.strip())
    if not m:
        return None
    seg = m.group(2).lower() if m.group(2) else None
    inner = m.group(3).strip().lower()
    # Match `reg + disp` or `disp + reg`
    parts = [p.strip() for p in re.split(r"\+", inner) if p.strip()]
    if len(parts) != 2:
        return None
    reg_name: str | None = None
    disp: int | None = None
    for part in parts:
        if part in ("bx", "si", "di"):
            reg_name = part
        else:
            v = _try_int(part)
            if v is not None:
                disp = v
    if reg_name is None or disp is None:
        return None
    return seg, reg_name, disp & 0xFFFF


def _discover_jump_tables(
    func_insns: list[DisasmInsn],
    code_bytes: bytes,
    region_flat_base: int,
    data_bytes: bytes,
    func_start: int,
    func_end: int,
) -> dict[int, dict[str, Any]]:
    """Recover arbitrary compiler jump-table switch blocks (`jmp [reg+table]` or `mov reg, [reg+table]; jmp reg`)."""
    found: dict[int, dict[str, Any]] = {}
    max_entries = 64

    for idx, ins in enumerate(func_insns):
        if ins.mnemonic != "jmp":
            continue
        op_s = ins.op_str.strip()
        if _try_int(op_s) is not None:
            continue  # Direct jump

        parsed = _parse_table_mem_operand(op_s)
        scan_back_from = idx - 1

        # Also support two-instruction indirect pattern: `mov bx, word ptr cs:[bx + table]; jmp bx`
        if parsed is None and op_s.lower() in ("ax", "bx", "cx", "dx", "si", "di") and idx > 0:
            prev = func_insns[idx - 1]
            if prev.mnemonic == "mov":
                p_ops = _split_ops(prev.op_str)
                if len(p_ops) == 2 and p_ops[0].lower() == op_s.lower():
                    parsed = _parse_table_mem_operand(p_ops[1])
                    scan_back_from = idx - 2

        if parsed is None:
            continue

        explicit_seg, idx_reg, table_off = parsed

        # Walk backward (up to 12 instructions) to recover selector, base offset, and bounds check
        tracked_reg = idx_reg
        selector_op: str | None = None
        base_val = 0
        case_count: int | None = None
        default_flat: int | None = None
        pending_jcc: tuple[str, int] | None = None  # (mnemonic, target_flat)

        lo_bound = max(0, scan_back_from - 12)
        for j in range(scan_back_from, lo_bound - 1, -1):
            p = func_insns[j]
            pm = p.mnemonic
            pops = _split_ops(p.op_str)

            # Index scaling: `shl bx, 1` or `add bx, bx`
            if pm in ("shl", "sal") and len(pops) == 2 and pops[0].lower() == tracked_reg:
                continue
            if pm == "add" and len(pops) == 2 and pops[0].lower() == tracked_reg and pops[1].lower() == tracked_reg:
                continue

            # Register copy: `mov bx, ax` or `mov ax, [bp+6]`
            if pm == "mov" and len(pops) == 2 and pops[0].lower() == tracked_reg:
                src = pops[1].strip()
                if src.lower() in _REGS_16:
                    tracked_reg = src.lower()
                else:
                    selector_op = src
                    break
                continue

            # Base offset normalization: `sub ax, 1` (or `dec ax`) before bounds check
            if pm == "sub" and len(pops) == 2 and pops[0].lower() == tracked_reg:
                imm = _try_int(pops[1])
                if imm is not None:
                    base_val += imm
                continue
            if pm == "dec" and len(pops) == 1 and pops[0].lower() == tracked_reg:
                base_val += 1
                continue

            # Bounds check jump (`ja default`, `jae default`, `jg default`, `jge default`)
            if pm in ("ja", "jnbe", "jae", "jnb", "jnc", "jg", "jnle", "jge", "jnl") and len(pops) == 1:
                tgt_off = _try_int(pops[0])
                if tgt_off is not None and pending_jcc is None:
                    pending_jcc = (pm, region_flat_base + tgt_off)
                continue

            # Bounds comparison (`cmp ax, N`)
            if pm == "cmp" and len(pops) == 2 and pops[0].lower() == tracked_reg and pending_jcc is not None:
                imm = _try_int(pops[1])
                if imm is not None and 0 <= imm < max_entries:
                    jcc_m, def_tgt = pending_jcc
                    if jcc_m in ("ja", "jnbe", "jg", "jnle"):
                        case_count = imm + 1
                    else:
                        case_count = imm
                    default_flat = def_tgt
                    pending_jcc = None
                continue

        # Decide which segment holds the 16-bit target offset table (CS vs DS)
        def _read_table(buf: bytes, off: int, count: int | None) -> list[tuple[int, int]]:
            out: list[tuple[int, int]] = []
            limit = count if count is not None else max_entries
            for k in range(limit):
                pos = off + k * 2
                if pos + 2 > len(buf):
                    break
                tgt_off = struct.unpack_from("<H", buf, pos)[0]
                tgt_flat = region_flat_base + tgt_off
                if not (func_start <= tgt_flat < func_end):
                    if count is None:
                        break
                    # Bounds-checked table had an out-of-function entry -> invalid table
                    return []
                out.append((base_val + k, tgt_flat))
            return out

        table_seg = explicit_seg or "cs"
        cases: list[tuple[int, int]] = []
        if explicit_seg == "ds":
            cases = _read_table(data_bytes, table_off, case_count)
            table_seg = "ds"
        else:
            cases = _read_table(code_bytes, table_off, case_count)
            table_seg = "cs"
            if len(cases) < 2 and explicit_seg is None:
                ds_cases = _read_table(data_bytes, table_off, case_count)
                if len(ds_cases) >= 2:
                    cases = ds_cases
                    table_seg = "ds"

        if len(cases) < 2:
            continue

        found[ins.flat_addr] = {
            "table_seg": table_seg,
            "table_addr": table_off,
            "index_reg": idx_reg,
            "selector_operand": selector_op or tracked_reg,
            "base_value": base_val,
            "cases": cases,
            "default_target": default_flat,
        }

    return found

