"""Clean C-like (and optional Pascal-like) source code emitter with provenance and XREF annotations."""

from __future__ import annotations

from dos16re.decompile.ir import (
    Assign,
    BinOp,
    CallExpr,
    CallStmt,
    CommentStmt,
    Const,
    Expr,
    IRFunction,
    MemLoad,
    MemStore,
    RegPair,
    ReturnStmt,
    UnaryOp,
    Var,
)
from dos16re.decompile.structuring import (
    BreakNode,
    DoWhileNode,
    GotoNode,
    IfNode,
    LabelNode,
    SeqNode,
    StmtNode,
    StructNode,
    SwitchNode,
    WhileNode,
)
from dos16re.flatten.xrefs import XRefDatabase

_RUNTIME_OP_FORMAT_C = {
    "r4_add": "r4_add({0}, {1})",
    "r4_sub": "r4_sub({0}, {1})",
    "r4_mul": "r4_mul({0}, {1})",
    "r4_div": "r4_div({0}, {1})",
    "r4_round": "pascal_round_r4({0})",
    "r4_cmp": "r4_cmp({0}, {1})",
    "lstr_len": "lstr_len({0})",
    "lstr_eq": "lstr_eq({0}, {1})",
    "lstr_cmp": "lstr_cmp({0}, {1})",
    "pas_set_in": "pas_set_in({0}, {1})",
    "fpu_trunc": "pascal_trunc_f64({0})",
    "idiom_round_0501": "round_half_up_bias({0}, {1})",
    "idiom_round_scaled_05001": "round_decimal_half_up_bias({0}, {1}, {2})",
    "idiom_round_05": "round_half_up({0})",
    "real48_to_f64": "real48_to_f64({0})",
    "mbf32_to_f64": "mbf32_to_f64({0})",
    "mbf64_to_f64": "mbf64_to_f64({0})",
    "bcd_to_i32": "bcd_to_i32({0}, {1})",
    "dos_date_year": "dos_date_year({0})",
    "dos_date_month": "dos_date_month({0})",
    "dos_date_day": "dos_date_day({0})",
}


def emit_c_function(
    ir_func: IRFunction,
    structured: StructNode,
    xref_db: XRefDatabase | None = None,
) -> str:
    """Emit clean, readable, executable C-like source code for one decompiled 16-bit function."""
    info = ir_func.info
    lines: list[str] = []

    # Provenance header comment
    lines.append(f"/* Function: {info.name} | Provenance: {info.provenance()} | Flat: 0x{info.flat_addr:08X}")
    lines.append(
        f" * ABI: {info.calling_convention} ({'far' if info.is_far else 'near'}, "
        f"stack_cleanup={info.stack_cleanup_bytes}B, nested={info.is_nested})"
    )
    if info.observed_ds is not None:
        lines.append(f" * Observed DS: 0x{info.observed_ds:04X}")
    if info.runtime_helper:
        lines.append(f" * Runtime Helper: {info.runtime_helper} ({info.runtime_category})")
    if xref_db is not None:
        callers = xref_db.xrefs_to(info.flat_addr)
        if callers:
            c_str = ", ".join(f"0x{x.from_addr:08X}({x.kind})" for x in callers[:6])
            lines.append(f" * XREFs in: {c_str}")
    if info.indirect_accesses:
        for ia in info.indirect_accesses[:6]:
            lines.append(f" * Trace-resolved indirect: {ia['expr']} -> {ia['label']} (@ data+0x{ia['effective_offset']:04X})")
    if ir_func.extra_metadata.get("rounding_idioms"):
        for ri in ir_func.extra_metadata["rounding_idioms"]:
            lines.append(f" * Rounding idiom: {ri['formula']} ({ri['idiom']})")
    lines.append(" */")

    # Signature
    param_strs = [f"{ptype} {pname}" for pname, ptype in ir_func.param_names]
    sig_params = ", ".join(param_strs) if param_strs else "void"
    lines.append(f"{info.return_type} {info.name}({sig_params}) {{")

    # Local variable declarations (locals + scratch registers used in body)
    declared: set[str] = {pname for pname, _ in ir_func.param_names}
    for lname, ltype in sorted(ir_func.used_locals.items()):
        if lname not in declared:
            lines.append(f"    {ltype} {lname} = 0;")
            declared.add(lname)

    # Declare referenced CPU registers as local variables so emitted C is self-contained & valid
    extra_vars = _collect_assigned_and_read_vars(structured)
    for r in sorted((ir_func.used_regs | extra_vars) - declared):
        if r in ("dx_ax",):
            lines.append(f"    uint32_t {r} = 0;")
        elif r in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh"):
            lines.append(f"    uint8_t {r} = 0;")
        else:
            lines.append(f"    int16_t {r} = 0;")
        declared.add(r)

    body_lines = _emit_struct_c(structured, indent=1)
    lines.extend(body_lines)
    lines.append("}")
    return "\n".join(lines)


def emit_pascal_function(
    ir_func: IRFunction,
    structured: StructNode,
) -> str:
    """Emit optional Pascal-like pseudocode for one decompiled 16-bit function."""
    info = ir_func.info
    lines: list[str] = []
    lines.append(f"{{ {info.name} | Provenance: {info.provenance()} | Flat: 0x{info.flat_addr:08X} }}")
    kw = "procedure" if info.return_type == "void" else "function"
    ptype_map = {"int16_t": "Integer", "uint16_t": "Word", "int32_t": "LongInt", "float": "Real4", "uint8_t": "Byte", "void*": "Pointer"}
    params = "; ".join(f"{n}: {ptype_map.get(t, t)}" for n, t in ir_func.param_names)
    ret_suffix = f": {ptype_map.get(info.return_type, info.return_type)}" if kw == "function" else ""
    lines.append(f"{kw} {info.name}({params}){ret_suffix};")
    if ir_func.used_locals:
        lines.append("var")
        for ln, lt in sorted(ir_func.used_locals.items()):
            lines.append(f"  {ln}: {ptype_map.get(lt, lt)};")
    lines.append("begin")
    for c_line in _emit_struct_c(structured, indent=1):
        p_line = (
            c_line.replace(" = ", " := ")
            .replace(" == ", " = ")
            .replace(" != ", " <> ")
            .replace("return ", "Result := ")
            .replace("{", "begin")
            .replace("}", "end;")
        )
        lines.append(p_line)
    lines.append("end;")
    return "\n".join(lines)


def _format_expr_c(expr: Expr) -> str:
    if isinstance(expr, Const):
        if expr.is_float and expr.float_val is not None:
            if expr.size == 8:
                return f"{expr.float_val:.10g}"
            return f"{expr.float_val:.6g}f"
        if expr.value >= 16 or expr.value < 0:
            return f"0x{expr.value & 0xFFFF:X}" if expr.value >= 0 else str(expr.value)
        return str(expr.value)

    if isinstance(expr, Var):
        return expr.name

    if isinstance(expr, UnaryOp):
        inner = _format_expr_c(expr.operand)
        if expr.op == "sext16":
            return f"(int16_t)(int8_t)({inner})"
        if expr.op == "zext16":
            return f"(uint16_t)(uint8_t)({inner})"
        return f"({expr.op}{inner})"

    if isinstance(expr, BinOp):
        l = _format_expr_c(expr.left)
        r = _format_expr_c(expr.right)
        if expr.op.startswith("u"):
            cmp_op = expr.op[1:]
            return f"((uint16_t)({l}) {cmp_op} (uint16_t)({r}))"
        if expr.op == ">>" and not expr.signed:
            is_u32 = (isinstance(expr.left, Var) and (expr.left.size == 4 or expr.left.name == "dx_ax"))
            cast = "uint32_t" if is_u32 else "uint16_t"
            return f"(({cast})({l}) >> ({r}))"
        if expr.op in ("<", "<=", ">", ">=") and expr.signed:
            return f"((int16_t)({l}) {expr.op} (int16_t)({r}))"
        return f"({l} {expr.op} {r})"

    if isinstance(expr, MemLoad):
        addr = _format_expr_c(expr.addr)
        fn = {1: "mem_u8", 2: "mem_i16", 4: "mem_u32", 8: "mem_f64"}.get(expr.size, "mem_i16")
        if expr.seg == "ss":
            fn = {1: "stack_u8", 2: "stack_i16", 4: "stack_u32"}.get(expr.size, "stack_i16")
        return f"{fn}({addr})"

    if isinstance(expr, RegPair):
        hi = _format_expr_c(expr.high)
        lo = _format_expr_c(expr.low)
        return f"make_u32({hi}, {lo})"

    if isinstance(expr, CallExpr):
        args_s = [_format_expr_c(a) for a in expr.args]
        if expr.semantic_op in _RUNTIME_OP_FORMAT_C:
            tpl = _RUNTIME_OP_FORMAT_C[expr.semantic_op]
            try:
                return tpl.format(*args_s)
            except IndexError:
                pass
        return f"{expr.target_name}({', '.join(args_s)})"

    return "0"


def _emit_struct_c(node: StructNode, indent: int) -> list[str]:
    pad = "    " * indent
    lines: list[str] = []

    if isinstance(node, SeqNode):
        for child in node.nodes:
            lines.extend(_emit_struct_c(child, indent))
        return lines

    if isinstance(node, StmtNode):
        st = node.stmt
        if isinstance(st, Assign):
            cmt_parts = [st.comment] if st.comment else []
            if isinstance(st.expr, MemLoad) and st.expr.annotation:
                cmt_parts.append(st.expr.annotation)
            cmt = f"  /* {'; '.join(cmt_parts)} */" if cmt_parts else ""
            lines.append(f"{pad}{st.target} = {_format_expr_c(st.expr)};{cmt}")
        elif isinstance(st, MemStore):
            fn = {1: "mem_write_u8", 2: "mem_write_i16", 4: "mem_write_u32", 8: "mem_write_f64"}.get(st.size, "mem_write_i16")
            if st.seg == "ss":
                fn = {1: "stack_write_u8", 2: "stack_write_i16", 4: "stack_write_u32"}.get(st.size, "stack_write_i16")
            ann_parts = [st.annotation] if st.annotation else []
            if isinstance(st.value, CallExpr) and st.value.semantic_op and st.value.semantic_op.startswith("idiom_"):
                ann_parts.append(f"rounding idiom: {st.value.semantic_op}")
            ann = f"  /* {'; '.join(ann_parts)} */" if ann_parts else ""
            lines.append(f"{pad}{fn}({_format_expr_c(st.addr)}, {_format_expr_c(st.value)});{ann}")
        elif isinstance(st, CallStmt):
            cmt = f"  /* {st.comment} */" if st.comment else ""
            lines.append(f"{pad}{_format_expr_c(st.call)};{cmt}")
        elif isinstance(st, ReturnStmt):
            if st.value is None:
                lines.append(f"{pad}return;")
            else:
                lines.append(f"{pad}return {_format_expr_c(st.value)};")
        elif isinstance(st, CommentStmt):
            lines.append(f"{pad}/* {st.text} */")
        return lines

    if isinstance(node, IfNode):
        lines.append(f"{pad}if ({_format_expr_c(node.cond)}) {{")
        lines.extend(_emit_struct_c(node.then_body, indent + 1))
        if node.else_body is not None:
            lines.append(f"{pad}}} else {{")
            lines.extend(_emit_struct_c(node.else_body, indent + 1))
        lines.append(f"{pad}}}")
        return lines

    if isinstance(node, WhileNode):
        lines.append(f"{pad}while ({_format_expr_c(node.cond)}) {{")
        lines.extend(_emit_struct_c(node.body, indent + 1))
        lines.append(f"{pad}}}")
        return lines

    if isinstance(node, DoWhileNode):
        lines.append(f"{pad}do {{")
        lines.extend(_emit_struct_c(node.body, indent + 1))
        lines.append(f"{pad}}} while ({_format_expr_c(node.cond)});")
        return lines

    if isinstance(node, SwitchNode):
        lines.append(f"{pad}switch ({_format_expr_c(node.expr)}) {{")
        for case in node.cases:
            lines.append(f"{pad}    case {case.value}:")
            lines.extend(_emit_struct_c(case.body, indent + 2))
            lines.append(f"{pad}        break;")
        if node.default_body is not None:
            lines.append(f"{pad}    default:")
            lines.extend(_emit_struct_c(node.default_body, indent + 2))
            lines.append(f"{pad}        break;")
        lines.append(f"{pad}}}")
        return lines

    if isinstance(node, LabelNode):
        lines.append(f"L_{node.addr:08X}: ;")
        return lines

    if isinstance(node, GotoNode):
        lines.append(f"{pad}goto L_{node.target:08X};")
        return lines

    if isinstance(node, BreakNode):
        lines.append(f"{pad}break;")
        return lines

    return lines


def _collect_assigned_and_read_vars(node: StructNode) -> set[str]:
    found: set[str] = set()

    def _walk_expr(e: Expr) -> None:
        if isinstance(e, Var):
            found.add(e.name)
        elif isinstance(e, UnaryOp):
            _walk_expr(e.operand)
        elif isinstance(e, BinOp):
            _walk_expr(e.left)
            _walk_expr(e.right)
        elif isinstance(e, MemLoad):
            _walk_expr(e.addr)
        elif isinstance(e, RegPair):
            _walk_expr(e.high)
            _walk_expr(e.low)
        elif isinstance(e, CallExpr):
            for a in e.args:
                _walk_expr(a)

    def _walk(n: StructNode) -> None:
        if isinstance(n, SeqNode):
            for c in n.nodes:
                _walk(c)
        elif isinstance(n, StmtNode):
            st = n.stmt
            if isinstance(st, Assign):
                found.add(st.target)
                _walk_expr(st.expr)
            elif isinstance(st, MemStore):
                _walk_expr(st.addr)
                _walk_expr(st.value)
            elif isinstance(st, CallStmt):
                _walk_expr(st.call)
            elif isinstance(st, ReturnStmt) and st.value is not None:
                _walk_expr(st.value)
        elif isinstance(n, IfNode):
            _walk_expr(n.cond)
            _walk(n.then_body)
            if n.else_body:
                _walk(n.else_body)
        elif isinstance(n, WhileNode):
            _walk_expr(n.cond)
            _walk(n.body)
        elif isinstance(n, DoWhileNode):
            _walk(n.body)
            _walk_expr(n.cond)
        elif isinstance(n, SwitchNode):
            _walk_expr(n.expr)
            for c in n.cases:
                _walk(c.body)
            if n.default_body:
                _walk(n.default_body)

    _walk(node)
    return found
