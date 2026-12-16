"""Static type recovery, struct/array reconstruction, C header generation, and C annotation."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any

from dos16re.decompile.ir import (
    Assign,
    BasicBlock,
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
    SwitchJump,
    UnaryOp,
    Var,
)
from dos16re.decompile.lifter import lift_function
from dos16re.decompile.optimize import optimize_ir
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import DiscoveredString, XRefDatabase
from dos16re.models import FunctionInfo

_PTR_REGS = frozenset({"bx", "si", "di"})
_STRUCT_SEGS = frozenset({"ds", "es"})
_MAX_STRUCT_DISP = 0x400
_MAX_ARRAY_STRIDE = 64

_C_KEYWORDS = frozenset(
    {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while",
    }
)

_MEM_READ_CALL_RE = re.compile(r"\b(mem_(?:u8|i16|u32|f64))\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
_MEM_WRITE_CALL_RE = re.compile(r"\b(mem_write_(?:u8|i16|u32|f64))\(\s*(0x[0-9a-fA-F]+|\d+)\s*,")


@dataclass
class RecoveredField:
    offset: int
    size: int
    c_type: str
    name: str
    readers: list[str] = field(default_factory=list)
    writers: list[str] = field(default_factory=list)
    symbol_name: str | None = None
    string_preview: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:04X}",
            "size": self.size,
            "c_type": self.c_type,
            "name": self.name,
            "readers": list(self.readers),
            "writers": list(self.writers),
            "symbol_name": self.symbol_name,
            "string_preview": self.string_preview,
        }


@dataclass
class RecoveredStruct:
    name: str
    total_size: int
    fields: list[RecoveredField]
    functions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "total_size": self.total_size,
            "fields": [f.to_dict() for f in self.fields],
            "functions": list(self.functions),
        }


@dataclass
class RecoveredArray:
    base_offset: int
    elem_size: int
    elem_type: str
    name: str
    functions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_offset": self.base_offset,
            "base_offset_hex": f"0x{self.base_offset:04X}",
            "elem_size": self.elem_size,
            "elem_type": self.elem_type,
            "name": self.name,
            "functions": list(self.functions),
        }


@dataclass
class TypeRecoveryReport:
    globals: list[RecoveredField]
    arrays: list[RecoveredArray]
    structs: list[RecoveredStruct]
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "globals": [g.to_dict() for g in self.globals],
            "arrays": [a.to_dict() for a in self.arrays],
            "structs": [s.to_dict() for s in self.structs],
            "summary": dict(self.summary),
        }


def _sanitize_c_ident(raw: str, fallback: str = "field") -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    if not clean:
        clean = fallback
    if clean[0].isdigit():
        clean = f"g_{clean}"
    if clean in _C_KEYWORDS or clean.startswith("_pad_") or clean == "_reserved":
        clean = f"{clean}_"
    return clean


def _sanitize_macro_ident(raw: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", raw).upper().strip("_")
    if not clean:
        clean = "FIELD"
    if clean[0].isdigit():
        clean = f"F_{clean}"
    return clean


def _format_c_decl(c_type: str, field_name: str) -> str:
    if "[" in c_type:
        base, arr = c_type.split("[", 1)
        return f"{base.strip()} {field_name}[{arr}"
    return f"{c_type} {field_name}"


def _looks_like_f32_bytes(raw4: bytes) -> bool:
    if len(raw4) != 4:
        return False
    u32 = struct.unpack("<I", raw4)[0]
    if u32 == 0:
        return False
    exp = (u32 >> 23) & 0xFF
    if not (0x6E <= exp <= 0x96):
        return False
    if all(0x20 <= b <= 0x7E for b in raw4):
        return False
    return True


def _infer_c_type(
    size: int,
    *,
    is_float_ctx: bool = False,
    is_signed_ctx: bool = False,
    symbol_name: str | None = None,
    data_bytes: bytes = b"",
    data_offset: int | None = None,
) -> str:
    sym_l = (symbol_name or "").lower()
    if size == 8:
        return "double"
    if size == 4:
        if is_float_ctx or any(tok in sym_l for tok in ("_r4", "real4", "float", "_f32")):
            return "float"
        if data_offset is not None and 0 <= data_offset and data_offset + 4 <= len(data_bytes):
            if _looks_like_f32_bytes(data_bytes[data_offset : data_offset + 4]):
                return "float"
        if is_signed_ctx or "_i32" in sym_l:
            return "int32_t"
        return "uint32_t"
    if size == 1:
        return "uint8_t"
    if size == 2:
        if "_u16" in sym_l:
            return "uint16_t"
        return "int16_t"
    return f"uint8_t[{max(1, size)}]"


def _type_priority(size: int, c_type: str) -> int:
    # Larger natural scalar sizes beat narrower sub-byte views; float beats integer at size 4.
    base_size = size
    if "[" in c_type:
        base_size = max(size, 1)
    bonus = 0
    if c_type == "double":
        bonus = 3
    elif c_type == "float":
        bonus = 2
    elif c_type == "int32_t":
        bonus = 1
    return base_size * 10 + bonus


def _infer_symbol_size_and_type(
    sym_name: str,
    sym_info: dict[str, Any],
    disc_str: DiscoveredString | None,
) -> tuple[int, str]:
    explicit_type = sym_info.get("type")
    explicit_size = sym_info.get("size")
    type_size_map = {
        "uint8_t": 1, "int8_t": 1, "char": 1, "byte": 1,
        "int16_t": 2, "uint16_t": 2, "word": 2,
        "int32_t": 4, "uint32_t": 4, "dword": 4,
        "float": 4, "real4": 4,
        "double": 8, "real8": 8,
    }
    if isinstance(explicit_type, str) and explicit_type.strip():
        et = explicit_type.strip()
        et_l = et.lower()
        if isinstance(explicit_size, int) and explicit_size > 0:
            return explicit_size, et
        if et_l in type_size_map:
            sz = type_size_map[et_l]
            norm = {"byte": "uint8_t", "word": "int16_t", "dword": "uint32_t", "real4": "float", "real8": "double"}.get(et_l, et)
            return sz, norm

    name_l = f"{sym_name} {sym_info.get('field', '')}".lower()
    if any(tok in name_l for tok in ("_r8", "_f64", "real8", "double")):
        return 8, "double"
    if any(tok in name_l for tok in ("_r4", "_f32", "real4", "float")):
        return 4, "float"
    if "_u32" in name_l:
        return 4, "uint32_t"
    if "_i32" in name_l:
        return 4, "int32_t"
    if "_u16" in name_l:
        return 2, "uint16_t"
    if "_i16" in name_l:
        return 2, "int16_t"
    if "_u8" in name_l or "flag" in name_l:
        return 1, "uint8_t"

    if disc_str is not None and disc_str.raw_length >= 2:
        return disc_str.raw_length, f"uint8_t[{disc_str.raw_length}]"

    if isinstance(explicit_size, int) and explicit_size > 0:
        return explicit_size, _infer_c_type(explicit_size, symbol_name=sym_name)

    return 2, "int16_t"


def _extract_scale_factor(expr: Expr) -> int | None:
    """Return scaling stride (1..64) if expr computes `idx << k`, `idx * k`, or `r + r`."""
    if not isinstance(expr, BinOp):
        return None
    if expr.op == "<<" and isinstance(expr.right, Const) and not expr.right.is_float:
        k = expr.right.value
        if 0 <= k <= 6:
            stride = 1 << k
            if 1 <= stride <= _MAX_ARRAY_STRIDE:
                return stride
    if expr.op == "*":
        for cand in (expr.right, expr.left):
            if isinstance(cand, Const) and not cand.is_float and 1 <= cand.value <= _MAX_ARRAY_STRIDE:
                return cand.value
    if expr.op == "+" and isinstance(expr.left, Var) and isinstance(expr.right, Var):
        if expr.left.name == expr.right.name:
            return 2
    return None


def _match_scaled_array(addr: Expr) -> tuple[int, int] | None:
    """Match `BinOp('+', scaled, Const(base))` or `BinOp('+', Const(base), scaled)` -> `(base, stride)`."""
    if not isinstance(addr, BinOp) or addr.op != "+":
        return None
    if isinstance(addr.right, Const) and not addr.right.is_float:
        stride = _extract_scale_factor(addr.left)
        if stride is not None:
            return (addr.right.value & 0xFFFF), stride
    if isinstance(addr.left, Const) and not addr.left.is_float:
        stride = _extract_scale_factor(addr.right)
        if stride is not None:
            return (addr.left.value & 0xFFFF), stride
    return None


def _match_reg_disp(addr: Expr) -> tuple[str, int] | None:
    """Match `Var(reg)` or `Var(reg) +/- Const(disp)` for `reg in ('bx','si','di')` and `0 <= disp <= 0x400`."""
    if isinstance(addr, Var) and addr.name in _PTR_REGS:
        return addr.name, 0
    if isinstance(addr, BinOp) and addr.op in ("+", "-"):
        if addr.op == "+":
            if isinstance(addr.left, Var) and addr.left.name in _PTR_REGS and isinstance(addr.right, Const) and not addr.right.is_float:
                disp = addr.right.value
                if 0 <= disp <= _MAX_STRUCT_DISP:
                    return addr.left.name, disp
            if isinstance(addr.right, Var) and addr.right.name in _PTR_REGS and isinstance(addr.left, Const) and not addr.left.is_float:
                disp = addr.left.value
                if 0 <= disp <= _MAX_STRUCT_DISP:
                    return addr.right.name, disp
        elif addr.op == "-":
            if isinstance(addr.left, Var) and addr.left.name in _PTR_REGS and isinstance(addr.right, Const) and not addr.right.is_float:
                disp = -addr.right.value
                if 0 <= disp <= _MAX_STRUCT_DISP:
                    return addr.left.name, disp
    return None


def _is_float_expr(expr: Expr) -> bool:
    if isinstance(expr, Const):
        return expr.is_float
    if isinstance(expr, MemLoad):
        return expr.size == 8
    if isinstance(expr, CallExpr):
        sem = (expr.semantic_op or "").lower()
        return expr.return_type in ("float", "double") or sem.startswith(("r4_", "fpu_", "idiom_round", "int34", "int35"))
    if isinstance(expr, UnaryOp):
        return _is_float_expr(expr.operand)
    if isinstance(expr, BinOp):
        return _is_float_expr(expr.left) or _is_float_expr(expr.right)
    return False


@dataclass
class _StructCluster:
    fields: dict[int, RecoveredField]
    functions: set[str]


def _resolve_non_overlapping(fields: dict[int, RecoveredField]) -> dict[int, RecoveredField]:
    """Ensure no two fields in a struct overlap byte ranges `[offset, offset + size)`."""
    ordered = sorted(fields.values(), key=lambda f: (f.offset, -f.size))
    kept: dict[int, RecoveredField] = {}
    cursor = 0
    for fld in ordered:
        if fld.offset < cursor:
            continue
        kept[fld.offset] = fld
        cursor = fld.offset + max(1, fld.size)
    return kept


def _clusters_compatible(a: _StructCluster, b: _StructCluster) -> bool:
    offs_a = set(a.fields.keys())
    offs_b = set(b.fields.keys())
    shared = offs_a & offs_b
    if not shared:
        return False

    # Check non-conflicting field types at all shared offsets
    for off in shared:
        fa = a.fields[off]
        fb = b.fields[off]
        if fa.size != fb.size or fa.c_type != fb.c_type:
            return False

    # Within the same function using two different registers, only merge exact/subset views
    same_func = bool(a.functions & b.functions)
    is_subset = offs_a.issubset(offs_b) or offs_b.issubset(offs_a)
    if same_func and not is_subset:
        return False

    # Ensure union of byte ranges is strictly non-overlapping
    combined = {**a.fields, **b.fields}
    ordered = sorted(combined.values(), key=lambda f: f.offset)
    cursor = 0
    for fld in ordered:
        if fld.offset < cursor:
            return False
        cursor = fld.offset + max(1, fld.size)

    return True


def _merge_clusters(raw_clusters: list[_StructCluster]) -> list[_StructCluster]:
    clusters = list(raw_clusters)
    while True:
        merged_any = False
        next_clusters: list[_StructCluster] = []
        used = [False] * len(clusters)
        for i in range(len(clusters)):
            if used[i]:
                continue
            cur = _StructCluster(
                fields={
                    k: RecoveredField(
                        offset=v.offset,
                        size=v.size,
                        c_type=v.c_type,
                        name=v.name,
                        readers=list(v.readers),
                        writers=list(v.writers),
                        symbol_name=v.symbol_name,
                        string_preview=v.string_preview,
                    )
                    for k, v in clusters[i].fields.items()
                },
                functions=set(clusters[i].functions),
            )
            used[i] = True
            for j in range(i + 1, len(clusters)):
                if used[j]:
                    continue
                if _clusters_compatible(cur, clusters[j]):
                    used[j] = True
                    merged_any = True
                    cur.functions |= clusters[j].functions
                    for off, fb in clusters[j].fields.items():
                        if off in cur.fields:
                            fa = cur.fields[off]
                            fa.readers = sorted(set(fa.readers) | set(fb.readers))
                            fa.writers = sorted(set(fa.writers) | set(fb.writers))
                        else:
                            cur.fields[off] = RecoveredField(
                                offset=fb.offset,
                                size=fb.size,
                                c_type=fb.c_type,
                                name=fb.name,
                                readers=list(fb.readers),
                                writers=list(fb.writers),
                                symbol_name=fb.symbol_name,
                                string_preview=fb.string_preview,
                            )
            next_clusters.append(cur)
        clusters = next_clusters
        if not merged_any:
            break
    return clusters


def _is_pcode_function(program: FlattenedProgram, fn: FunctionInfo) -> bool:
    if program.image.metadata.get("stop_decompilation"):
        return True
    if getattr(fn, "is_pcode", False):
        return True
    if fn.runtime_category == "pcode":
        return True
    return False


def recover_program_types(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
) -> TypeRecoveryReport:
    """Recover DGROUP globals, scaled arrays, and pointer-based structs across all non-pcode functions."""
    data_bytes = program.data_region.data
    data_base = program.data_region.flat_base

    # Index data symbols by data offset
    sym_by_off: dict[int, tuple[str, dict[str, Any]]] = {}
    for sym_name, sym_info in sorted(program.image.symbols.items()):
        if sym_info.get("kind") != "data":
            continue
        off_r = sym_info.get("offset", 0)
        off = (int(off_r, 16) if isinstance(off_r, str) else int(off_r)) & 0xFFFF
        sym_by_off.setdefault(off, (sym_name, sym_info))

    globals_map: dict[int, RecoveredField] = {}
    arrays_map: dict[tuple[int, int], tuple[str, set[str], int]] = {}  # (base, stride) -> (elem_type, funcs, prio)
    raw_struct_map: dict[tuple[str, str], dict[int, RecoveredField]] = {}  # (fn_name, reg) -> {disp: RecoveredField}

    def _record_global(
        off: int,
        size: int,
        c_type: str,
        fn_name: str,
        is_write: bool,
    ) -> None:
        sym_entry = sym_by_off.get(off)
        sym_name = sym_entry[0] if sym_entry else None
        disc_str = xref_db.strings.get(data_base + off)
        str_prev = disc_str.value[:64] if disc_str else None
        fname = _sanitize_c_ident(sym_name, fallback=f"g_{off:04X}") if sym_name else f"g_{off:04X}"

        if off not in globals_map:
            globals_map[off] = RecoveredField(
                offset=off,
                size=size,
                c_type=c_type,
                name=fname,
                readers=[fn_name] if not is_write else [],
                writers=[fn_name] if is_write else [],
                symbol_name=sym_name,
                string_preview=str_prev,
            )
        else:
            existing = globals_map[off]
            if _type_priority(size, c_type) > _type_priority(existing.size, existing.c_type):
                existing.size = size
                existing.c_type = c_type
            if is_write and fn_name not in existing.writers:
                existing.writers.append(fn_name)
            if not is_write and fn_name not in existing.readers:
                existing.readers.append(fn_name)

    def _record_array(base: int, stride: int, access_size: int, is_float: bool, is_signed: bool, fn_name: str) -> None:
        if stride in (1, 2, 4, 8):
            elem_type = _infer_c_type(
                stride,
                is_float_ctx=is_float,
                is_signed_ctx=is_signed,
                data_bytes=data_bytes,
                data_offset=base,
            )
        else:
            elem_type = f"uint8_t[{stride}]"
        prio = _type_priority(stride, elem_type) + (1 if access_size == stride else 0)
        key = (base, stride)
        if key not in arrays_map:
            arrays_map[key] = (elem_type, {fn_name}, prio)
        else:
            prev_type, fns, prev_prio = arrays_map[key]
            fns.add(fn_name)
            if prio > prev_prio:
                arrays_map[key] = (elem_type, fns, prio)

    def _record_struct_field(
        fn_name: str,
        reg: str,
        disp: int,
        size: int,
        c_type: str,
        is_write: bool,
    ) -> None:
        cluster = raw_struct_map.setdefault((fn_name, reg), {})
        if disp not in cluster:
            cluster[disp] = RecoveredField(
                offset=disp,
                size=size,
                c_type=c_type,
                name=f"field_{disp:04X}",
                readers=[fn_name] if not is_write else [],
                writers=[fn_name] if is_write else [],
            )
        else:
            existing = cluster[disp]
            if _type_priority(size, c_type) > _type_priority(existing.size, existing.c_type):
                existing.size = size
                existing.c_type = c_type
            if is_write and fn_name not in existing.writers:
                existing.writers.append(fn_name)
            if not is_write and fn_name not in existing.readers:
                existing.readers.append(fn_name)

    def _inspect_mem_access(
        seg: str,
        addr: Expr,
        size: int,
        is_write: bool,
        is_float_ctx: bool,
        is_signed_ctx: bool,
        fn_name: str,
        reg_scales: dict[str, int],
    ) -> None:
        # 1. Direct DGROUP global `DS:[Const(off)]`
        if seg == "ds" and isinstance(addr, Const) and not addr.is_float:
            off = addr.value & 0xFFFF
            sym_entry = sym_by_off.get(off)
            c_type = _infer_c_type(
                size,
                is_float_ctx=is_float_ctx,
                is_signed_ctx=is_signed_ctx,
                symbol_name=sym_entry[0] if sym_entry else None,
                data_bytes=data_bytes,
                data_offset=off,
            )
            _record_global(off, size, c_type, fn_name, is_write)
            return

        # 2. Explicit scaled array `BinOp('+', scaled, Const(base))`
        if seg in _STRUCT_SEGS:
            scaled_hit = _match_scaled_array(addr)
            if scaled_hit is not None:
                base_off, stride = scaled_hit
                _record_array(base_off, stride, size, is_float_ctx, is_signed_ctx, fn_name)
                return

            # 3. Check register-displacement addressing
            rd_hit = _match_reg_disp(addr)
            if rd_hit is not None:
                reg, disp = rd_hit
                # If register was scaled in this basic block and disp > 0, classify as scaled array
                if reg in reg_scales and disp > 0 and isinstance(addr, BinOp):
                    _record_array(disp, reg_scales[reg], size, is_float_ctx, is_signed_ctx, fn_name)
                    return

                c_type = _infer_c_type(
                    size,
                    is_float_ctx=is_float_ctx,
                    is_signed_ctx=is_signed_ctx,
                )
                _record_struct_field(fn_name, reg, disp, size, c_type, is_write)

    def _walk_expr(
        expr: Expr,
        fn_name: str,
        reg_scales: dict[str, int],
        *,
        is_float_ctx: bool = False,
        is_signed_ctx: bool = False,
    ) -> None:
        if isinstance(expr, MemLoad):
            _inspect_mem_access(
                expr.seg,
                expr.addr,
                expr.size,
                is_write=False,
                is_float_ctx=is_float_ctx,
                is_signed_ctx=is_signed_ctx,
                fn_name=fn_name,
                reg_scales=reg_scales,
            )
            _walk_expr(expr.addr, fn_name, reg_scales)
        elif isinstance(expr, UnaryOp):
            _walk_expr(expr.operand, fn_name, reg_scales, is_float_ctx=is_float_ctx, is_signed_ctx=is_signed_ctx)
        elif isinstance(expr, BinOp):
            child_float = is_float_ctx or _is_float_expr(expr.left) or _is_float_expr(expr.right)
            child_signed = is_signed_ctx or (expr.signed and expr.op in ("<", "<=", ">", ">=", "/", "%"))
            _walk_expr(expr.left, fn_name, reg_scales, is_float_ctx=child_float, is_signed_ctx=child_signed)
            _walk_expr(expr.right, fn_name, reg_scales, is_float_ctx=child_float, is_signed_ctx=child_signed)
        elif isinstance(expr, RegPair):
            _walk_expr(expr.high, fn_name, reg_scales)
            _walk_expr(expr.low, fn_name, reg_scales)
        elif isinstance(expr, CallExpr):
            sem = (expr.semantic_op or "").lower()
            arg_float = is_float_ctx or expr.return_type in ("float", "double") or sem.startswith(("r4_", "fpu_", "idiom_round"))
            for a in expr.args:
                _walk_expr(a, fn_name, reg_scales, is_float_ctx=arg_float)

    def _update_reg_scales(stmt: Stmt, reg_scales: dict[str, int]) -> None:
        if isinstance(stmt, Assign):
            if isinstance(stmt.expr, CallExpr):
                reg_scales.clear()
                return
            stride = _extract_scale_factor(stmt.expr)
            if stride is not None and stride >= 2:
                reg_scales[stmt.target] = stride
            elif isinstance(stmt.expr, Var) and stmt.expr.name in reg_scales:
                reg_scales[stmt.target] = reg_scales[stmt.expr.name]
            else:
                reg_scales.pop(stmt.target, None)
        elif isinstance(stmt, CallStmt):
            reg_scales.clear()

    analyzed_funcs = 0
    for faddr in sorted(functions.keys()):
        fn = functions[faddr]
        if _is_pcode_function(program, fn):
            continue
        if program.region_for_flat_addr(fn.flat_addr) is None:
            continue
        try:
            ir_func = lift_function(program, xref_db, functions, fn)
        except ValueError:
            continue
        optimize_ir(ir_func)
        analyzed_funcs += 1

        # Propagate single-predecessor block scaling context when unambiguous
        block_out_scales: dict[int, dict[str, int]] = {}
        for b_addr in ir_func.ordered_addrs:
            bb: BasicBlock = ir_func.blocks[b_addr]
            reg_scales: dict[str, int] = {}
            if len(bb.preds) == 1 and bb.preds[0] in block_out_scales:
                reg_scales = dict(block_out_scales[bb.preds[0]])

            for st in bb.stmts:
                if isinstance(st, Assign):
                    _walk_expr(st.expr, fn.name, reg_scales, is_float_ctx=_is_float_expr(st.expr))
                elif isinstance(st, MemStore):
                    _walk_expr(st.addr, fn.name, reg_scales)
                    val_float = _is_float_expr(st.value)
                    _walk_expr(st.value, fn.name, reg_scales, is_float_ctx=val_float)
                    _inspect_mem_access(
                        st.seg,
                        st.addr,
                        st.size,
                        is_write=True,
                        is_float_ctx=val_float,
                        is_signed_ctx=False,
                        fn_name=fn.name,
                        reg_scales=reg_scales,
                    )
                elif isinstance(st, CallStmt):
                    _walk_expr(st.call, fn.name, reg_scales)
                elif isinstance(st, CondJump):
                    _walk_expr(st.cond, fn.name, reg_scales)
                elif isinstance(st, SwitchJump):
                    _walk_expr(st.expr, fn.name, reg_scales)
                elif isinstance(st, ReturnStmt) and st.value is not None:
                    _walk_expr(st.value, fn.name, reg_scales, is_float_ctx=fn.return_type in ("float", "double"))

                _update_reg_scales(st, reg_scales)

            block_out_scales[b_addr] = reg_scales

    # Ensure all `kind == "data"` symbols from program.image.symbols are represented in globals
    for off, (sym_name, sym_info) in sorted(sym_by_off.items()):
        disc_str = xref_db.strings.get(data_base + off)
        str_prev = disc_str.value[:64] if disc_str else None
        if off not in globals_map:
            sym_sz, sym_type = _infer_symbol_size_and_type(sym_name, sym_info, disc_str)
            globals_map[off] = RecoveredField(
                offset=off,
                size=sym_sz,
                c_type=sym_type,
                name=_sanitize_c_ident(sym_name, fallback=f"g_{off:04X}"),
                readers=[],
                writers=[],
                symbol_name=sym_name,
                string_preview=str_prev,
            )
        else:
            existing = globals_map[off]
            if not existing.symbol_name:
                existing.symbol_name = sym_name
            if not existing.string_preview and str_prev:
                existing.string_preview = str_prev
            if disc_str is not None and disc_str.raw_length >= 2 and existing.size == 1:
                existing.size = disc_str.raw_length
                existing.c_type = f"uint8_t[{disc_str.raw_length}]"

    # Deduplicate global names cleanly
    used_global_names: set[str] = set()
    sorted_globals: list[RecoveredField] = []
    for off in sorted(globals_map.keys()):
        gf = globals_map[off]
        gf.readers = sorted(set(gf.readers))
        gf.writers = sorted(set(gf.writers))
        cand = gf.name
        if cand in used_global_names:
            cand = f"{cand}_{off:04X}"
        used_global_names.add(cand)
        gf.name = cand
        sorted_globals.append(gf)

    # Build deduplicated arrays list
    used_arr_names: set[str] = set()
    arrays_list: list[RecoveredArray] = []
    for (base_off, stride) in sorted(arrays_map.keys()):
        elem_type, fns, _prio = arrays_map[(base_off, stride)]
        sym_entry = sym_by_off.get(base_off)
        base_name = _sanitize_c_ident(sym_entry[0], fallback=f"arr_{base_off:04X}") if sym_entry else f"arr_{base_off:04X}"
        if base_name in used_arr_names:
            base_name = f"{base_name}_{stride}"
        used_arr_names.add(base_name)
        arrays_list.append(
            RecoveredArray(
                base_offset=base_off,
                elem_size=stride,
                elem_type=elem_type,
                name=base_name,
                functions=sorted(fns),
            )
        )

    # Cluster pointer structs: filter >= 2 non-overlapping distinct offsets, then merge across functions
    multi_clusters: list[_StructCluster] = []
    single_clusters: list[tuple[str, RecoveredField]] = []
    for (fn_name, _reg), raw_fields in sorted(raw_struct_map.items()):
        resolved = _resolve_non_overlapping(raw_fields)
        if len(resolved) >= 2:
            multi_clusters.append(_StructCluster(fields=resolved, functions={fn_name}))
        elif len(resolved) == 1:
            only_field = next(iter(resolved.values()))
            if only_field.offset > 0:
                single_clusters.append((fn_name, only_field))

    merged_clusters = _merge_clusters(multi_clusters)

    # Attach non-zero single-offset accesses if they uniquely match a field in an existing multi-field struct
    for fn_name, sf in single_clusters:
        matches = [
            cl for cl in merged_clusters
            if sf.offset in cl.fields
            and cl.fields[sf.offset].size == sf.size
            and cl.fields[sf.offset].c_type == sf.c_type
        ]
        if len(matches) == 1:
            target_cl = matches[0]
            target_cl.functions.add(fn_name)
            tf = target_cl.fields[sf.offset]
            tf.readers = sorted(set(tf.readers) | set(sf.readers))
            tf.writers = sorted(set(tf.writers) | set(sf.writers))

    fn_addr_by_name = {fn.name: fn.flat_addr for fn in functions.values()}

    # Order and name recovered structs deterministically (`Record_01`, `Record_02`, ...)
    merged_clusters.sort(
        key=lambda cl: (
            -len(cl.functions),
            -len(cl.fields),
            min(fn_addr_by_name.get(fn_n, 0) for fn_n in cl.functions),
            min(cl.fields.keys()),
        )
    )
    structs_list: list[RecoveredStruct] = []
    for idx, cl in enumerate(merged_clusters, start=1):
        ordered_fields = sorted(_resolve_non_overlapping(cl.fields).values(), key=lambda f: f.offset)
        for f in ordered_fields:
            f.name = f"field_{f.offset:04X}"
            f.readers = sorted(set(f.readers))
            f.writers = sorted(set(f.writers))
        total_sz = max(f.offset + max(1, f.size) for f in ordered_fields) if ordered_fields else 0
        structs_list.append(
            RecoveredStruct(
                name=f"Record_{idx:02d}",
                total_size=total_sz,
                fields=ordered_fields,
                functions=sorted(cl.functions),
            )
        )

    summary = {
        "functions_analyzed": analyzed_funcs,
        "global_count": len(sorted_globals),
        "array_count": len(arrays_list),
        "struct_count": len(structs_list),
        "total_struct_fields": sum(len(s.fields) for s in structs_list),
    }

    return TypeRecoveryReport(
        globals=sorted_globals,
        arrays=arrays_list,
        structs=structs_list,
        summary=summary,
    )


def emit_c_header(report: TypeRecoveryReport) -> str:
    """Emit a self-contained C99 header with packed recovered structs, DGROUP constants, and DGROUP_Layout."""
    lines: list[str] = [
        "#ifndef DOS16RE_RECOVERED_TYPES_H",
        "#define DOS16RE_RECOVERED_TYPES_H",
        "",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "",
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
        "",
        "#pragma pack(push, 1)",
        "",
    ]

    # 1. Recovered pointer-based record structs
    if report.structs:
        lines.append("/* Recovered pointer-based record structs */")
        for st in report.structs:
            fn_note = ", ".join(st.functions) if st.functions else "unknown"
            lines.append(f"/* Used by: {fn_note} */")
            lines.append(f"typedef struct {st.name} {{")
            cursor = 0
            emitted_field = False
            for fld in sorted(st.fields, key=lambda f: f.offset):
                if fld.offset < cursor:
                    continue
                if fld.offset > cursor:
                    gap = fld.offset - cursor
                    lines.append(f"    uint8_t _pad_{cursor:04X}[{gap}];")
                    cursor = fld.offset
                decl = _format_c_decl(fld.c_type, fld.name)
                lines.append(f"    {decl}; /* +0x{fld.offset:04X} */")
                cursor = fld.offset + max(1, fld.size)
                emitted_field = True
            if st.total_size > cursor:
                lines.append(f"    uint8_t _pad_{cursor:04X}[{st.total_size - cursor}];")
            if not emitted_field and st.total_size == 0:
                lines.append("    uint8_t _reserved;")
            lines.append(f"}} {st.name};")
            lines.append("")

    # 2. Global DGROUP offset constants
    if report.globals:
        lines.append("/* Global DGROUP field offsets */")
        used_macros: set[str] = set()
        for g in sorted(report.globals, key=lambda x: x.offset):
            suffix = _sanitize_macro_ident(g.name)
            macro = f"DGROUP_OFF_{suffix}"
            if macro in used_macros:
                macro = f"{macro}_{g.offset:04X}"
            used_macros.add(macro)
            lines.append(f"#define {macro} 0x{g.offset:04X}")
        lines.append("")

    # 3. Scaled array metadata constants
    if report.arrays:
        lines.append("/* Recovered scaled arrays */")
        used_arr_macros: set[str] = set()
        for arr in sorted(report.arrays, key=lambda a: (a.base_offset, a.elem_size)):
            suffix = _sanitize_macro_ident(arr.name)
            if suffix in used_arr_macros:
                suffix = f"{suffix}_{arr.base_offset:04X}"
            used_arr_macros.add(suffix)
            lines.append(f"#define DGROUP_ARR_{suffix}_BASE 0x{arr.base_offset:04X}")
            lines.append(f"#define DGROUP_ARR_{suffix}_STRIDE {arr.elem_size}")
        lines.append("")

    # 4. Packed non-overlapping DGROUP_Layout struct
    lines.append("/* Non-overlapping DGROUP layout */")
    lines.append("typedef struct DGROUP_Layout {")
    cursor = 0
    emitted_global = False
    used_layout_names: set[str] = set()
    for g in sorted(report.globals, key=lambda x: (x.offset, -x.size)):
        if g.offset < cursor:
            lines.append(f"    /* overlap @ 0x{g.offset:04X}: {g.name} ({g.c_type}) */")
            continue
        if g.offset > cursor:
            gap = g.offset - cursor
            lines.append(f"    uint8_t _pad_{cursor:04X}[{gap}];")
            cursor = g.offset
        fname = _sanitize_c_ident(g.name, fallback=f"g_{g.offset:04X}")
        if fname in used_layout_names:
            fname = f"{fname}_{g.offset:04X}"
        used_layout_names.add(fname)
        decl = _format_c_decl(g.c_type, fname)
        preview_note = f' "{g.string_preview}"' if g.string_preview else ""
        lines.append(f"    {decl}; /* 0x{g.offset:04X}{preview_note} */")
        cursor = g.offset + max(1, g.size)
        emitted_global = True
    if not emitted_global:
        lines.append("    uint8_t _reserved;")
    lines.append("} DGROUP_Layout;")
    lines.append("")
    lines.append("#pragma pack(pop)")
    lines.append("")
    lines.append("#ifdef __cplusplus")
    lines.append("}")
    lines.append("#endif")
    lines.append("")
    lines.append("#endif /* DOS16RE_RECOVERED_TYPES_H */")
    return "\n".join(lines) + "\n"


def _parse_int_addr(lit: str) -> int:
    s = lit.strip()
    if s.lower().startswith("0x"):
        return int(s, 16) & 0xFFFF
    return int(s, 10) & 0xFFFF


def annotate_c_with_types(c_code: str, report: TypeRecoveryReport) -> str:
    """Annotate `mem_*(0x...)` calls in emitted C with `/* DGROUP.name */` comments."""
    name_by_off: dict[int, str] = {}
    for g in report.globals:
        name_by_off.setdefault(g.offset & 0xFFFF, g.name)
    for arr in report.arrays:
        name_by_off.setdefault(arr.base_offset & 0xFFFF, arr.name)

    if not name_by_off:
        return c_code

    trailing_nl = c_code.endswith("\n")
    lines = c_code.splitlines()
    out_lines: list[str] = []
    in_block_comment = False
    inline_cmt_re = re.compile(r"/\*.*?\*/|//.*$")

    for line in lines:
        stripped = line.lstrip()
        if in_block_comment:
            out_lines.append(line)
            if "*/" in stripped:
                in_block_comment = False
            continue

        if stripped.startswith("/*"):
            out_lines.append(line)
            if "*/" not in stripped[2:]:
                in_block_comment = True
            continue
        if stripped.startswith("//"):
            out_lines.append(line)
            continue

        cmt_spans = [(cm.start(), cm.end()) for cm in inline_cmt_re.finditer(line)]

        def _in_comment(pos: int) -> bool:
            return any(s <= pos < e for s, e in cmt_spans)

        def _repl_read(m: re.Match[str]) -> str:
            if _in_comment(m.start()):
                return m.group(0)
            off = _parse_int_addr(m.group(2))
            gname = name_by_off.get(off)
            if not gname:
                return m.group(0)
            tag = f"/* DGROUP.{gname} */"
            after = line[m.end() :]
            if after.lstrip().startswith(tag):
                return m.group(0)
            return f"{m.group(0)} {tag}"

        new_line = _MEM_READ_CALL_RE.sub(_repl_read, line)

        new_cmt_spans = [(cm.start(), cm.end()) for cm in inline_cmt_re.finditer(new_line)]
        write_tags: list[str] = []
        for wm in _MEM_WRITE_CALL_RE.finditer(new_line):
            if any(s <= wm.start() < e for s, e in new_cmt_spans):
                continue
            off = _parse_int_addr(wm.group(2))
            gname = name_by_off.get(off)
            if gname:
                tag = f"/* DGROUP.{gname} */"
                if tag not in write_tags and tag not in new_line:
                    write_tags.append(tag)

        if write_tags:
            new_line = f"{new_line}  {' '.join(write_tags)}"
        out_lines.append(new_line)

    result = "\n".join(out_lines)
    if trailing_nl:
        result += "\n"
    return result
