"""Recursive-descent C-subset parser and exact 16-bit/32-bit evaluator for differential verification."""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass
from typing import Any

from dos16re.emu.oracle import (
    is_f32_denormal_or_nan,
    is_f64_denormal_or_nan,
    pascal_round_half_away,
)


class FpuTrapError(RuntimeError):
    """Raised by CEvaluator when an IEEE-754 denormal or invalid FPU op occurs (matches INT 75h)."""

    def __init__(self, trap_kind: str, message: str) -> None:
        super().__init__(message)
        self.trap_kind = trap_kind

_TOKEN_SPEC = [
    ("BLOCK_COMMENT", r"/\*[\s\S]*?\*/"),
    ("LINE_COMMENT", r"//[^\n]*"),
    ("WS", r"\s+"),
    ("FLOAT", r"\d+\.\d+[fF]?|\d+[eE][+-]?\d+[fF]?"),
    ("HEX", r"0[xX][0-9a-fA-F]+"),
    ("INT", r"\d+"),
    ("OP", r"<<|>>|<=|>=|==|!=|&&|\|\||->|[+\-*/%&|^~!<>?=:,;(){}\[\]]"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*"),
]
_TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _TOKEN_SPEC))

_TYPE_KEYWORDS = {
    "void",
    "int16_t",
    "uint16_t",
    "int32_t",
    "uint32_t",
    "int8_t",
    "uint8_t",
    "float",
    "double",
    "char",
    "const",
}


def _to_i16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


def _to_u16(v: int) -> int:
    return v & 0xFFFF


def _to_i8(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v >= 0x80 else v


def _to_u8(v: int) -> int:
    return v & 0xFF


def _to_u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _to_i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x1_0000_0000 if v >= 0x8000_0000 else v


def _bits_to_f32(u32: int) -> float:
    return struct.unpack("<f", struct.pack("<I", u32 & 0xFFFFFFFF))[0]


def _f32_to_bits(f: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(f)))[0]


@dataclass
class Token:
    kind: str
    value: str


def tokenize_c(source: str) -> list[Token]:
    tokens: list[Token] = []
    for m in _TOKEN_RE.finditer(source):
        kind = m.lastgroup
        if kind in ("WS", "BLOCK_COMMENT", "LINE_COMMENT") or kind is None:
            continue
        tokens.append(Token(kind, m.group()))
    return tokens


@dataclass
class ParsedCFunction:
    name: str
    return_type: str
    params: list[tuple[str, str]]  # (name, type)
    body: list[Any]


class CParser:
    """Parses emitted C-like functions into executable AST dicts."""

    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> Token | None:
        idx = self.pos + offset
        return self.tokens[idx] if idx < len(self.tokens) else None

    def eat(self, expected: str | None = None) -> Token:
        tok = self.peek()
        if tok is None:
            raise SyntaxError(f"Unexpected EOF (expected {expected!r})")
        if expected is not None and tok.value != expected:
            raise SyntaxError(f"Expected {expected!r}, got {tok.value!r} at token {self.pos}")
        self.pos += 1
        return tok

    def parse_all_functions(self) -> dict[str, ParsedCFunction]:
        funcs: dict[str, ParsedCFunction] = {}
        while self.peek() is not None:
            fn = self.parse_function()
            funcs[fn.name] = fn
        return funcs

    def _parse_type(self) -> str:
        parts: list[str] = []
        while self.peek() is not None and (
            self.peek().value in _TYPE_KEYWORDS or self.peek().value == "*"
        ):
            parts.append(self.eat().value)
        return " ".join(parts)

    def parse_function(self) -> ParsedCFunction:
        ret_type = self._parse_type()
        name = self.eat().value
        self.eat("(")
        params: list[tuple[str, str]] = []
        if self.peek() and self.peek().value != ")":
            if self.peek().value == "void" and self.peek(1) and self.peek(1).value == ")":
                self.eat("void")
            else:
                while True:
                    ptype = self._parse_type()
                    pname = self.eat().value
                    params.append((pname, ptype))
                    if self.peek() and self.peek().value == ",":
                        self.eat(",")
                    else:
                        break
        self.eat(")")
        body = self.parse_block()
        return ParsedCFunction(name=name, return_type=ret_type, params=params, body=body)

    def parse_block(self) -> list[Any]:
        self.eat("{")
        stmts: list[Any] = []
        while self.peek() and self.peek().value != "}":
            stmts.append(self.parse_stmt())
        self.eat("}")
        return stmts

    def parse_stmt(self) -> Any:
        tok = self.peek()
        assert tok is not None

        if tok.value == "{":
            return ("block", self.parse_block())

        # Label (`L_00100000:`)
        if tok.kind == "IDENT" and self.peek(1) and self.peek(1).value == ":":
            lbl = self.eat().value
            self.eat(":")
            return ("label", lbl)

        if tok.value == "goto":
            self.eat("goto")
            lbl = self.eat().value
            self.eat(";")
            return ("goto", lbl)

        if tok.value == "if":
            self.eat("if")
            self.eat("(")
            cond = self.parse_expr()
            self.eat(")")
            then_b = self.parse_block() if self.peek() and self.peek().value == "{" else [self.parse_stmt()]
            else_b = None
            if self.peek() and self.peek().value == "else":
                self.eat("else")
                else_b = self.parse_block() if self.peek() and self.peek().value == "{" else [self.parse_stmt()]
            return ("if", cond, then_b, else_b)

        if tok.value == "while":
            self.eat("while")
            self.eat("(")
            cond = self.parse_expr()
            self.eat(")")
            body = self.parse_block()
            return ("while", cond, body)

        if tok.value == "do":
            self.eat("do")
            body = self.parse_block()
            self.eat("while")
            self.eat("(")
            cond = self.parse_expr()
            self.eat(")")
            self.eat(";")
            return ("do_while", body, cond)

        if tok.value == "switch":
            self.eat("switch")
            self.eat("(")
            expr = self.parse_expr()
            self.eat(")")
            self.eat("{")
            cases: list[tuple[int | None, list[Any]]] = []
            while self.peek() and self.peek().value != "}":
                if self.peek().value == "case":
                    self.eat("case")
                    val_expr = self.parse_expr()
                    self.eat(":")
                    c_stmts: list[Any] = []
                    while self.peek() and self.peek().value not in ("case", "default", "}"):
                        c_stmts.append(self.parse_stmt())
                    cases.append((val_expr[1], c_stmts))
                elif self.peek().value == "default":
                    self.eat("default")
                    self.eat(":")
                    d_stmts: list[Any] = []
                    while self.peek() and self.peek().value not in ("case", "default", "}"):
                        d_stmts.append(self.parse_stmt())
                    cases.append((None, d_stmts))
                else:
                    self.eat()
            self.eat("}")
            return ("switch", expr, cases)

        if tok.value == "break":
            self.eat("break")
            self.eat(";")
            return ("break",)

        if tok.value == "return":
            self.eat("return")
            if self.peek() and self.peek().value == ";":
                self.eat(";")
                return ("return", None)
            val = self.parse_expr()
            self.eat(";")
            return ("return", val)

        # Local variable declaration (`int16_t ax = 0;`)
        if tok.value in _TYPE_KEYWORDS:
            vtype = self._parse_type()
            vname = self.eat().value
            init = None
            if self.peek() and self.peek().value == "=":
                self.eat("=")
                init = self.parse_expr()
            self.eat(";")
            return ("decl", vtype, vname, init)

        # Assignment or expression statement
        if tok.kind == "IDENT" and self.peek(1) and self.peek(1).value == "=":
            vname = self.eat().value
            self.eat("=")
            rhs = self.parse_expr()
            self.eat(";")
            return ("assign", vname, rhs)

        expr = self.parse_expr()
        self.eat(";")
        return ("expr", expr)

    def parse_expr(self) -> Any:
        return self._parse_bit_or()

    def _parse_bit_or(self) -> Any:
        left = self._parse_bit_xor()
        while self.peek() and self.peek().value == "|":
            op = self.eat().value
            left = ("bin", op, left, self._parse_bit_xor())
        return left

    def _parse_bit_xor(self) -> Any:
        left = self._parse_bit_and()
        while self.peek() and self.peek().value == "^":
            op = self.eat().value
            left = ("bin", op, left, self._parse_bit_and())
        return left

    def _parse_bit_and(self) -> Any:
        left = self._parse_eq()
        while self.peek() and self.peek().value == "&":
            op = self.eat().value
            left = ("bin", op, left, self._parse_eq())
        return left

    def _parse_eq(self) -> Any:
        left = self._parse_rel()
        while self.peek() and self.peek().value in ("==", "!="):
            op = self.eat().value
            left = ("bin", op, left, self._parse_rel())
        return left

    def _parse_rel(self) -> Any:
        left = self._parse_shift()
        while self.peek() and self.peek().value in ("<", "<=", ">", ">="):
            op = self.eat().value
            left = ("bin", op, left, self._parse_shift())
        return left

    def _parse_shift(self) -> Any:
        left = self._parse_add()
        while self.peek() and self.peek().value in ("<<", ">>"):
            op = self.eat().value
            left = ("bin", op, left, self._parse_add())
        return left

    def _parse_add(self) -> Any:
        left = self._parse_mul()
        while self.peek() and self.peek().value in ("+", "-"):
            op = self.eat().value
            left = ("bin", op, left, self._parse_mul())
        return left

    def _parse_mul(self) -> Any:
        left = self._parse_unary()
        while self.peek() and self.peek().value in ("*", "/", "%"):
            op = self.eat().value
            left = ("bin", op, left, self._parse_unary())
        return left

    def _parse_unary(self) -> Any:
        tok = self.peek()
        assert tok is not None

        if tok.value in ("-", "~", "!"):
            op = self.eat().value
            return ("unary", op, self._parse_unary())

        # C-style cast `(int16_t)expr` / `(uint16_t)expr`
        if tok.value == "(" and self.peek(1) and self.peek(1).value in _TYPE_KEYWORDS:
            self.eat("(")
            cast_type = self._parse_type()
            self.eat(")")
            return ("cast", cast_type, self._parse_unary())

        return self._parse_primary()

    def _parse_primary(self) -> Any:
        tok = self.peek()
        assert tok is not None

        if tok.value == "(":
            self.eat("(")
            expr = self.parse_expr()
            self.eat(")")
            return expr

        if tok.kind == "HEX":
            self.eat()
            return ("int", int(tok.value, 16))

        if tok.kind == "INT":
            self.eat()
            return ("int", int(tok.value))

        if tok.kind == "FLOAT":
            self.eat()
            raw = tok.value
            is_f32 = raw.endswith(("f", "F"))
            fval = float(raw.rstrip("fF"))
            return ("float" if is_f32 else "double", fval)

        if tok.kind == "IDENT":
            name = self.eat().value
            if self.peek() and self.peek().value == "(":
                self.eat("(")
                args: list[Any] = []
                if self.peek() and self.peek().value != ")":
                    while True:
                        args.append(self.parse_expr())
                        if self.peek() and self.peek().value == ",":
                            self.eat(",")
                        else:
                            break
                self.eat(")")
                return ("call", name, args)
            return ("var", name)

        raise SyntaxError(f"Unexpected token {tok!r} at pos {self.pos}")


class _ReturnSignal(Exception):
    def __init__(self, value: Any) -> None:
        self.value = value


class _BreakSignal(Exception):
    pass


class CEvaluator:
    """Executes parsed C-like decompiled functions with 16-bit DOS/MS-Pascal semantics."""

    def __init__(
        self,
        c_sources: list[str],
        data_memory: bytes = b"",
        stack_memory: bytes | None = None,
    ) -> None:
        self.functions: dict[str, ParsedCFunction] = {}
        for src in c_sources:
            parsed = CParser(tokenize_c(src)).parse_all_functions()
            self.functions.update(parsed)
        buf = bytearray(data_memory if data_memory else b"")
        if len(buf) < 65536:
            buf.extend(b"\x00" * (65536 - len(buf)))
        self.data_mem = buf
        self.stack_mem = bytearray(stack_memory if stack_memory is not None else b"\x00" * 65536)
        self._bp_cursor = 0x7F00
        self.steps = 0
        self.max_steps = 100_000

    def call(
        self,
        func_name: str,
        args: list[Any],
        *,
        initial_regs: dict[str, int] | None = None,
    ) -> Any:
        if func_name not in self.functions:
            raise KeyError(f"Function {func_name!r} not found in emitted C sources")
        fn = self.functions[func_name]
        env: dict[str, Any] = {}
        types: dict[str, str] = {}

        # Allocate a real 16-bit frame pointer for nested-procedure static link support
        frame_bp = self._bp_cursor
        self._bp_cursor = (self._bp_cursor - 0x40) & 0xFFFF
        env["bp"] = _to_i16(frame_bp)
        types["bp"] = "int16_t"

        # Bind initial registers if function references incoming registers (e.g., `di` pointer)
        for rname, rval in (initial_regs or {}).items():
            env[rname.lower()] = _to_i16(rval)
            types[rname.lower()] = "int16_t"

        # Bind parameters
        for idx, (pname, ptype) in enumerate(fn.params):
            val = args[idx] if idx < len(args) else 0
            env[pname] = self._coerce(val, ptype)
            types[pname] = ptype

        try:
            self._exec_block(fn.body, env, types, initial_regs or {})
        except _ReturnSignal as ret:
            return ret.value
        finally:
            self._bp_cursor = (self._bp_cursor + 0x40) & 0xFFFF
        return 0

    def _coerce(self, val: Any, ctype: str) -> Any:
        if isinstance(val, float) and ctype == "float":
            return float(val)
        iv = int(val) if not isinstance(val, float) else _f32_to_bits(val)
        if "uint8" in ctype:
            return _to_u8(iv)
        if "int8" in ctype:
            return _to_i8(iv)
        if "uint16" in ctype:
            return _to_u16(iv)
        if "int16" in ctype:
            return _to_i16(iv)
        if "uint32" in ctype:
            return _to_u32(iv)
        if "int32" in ctype:
            return _to_i32(iv)
        return iv

    def _exec_block(
        self,
        stmts: list[Any],
        env: dict[str, Any],
        types: dict[str, str],
        initial_regs: dict[str, int],
    ) -> None:
        # Support labels/gotos within a block via index map
        labels = {st[1]: idx for idx, st in enumerate(stmts) if st[0] == "label"}
        idx = 0
        while idx < len(stmts):
            self.steps += 1
            if self.steps > self.max_steps:
                raise RuntimeError("CEvaluator exceeded max step budget")
            st = stmts[idx]
            kind = st[0]

            if kind == "label":
                idx += 1
                continue
            if kind == "goto":
                if st[1] in labels:
                    idx = labels[st[1]]
                    continue
                idx += 1
                continue
            if kind == "block":
                self._exec_block(st[1], env, types, initial_regs)
            elif kind == "decl":
                _, vtype, vname, init = st
                types[vname] = vtype
                # Preserve incoming register value or allocated frame `bp` when init is default 0
                if vname == "bp" and init == ("int", 0) and "bp" in env:
                    pass
                elif vname in initial_regs and init == ("int", 0):
                    env[vname] = self._coerce(initial_regs[vname], vtype)
                else:
                    val = self._eval_expr(init, env, types) if init is not None else 0
                    env[vname] = self._coerce(val, vtype)
                    self._mirror_local_to_stack(vname, env)
            elif kind == "assign":
                _, vname, rhs = st
                val = self._eval_expr(rhs, env, types)
                vtype = types.get(vname, "int16_t")
                env[vname] = self._coerce(val, vtype)
                # Keep 8-bit sub-registers synced with 16-bit registers and mirror locals to stack_mem
                self._sync_subregs(vname, env)
                self._mirror_local_to_stack(vname, env)
            elif kind == "expr":
                self._eval_expr(st[1], env, types)
            elif kind == "if":
                _, cond, then_b, else_b = st
                if self._eval_expr(cond, env, types):
                    self._exec_block(then_b, env, types, initial_regs)
                elif else_b is not None:
                    self._exec_block(else_b, env, types, initial_regs)
            elif kind == "while":
                _, cond, body = st
                while self._eval_expr(cond, env, types):
                    self.steps += 1
                    if self.steps > self.max_steps:
                        raise RuntimeError("CEvaluator exceeded max step budget in while")
                    try:
                        self._exec_block(body, env, types, initial_regs)
                    except _BreakSignal:
                        break
            elif kind == "do_while":
                _, body, cond = st
                while True:
                    self.steps += 1
                    if self.steps > self.max_steps:
                        raise RuntimeError("CEvaluator exceeded max step budget in do_while")
                    try:
                        self._exec_block(body, env, types, initial_regs)
                    except _BreakSignal:
                        break
                    if not self._eval_expr(cond, env, types):
                        break
            elif kind == "switch":
                _, sw_expr, cases = st
                sw_val = _to_i16(int(self._eval_expr(sw_expr, env, types)))
                matched = False
                default_body = None
                for cval, cbody in cases:
                    if cval is None:
                        default_body = cbody
                    elif _to_i16(int(cval)) == sw_val:
                        matched = True
                        try:
                            self._exec_block(cbody, env, types, initial_regs)
                        except _BreakSignal:
                            pass
                        break
                if not matched and default_body is not None:
                    try:
                        self._exec_block(default_body, env, types, initial_regs)
                    except _BreakSignal:
                        pass
            elif kind == "break":
                raise _BreakSignal()
            elif kind == "return":
                val = self._eval_expr(st[1], env, types) if st[1] is not None else None
                raise _ReturnSignal(val)
            idx += 1

    def _mirror_local_to_stack(self, vname: str, env: dict[str, Any]) -> None:
        """Mirror `local_1`, `local_2`, ... into `stack_mem[bp - 2*k]` for nested static-link reads."""
        if vname.startswith("local_") and vname[6:].isdigit() and "bp" in env:
            idx = int(vname[6:])
            off = (_to_u16(int(env["bp"])) - idx * 2) & 0xFFFF
            if off + 2 <= len(self.stack_mem):
                struct.pack_into("<h", self.stack_mem, off, _to_i16(int(env[vname])))

    def _sync_subregs(self, changed: str, env: dict[str, Any]) -> None:
        pairs = [("ax", "al", "ah"), ("bx", "bl", "bh"), ("cx", "cl", "ch"), ("dx", "dl", "dh")]
        for r16, rlo, rhi in pairs:
            if changed == r16:
                v = _to_u16(int(env[r16]))
                env[rlo] = v & 0xFF
                env[rhi] = (v >> 8) & 0xFF
            elif changed == rlo:
                cur = _to_u16(int(env.get(r16, 0)))
                env[r16] = _to_i16((cur & 0xFF00) | (_to_u8(int(env[rlo]))))
            elif changed == rhi:
                cur = _to_u16(int(env.get(r16, 0)))
                env[r16] = _to_i16(((_to_u8(int(env[rhi]))) << 8) | (cur & 0x00FF))

    def _eval_expr(self, expr: Any, env: dict[str, Any], types: dict[str, str]) -> Any:
        kind = expr[0]
        if kind == "int":
            return expr[1]
        if kind == "float":
            return _f32_to_bits(expr[1])
        if kind == "double":
            return float(expr[1])
        if kind == "var":
            return env.get(expr[1], 0)
        if kind == "cast":
            _, ctype, inner = expr
            return self._coerce(self._eval_expr(inner, env, types), ctype)
        if kind == "unary":
            _, op, inner = expr
            raw_v = self._eval_expr(inner, env, types)
            if isinstance(raw_v, float) and op == "-":
                return -raw_v
            v = int(raw_v)
            if op == "-":
                return _to_i16(-v)
            if op == "~":
                return _to_i16(~v)
            if op == "!":
                return 0 if v else 1
        if kind == "bin":
            _, op, l_e, r_e = expr
            lv_raw = self._eval_expr(l_e, env, types)
            rv_raw = self._eval_expr(r_e, env, types)
            if isinstance(lv_raw, float) or isinstance(rv_raw, float):
                lf, rf = float(lv_raw), float(rv_raw)
                if op == "+":
                    return lf + rf
                if op == "-":
                    return lf - rf
                if op == "*":
                    return lf * rf
                if op == "/":
                    if rf == 0.0:
                        raise FpuTrapError("fpu_div_zero" if lf != 0.0 else "fpu_invalid", "division by zero")
                    return lf / rf
            lv = int(lv_raw)
            rv = int(rv_raw)
            if op == "+":
                return _to_i16(lv + rv)
            if op == "-":
                return _to_i16(lv - rv)
            if op == "*":
                return _to_i16(lv * rv)
            if op == "/":
                if rv == 0:
                    return 0
                # C truncating division toward zero
                return _to_i16(int(math.trunc(lv / rv)))
            if op == "%":
                if rv == 0:
                    return 0
                q = int(math.trunc(lv / rv))
                return _to_i16(lv - q * rv)
            if op == "&":
                return lv & rv
            if op == "|":
                return lv | rv
            if op == "^":
                return lv ^ rv
            if op == "<<":
                return _to_i16(lv << (rv & 15))
            if op == ">>":
                return lv >> (rv & 31)
            if op == "==":
                return 1 if _to_u16(lv) == _to_u16(rv) else 0
            if op == "!=":
                return 1 if _to_u16(lv) != _to_u16(rv) else 0
            if op == "<":
                return 1 if lv < rv else 0
            if op == "<=":
                return 1 if lv <= rv else 0
            if op == ">":
                return 1 if lv > rv else 0
            if op == ">=":
                return 1 if lv >= rv else 0
        if kind == "call":
            _, name, arg_exprs = expr
            args = [self._eval_expr(a, env, types) for a in arg_exprs]
            pass_regs = {r: int(env[r]) for r in ("di", "si", "bx") if r in env}
            return self._call_builtin_or_func(name, args, pass_regs=pass_regs)
        raise ValueError(f"Unknown AST expr node: {expr!r}")

    def _call_builtin_or_func(
        self,
        name: str,
        args: list[Any],
        *,
        pass_regs: dict[str, int] | None = None,
    ) -> Any:
        # Memory primitives (data segment)
        if name == "mem_u8":
            off = _to_u16(int(args[0]))
            return self.data_mem[off] if off < len(self.data_mem) else 0
        if name == "mem_i16":
            off = _to_u16(int(args[0]))
            if off + 2 <= len(self.data_mem):
                return struct.unpack_from("<h", self.data_mem, off)[0]
            return 0
        if name == "mem_u32":
            off = _to_u16(int(args[0]))
            if off + 4 <= len(self.data_mem):
                return struct.unpack_from("<I", self.data_mem, off)[0]
            return 0
        if name == "mem_f64":
            off = _to_u16(int(args[0]))
            if off + 8 <= len(self.data_mem):
                raw8 = bytes(self.data_mem[off : off + 8])
                err = is_f64_denormal_or_nan(raw8)
                if err:
                    raise FpuTrapError(err, f"denormal/NaN float64 at data+0x{off:04X}")
                return struct.unpack("<d", raw8)[0]
            return 0.0
        if name == "mem_write_f64":
            off = _to_u16(int(args[0]))
            if off + 8 <= len(self.data_mem):
                struct.pack_into("<d", self.data_mem, off, float(args[1]))
            return 0
        if name == "pascal_trunc_f64":
            val = float(args[0])
            if math.isnan(val) or math.isinf(val) or val < -32768.0 or val > 32767.0:
                raise FpuTrapError("fpu_invalid", f"invalid float on trunc ({val})")
            return _to_i16(int(math.trunc(val)))
        if name == "round_half_up_bias":
            val = float(args[0]) + float(args[1])
            if math.isnan(val) or math.isinf(val) or val < -32768.0 or val > 32767.0:
                raise FpuTrapError("fpu_invalid", f"invalid float on round_half_up_bias ({val})")
            return _to_i16(int(math.trunc(val)))
        if name == "round_decimal_half_up_bias":
            val = float(args[0]) * (10.0 ** int(args[1])) + float(args[2])
            if math.isnan(val) or math.isinf(val) or val < -32768.0 or val > 32767.0:
                raise FpuTrapError("fpu_invalid", f"invalid float on round_decimal_half_up_bias ({val})")
            return _to_i16(int(math.trunc(val)))
        if name == "round_half_up":
            val = math.floor(float(args[0]) + 0.5)
            return _to_i16(int(val))
        if name == "pas_set_in":
            elem = _to_u8(int(args[0]))
            set_off = _to_u16(int(args[1]))
            byte_idx = set_off + (elem >> 3)
            if byte_idx < len(self.data_mem):
                return 1 if (self.data_mem[byte_idx] & (1 << (elem & 7))) else 0
            return 0
        if name == "real48_to_f64":
            from dos16re.abi.legacy_numeric import real48_to_float
            off = _to_u16(int(args[0]))
            return real48_to_float(bytes(self.data_mem[off : off + 6]))
        if name == "mbf32_to_f64":
            from dos16re.abi.legacy_numeric import mbf32_to_float
            off = _to_u16(int(args[0]))
            return mbf32_to_float(bytes(self.data_mem[off : off + 4]))
        if name == "mbf64_to_f64":
            from dos16re.abi.legacy_numeric import mbf64_to_float
            off = _to_u16(int(args[0]))
            return mbf64_to_float(bytes(self.data_mem[off : off + 8]))
        if name == "bcd_to_i32":
            from dos16re.abi.legacy_numeric import bcd_to_decimal
            off = _to_u16(int(args[0]))
            nbytes = int(args[1])
            return int(bcd_to_decimal(bytes(self.data_mem[off : off + nbytes])))
        if name == "dos_date_year":
            return ((int(args[0]) >> 9) & 0x7F) + 1980
        if name == "dos_date_month":
            return (int(args[0]) >> 5) & 0x0F
        if name == "dos_date_day":
            return int(args[0]) & 0x1F
        if name == "mem_write_u8":
            off = _to_u16(int(args[0]))
            if off < len(self.data_mem):
                self.data_mem[off] = _to_u8(int(args[1]))
            return 0
        if name == "mem_write_i16":
            off = _to_u16(int(args[0]))
            if off + 2 <= len(self.data_mem):
                struct.pack_into("<h", self.data_mem, off, _to_i16(int(args[1])))
            return 0
        if name == "mem_write_u32":
            off = _to_u16(int(args[0]))
            if off + 4 <= len(self.data_mem):
                struct.pack_into("<I", self.data_mem, off, _to_u32(int(args[1])))
            return 0

        # Stack-segment primitives (for nested MS Pascal parent-frame static link accesses)
        if name == "stack_u8":
            off = _to_u16(int(args[0]))
            return self.stack_mem[off]
        if name == "stack_i16":
            off = _to_u16(int(args[0]))
            return struct.unpack_from("<h", self.stack_mem, off)[0]
        if name == "stack_write_i16":
            off = _to_u16(int(args[0]))
            struct.pack_into("<h", self.stack_mem, off, _to_i16(int(args[1])))
            return 0

        # 32-bit register pair constructor `make_u32(hi, lo)`
        if name == "make_u32":
            hi = _to_u16(int(args[0]))
            lo = _to_u16(int(args[1]))
            return ((hi << 16) | lo) & 0xFFFFFFFF

        # Folded MS Pascal 4-byte REAL math runtime primitives (bit-exact IEEE-754 float32)
        if name == "r4_add":
            return _f32_to_bits(_bits_to_f32(int(args[0])) + _bits_to_f32(int(args[1])))
        if name == "r4_sub":
            return _f32_to_bits(_bits_to_f32(int(args[0])) - _bits_to_f32(int(args[1])))
        if name == "r4_mul":
            return _f32_to_bits(_bits_to_f32(int(args[0])) * _bits_to_f32(int(args[1])))
        if name == "r4_div":
            b = _bits_to_f32(int(args[1]))
            return _f32_to_bits(_bits_to_f32(int(args[0])) / b if b != 0.0 else 0.0)
        if name == "pascal_round_r4":
            return _to_i16(pascal_round_half_away(_bits_to_f32(int(args[0]))))
        if name == "r4_cmp":
            a, b = _bits_to_f32(int(args[0])), _bits_to_f32(int(args[1]))
            return -1 if a < b else (1 if a > b else 0)

        # Folded MS Pascal LSTRING helpers
        if name == "lstr_len":
            off = _to_u16(int(args[0]))
            return self.data_mem[off] if off < len(self.data_mem) else 0
        if name == "lstr_eq":
            p1, p2 = _to_u16(int(args[0])), _to_u16(int(args[1]))
            l1 = self.data_mem[p1] if p1 < len(self.data_mem) else 0
            l2 = self.data_mem[p2] if p2 < len(self.data_mem) else 0
            if l1 != l2:
                return 0
            return 1 if self.data_mem[p1 + 1 : p1 + 1 + l1] == self.data_mem[p2 + 1 : p2 + 1 + l2] else 0

        # DOS / BIOS interrupt wrappers (no-op side-effect stubs during C evaluation)
        if name.startswith("dos_int_"):
            return 0

        # User-defined decompiled C function call (including cross-overlay calls!)
        if name in self.functions:
            return self.call(name, args, initial_regs=pass_regs)

        raise KeyError(f"Unknown function/runtime primitive in C evaluator: {name!r}")
