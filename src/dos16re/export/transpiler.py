"""Standalone C99 and Python ctypes modern-package generator (dos16re transpiler)."""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import struct
import subprocess
from collections import deque
from pathlib import Path
from typing import Any

from dos16re.abi.runtime_sigs import RuntimeSignatureMatcher
from dos16re.decompile import decompile_function
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo
from dos16re.verify.native_c_backend import find_c_compiler

_FUNC_SIG_RE = re.compile(
    r"^[ \t]*(void|int8_t|uint8_t|int16_t|uint16_t|int32_t|uint32_t|float|double|void\*)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{",
    re.MULTILINE,
)

_CALL_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/|//[^\n]*")
_REG_ASSIGN_RE = re.compile(
    r"^([ \t]*)(ax|bx|cx|dx|al|ah|bl|bh|cl|ch|dl|dh)\s*=\s*([^;]+);([ \t]*(?:/\*.*?\*/)?)[ \t]*$"
)

_C_KEYWORDS = {
    "if", "else", "while", "do", "for", "switch", "case", "default",
    "return", "sizeof", "break", "continue", "goto",
}

_BUILTIN_RUNTIME_NAMES = {
    "mem_u8", "mem_i16", "mem_u32", "mem_f64",
    "mem_write_u8", "mem_write_i16", "mem_write_u32", "mem_write_f64",
    "stack_u8", "stack_i16", "stack_u32",
    "stack_write_u8", "stack_write_i16", "stack_write_u32",
    "make_u32", "r4_add", "r4_sub", "r4_mul", "r4_div", "pascal_round_r4", "r4_cmp",
    "lstr_len", "lstr_eq", "lstr_cmp", "pas_set_in",
    "pascal_trunc_f64", "pascal_round_f64",
    "round_half_up_bias", "round_decimal_half_up_bias", "round_half_up",
    "real48_to_f64", "mbf32_to_f64", "mbf64_to_f64", "bcd_to_i32",
    "dos_date_year", "dos_date_month", "dos_date_day",
    "dos_int_21h", "dos_int_10h", "dos_int_16h",
    "ms_pascal_fpu_r4", "ms_pascal_fpu_r8",
    "dos16_reset_state", "_dos_emit_char", "_dos_scroll_up_one",
    "_u32_to_f32", "_f32_to_u32",
    "trunc", "floor", "ceil", "pow", "fabs", "ldexp", "memcpy", "memset",
}


def _parse_params(param_str: str) -> list[tuple[str, str]]:
    s = param_str.strip()
    if not s or s == "void":
        return []
    out: list[tuple[str, str]] = []
    for part in s.split(","):
        toks = part.strip().rsplit(None, 1)
        if len(toks) == 2:
            out.append((toks[0].strip(), toks[1].strip()))
    return out


def _instrument_init_regs_and_subregs(c_source: str) -> str:
    """Wire initial register globals (`dos16_init_*`) and maintain 16-bit/8-bit subregister coherence."""
    for reg in ("ax", "bx", "cx", "dx", "si", "di"):
        c_source = re.sub(
            rf"^([ \t]*int16_t\s+{reg}\s*=\s*)0;",
            rf"\1dos16_init_{reg};",
            c_source,
            flags=re.MULTILINE,
        )
    for r16 in ("ax", "bx", "cx", "dx"):
        base = r16[0]
        c_source = re.sub(
            rf"^([ \t]*uint8_t\s+{base}l\s*=\s*)0;",
            rf"\1(uint8_t)((uint16_t)dos16_init_{r16} & 0xFFu);",
            c_source,
            flags=re.MULTILINE,
        )
        c_source = re.sub(
            rf"^([ \t]*uint8_t\s+{base}h\s*=\s*)0;",
            rf"\1(uint8_t)(((uint16_t)dos16_init_{r16} >> 8) & 0xFFu);",
            c_source,
            flags=re.MULTILINE,
        )

    declared: set[str] = set()
    for m in re.finditer(r"^[ \t]*(?:int16_t|uint8_t|uint16_t|int32_t|uint32_t)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", c_source, re.MULTILINE):
        declared.add(m.group(1))

    out_lines: list[str] = []
    for line in c_source.splitlines():
        m = _REG_ASSIGN_RE.match(line)
        if not m:
            out_lines.append(line)
            continue
        indent, lhs, rhs, cmt = m.group(1), m.group(2), m.group(3), m.group(4)
        syncs: list[str] = []
        if lhs in ("ax", "bx", "cx", "dx"):
            base = lhs[0]
            if f"{base}l" in declared:
                syncs.append(f"{base}l = (uint8_t)((uint16_t){lhs} & 0xFFu);")
            if f"{base}h" in declared:
                syncs.append(f"{base}h = (uint8_t)(((uint16_t){lhs} >> 8) & 0xFFu);")
        elif lhs in ("al", "bl", "cl", "dl"):
            r16 = f"{lhs[0]}x"
            if r16 in declared:
                syncs.append(
                    f"{r16} = (int16_t)(((uint16_t){r16} & 0xFF00u) | ((uint16_t){lhs} & 0xFFu));"
                )
        elif lhs in ("ah", "bh", "ch", "dh"):
            r16 = f"{lhs[0]}x"
            if r16 in declared:
                syncs.append(
                    f"{r16} = (int16_t)(((uint16_t){r16} & 0x00FFu) | (((uint16_t){lhs} & 0xFFu) << 8));"
                )
        if syncs:
            out_lines.append(f"{indent}{lhs} = {rhs}; {' '.join(syncs)}{cmt}")
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def _resolve_entry_func(
    selector: str,
    functions: dict[int, FunctionInfo],
) -> FunctionInfo | None:
    s = selector.strip()
    for f in functions.values():
        if f.name == s:
            return f
    for f in functions.values():
        if f.name.lower() == s.lower():
            return f
    try:
        addr = int(s, 16) if s.lower().startswith("0x") else int(s)
        if addr in functions:
            return functions[addr]
    except ValueError:
        pass
    return None


def _collect_reachable_functions(
    entry_funcs: list[str] | None,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
) -> list[FunctionInfo]:
    if not entry_funcs:
        return sorted(functions.values(), key=lambda f: f.flat_addr)

    seeds: list[FunctionInfo] = []
    for sel in entry_funcs:
        fn = _resolve_entry_func(sel, functions)
        if fn is None:
            raise ValueError(f"Entry function not found: {sel!r}")
        seeds.append(fn)

    # Augment fn.callees with static XRef call/thunk_call/inter-function jump edges
    adj: dict[int, list[int]] = {fa: list(fn.callees) for fa, fn in functions.items()}
    for xr in xref_db.xrefs:
        if xr.kind not in ("call", "thunk_call", "jump") or xr.to_addr not in functions:
            continue
        caller_addr: int | None = None
        for fa, fn in functions.items():
            if fn.flat_addr <= xr.from_addr < fn.flat_addr + fn.size:
                caller_addr = fa
                break
        if caller_addr is None:
            continue
        if xr.kind == "jump" and xr.to_addr == caller_addr:
            continue
        if xr.to_addr not in adj[caller_addr]:
            adj[caller_addr].append(xr.to_addr)

    visited: dict[int, FunctionInfo] = {}
    queue: deque[FunctionInfo] = deque(seeds)
    while queue:
        cur = queue.popleft()
        if cur.flat_addr in visited:
            continue
        visited[cur.flat_addr] = cur
        for callee_addr in adj.get(cur.flat_addr, []):
            if callee_addr in functions and callee_addr not in visited:
                queue.append(functions[callee_addr])
    return sorted(visited.values(), key=lambda f: f.flat_addr)


def _render_runtime_header(dgroup_arr_len: int) -> str:
    return f"""#ifndef DOS16_RUNTIME_H
#define DOS16_RUNTIME_H

#include <stdint.h>
#include <stddef.h>
#include <math.h>
#include <string.h>

#ifdef _WIN32
#define DOS16_EXPORT __declspec(dllexport)
#else
#define DOS16_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {{
#endif

DOS16_EXPORT extern uint8_t dos16_data_mem[65536];
DOS16_EXPORT extern uint8_t dos16_stack_mem[65536];
DOS16_EXPORT extern const uint8_t dos16_initial_dgroup[{dgroup_arr_len}];
DOS16_EXPORT extern const size_t dos16_initial_dgroup_len;

DOS16_EXPORT extern int16_t dos16_init_ax;
DOS16_EXPORT extern int16_t dos16_init_bx;
DOS16_EXPORT extern int16_t dos16_init_cx;
DOS16_EXPORT extern int16_t dos16_init_dx;
DOS16_EXPORT extern int16_t dos16_init_si;
DOS16_EXPORT extern int16_t dos16_init_di;

DOS16_EXPORT extern uint16_t dos16_vga_b800[80 * 25];
DOS16_EXPORT extern int16_t dos16_cursor_x;
DOS16_EXPORT extern int16_t dos16_cursor_y;
DOS16_EXPORT extern char dos16_stdout_buf[16384];
DOS16_EXPORT extern uint32_t dos16_stdout_len;

DOS16_EXPORT void dos16_reset_state(void);

static inline uint8_t mem_u8(int32_t addr) {{
    return dos16_data_mem[(uint16_t)addr];
}}
static inline int16_t mem_i16(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint16_t v = (uint16_t)dos16_data_mem[a] | ((uint16_t)dos16_data_mem[(uint16_t)(a + 1)] << 8);
    return (int16_t)v;
}}
static inline uint32_t mem_u32(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= ((uint32_t)dos16_data_mem[(uint16_t)(a + i)]) << (8 * i);
    return v;
}}
static inline double mem_f64(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint8_t buf[8];
    for (int i = 0; i < 8; ++i) buf[i] = dos16_data_mem[(uint16_t)(a + i)];
    double d = 0.0;
    memcpy(&d, buf, 8);
    return d;
}}
static inline void mem_write_u8(int32_t addr, int32_t val) {{
    dos16_data_mem[(uint16_t)addr] = (uint8_t)(val & 0xFF);
}}
static inline void mem_write_i16(int32_t addr, int32_t val) {{
    uint16_t a = (uint16_t)addr;
    dos16_data_mem[a] = (uint8_t)(val & 0xFF);
    dos16_data_mem[(uint16_t)(a + 1)] = (uint8_t)((val >> 8) & 0xFF);
}}
static inline void mem_write_u32(int32_t addr, uint32_t val) {{
    uint16_t a = (uint16_t)addr;
    for (int i = 0; i < 4; ++i) dos16_data_mem[(uint16_t)(a + i)] = (uint8_t)((val >> (8 * i)) & 0xFF);
}}
static inline void mem_write_f64(int32_t addr, double val) {{
    uint16_t a = (uint16_t)addr;
    uint8_t buf[8];
    memcpy(buf, &val, 8);
    for (int i = 0; i < 8; ++i) dos16_data_mem[(uint16_t)(a + i)] = buf[i];
}}

static inline uint8_t stack_u8(int32_t addr) {{
    return dos16_stack_mem[(uint16_t)addr];
}}
static inline int16_t stack_i16(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint16_t v = (uint16_t)dos16_stack_mem[a] | ((uint16_t)dos16_stack_mem[(uint16_t)(a + 1)] << 8);
    return (int16_t)v;
}}
static inline uint32_t stack_u32(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= ((uint32_t)dos16_stack_mem[(uint16_t)(a + i)]) << (8 * i);
    return v;
}}
static inline void stack_write_u8(int32_t addr, int32_t val) {{
    dos16_stack_mem[(uint16_t)addr] = (uint8_t)(val & 0xFF);
}}
static inline void stack_write_i16(int32_t addr, int32_t val) {{
    uint16_t a = (uint16_t)addr;
    dos16_stack_mem[a] = (uint8_t)(val & 0xFF);
    dos16_stack_mem[(uint16_t)(a + 1)] = (uint8_t)((val >> 8) & 0xFF);
}}
static inline void stack_write_u32(int32_t addr, uint32_t val) {{
    uint16_t a = (uint16_t)addr;
    for (int i = 0; i < 4; ++i) dos16_stack_mem[(uint16_t)(a + i)] = (uint8_t)((val >> (8 * i)) & 0xFF);
}}

static inline uint32_t make_u32(int32_t hi, int32_t lo) {{
    return (((uint32_t)(uint16_t)hi) << 16) | ((uint32_t)(uint16_t)lo);
}}

static inline float _u32_to_f32(uint32_t u) {{ float f; memcpy(&f, &u, 4); return f; }}
static inline uint32_t _f32_to_u32(float f) {{ uint32_t u; memcpy(&u, &f, 4); return u; }}

static inline uint32_t r4_add(uint32_t a, uint32_t b) {{ return _f32_to_u32(_u32_to_f32(a) + _u32_to_f32(b)); }}
static inline uint32_t r4_sub(uint32_t a, uint32_t b) {{ return _f32_to_u32(_u32_to_f32(a) - _u32_to_f32(b)); }}
static inline uint32_t r4_mul(uint32_t a, uint32_t b) {{ return _f32_to_u32(_u32_to_f32(a) * _u32_to_f32(b)); }}
static inline uint32_t r4_div(uint32_t a, uint32_t b) {{ return _f32_to_u32(_u32_to_f32(a) / _u32_to_f32(b)); }}
static inline int16_t pascal_round_r4(uint32_t a) {{
    float f = _u32_to_f32(a);
    return (int16_t)(f >= 0.0f ? (int32_t)(f + 0.5f) : (int32_t)(f - 0.5f));
}}
static inline int16_t r4_cmp(uint32_t a, uint32_t b) {{
    float fa = _u32_to_f32(a), fb = _u32_to_f32(b);
    return (fa < fb) ? -1 : ((fa > fb) ? 1 : 0);
}}

static inline int16_t lstr_len(int32_t addr) {{ return (int16_t)mem_u8(addr); }}
static inline int16_t lstr_eq(int32_t a, int32_t b) {{
    uint8_t la = mem_u8(a), lb = mem_u8(b);
    if (la != lb) return 0;
    for (int i = 0; i < la; ++i) {{
        if (mem_u8(a + 1 + i) != mem_u8(b + 1 + i)) return 0;
    }}
    return 1;
}}
static inline int16_t lstr_cmp(int32_t a, int32_t b) {{
    uint8_t la = mem_u8(a), lb = mem_u8(b);
    uint8_t m = la < lb ? la : lb;
    for (int i = 0; i < m; ++i) {{
        uint8_t ca = mem_u8(a + 1 + i), cb = mem_u8(b + 1 + i);
        if (ca != cb) return ca < cb ? -1 : 1;
    }}
    return la < lb ? -1 : (la > lb ? 1 : 0);
}}
static inline int16_t pas_set_in(int32_t elem, int32_t set_addr) {{
    if (elem < 0 || elem > 255) return 0;
    uint8_t b = mem_u8(set_addr + (elem >> 3));
    return (b & (1u << (elem & 7))) ? 1 : 0;
}}

static inline int16_t pascal_trunc_f64(double x) {{ return (int16_t)trunc(x); }}
static inline double pascal_round_f64(double x) {{ return (x >= 0.0) ? floor(x + 0.5) : ceil(x - 0.5); }}
static inline int16_t round_half_up_bias(double x, double bias) {{ return (int16_t)trunc(x + bias); }}
static inline int16_t round_decimal_half_up_bias(double x, int32_t digits, double bias) {{
    return (int16_t)trunc(x * pow(10.0, (double)digits) + bias);
}}
static inline int16_t round_half_up(double x) {{ return (int16_t)floor(x + 0.5); }}

static inline double real48_to_f64(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint8_t exp = dos16_data_mem[a];
    if (exp == 0) return 0.0;
    double sign = (dos16_data_mem[(uint16_t)(a + 5)] & 0x80) ? -1.0 : 1.0;
    uint64_t mant = ((uint64_t)(dos16_data_mem[(uint16_t)(a + 5)] & 0x7F) << 32)
                  | ((uint64_t)dos16_data_mem[(uint16_t)(a + 4)] << 24)
                  | ((uint64_t)dos16_data_mem[(uint16_t)(a + 3)] << 16)
                  | ((uint64_t)dos16_data_mem[(uint16_t)(a + 2)] << 8)
                  | (uint64_t)dos16_data_mem[(uint16_t)(a + 1)];
    double frac = 1.0 + ((double)mant / (double)(1ULL << 39));
    return sign * ldexp(frac, (int)exp - 129);
}}
static inline double mbf32_to_f64(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint8_t exp = dos16_data_mem[(uint16_t)(a + 3)];
    if (exp == 0) return 0.0;
    double sign = (dos16_data_mem[(uint16_t)(a + 2)] & 0x80) ? -1.0 : 1.0;
    uint32_t mant = ((uint32_t)(dos16_data_mem[(uint16_t)(a + 2)] & 0x7F) << 16)
                  | ((uint32_t)dos16_data_mem[(uint16_t)(a + 1)] << 8)
                  | (uint32_t)dos16_data_mem[a];
    double frac = 1.0 + ((double)mant / (double)(1U << 23));
    return sign * ldexp(frac, (int)exp - 129);
}}
static inline double mbf64_to_f64(int32_t addr) {{
    uint16_t a = (uint16_t)addr;
    uint8_t exp = dos16_data_mem[(uint16_t)(a + 7)];
    if (exp == 0) return 0.0;
    double sign = (dos16_data_mem[(uint16_t)(a + 6)] & 0x80) ? -1.0 : 1.0;
    uint64_t mant = (uint64_t)(dos16_data_mem[(uint16_t)(a + 6)] & 0x7F);
    for (int i = 5; i >= 0; --i) mant = (mant << 8) | dos16_data_mem[(uint16_t)(a + i)];
    double frac = 1.0 + ((double)mant / (double)(1ULL << 55));
    return sign * ldexp(frac, (int)exp - 129);
}}
static inline int32_t bcd_to_i32(int32_t addr, int32_t nbytes) {{
    uint16_t a = (uint16_t)addr;
    int32_t val = 0;
    int neg = 0;
    for (int i = 0; i < nbytes; ++i) {{
        uint8_t b = dos16_data_mem[(uint16_t)(a + i)];
        uint8_t hi = (b >> 4) & 0xF;
        uint8_t lo = b & 0xF;
        val = val * 10 + (int32_t)hi;
        if (i == nbytes - 1 && (lo == 0xC || lo == 0xD || lo == 0xF)) {{
            neg = (lo == 0xD);
        }} else {{
            val = val * 10 + (int32_t)lo;
        }}
    }}
    return neg ? -val : val;
}}
static inline int16_t dos_date_year(int32_t word) {{ return (int16_t)(((word >> 9) & 0x7F) + 1980); }}
static inline int16_t dos_date_month(int32_t word) {{ return (int16_t)((word >> 5) & 0x0F); }}
static inline int16_t dos_date_day(int32_t word) {{ return (int16_t)(word & 0x1F); }}

static inline void _dos_scroll_up_one(void) {{
    for (int row = 0; row < 24; ++row) {{
        for (int col = 0; col < 80; ++col) {{
            dos16_vga_b800[row * 80 + col] = dos16_vga_b800[(row + 1) * 80 + col];
        }}
    }}
    for (int col = 0; col < 80; ++col) {{
        dos16_vga_b800[24 * 80 + col] = 0x0720;
    }}
}}

static inline void _dos_emit_char(uint8_t ch) {{
    if (dos16_stdout_len + 1u < (uint32_t)sizeof(dos16_stdout_buf)) {{
        dos16_stdout_buf[dos16_stdout_len++] = (char)ch;
        dos16_stdout_buf[dos16_stdout_len] = '\\0';
    }}
    if (dos16_cursor_x < 0) dos16_cursor_x = 0;
    if (dos16_cursor_y < 0) dos16_cursor_y = 0;
    if (ch == (uint8_t)'\\r') {{
        dos16_cursor_x = 0;
        return;
    }}
    if (ch == (uint8_t)'\\n') {{
        dos16_cursor_x = 0;
        dos16_cursor_y++;
        while (dos16_cursor_y >= 25) {{
            _dos_scroll_up_one();
            dos16_cursor_y--;
        }}
        return;
    }}
    if (ch == (uint8_t)'\\b') {{
        if (dos16_cursor_x > 0) dos16_cursor_x--;
        return;
    }}
    if (ch == (uint8_t)'\\t') {{
        dos16_cursor_x = (int16_t)((dos16_cursor_x + 8) & ~7);
        if (dos16_cursor_x >= 80) {{
            dos16_cursor_x = 0;
            dos16_cursor_y++;
            while (dos16_cursor_y >= 25) {{
                _dos_scroll_up_one();
                dos16_cursor_y--;
            }}
        }}
        return;
    }}
    if (dos16_cursor_x >= 80) {{
        dos16_cursor_x = 0;
        dos16_cursor_y++;
    }}
    while (dos16_cursor_y >= 25) {{
        _dos_scroll_up_one();
        dos16_cursor_y--;
    }}
    dos16_vga_b800[dos16_cursor_y * 80 + dos16_cursor_x] = (uint16_t)(0x0700u | (uint16_t)ch);
    dos16_cursor_x++;
    if (dos16_cursor_x >= 80) {{
        dos16_cursor_x = 0;
        dos16_cursor_y++;
        while (dos16_cursor_y >= 25) {{
            _dos_scroll_up_one();
            dos16_cursor_y--;
        }}
    }}
}}

static inline void dos_int_21h(int32_t ax, int32_t dx) {{
    uint8_t ah = (uint8_t)(((uint16_t)ax >> 8) & 0xFFu);
    if (ah == 0x02u) {{
        _dos_emit_char((uint8_t)(dx & 0xFF));
    }} else if (ah == 0x09u) {{
        uint16_t addr = (uint16_t)dx;
        for (uint32_t i = 0; i < 4096u; ++i) {{
            uint8_t ch = dos16_data_mem[(uint16_t)(addr + i)];
            if (ch == (uint8_t)'$' || ch == 0u) {{
                break;
            }}
            _dos_emit_char(ch);
        }}
    }}
    (void)ax;
    (void)dx;
}}

static inline void dos_int_10h(int32_t ax, int32_t dx) {{
    uint8_t ah = (uint8_t)(((uint16_t)ax >> 8) & 0xFFu);
    if (ah == 0x0Eu) {{
        _dos_emit_char((uint8_t)(ax & 0xFF));
    }} else if (ah == 0x02u) {{
        int16_t row = (int16_t)(((uint16_t)dx >> 8) & 0xFFu);
        int16_t col = (int16_t)((uint16_t)dx & 0xFFu);
        if (row < 0) row = 0;
        if (row >= 25) row = 24;
        if (col < 0) col = 0;
        if (col >= 80) col = 79;
        dos16_cursor_y = row;
        dos16_cursor_x = col;
    }} else if (ah == 0x00u) {{
        for (size_t i = 0; i < 80 * 25; ++i) dos16_vga_b800[i] = 0x0720;
        dos16_cursor_x = 0;
        dos16_cursor_y = 0;
    }}
    (void)ax;
    (void)dx;
}}

static inline void dos_int_16h(int32_t ax, int32_t dx) {{ (void)ax; (void)dx; }}
static inline float ms_pascal_fpu_r4(int32_t al) {{ (void)al; return 0.0f; }}
static inline double ms_pascal_fpu_r8(int32_t al, int32_t si, int32_t di, int32_t bx) {{
    (void)al; (void)si; (void)di; (void)bx; return 0.0;
}}

#ifdef __cplusplus
}}
#endif

#endif /* DOS16_RUNTIME_H */
"""


def _format_byte_array(data: bytes) -> str:
    if not data:
        return "0x00"
    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        lines.append("    " + ", ".join(f"0x{b:02X}" for b in chunk))
    return ",\n".join(lines)


def _render_program_c(
    dgroup_bytes: bytes,
    c_sources: list[str],
) -> tuple[str, dict[str, tuple[str, list[tuple[str, str]]]]]:
    signatures: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    exported_sources: list[str] = []

    for src in c_sources:
        inst_src = _instrument_init_regs_and_subregs(src)
        inst_src = re.sub(r"\bvoid\s*\*", "int16_t ", inst_src)
        for m in _FUNC_SIG_RE.finditer(inst_src):
            ret_t, fname, params_s = m.group(1), m.group(2), m.group(3)
            signatures[fname] = (ret_t, _parse_params(params_s))
        exp_src = _FUNC_SIG_RE.sub(r"DOS16_EXPORT \1 \2(\3) {", inst_src)
        exported_sources.append(exp_src)

    known_names = set(signatures.keys()) | _BUILTIN_RUNTIME_NAMES | _C_KEYWORDS

    fwd_decls: list[str] = []
    for fname, (ret_t, params) in signatures.items():
        p_str = ", ".join(f"{pt} {pn}" for pt, pn in params) if params else "void"
        fwd_decls.append(f"DOS16_EXPORT {ret_t} {fname}({p_str});")

    stubs: list[str] = []
    stubbed: set[str] = set()
    for src in exported_sources:
        stripped = _COMMENT_RE.sub("", src)
        for m in _CALL_IDENT_RE.finditer(stripped):
            callee = m.group(1)
            if callee not in known_names and callee not in stubbed:
                stubbed.add(callee)
                if callee.startswith("dos_int_"):
                    stubs.append(f"static inline void {callee}(int32_t ax, int32_t dx) {{ (void)ax; (void)dx; }}")
                else:
                    stubs.append(f"static int16_t {callee}() {{ return 0; }}")

    dgroup_len = len(dgroup_bytes)
    dgroup_arr_len = max(1, dgroup_len)
    dgroup_init = _format_byte_array(dgroup_bytes)

    parts = [
        '#include "dos16_runtime.h"\n',
        """DOS16_EXPORT uint8_t dos16_data_mem[65536] = {0};
DOS16_EXPORT uint8_t dos16_stack_mem[65536] = {0};
DOS16_EXPORT int16_t dos16_init_ax = 0;
DOS16_EXPORT int16_t dos16_init_bx = 0;
DOS16_EXPORT int16_t dos16_init_cx = 0;
DOS16_EXPORT int16_t dos16_init_dx = 0;
DOS16_EXPORT int16_t dos16_init_si = 0;
DOS16_EXPORT int16_t dos16_init_di = 0;
DOS16_EXPORT uint16_t dos16_vga_b800[80 * 25] = {0};
DOS16_EXPORT int16_t dos16_cursor_x = 0;
DOS16_EXPORT int16_t dos16_cursor_y = 0;
DOS16_EXPORT char dos16_stdout_buf[16384] = {0};
DOS16_EXPORT uint32_t dos16_stdout_len = 0;""",
        f"DOS16_EXPORT const size_t dos16_initial_dgroup_len = {dgroup_len}u;",
        f"DOS16_EXPORT const uint8_t dos16_initial_dgroup[{dgroup_arr_len}] = {{\n{dgroup_init}\n}};",
        """DOS16_EXPORT void dos16_reset_state(void) {
    memset(dos16_data_mem, 0, sizeof(dos16_data_mem));
    memset(dos16_stack_mem, 0, sizeof(dos16_stack_mem));
    memset(dos16_stdout_buf, 0, sizeof(dos16_stdout_buf));
    dos16_stdout_len = 0;
    for (size_t i = 0; i < 80 * 25; ++i) {
        dos16_vga_b800[i] = 0x0720;
    }
    dos16_cursor_x = 0;
    dos16_cursor_y = 0;
    if (dos16_initial_dgroup_len > 0) {
        size_t n = dos16_initial_dgroup_len < sizeof(dos16_data_mem)
            ? dos16_initial_dgroup_len
            : sizeof(dos16_data_mem);
        memcpy(dos16_data_mem, dos16_initial_dgroup, n);
    }
    dos16_init_ax = 0;
    dos16_init_bx = 0;
    dos16_init_cx = 0;
    dos16_init_dx = 0;
    dos16_init_si = 0;
    dos16_init_di = 0;
}""",
    ]
    if fwd_decls:
        parts.append("/* Forward declarations */\n" + "\n".join(fwd_decls))
    if stubs:
        parts.append("/* Unresolved external stubs */\n" + "\n".join(stubs))
    if exported_sources:
        parts.append("\n\n".join(exported_sources))
    return "\n\n".join(parts) + "\n", signatures


_MAKEFILE_CONTENT = """ifeq ($(OS),Windows_NT)
  LIB_NAME := libdos16_app.dll
  PIC_FLAG :=
  MATH_LIB :=
  RM := del /Q
else
  LIB_NAME := libdos16_app.so
  PIC_FLAG := -fPIC
  MATH_LIB := -lm
  RM := rm -f
endif

CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wno-unused-variable -Wno-unused-label -Wno-unused-parameter $(PIC_FLAG)

all: $(LIB_NAME)

$(LIB_NAME): program.c dos16_runtime.h
\t$(CC) $(CFLAGS) -shared program.c -o $(LIB_NAME) $(MATH_LIB)

clean:
\t$(RM) $(LIB_NAME)

.PHONY: all clean
"""

_CMAKELISTS_CONTENT = """cmake_minimum_required(VERSION 3.16)
project(dos16_app C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_library(dos16_app SHARED program.c dos16_runtime.h)
set_target_properties(dos16_app PROPERTIES
    PREFIX "lib"
    OUTPUT_NAME "dos16_app"
)

if(NOT WIN32)
    find_library(M_LIB m)
    if(M_LIB)
        target_link_libraries(dos16_app PRIVATE ${M_LIB})
    endif()
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(dos16_app PRIVATE -Wno-unused-variable -Wno-unused-label -Wno-unused-parameter)
endif()
"""

_RUNNER_PY_CONTENT = '''"""Standalone Python ctypes runner for a transpiled C99 DOS16 package."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

_CTYPE_MAP: dict[str, Any] = {
    "void": None,
    "int8_t": ctypes.c_int8,
    "uint8_t": ctypes.c_uint8,
    "int16_t": ctypes.c_int16,
    "uint16_t": ctypes.c_uint16,
    "int32_t": ctypes.c_int32,
    "uint32_t": ctypes.c_uint32,
    "float": ctypes.c_float,
    "double": ctypes.c_double,
    "void*": ctypes.c_void_p,
}


def _find_compiler(preferred: str = "auto") -> str:
    if preferred and preferred != "auto":
        found = shutil.which(preferred)
        if found:
            return found
        if Path(preferred).exists():
            return str(Path(preferred))
        raise RuntimeError(f"Requested C compiler not found: {preferred}")
    for cand in ("gcc", "clang", "cc"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No native C compiler (gcc/clang/cc) found on PATH")


def compile_package_shared_lib(pkg_dir: str | Path, compiler: str = "auto") -> Path:
    """Compile program.c inside pkg_dir into libdos16_app.so / libdos16_app.dll."""
    pdir = Path(pkg_dir).resolve()
    cc = _find_compiler(compiler)
    ext = ".dll" if os.name == "nt" else ".so"
    lib_path = pdir / f"libdos16_app{ext}"
    cmd = [cc, "-shared", "-O1", "-std=c99", "-Wno-unused-variable", "-Wno-unused-label"]
    if os.name != "nt":
        cmd.append("-fPIC")
    cmd.extend(["-I", str(pdir), str(pdir / "program.c"), "-o", str(lib_path)])
    if os.name != "nt":
        cmd.append("-lm")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Compilation failed ({cc}):\\n{proc.stderr}")
    return lib_path


class TranspiledDosApp:
    """Standalone ctypes wrapper over a transpiled dos16re C99 package."""

    def __init__(self, pkg_dir: str | Path, compiler: str = "auto") -> None:
        self.pkg_dir = Path(pkg_dir).resolve()
        manifest_path = self.pkg_dir / "abi_manifest.json"
        self.manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

        ext = ".dll" if os.name == "nt" else ".so"
        self.lib_path = self.pkg_dir / f"libdos16_app{ext}"
        if not self.lib_path.exists():
            dylib_cand = self.pkg_dir / "libdos16_app.dylib"
            if os.name != "nt" and dylib_cand.exists():
                self.lib_path = dylib_cand
            else:
                self.lib_path = compile_package_shared_lib(self.pkg_dir, compiler=compiler)

        self.cdll: ctypes.CDLL | None = ctypes.CDLL(str(self.lib_path))
        self._c_data_mem: Any = (ctypes.c_uint8 * 65536).in_dll(self.cdll, "dos16_data_mem")
        self._c_stack_mem: Any = (ctypes.c_uint8 * 65536).in_dll(self.cdll, "dos16_stack_mem")
        self._c_vga_b800: Any = (ctypes.c_uint16 * (80 * 25)).in_dll(self.cdll, "dos16_vga_b800")
        self._c_cursor_x: Any = ctypes.c_int16.in_dll(self.cdll, "dos16_cursor_x")
        self._c_cursor_y: Any = ctypes.c_int16.in_dll(self.cdll, "dos16_cursor_y")
        self._c_stdout_buf: Any = (ctypes.c_uint8 * 16384).in_dll(self.cdll, "dos16_stdout_buf")
        self._c_stdout_len: Any = ctypes.c_uint32.in_dll(self.cdll, "dos16_stdout_len")
        self._init_reg_syms: dict[str, Any] = {
            r: ctypes.c_int16.in_dll(self.cdll, f"dos16_init_{r}")
            for r in ("ax", "bx", "cx", "dx", "si", "di")
        }
        self._reset_fn: Any = self.cdll.dos16_reset_state
        self._reset_fn.argtypes = []
        self._reset_fn.restype = None

        self._signatures: dict[str, tuple[str, list[tuple[str, str]]]] = {}
        self._funcs: dict[str, Any] = {}
        for fmeta in self.manifest.get("functions", []):
            fname = str(fmeta["name"])
            ret_t = str(fmeta.get("return_type", "int16_t"))
            params = [(str(p["type"]), str(p["name"])) for p in fmeta.get("params", [])]
            self._signatures[fname] = (ret_t, params)
            fn = getattr(self.cdll, fname)
            fn.restype = _CTYPE_MAP.get(ret_t, ctypes.c_int16)
            fn.argtypes = [_CTYPE_MAP.get(pt, ctypes.c_int16) for pt, _pn in params]
            self._funcs[fname] = fn

        self.reset()

    def __enter__(self) -> TranspiledDosApp:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        cdll = getattr(self, "cdll", None)
        if cdll is not None:
            handle = getattr(cdll, "_handle", None)
            self.cdll = None
            self._c_data_mem = None
            self._c_stack_mem = None
            self._c_vga_b800 = None
            self._c_cursor_x = None
            self._c_cursor_y = None
            self._c_stdout_buf = None
            self._c_stdout_len = None
            self._init_reg_syms = {}
            self._reset_fn = None
            self._funcs = {}
            if os.name == "nt" and handle is not None:
                try:
                    import _ctypes  # type: ignore

                    _ctypes.FreeLibrary(handle)
                except Exception:
                    pass

    def _ensure_open(self) -> None:
        if self.cdll is None:
            raise RuntimeError("TranspiledDosApp is already closed")

    def reset(self) -> None:
        self._ensure_open()
        self._reset_fn()

    def call(
        self,
        func_name: str,
        *args: Any,
        initial_regs: dict[str, int] | None = None,
    ) -> Any:
        self._ensure_open()
        if func_name not in self._funcs:
            raise KeyError(f"Function {func_name!r} not exported by package")
        regs = initial_regs or {}
        for r, sym in self._init_reg_syms.items():
            val = int(regs.get(r, 0)) & 0xFFFF
            sym.value = ctypes.c_int16(val).value

        ret_t, params = self._signatures[func_name]
        coerced: list[Any] = []
        for idx, (pt, _pn) in enumerate(params):
            raw = args[idx] if idx < len(args) else 0
            if pt in ("float", "double"):
                coerced.append(float(raw))
            else:
                coerced.append(int(raw))
        res = self._funcs[func_name](*coerced)
        return None if ret_t == "void" else res

    def read_u8(self, offset: int) -> int:
        self._ensure_open()
        return int(self._c_data_mem[offset & 0xFFFF])

    def read_i16(self, offset: int) -> int:
        self._ensure_open()
        raw = bytes(self._c_data_mem[(offset + i) & 0xFFFF] for i in range(2))
        return struct.unpack("<h", raw)[0]

    def read_f64(self, offset: int) -> float:
        self._ensure_open()
        raw = bytes(self._c_data_mem[(offset + i) & 0xFFFF] for i in range(8))
        return struct.unpack("<d", raw)[0]

    def read_lstring(self, offset: int) -> str:
        self._ensure_open()
        n = self.read_u8(offset)
        raw = bytes(self._c_data_mem[(offset + 1 + i) & 0xFFFF] for i in range(n))
        return raw.decode("cp437", errors="replace")

    def read_cstring(self, offset: int, max_len: int = 4096) -> str:
        self._ensure_open()
        buf = bytearray()
        for i in range(max_len):
            b = int(self._c_data_mem[(offset + i) & 0xFFFF])
            if b == 0:
                break
            buf.append(b)
        return bytes(buf).decode("cp437", errors="replace")

    def write_u8(self, offset: int, val: int) -> None:
        self._ensure_open()
        self._c_data_mem[offset & 0xFFFF] = int(val) & 0xFF

    def write_i16(self, offset: int, val: int) -> None:
        self._ensure_open()
        raw = struct.pack("<H", int(val) & 0xFFFF)
        for i, b in enumerate(raw):
            self._c_data_mem[(offset + i) & 0xFFFF] = b

    def write_f64(self, offset: int, val: float) -> None:
        self._ensure_open()
        raw = struct.pack("<d", float(val))
        for i, b in enumerate(raw):
            self._c_data_mem[(offset + i) & 0xFFFF] = b

    def write_lstring(self, offset: int, text: str) -> None:
        self._ensure_open()
        raw = text.encode("cp437", errors="replace")[:255]
        self._c_data_mem[offset & 0xFFFF] = len(raw)
        for i, b in enumerate(raw):
            self._c_data_mem[(offset + 1 + i) & 0xFFFF] = b

    def get_stdout(self) -> str:
        self._ensure_open()
        n = min(int(self._c_stdout_len.value), 16383)
        raw = bytes(self._c_stdout_buf[i] for i in range(n))
        return raw.decode("cp437", errors="replace")

    def get_screen_text(self) -> list[str]:
        self._ensure_open()
        lines: list[str] = []
        for row in range(25):
            base = row * 80
            row_bytes = bytes(
                ((int(self._c_vga_b800[base + col]) & 0xFF) or 0x20)
                for col in range(80)
            )
            lines.append(row_bytes.decode("cp437", errors="replace"))
        return lines
'''


def _compile_shared_lib(out_dir: Path, compiler: str = "auto") -> tuple[Path, str]:
    cc = find_c_compiler(compiler)
    ext = ".dll" if os.name == "nt" else ".so"
    lib_path = out_dir / f"libdos16_app{ext}"
    cmd = [cc, "-shared", "-O1", "-std=c99", "-Wno-unused-variable", "-Wno-unused-label"]
    if os.name != "nt":
        cmd.append("-fPIC")
    cmd.extend(["-I", str(out_dir), str(out_dir / "program.c"), "-o", str(lib_path)])
    if os.name != "nt":
        cmd.append("-lm")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Transpiled C99 compilation failed ({cc}):\n{proc.stderr}")
    return lib_path, cc


def transpile_to_modern_package(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    out_dir: str | Path,
    *,
    entry_funcs: list[str] | None = None,
    compile_shared_lib: bool = False,
    compiler: str = "auto",
) -> dict[str, Any]:
    """Generate a standalone buildable C99 + Python ctypes package in out_dir."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    stopped = bool(program.image.metadata.get("stop_decompilation"))
    stop_reason = program.image.metadata.get("stop_reason") if stopped else None

    if stopped:
        included_funcs: list[FunctionInfo] = []
    else:
        included_funcs = _collect_reachable_functions(entry_funcs, xref_db, functions)

    matcher = RuntimeSignatureMatcher()
    c_sources: list[str] = []
    for fn in included_funcs:
        dec = decompile_function(program, xref_db, functions, fn, style="c", sig_matcher=matcher)
        c_sources.append(dec.c_code)

    dgroup_bytes = bytes(program.data_region.data)
    dgroup_arr_len = max(1, len(dgroup_bytes))

    runtime_h_src = _render_runtime_header(dgroup_arr_len)
    program_c_src, signatures = _render_program_c(dgroup_bytes, c_sources)

    runtime_h_path = out / "dos16_runtime.h"
    program_c_path = out / "program.c"
    manifest_path = out / "abi_manifest.json"
    makefile_path = out / "Makefile"
    cmake_path = out / "CMakeLists.txt"
    runner_path = out / "runner.py"

    runtime_h_path.write_text(runtime_h_src, encoding="utf-8")
    program_c_path.write_text(program_c_src, encoding="utf-8")
    makefile_path.write_text(_MAKEFILE_CONTENT, encoding="utf-8")
    cmake_path.write_text(_CMAKELISTS_CONTENT, encoding="utf-8")
    runner_path.write_text(_RUNNER_PY_CONTENT, encoding="utf-8")

    exported_funcs_meta: list[dict[str, Any]] = []
    for fn in included_funcs:
        if fn.name in signatures:
            ret_t, params = signatures[fn.name]
        else:
            ret_t = "int16_t" if fn.return_type == "void*" else fn.return_type
            params = [
                ("int16_t" if p.type_hint == "void*" else p.type_hint, p.name)
                for p in fn.params
            ]
        exported_funcs_meta.append(
            {
                "name": fn.name,
                "flat_addr": f"0x{fn.flat_addr:08X}",
                "provenance": fn.provenance(),
                "calling_convention": fn.calling_convention,
                "return_type": ret_t,
                "params": [{"name": pn, "type": pt} for pt, pn in params],
            }
        )

    dgroup_symbols: list[dict[str, Any]] = []
    for sname, sinfo in sorted(program.image.symbols.items()):
        if sinfo.get("kind") == "data":
            off_raw = sinfo.get("offset", 0)
            off_int = int(off_raw, 16) if isinstance(off_raw, str) else int(off_raw)
            dgroup_symbols.append(
                {
                    "name": sname,
                    "offset": f"0x{off_int:04X}",
                    "offset_int": off_int,
                    "struct": sinfo.get("struct"),
                    "field": sinfo.get("field"),
                    "type": sinfo.get("type", "unknown"),
                }
            )

    manifest_payload = {
        "schema_version": 1,
        "source_name": Path(program.image.source_path).name,
        "target_kind": program.image.target_kind,
        "stopped": stopped,
        "stop_reason": stop_reason,
        "initial_dgroup_len": len(dgroup_bytes),
        "functions": exported_funcs_meta,
        "dgroup_symbols": dgroup_symbols,
    }
    manifest_path.write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")

    shared_lib_path: str | None = None
    used_compiler: str | None = None
    if compile_shared_lib:
        lib_p, cc = _compile_shared_lib(out, compiler=compiler)
        shared_lib_path = str(lib_p)
        used_compiler = cc

    return {
        "out_dir": str(out),
        "source_name": manifest_payload["source_name"],
        "stopped": stopped,
        "stop_reason": stop_reason,
        "function_count": len(exported_funcs_meta),
        "functions": [f["name"] for f in exported_funcs_meta],
        "dos16_runtime_h": str(runtime_h_path),
        "program_c": str(program_c_path),
        "abi_manifest_json": str(manifest_path),
        "makefile": str(makefile_path),
        "cmakelists": str(cmake_path),
        "runner_py": str(runner_path),
        "shared_lib": shared_lib_path,
        "compiler": used_compiler,
        "files_written": [
            str(runtime_h_path),
            str(program_c_path),
            str(manifest_path),
            str(makefile_path),
            str(cmake_path),
            str(runner_path),
            *([shared_lib_path] if shared_lib_path else []),
        ],
    }


_CTYPE_MAP: dict[str, Any] = {
    "void": None,
    "int8_t": ctypes.c_int8,
    "uint8_t": ctypes.c_uint8,
    "int16_t": ctypes.c_int16,
    "uint16_t": ctypes.c_uint16,
    "int32_t": ctypes.c_int32,
    "uint32_t": ctypes.c_uint32,
    "float": ctypes.c_float,
    "double": ctypes.c_double,
    "void*": ctypes.c_void_p,
}


class TranspiledDosApp:
    """In-package wrapper matching generated runner.py TranspiledDosApp API."""

    def __init__(self, pkg_dir: str | Path, compiler: str = "auto") -> None:
        self.pkg_dir = Path(pkg_dir).resolve()
        manifest_path = self.pkg_dir / "abi_manifest.json"
        self.manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

        ext = ".dll" if os.name == "nt" else ".so"
        self.lib_path = self.pkg_dir / f"libdos16_app{ext}"
        if not self.lib_path.exists():
            dylib_cand = self.pkg_dir / "libdos16_app.dylib"
            if os.name != "nt" and dylib_cand.exists():
                self.lib_path = dylib_cand
            else:
                self.lib_path, _cc = _compile_shared_lib(self.pkg_dir, compiler=compiler)

        self.cdll: ctypes.CDLL | None = ctypes.CDLL(str(self.lib_path))
        self._c_data_mem: Any = (ctypes.c_uint8 * 65536).in_dll(self.cdll, "dos16_data_mem")
        self._c_stack_mem: Any = (ctypes.c_uint8 * 65536).in_dll(self.cdll, "dos16_stack_mem")
        self._c_vga_b800: Any = (ctypes.c_uint16 * (80 * 25)).in_dll(self.cdll, "dos16_vga_b800")
        self._c_cursor_x: Any = ctypes.c_int16.in_dll(self.cdll, "dos16_cursor_x")
        self._c_cursor_y: Any = ctypes.c_int16.in_dll(self.cdll, "dos16_cursor_y")
        self._c_stdout_buf: Any = (ctypes.c_uint8 * 16384).in_dll(self.cdll, "dos16_stdout_buf")
        self._c_stdout_len: Any = ctypes.c_uint32.in_dll(self.cdll, "dos16_stdout_len")
        self._init_reg_syms: dict[str, Any] = {
            r: ctypes.c_int16.in_dll(self.cdll, f"dos16_init_{r}")
            for r in ("ax", "bx", "cx", "dx", "si", "di")
        }
        self._reset_fn: Any = self.cdll.dos16_reset_state
        self._reset_fn.argtypes = []
        self._reset_fn.restype = None

        self._signatures: dict[str, tuple[str, list[tuple[str, str]]]] = {}
        self._funcs: dict[str, Any] = {}
        for fmeta in self.manifest.get("functions", []):
            fname = str(fmeta["name"])
            ret_t = str(fmeta.get("return_type", "int16_t"))
            params = [(str(p["type"]), str(p["name"])) for p in fmeta.get("params", [])]
            self._signatures[fname] = (ret_t, params)
            fn = getattr(self.cdll, fname)
            fn.restype = _CTYPE_MAP.get(ret_t, ctypes.c_int16)
            fn.argtypes = [_CTYPE_MAP.get(pt, ctypes.c_int16) for pt, _pn in params]
            self._funcs[fname] = fn

        self.reset()

    def __enter__(self) -> TranspiledDosApp:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        cdll = getattr(self, "cdll", None)
        if cdll is not None:
            handle = getattr(cdll, "_handle", None)
            self.cdll = None
            self._c_data_mem = None
            self._c_stack_mem = None
            self._c_vga_b800 = None
            self._c_cursor_x = None
            self._c_cursor_y = None
            self._c_stdout_buf = None
            self._c_stdout_len = None
            self._init_reg_syms = {}
            self._reset_fn = None
            self._funcs = {}
            if os.name == "nt" and handle is not None:
                try:
                    import _ctypes  # type: ignore

                    _ctypes.FreeLibrary(handle)
                except Exception:
                    pass

    def _ensure_open(self) -> None:
        if self.cdll is None:
            raise RuntimeError("TranspiledDosApp is already closed")

    def reset(self) -> None:
        self._ensure_open()
        self._reset_fn()

    def call(
        self,
        func_name: str,
        *args: Any,
        initial_regs: dict[str, int] | None = None,
    ) -> Any:
        self._ensure_open()
        if func_name not in self._funcs:
            raise KeyError(f"Function {func_name!r} not exported by package")
        regs = initial_regs or {}
        for r, sym in self._init_reg_syms.items():
            val = int(regs.get(r, 0)) & 0xFFFF
            sym.value = ctypes.c_int16(val).value

        ret_t, params = self._signatures[func_name]
        coerced: list[Any] = []
        for idx, (pt, _pn) in enumerate(params):
            raw = args[idx] if idx < len(args) else 0
            if pt in ("float", "double"):
                coerced.append(float(raw))
            else:
                coerced.append(int(raw))
        res = self._funcs[func_name](*coerced)
        return None if ret_t == "void" else res

    def read_u8(self, offset: int) -> int:
        self._ensure_open()
        return int(self._c_data_mem[offset & 0xFFFF])

    def read_i16(self, offset: int) -> int:
        self._ensure_open()
        raw = bytes(self._c_data_mem[(offset + i) & 0xFFFF] for i in range(2))
        return struct.unpack("<h", raw)[0]

    def read_f64(self, offset: int) -> float:
        self._ensure_open()
        raw = bytes(self._c_data_mem[(offset + i) & 0xFFFF] for i in range(8))
        return struct.unpack("<d", raw)[0]

    def read_lstring(self, offset: int) -> str:
        self._ensure_open()
        n = self.read_u8(offset)
        raw = bytes(self._c_data_mem[(offset + 1 + i) & 0xFFFF] for i in range(n))
        return raw.decode("cp437", errors="replace")

    def read_cstring(self, offset: int, max_len: int = 4096) -> str:
        self._ensure_open()
        buf = bytearray()
        for i in range(max_len):
            b = int(self._c_data_mem[(offset + i) & 0xFFFF])
            if b == 0:
                break
            buf.append(b)
        return bytes(buf).decode("cp437", errors="replace")

    def write_u8(self, offset: int, val: int) -> None:
        self._ensure_open()
        self._c_data_mem[offset & 0xFFFF] = int(val) & 0xFF

    def write_i16(self, offset: int, val: int) -> None:
        self._ensure_open()
        raw = struct.pack("<H", int(val) & 0xFFFF)
        for i, b in enumerate(raw):
            self._c_data_mem[(offset + i) & 0xFFFF] = b

    def write_f64(self, offset: int, val: float) -> None:
        self._ensure_open()
        raw = struct.pack("<d", float(val))
        for i, b in enumerate(raw):
            self._c_data_mem[(offset + i) & 0xFFFF] = b

    def write_lstring(self, offset: int, text: str) -> None:
        self._ensure_open()
        raw = text.encode("cp437", errors="replace")[:255]
        self._c_data_mem[offset & 0xFFFF] = len(raw)
        for i, b in enumerate(raw):
            self._c_data_mem[(offset + 1 + i) & 0xFFFF] = b

    def get_stdout(self) -> str:
        self._ensure_open()
        n = min(int(self._c_stdout_len.value), 16383)
        raw = bytes(self._c_stdout_buf[i] for i in range(n))
        return raw.decode("cp437", errors="replace")

    def get_screen_text(self) -> list[str]:
        self._ensure_open()
        lines: list[str] = []
        for row in range(25):
            base = row * 80
            row_bytes = bytes(
                ((int(self._c_vga_b800[base + col]) & 0xFF) or 0x20)
                for col in range(80)
            )
            lines.append(row_bytes.decode("cp437", errors="replace"))
        return lines
