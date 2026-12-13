"""Native C compiler backend (gcc/clang) for external-oracle harness execution.

Compiles lifted C functions together with a self-contained 16-bit DOS/MS Pascal
C runtime preamble into a shared library via `gcc` or `clang`, then executes
functions natively through `ctypes` while exposing the exact same `data_mem` +
`call(func_name, args, initial_regs=...)` interface as `CEvaluator`.
"""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


_FUNC_SIG_RE = re.compile(
    r"^[ \t]*(void|int8_t|uint8_t|int16_t|uint16_t|int32_t|uint32_t|float|double|void\*)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{",
    re.MULTILINE,
)

_CALL_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

_C_KEYWORDS = {
    "if", "else", "while", "do", "for", "switch", "case", "default",
    "return", "sizeof", "break", "continue", "goto",
}

_RUNTIME_PREAMBLE = r"""
#include <stdint.h>
#include <stddef.h>
#include <math.h>
#include <string.h>

#ifdef _WIN32
#define DOS16_EXPORT __declspec(dllexport)
#else
#define DOS16_EXPORT __attribute__((visibility("default")))
#endif

DOS16_EXPORT uint8_t dos16_data_mem[65536];
DOS16_EXPORT uint8_t dos16_stack_mem[65536];
DOS16_EXPORT int16_t dos16_init_ax = 0;
DOS16_EXPORT int16_t dos16_init_bx = 0;
DOS16_EXPORT int16_t dos16_init_cx = 0;
DOS16_EXPORT int16_t dos16_init_dx = 0;
DOS16_EXPORT int16_t dos16_init_si = 0;
DOS16_EXPORT int16_t dos16_init_di = 0;

static inline uint8_t mem_u8(int32_t addr) {
    return dos16_data_mem[(uint16_t)addr];
}
static inline int16_t mem_i16(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint16_t v = (uint16_t)dos16_data_mem[a] | ((uint16_t)dos16_data_mem[(uint16_t)(a + 1)] << 8);
    return (int16_t)v;
}
static inline uint32_t mem_u32(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= ((uint32_t)dos16_data_mem[(uint16_t)(a + i)]) << (8 * i);
    return v;
}
static inline double mem_f64(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint8_t buf[8];
    for (int i = 0; i < 8; ++i) buf[i] = dos16_data_mem[(uint16_t)(a + i)];
    double d = 0.0;
    memcpy(&d, buf, 8);
    return d;
}
static inline void mem_write_u8(int32_t addr, int32_t val) {
    dos16_data_mem[(uint16_t)addr] = (uint8_t)(val & 0xFF);
}
static inline void mem_write_i16(int32_t addr, int32_t val) {
    uint16_t a = (uint16_t)addr;
    dos16_data_mem[a] = (uint8_t)(val & 0xFF);
    dos16_data_mem[(uint16_t)(a + 1)] = (uint8_t)((val >> 8) & 0xFF);
}
static inline void mem_write_u32(int32_t addr, uint32_t val) {
    uint16_t a = (uint16_t)addr;
    for (int i = 0; i < 4; ++i) dos16_data_mem[(uint16_t)(a + i)] = (uint8_t)((val >> (8 * i)) & 0xFF);
}
static inline void mem_write_f64(int32_t addr, double val) {
    uint16_t a = (uint16_t)addr;
    uint8_t buf[8];
    memcpy(buf, &val, 8);
    for (int i = 0; i < 8; ++i) dos16_data_mem[(uint16_t)(a + i)] = buf[i];
}

static inline uint8_t stack_u8(int32_t addr) {
    return dos16_stack_mem[(uint16_t)addr];
}
static inline int16_t stack_i16(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint16_t v = (uint16_t)dos16_stack_mem[a] | ((uint16_t)dos16_stack_mem[(uint16_t)(a + 1)] << 8);
    return (int16_t)v;
}
static inline uint32_t stack_u32(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= ((uint32_t)dos16_stack_mem[(uint16_t)(a + i)]) << (8 * i);
    return v;
}
static inline void stack_write_u8(int32_t addr, int32_t val) {
    dos16_stack_mem[(uint16_t)addr] = (uint8_t)(val & 0xFF);
}
static inline void stack_write_i16(int32_t addr, int32_t val) {
    uint16_t a = (uint16_t)addr;
    dos16_stack_mem[a] = (uint8_t)(val & 0xFF);
    dos16_stack_mem[(uint16_t)(a + 1)] = (uint8_t)((val >> 8) & 0xFF);
}
static inline void stack_write_u32(int32_t addr, uint32_t val) {
    uint16_t a = (uint16_t)addr;
    for (int i = 0; i < 4; ++i) dos16_stack_mem[(uint16_t)(a + i)] = (uint8_t)((val >> (8 * i)) & 0xFF);
}

static inline uint32_t make_u32(int32_t hi, int32_t lo) {
    return (((uint32_t)(uint16_t)hi) << 16) | ((uint32_t)(uint16_t)lo);
}

static inline float _u32_to_f32(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
static inline uint32_t _f32_to_u32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

static inline uint32_t r4_add(uint32_t a, uint32_t b) { return _f32_to_u32(_u32_to_f32(a) + _u32_to_f32(b)); }
static inline uint32_t r4_sub(uint32_t a, uint32_t b) { return _f32_to_u32(_u32_to_f32(a) - _u32_to_f32(b)); }
static inline uint32_t r4_mul(uint32_t a, uint32_t b) { return _f32_to_u32(_u32_to_f32(a) * _u32_to_f32(b)); }
static inline uint32_t r4_div(uint32_t a, uint32_t b) { return _f32_to_u32(_u32_to_f32(a) / _u32_to_f32(b)); }
static inline int16_t pascal_round_r4(uint32_t a) {
    float f = _u32_to_f32(a);
    return (int16_t)(f >= 0.0f ? (int32_t)(f + 0.5f) : (int32_t)(f - 0.5f));
}
static inline int16_t r4_cmp(uint32_t a, uint32_t b) {
    float fa = _u32_to_f32(a), fb = _u32_to_f32(b);
    return (fa < fb) ? -1 : ((fa > fb) ? 1 : 0);
}

static inline int16_t lstr_len(int32_t addr) { return (int16_t)mem_u8(addr); }
static inline int16_t lstr_eq(int32_t a, int32_t b) {
    uint8_t la = mem_u8(a), lb = mem_u8(b);
    if (la != lb) return 0;
    for (int i = 0; i < la; ++i) {
        if (mem_u8(a + 1 + i) != mem_u8(b + 1 + i)) return 0;
    }
    return 1;
}
static inline int16_t lstr_cmp(int32_t a, int32_t b) {
    uint8_t la = mem_u8(a), lb = mem_u8(b);
    uint8_t m = la < lb ? la : lb;
    for (int i = 0; i < m; ++i) {
        uint8_t ca = mem_u8(a + 1 + i), cb = mem_u8(b + 1 + i);
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return la < lb ? -1 : (la > lb ? 1 : 0);
}
static inline int16_t pas_set_in(int32_t elem, int32_t set_addr) {
    if (elem < 0 || elem > 255) return 0;
    uint8_t b = mem_u8(set_addr + (elem >> 3));
    return (b & (1u << (elem & 7))) ? 1 : 0;
}

static inline int16_t pascal_trunc_f64(double x) { return (int16_t)trunc(x); }
static inline int16_t round_half_up_bias(double x, double bias) { return (int16_t)trunc(x + bias); }
static inline int16_t round_decimal_half_up_bias(double x, double scale, double bias) {
    return (int16_t)trunc(x * scale + bias);
}
static inline int16_t round_half_up(double x) { return (int16_t)floor(x + 0.5); }

static inline double real48_to_f64(int32_t addr) {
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
}
static inline double mbf32_to_f64(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint8_t exp = dos16_data_mem[(uint16_t)(a + 3)];
    if (exp == 0) return 0.0;
    double sign = (dos16_data_mem[(uint16_t)(a + 2)] & 0x80) ? -1.0 : 1.0;
    uint32_t mant = ((uint32_t)(dos16_data_mem[(uint16_t)(a + 2)] & 0x7F) << 16)
                  | ((uint32_t)dos16_data_mem[(uint16_t)(a + 1)] << 8)
                  | (uint32_t)dos16_data_mem[a];
    double frac = 1.0 + ((double)mant / (double)(1U << 23));
    return sign * ldexp(frac, (int)exp - 129);
}
static inline double mbf64_to_f64(int32_t addr) {
    uint16_t a = (uint16_t)addr;
    uint8_t exp = dos16_data_mem[(uint16_t)(a + 7)];
    if (exp == 0) return 0.0;
    double sign = (dos16_data_mem[(uint16_t)(a + 6)] & 0x80) ? -1.0 : 1.0;
    uint64_t mant = (uint64_t)(dos16_data_mem[(uint16_t)(a + 6)] & 0x7F);
    for (int i = 5; i >= 0; --i) mant = (mant << 8) | dos16_data_mem[(uint16_t)(a + i)];
    double frac = 1.0 + ((double)mant / (double)(1ULL << 55));
    return sign * ldexp(frac, (int)exp - 129);
}
static inline int32_t bcd_to_i32(int32_t addr, int32_t nbytes) {
    uint16_t a = (uint16_t)addr;
    int32_t val = 0;
    int neg = 0;
    for (int i = 0; i < nbytes; ++i) {
        uint8_t b = dos16_data_mem[(uint16_t)(a + i)];
        uint8_t hi = (b >> 4) & 0xF;
        uint8_t lo = b & 0xF;
        val = val * 10 + (int32_t)hi;
        if (i == nbytes - 1 && (lo == 0xC || lo == 0xD || lo == 0xF)) {
            neg = (lo == 0xD);
        } else {
            val = val * 10 + (int32_t)lo;
        }
    }
    return neg ? -val : val;
}
static inline int16_t dos_date_year(int32_t word) { return (int16_t)(((word >> 9) & 0x7F) + 1980); }
static inline int16_t dos_date_month(int32_t word) { return (int16_t)((word >> 5) & 0x0F); }
static inline int16_t dos_date_day(int32_t word) { return (int16_t)(word & 0x1F); }

static inline void dos_int_21h(int32_t ax, int32_t dx) { (void)ax; (void)dx; }
static inline void dos_int_10h(int32_t ax, int32_t dx) { (void)ax; (void)dx; }
static inline void dos_int_16h(int32_t ax, int32_t dx) { (void)ax; (void)dx; }
static inline float ms_pascal_fpu_r4(int32_t al) { (void)al; return 0.0f; }
static inline double ms_pascal_fpu_r8(int32_t al, int32_t si, int32_t di, int32_t bx) {
    (void)al; (void)si; (void)di; (void)bx; return 0.0;
}
"""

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


def find_c_compiler(preferred: str | None = None) -> str:
    """Locate a native C compiler (`gcc` or `clang`)."""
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
    raise RuntimeError("No native C compiler (gcc/clang) found on PATH")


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


def _instrument_init_regs(c_source: str) -> str:
    """Replace local register zero-initializers (`int16_t di = 0;`) with `dos16_init_di` so initial_regs works."""
    for reg in ("ax", "bx", "cx", "dx", "si", "di"):
        c_source = re.sub(
            rf"^(\s*int16_t\s+{reg}\s*=\s*)0;",
            rf"\1dos16_init_{reg};",
            c_source,
            flags=re.MULTILINE,
        )
    return c_source


def build_native_c_unit(c_sources: list[str]) -> tuple[str, dict[str, tuple[str, list[tuple[str, str]]]]]:
    """Assemble a complete C99 translation unit with forward declarations, stubs, and exports."""
    signatures: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    exported_sources: list[str] = []

    for src in c_sources:
        inst_src = _instrument_init_regs(src)
        # In 16-bit real mode, near pointers (e.g. `void* static_link`) are 16-bit offsets
        inst_src = re.sub(r"\bvoid\s*\*", "int16_t ", inst_src)
        for m in _FUNC_SIG_RE.finditer(inst_src):
            ret_t, fname, params_s = m.group(1), m.group(2), m.group(3)
            signatures[fname] = (ret_t, _parse_params(params_s))
        # Export every lifted function symbol
        exp_src = _FUNC_SIG_RE.sub(r"DOS16_EXPORT \1 \2(\3) {", inst_src)
        exported_sources.append(exp_src)

    # Collect known builtin + defined function names
    known_names = set(signatures.keys()) | {
        "mem_u8", "mem_i16", "mem_u32", "mem_f64",
        "mem_write_u8", "mem_write_i16", "mem_write_u32", "mem_write_f64",
        "stack_u8", "stack_i16", "stack_u32",
        "stack_write_u8", "stack_write_i16", "stack_write_u32",
        "make_u32", "r4_add", "r4_sub", "r4_mul", "r4_div", "pascal_round_r4", "r4_cmp",
        "lstr_len", "lstr_eq", "lstr_cmp", "pas_set_in",
        "pascal_trunc_f64", "round_half_up_bias", "round_decimal_half_up_bias", "round_half_up",
        "real48_to_f64", "mbf32_to_f64", "mbf64_to_f64", "bcd_to_i32",
        "dos_date_year", "dos_date_month", "dos_date_day",
        "dos_int_21h", "dos_int_10h", "dos_int_16h", "ms_pascal_fpu_r4", "ms_pascal_fpu_r8",
        "trunc", "floor", "ldexp", "memcpy",
    } | _C_KEYWORDS

    # Forward-declare all lifted functions
    fwd_decls: list[str] = []
    for fname, (ret_t, params) in signatures.items():
        p_str = ", ".join(f"{pt} {pn}" for pt, pn in params) if params else "void"
        fwd_decls.append(f"DOS16_EXPORT {ret_t} {fname}({p_str});")

    # Emit harmless variadic stubs for any unresolved external calls (e.g., dos_int_XXh or sub_XXXXXXXX)
    stubs: list[str] = []
    stubbed: set[str] = set()
    for src in exported_sources:
        for m in _CALL_IDENT_RE.finditer(src):
            callee = m.group(1)
            if callee not in known_names and callee not in stubbed:
                stubbed.add(callee)
                stubs.append(f"static int16_t {callee}() {{ return 0; }}")

    full_unit = "\n\n".join(
        [
            _RUNTIME_PREAMBLE,
            "/* Forward declarations */\n" + "\n".join(fwd_decls),
            "/* Unresolved external stubs */\n" + "\n".join(stubs) if stubs else "",
            "\n\n".join(exported_sources),
        ]
    )
    return full_unit, signatures


class NativeCCompiledLibrary:
    """Holds one compiled shared library (gcc/clang) reusable across all external-oracle cases."""

    def __init__(self, c_sources: list[str], compiler: str | None = None) -> None:
        self.compiler = find_c_compiler(compiler)
        self._tmpdir = tempfile.TemporaryDirectory(prefix="dos16re_native_")
        tmp = Path(self._tmpdir.name)
        unit_src, self.signatures = build_native_c_unit(c_sources)
        self.c_path = tmp / "lifted_oracle.c"
        self.c_path.write_text(unit_src, encoding="utf-8")

        ext = ".dll" if os.name == "nt" else ".so"
        self.lib_path = tmp / f"libdos16re_oracle{ext}"

        cmd = [self.compiler, "-shared", "-O1", "-std=c99", "-Wno-unused-variable", "-Wno-unused-label"]
        if os.name != "nt":
            cmd.append("-fPIC")
        cmd.extend([str(self.c_path), "-o", str(self.lib_path)])
        if os.name != "nt":
            cmd.append("-lm")

        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Native C compilation failed ({self.compiler}):\n{proc.stderr}\n--- source ---\n{unit_src[:1200]}"
            )

        self.cdll = ctypes.CDLL(str(self.lib_path))
        self._c_data_mem = (ctypes.c_uint8 * 65536).in_dll(self.cdll, "dos16_data_mem")
        self._c_stack_mem = (ctypes.c_uint8 * 65536).in_dll(self.cdll, "dos16_stack_mem")
        self._init_reg_syms = {
            r: ctypes.c_int16.in_dll(self.cdll, f"dos16_init_{r}")
            for r in ("ax", "bx", "cx", "dx", "si", "di")
        }

        for fname, (ret_t, params) in self.signatures.items():
            fn = getattr(self.cdll, fname)
            fn.restype = _CTYPE_MAP.get(ret_t, ctypes.c_int16)
            fn.argtypes = [_CTYPE_MAP.get(pt, ctypes.c_int16) for pt, _pn in params]

    def close(self) -> None:
        if os.name == "nt" and getattr(self, "cdll", None) is not None:
            try:
                import _ctypes  # type: ignore

                handle = self.cdll._handle
                self.cdll = None  # type: ignore[assignment]
                self._c_data_mem = None  # type: ignore[assignment]
                self._c_stack_mem = None  # type: ignore[assignment]
                self._init_reg_syms = {}
                _ctypes.FreeLibrary(handle)
            except Exception:
                pass
        try:
            self._tmpdir.cleanup()
        except OSError:
            pass


class NativeCEvaluator:
    """Drop-in native (`gcc`/`clang`) replacement for `CEvaluator` in external-oracle harnesses."""

    def __init__(
        self,
        compiled_lib: NativeCCompiledLibrary,
        data_memory: bytes = b"",
    ) -> None:
        self._lib = compiled_lib
        self.data_mem = bytearray(65536)
        if data_memory:
            n = min(len(data_memory), 65536)
            self.data_mem[:n] = data_memory[:n]

    def call(
        self,
        func_name: str,
        args: list[Any] | None = None,
        initial_regs: dict[str, int] | None = None,
    ) -> Any:
        if func_name not in self._lib.signatures:
            raise KeyError(f"Function '{func_name}' not compiled in native library")

        # Sync Python data_mem -> C dos16_data_mem and set initial_regs
        ctypes.memmove(self._lib._c_data_mem, bytes(self.data_mem), 65536)
        for r, sym in self._lib._init_reg_syms.items():
            val = (initial_regs or {}).get(r, 0)
            sym.value = int(val) & 0xFFFF

        fn = getattr(self._lib.cdll, func_name)
        ret_t, params = self._lib.signatures[func_name]
        call_args = list(args or [])
        coerced: list[Any] = []
        for idx, (pt, _pn) in enumerate(params):
            raw = call_args[idx] if idx < len(call_args) else 0
            if pt in ("float", "double"):
                coerced.append(float(raw))
            else:
                coerced.append(int(raw))

        result = fn(*coerced)

        # Sync C dos16_data_mem -> Python data_mem
        self.data_mem[:] = bytes(self._lib._c_data_mem)
        return 0 if ret_t == "void" else result
