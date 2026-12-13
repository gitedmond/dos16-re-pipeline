"""16-bit x86 + x87 + Microsoft INT 34h-3Dh FPU disassembler with pure-Python `--no-emu` fallback."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from dos16re.runtime_cfg import has_capstone

_REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
_REG8 = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
_SREG = ["es", "cs", "ss", "ds"]
_RM16 = ["bx + si", "bx + di", "bp + si", "bp + di", "si", "di", "bp", "bx"]
_ALU_OPS = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
_SHIFT_OPS = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"]
_JCC = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
]
_SEG_PREFIX = {0x26: "es", 0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x64: "fs", 0x65: "gs"}


@dataclass
class DecodedOp:
    """Lightweight decoded operand metadata (works with or without Capstone)."""

    kind: str  # "reg", "imm", "mem"
    text: str
    imm: int | None = None
    mem_seg: str = "ds"
    mem_base: str = ""
    mem_index: str = ""
    mem_disp: int = 0
    size: int = 2


@dataclass
class DecodedInsn:
    """Unified 16-bit decoded instruction (Capstone or pure-Python backend)."""

    offset: int
    size: int
    mnemonic: str
    op_str: str
    raw_bytes: bytes
    operands: list[DecodedOp] = field(default_factory=list)
    x87_emulator_form: str | None = None  # "unpatched_int" | "patched_fpu" | None


# ---------------------------------------------------------------------------
# Microsoft x87 Emulator Interrupts (INT 34h..3Dh) & Patched x87 FPU (D8..DF)
# ---------------------------------------------------------------------------

def decode_x87_or_int34_3d(code: bytes, pos: int) -> DecodedInsn | None:
    """Decode Microsoft Pascal/C x87 emulator sequences (INT 34h-3Dh) AND patched FPU opcodes (9B D8..DF / D8..DF).

    In 16-bit MS Pascal / MS C (EMU.LIB):
      - `CD 34..3B <modrm> [disp]`  -> unpatched equivalent of `9B D8..DF <modrm> [disp]`
      - `CD 3C <seg_op> <d8..df_low> <modrm> [disp]` -> segment override + FPU op (e.g. `CD 3C 1E` = DS:, `CD 3C 06` = ES:, `CD 3C 16` = SS:, `CD 3C 0E` = CS:)
      - `CD 3D`                     -> standalone `fwait` (`9B`)
      - `9B D8..DF <modrm> [disp]`  -> runtime-patched FPU opcode in live memory dump
      - `D8..DF <modrm> [disp]`     -> direct x87 FPU opcode
    Note: Legacy synthetic `mov al, subop; int 34h` (where byte after `CD 34` is `5D` pop bp, not a valid x87 ModR/M)
    is left untouched as a plain `int 0x34` call so backwards-compatible fixtures continue working!
    """
    n = len(code)
    if pos >= n:
        return None

    # 1. Standalone INT 3Dh -> fwait (unpatched)
    if pos + 2 <= n and code[pos] == 0xCD and code[pos + 1] == 0x3D:
        return DecodedInsn(
            offset=pos,
            size=2,
            mnemonic="fwait",
            op_str="",
            raw_bytes=code[pos : pos + 2],
            x87_emulator_form="unpatched_int",
        )

    # 2. INT 3Ch segment-override FPU escape: CD 3C <prefix_code> <modrm> [disp]
    # Standard MS EMU.LIB encoding: byte 2 bits[7:6] select seg (00=ES,01=CS,10=SS,11=DS), bits[2:0] = D8..DF offset!
    if pos + 4 <= n and code[pos] == 0xCD and code[pos + 1] == 0x3C:
        esc_byte = code[pos + 2]
        seg_idx = (esc_byte >> 6) & 0x03
        seg_name = ["es", "cs", "ss", "ds"][seg_idx]
        fpu_op = 0xD8 + (esc_byte & 0x07)
        decoded = _decode_x87_core(code, pos + 3, fpu_op, seg_override=seg_name)
        if decoded is not None:
            mnem, op_str, core_len, ops = decoded
            total = 3 + core_len
            return DecodedInsn(
                offset=pos,
                size=total,
                mnemonic=mnem,
                op_str=op_str,
                raw_bytes=code[pos : pos + total],
                operands=ops,
                x87_emulator_form="unpatched_int",
            )

    # 3. Unpatched INT 34h..3Bh -> x87 D8..DF
    if pos + 3 <= n and code[pos] == 0xCD and 0x34 <= code[pos + 1] <= 0x3B:
        fpu_op = 0xD8 + (code[pos + 1] - 0x34)
        modrm = code[pos + 2]
        # Disambiguate from legacy helper stubs (`mov al, 1; int 34h; pop bp (0x5D)`):
        # If byte[pos+2] == 0x5D (pop bp) and byte[pos+3] in (0xCA, 0xCB, 0xC2, 0xC3), treat as raw `int 0x34`!
        if (
            code[pos + 1] in (0x34, 0x35)
            and modrm == 0x5D
            and (pos + 3 < n and code[pos + 3] in (0xCA, 0xCB, 0xC2, 0xC3))
        ):
            return None
        decoded = _decode_x87_core(code, pos + 2, fpu_op, seg_override=None)
        if decoded is not None:
            mnem, op_str, core_len, ops = decoded
            total = 2 + core_len
            return DecodedInsn(
                offset=pos,
                size=total,
                mnemonic=mnem,
                op_str=op_str,
                raw_bytes=code[pos : pos + total],
                operands=ops,
                x87_emulator_form="unpatched_int",
            )

    # 4. Patched runtime FPU: optional `9B` (fwait) + optional seg prefix + `D8..DF`
    cur = pos
    saw_fwait = False
    seg_override: str | None = None
    if cur < n and code[cur] == 0x9B:
        saw_fwait = True
        cur += 1
    if cur < n and code[cur] in _SEG_PREFIX:
        seg_override = _SEG_PREFIX[code[cur]]
        cur += 1
    if cur + 2 <= n and 0xD8 <= code[cur] <= 0xDF:
        fpu_op = code[cur]
        decoded = _decode_x87_core(code, cur + 1, fpu_op, seg_override=seg_override)
        if decoded is not None:
            mnem, op_str, core_len, ops = decoded
            total = (cur + 1 + core_len) - pos
            return DecodedInsn(
                offset=pos,
                size=total,
                mnemonic=mnem,
                op_str=op_str,
                raw_bytes=code[pos : pos + total],
                operands=ops,
                x87_emulator_form="patched_fpu" if saw_fwait else "patched_fpu",
            )
    return None


def _decode_modrm_16(
    code: bytes,
    pos: int,
    seg_override: str | None,
    size_bytes: int,
) -> tuple[str, int, DecodedOp]:
    """Decode a 16-bit ModR/M memory operand (mod != 3)."""
    modrm = code[pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    size_kw = {1: "byte", 2: "word", 4: "dword", 8: "qword", 10: "tbyte"}.get(size_bytes, "word")

    consumed = 1
    disp = 0
    base = ""
    index = ""
    default_seg = "ds"

    if mod == 0 and rm == 6:
        if pos + 3 > len(code):
            return f"{size_kw} ptr [0]", 1, DecodedOp("mem", f"{size_kw} ptr [0]", size=size_bytes)
        disp = struct.unpack_from("<H", code, pos + 1)[0]
        consumed = 3
        expr = f"0x{disp:x}"
    else:
        rm_text = _RM16[rm]
        if "bp" in rm_text:
            default_seg = "ss"
        if " + " in rm_text:
            base, index = [p.strip() for p in rm_text.split("+")]
        else:
            base = rm_text
        if mod == 1 and pos + 2 <= len(code):
            disp = struct.unpack_from("<b", code, pos + 1)[0]
            consumed = 2
        elif mod == 2 and pos + 3 <= len(code):
            disp = struct.unpack_from("<h", code, pos + 1)[0]
            consumed = 3
        if disp > 0:
            expr = f"{rm_text} + 0x{disp:x}" if disp >= 10 else f"{rm_text} + {disp}"
        elif disp < 0:
            ad = -disp
            expr = f"{rm_text} - 0x{ad:x}" if ad >= 10 else f"{rm_text} - {ad}"
        else:
            expr = rm_text

    seg = seg_override or default_seg
    seg_prefix = f"{seg}:" if (seg_override or (default_seg == "ss" and base != "bp")) else ""
    text = f"{size_kw} ptr {seg_prefix}[{expr}]"
    op = DecodedOp(
        kind="mem",
        text=text,
        mem_seg=seg,
        mem_base=base,
        mem_index=index,
        mem_disp=disp,
        size=size_bytes,
    )
    return text, consumed, op


def _decode_x87_core(
    code: bytes,
    modrm_pos: int,
    fpu_op: int,
    seg_override: str | None,
) -> tuple[str, str, int, list[DecodedOp]] | None:
    """Decode x87 instruction given opcode D8..DF and ModR/M position."""
    if modrm_pos >= len(code):
        return None
    modrm = code[modrm_pos]
    mod = (modrm >> 6) & 3
    reg = (modrm >> 3) & 7
    rm = modrm & 7

    # Register forms (mod == 3)
    if mod == 3:
        st_i = f"st({rm})"
        if fpu_op == 0xD8:
            ops = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"]
            return ops[reg], f"st(0), {st_i}", 1, [DecodedOp("reg", "st(0)", size=8), DecodedOp("reg", st_i, size=8)]
        if fpu_op == 0xD9:
            if reg == 0:
                return "fld", st_i, 1, [DecodedOp("reg", st_i, size=8)]
            if reg == 1:
                return "fxch", st_i, 1, [DecodedOp("reg", st_i, size=8)]
            special_d9 = {
                0xE0: "fchs",
                0xE1: "fabs",
                0xE4: "ftst",
                0xE8: "fld1",
                0xEE: "fldz",
                0xFC: "frndint",
                0xFA: "fsqrt",
            }
            if modrm in special_d9:
                return special_d9[modrm], "", 1, []
            return "fnop", "", 1, []
        if fpu_op == 0xDC:
            ops = ["fadd", "fmul", "fcom", "fcomp", "fsubr", "fsub", "fdivr", "fdiv"]
            return ops[reg], f"{st_i}, st(0)", 1, [DecodedOp("reg", st_i, size=8), DecodedOp("reg", "st(0)", size=8)]
        if fpu_op == 0xDD:
            if reg == 2:
                return "fst", st_i, 1, [DecodedOp("reg", st_i, size=8)]
            if reg == 3:
                return "fstp", st_i, 1, [DecodedOp("reg", st_i, size=8)]
        if fpu_op == 0xDE:
            if modrm == 0xD9:
                return "fcompp", "", 1, []
            ops = ["faddp", "fmulp", "fcomp", "fcompp", "fsubrp", "fsubp", "fdivrp", "fdivp"]
            return ops[reg], f"{st_i}, st(0)", 1, [DecodedOp("reg", st_i, size=8), DecodedOp("reg", "st(0)", size=8)]
        if fpu_op == 0xDF:
            if modrm == 0xE0:
                return "fnstsw", "ax", 1, [DecodedOp("reg", "ax", size=2)]
        return None

    # Memory forms (mod != 3)
    if fpu_op == 0xD8:
        ops = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"]
        text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, 4)
        return ops[reg], text, clen, [mop]
    if fpu_op == 0xD9:
        ops_map = {0: ("fld", 4), 2: ("fst", 4), 3: ("fstp", 4), 5: ("fldcw", 2), 7: ("fnstcw", 2)}
        if reg in ops_map:
            mnem, sz = ops_map[reg]
            text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, sz)
            return mnem, text, clen, [mop]
    if fpu_op == 0xDA:
        ops = ["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"]
        text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, 4)
        return ops[reg], text, clen, [mop]
    if fpu_op == 0xDB:
        ops_map = {0: ("fild", 4), 2: ("fist", 4), 3: ("fistp", 4), 5: ("fld", 10), 7: ("fstp", 10)}
        if reg in ops_map:
            mnem, sz = ops_map[reg]
            text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, sz)
            return mnem, text, clen, [mop]
    if fpu_op == 0xDC:
        ops = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"]
        text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, 8)
        return ops[reg], text, clen, [mop]
    if fpu_op == 0xDD:
        ops_map = {0: ("fld", 8), 2: ("fst", 8), 3: ("fstp", 8), 7: ("fnstsw", 2)}
        if reg in ops_map:
            mnem, sz = ops_map[reg]
            text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, sz)
            return mnem, text, clen, [mop]
    if fpu_op == 0xDE:
        ops = ["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"]
        text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, 2)
        return ops[reg], text, clen, [mop]
    if fpu_op == 0xDF:
        ops_map = {0: ("fild", 2), 2: ("fist", 2), 3: ("fistp", 2), 5: ("fild", 8), 7: ("fistp", 8)}
        if reg in ops_map:
            mnem, sz = ops_map[reg]
            text, clen, mop = _decode_modrm_16(code, modrm_pos, seg_override, sz)
            return mnem, text, clen, [mop]
    return None


# ---------------------------------------------------------------------------
# Pure-Python 16-bit x86 Fallback Disassembler (`--no-emu` / no native wheels)
# ---------------------------------------------------------------------------

def _fmt_imm(val: int, signed: bool = False) -> str:
    if signed and val < 0:
        return f"-0x{-val:x}" if -val >= 10 else str(val)
    return f"0x{val:x}" if val >= 10 else str(val)


def _decode_rm_operand(
    code: bytes,
    modrm_pos: int,
    seg_override: str | None,
    is_word: bool,
) -> tuple[str, int, DecodedOp]:
    modrm = code[modrm_pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    if mod == 3:
        r = _REG16[rm] if is_word else _REG8[rm]
        return r, 1, DecodedOp("reg", r, size=2 if is_word else 1)
    return _decode_modrm_16(code, modrm_pos, seg_override, 2 if is_word else 1)


def decode_pure_python_16(code: bytes, pos: int) -> DecodedInsn:
    """Pure-Python 16-bit 8086/186/286 + x87 decoder (zero native wheel dependencies)."""
    # First check x87 / INT 34h-3Dh FPU sequences
    x87 = decode_x87_or_int34_3d(code, pos)
    if x87 is not None:
        return x87

    n = len(code)
    start = pos
    seg_override: str | None = None
    rep_prefix: str | None = None

    while pos < n:
        b = code[pos]
        if b in _SEG_PREFIX:
            seg_override = _SEG_PREFIX[b]
            pos += 1
        elif b == 0xF3:
            rep_prefix = "repe"
            pos += 1
        elif b == 0xF2:
            rep_prefix = "repne"
            pos += 1
        else:
            break

    if pos >= n:
        return DecodedInsn(start, pos - start or 1, "db", f"0x{code[start]:02x}", code[start : start + 1])

    op = code[pos]
    p = pos + 1

    def _ret(mnem: str, op_str: str, end: int, ops: list[DecodedOp] | None = None) -> DecodedInsn:
        if rep_prefix and mnem in (
            "cmpsb", "cmpsw", "movsb", "movsw", "stosb", "stosw", "scasb", "scasw", "lodsb", "lodsw",
        ):
            mnem = f"{rep_prefix} {mnem}"
        return DecodedInsn(start, end - start, mnem, op_str, code[start:end], ops or [])

    # Single-byte register instructions
    if 0x40 <= op <= 0x47:
        r = _REG16[op - 0x40]
        return _ret("inc", r, p, [DecodedOp("reg", r)])
    if 0x48 <= op <= 0x4F:
        r = _REG16[op - 0x48]
        return _ret("dec", r, p, [DecodedOp("reg", r)])
    if 0x50 <= op <= 0x57:
        r = _REG16[op - 0x50]
        return _ret("push", r, p, [DecodedOp("reg", r)])
    if 0x58 <= op <= 0x5F:
        r = _REG16[op - 0x58]
        return _ret("pop", r, p, [DecodedOp("reg", r)])
    if 0x90 == op:
        return _ret("nop", "", p)
    if 0x91 <= op <= 0x97:
        r = _REG16[op - 0x90]
        return _ret("xchg", f"ax, {r}", p, [DecodedOp("reg", "ax"), DecodedOp("reg", r)])
    _SIMPLE_1B = {
        0x27: "daa",
        0x2F: "das",
        0x37: "aaa",
        0x3F: "aas",
        0x60: "pusha",
        0x61: "popa",
        0x6C: "insb",
        0x6D: "insw",
        0x6E: "outsb",
        0x6F: "outsw",
        0x98: "cbw",
        0x99: "cwd",
        0x9B: "fwait",
        0x9C: "pushf",
        0x9D: "popf",
        0x9E: "sahf",
        0x9F: "lahf",
        0xA4: "movsb",
        0xA5: "movsw",
        0xA6: "cmpsb",
        0xA7: "cmpsw",
        0xAA: "stosb",
        0xAB: "stosw",
        0xAC: "lodsb",
        0xAD: "lodsw",
        0xAE: "scasb",
        0xAF: "scasw",
        0xC3: "ret",
        0xC9: "leave",
        0xCB: "retf",
        0xCC: "int3",
        0xCE: "into",
        0xCF: "iret",
        0xD7: "xlatb",
        0xF4: "hlt",
        0xF5: "cmc",
        0xF8: "clc",
        0xF9: "stc",
        0xFA: "cli",
        0xFB: "sti",
        0xFC: "cld",
        0xFD: "std",
    }
    if op in _SIMPLE_1B:
        return _ret(_SIMPLE_1B[op], "", p)
    if op == 0xEC:
        return _ret("in", "al, dx", p, [DecodedOp("reg", "al", size=1), DecodedOp("reg", "dx")])
    if op == 0xED:
        return _ret("in", "ax, dx", p, [DecodedOp("reg", "ax"), DecodedOp("reg", "dx")])
    if op == 0xEE:
        return _ret("out", "dx, al", p, [DecodedOp("reg", "dx"), DecodedOp("reg", "al", size=1)])
    if op == 0xEF:
        return _ret("out", "dx, ax", p, [DecodedOp("reg", "dx"), DecodedOp("reg", "ax")])
    if op in (0xE4, 0xE5) and p + 1 <= n:
        port = code[p]
        reg = "ax" if op == 0xE5 else "al"
        return _ret("in", f"{reg}, {_fmt_imm(port)}", p + 1, [DecodedOp("reg", reg, size=2 if op == 0xE5 else 1), DecodedOp("imm", _fmt_imm(port), imm=port, size=1)])
    if op in (0xE6, 0xE7) and p + 1 <= n:
        port = code[p]
        reg = "ax" if op == 0xE7 else "al"
        return _ret("out", f"{_fmt_imm(port)}, {reg}", p + 1, [DecodedOp("imm", _fmt_imm(port), imm=port, size=1), DecodedOp("reg", reg, size=2 if op == 0xE7 else 1)])
    if op in (0x06, 0x0E, 0x16, 0x1E):
        sr = _SREG[(op >> 3) & 3]
        return _ret("push", sr, p, [DecodedOp("reg", sr)])
    if op in (0x07, 0x17, 0x1F):
        sr = _SREG[(op >> 3) & 3]
        return _ret("pop", sr, p, [DecodedOp("reg", sr)])

    # RET imm16 / RETF imm16 / ENTER
    if op in (0xC2, 0xCA) and p + 2 <= n:
        imm = struct.unpack_from("<H", code, p)[0]
        return _ret("ret" if op == 0xC2 else "retf", _fmt_imm(imm), p + 2, [DecodedOp("imm", _fmt_imm(imm), imm=imm)])
    if op == 0xC8 and p + 3 <= n:
        frame_sz = struct.unpack_from("<H", code, p)[0]
        level = code[p + 2]
        return _ret("enter", f"{_fmt_imm(frame_sz)}, {level}", p + 3, [DecodedOp("imm", _fmt_imm(frame_sz), imm=frame_sz), DecodedOp("imm", str(level), imm=level)])

    # PUSH imm16 / imm8
    if op == 0x68 and p + 2 <= n:
        imm = struct.unpack_from("<H", code, p)[0]
        return _ret("push", _fmt_imm(imm), p + 2, [DecodedOp("imm", _fmt_imm(imm), imm=imm)])
    if op == 0x6A and p + 1 <= n:
        imm = struct.unpack_from("<b", code, p)[0]
        return _ret("push", _fmt_imm(imm, signed=True), p + 1, [DecodedOp("imm", _fmt_imm(imm, signed=True), imm=imm)])

    # IMUL r16, r/m16, imm8/imm16 (6B / 69)
    if op in (0x69, 0x6B) and p < n:
        reg_name = _REG16[(code[p] >> 3) & 7]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, True)
        imm_p = p + clen
        if op == 0x6B and imm_p + 1 <= n:
            imm = struct.unpack_from("<b", code, imm_p)[0]
            end = imm_p + 1
        elif op == 0x69 and imm_p + 2 <= n:
            imm = struct.unpack_from("<h", code, imm_p)[0]
            end = imm_p + 2
        else:
            imm, end = 0, imm_p
        return _ret("imul", f"{reg_name}, {rm_s}, {_fmt_imm(imm, signed=True)}", end, [DecodedOp("reg", reg_name), rm_op, DecodedOp("imm", _fmt_imm(imm, signed=True), imm=imm)])

    # MOV reg8, imm8 (B0..B7) / MOV reg16, imm16 (B8..BF)
    if 0xB0 <= op <= 0xB7 and p + 1 <= n:
        r = _REG8[op - 0xB0]
        imm = code[p]
        return _ret("mov", f"{r}, {_fmt_imm(imm)}", p + 1, [DecodedOp("reg", r, size=1), DecodedOp("imm", _fmt_imm(imm), imm=imm, size=1)])
    if 0xB8 <= op <= 0xBF and p + 2 <= n:
        r = _REG16[op - 0xB8]
        imm = struct.unpack_from("<H", code, p)[0]
        return _ret("mov", f"{r}, {_fmt_imm(imm)}", p + 2, [DecodedOp("reg", r), DecodedOp("imm", _fmt_imm(imm), imm=imm)])

    # Short Jcc (70..7F), LOOP (E2), JMP rel8 (EB), JMP rel16 (E9), CALL rel16 (E8)
    if 0x70 <= op <= 0x7F and p + 1 <= n:
        rel = struct.unpack_from("<b", code, p)[0]
        tgt = (p + 1 + rel) & 0xFFFF
        return _ret(_JCC[op - 0x70], f"0x{tgt:x}", p + 1, [DecodedOp("imm", f"0x{tgt:x}", imm=tgt)])
    if op in (0xE0, 0xE1, 0xE2, 0xE3) and p + 1 <= n:
        rel = struct.unpack_from("<b", code, p)[0]
        tgt = (p + 1 + rel) & 0xFFFF
        mnem = {0xE0: "loopne", 0xE1: "loope", 0xE2: "loop", 0xE3: "jcxz"}[op]
        return _ret(mnem, f"0x{tgt:x}", p + 1, [DecodedOp("imm", f"0x{tgt:x}", imm=tgt)])
    if op == 0xEB and p + 1 <= n:
        rel = struct.unpack_from("<b", code, p)[0]
        tgt = (p + 1 + rel) & 0xFFFF
        return _ret("jmp", f"0x{tgt:x}", p + 1, [DecodedOp("imm", f"0x{tgt:x}", imm=tgt)])
    if op in (0xE8, 0xE9) and p + 2 <= n:
        rel = struct.unpack_from("<h", code, p)[0]
        tgt = (p + 2 + rel) & 0xFFFF
        return _ret("call" if op == 0xE8 else "jmp", f"0x{tgt:x}", p + 2, [DecodedOp("imm", f"0x{tgt:x}", imm=tgt)])

    # Far CALL (9A) / Far JMP (EA)
    if op in (0x9A, 0xEA) and p + 4 <= n:
        off, seg = struct.unpack_from("<HH", code, p)
        mnem = "lcall" if op == 0x9A else "ljmp"
        return _ret(mnem, f"0x{seg:x}, 0x{off:x}", p + 4, [DecodedOp("imm", f"0x{seg:x}", imm=seg), DecodedOp("imm", f"0x{off:x}", imm=off)])

    # INT imm8 (CD)
    if op == 0xCD and p + 1 <= n:
        iv = code[p]
        return _ret("int", f"0x{iv:x}", p + 1, [DecodedOp("imm", f"0x{iv:x}", imm=iv, size=1)])

    # ALU r/m, r and r, r/m and AL/AX, imm (00..3D)
    if op < 0x40 and (op & 0x07) < 6:
        alu = _ALU_OPS[(op >> 3) & 7]
        low = op & 7
        if low in (0, 1, 2, 3) and p < n:
            is_word = bool(low & 1)
            dir_reg = bool(low & 2)
            r = (_REG16 if is_word else _REG8)[(code[p] >> 3) & 7]
            rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
            rop = DecodedOp("reg", r, size=2 if is_word else 1)
            if dir_reg:
                return _ret(alu, f"{r}, {rm_s}", p + clen, [rop, rm_op])
            return _ret(alu, f"{rm_s}, {r}", p + clen, [rm_op, rop])
        if low == 4 and p + 1 <= n:
            imm = code[p]
            return _ret(alu, f"al, {_fmt_imm(imm)}", p + 1, [DecodedOp("reg", "al", size=1), DecodedOp("imm", _fmt_imm(imm), imm=imm, size=1)])
        if low == 5 and p + 2 <= n:
            imm = struct.unpack_from("<H", code, p)[0]
            return _ret(alu, f"ax, {_fmt_imm(imm)}", p + 2, [DecodedOp("reg", "ax"), DecodedOp("imm", _fmt_imm(imm), imm=imm)])

    # Immediate ALU Group 1 (80, 81, 83)
    if op in (0x80, 0x81, 0x83) and p < n:
        alu = _ALU_OPS[(code[p] >> 3) & 7]
        is_word = op != 0x80
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        ip = p + clen
        if op == 0x80 and ip + 1 <= n:
            imm, end = code[ip], ip + 1
        elif op == 0x83 and ip + 1 <= n:
            imm, end = struct.unpack_from("<b", code, ip)[0], ip + 1
        elif op == 0x81 and ip + 2 <= n:
            imm, end = struct.unpack_from("<H", code, ip)[0], ip + 2
        else:
            imm, end = 0, ip
        return _ret(alu, f"{rm_s}, {_fmt_imm(imm, signed=(op == 0x83))}", end, [rm_op, DecodedOp("imm", _fmt_imm(imm, signed=(op == 0x83)), imm=imm)])

    # TEST (84, 85, A8, A9)
    if op in (0x84, 0x85) and p < n:
        is_word = op == 0x85
        r = (_REG16 if is_word else _REG8)[(code[p] >> 3) & 7]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        return _ret("test", f"{rm_s}, {r}", p + clen, [rm_op, DecodedOp("reg", r, size=2 if is_word else 1)])
    if op == 0xA8 and p + 1 <= n:
        imm = code[p]
        return _ret("test", f"al, {_fmt_imm(imm)}", p + 1, [DecodedOp("reg", "al", size=1), DecodedOp("imm", _fmt_imm(imm), imm=imm, size=1)])
    if op == 0xA9 and p + 2 <= n:
        imm = struct.unpack_from("<H", code, p)[0]
        return _ret("test", f"ax, {_fmt_imm(imm)}", p + 2, [DecodedOp("reg", "ax"), DecodedOp("imm", _fmt_imm(imm), imm=imm)])

    # XCHG r/m, r (86, 87) & POP r/m16 (8F /0)
    if op in (0x86, 0x87) and p < n:
        is_word = op == 0x87
        r = (_REG16 if is_word else _REG8)[(code[p] >> 3) & 7]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        return _ret("xchg", f"{rm_s}, {r}", p + clen, [rm_op, DecodedOp("reg", r, size=2 if is_word else 1)])
    if op == 0x8F and p < n and ((code[p] >> 3) & 7) == 0:
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, True)
        return _ret("pop", rm_s, p + clen, [rm_op])

    # MOV r/m, r / r, r/m / sreg (88..8C, 8E) & LEA (8D)
    if op in (0x88, 0x89, 0x8A, 0x8B) and p < n:
        is_word = bool(op & 1)
        dir_reg = bool(op & 2)
        r = (_REG16 if is_word else _REG8)[(code[p] >> 3) & 7]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        rop = DecodedOp("reg", r, size=2 if is_word else 1)
        if dir_reg:
            return _ret("mov", f"{r}, {rm_s}", p + clen, [rop, rm_op])
        return _ret("mov", f"{rm_s}, {r}", p + clen, [rm_op, rop])
    if op in (0x8C, 0x8E) and p < n:
        sr = _SREG[(code[p] >> 3) & 3]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, True)
        sop = DecodedOp("reg", sr)
        if op == 0x8C:
            return _ret("mov", f"{rm_s}, {sr}", p + clen, [rm_op, sop])
        return _ret("mov", f"{sr}, {rm_s}", p + clen, [sop, rm_op])
    if op == 0x8D and p < n:
        r = _REG16[(code[p] >> 3) & 7]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, True)
        return _ret("lea", f"{r}, {rm_s}", p + clen, [DecodedOp("reg", r), rm_op])

    # MOV AL/AX, [moffs16] (A0..A3)
    if op in (0xA0, 0xA1, 0xA2, 0xA3) and p + 2 <= n:
        off = struct.unpack_from("<H", code, p)[0]
        is_word = bool(op & 1)
        reg = "ax" if is_word else "al"
        kw = "word" if is_word else "byte"
        seg = seg_override or "ds"
        ms = f"{kw} ptr [0x{off:x}]"
        mop = DecodedOp("mem", ms, mem_seg=seg, mem_disp=off, size=2 if is_word else 1)
        rop = DecodedOp("reg", reg, size=2 if is_word else 1)
        if op in (0xA0, 0xA1):
            return _ret("mov", f"{reg}, {ms}", p + 2, [rop, mop])
        return _ret("mov", f"{ms}, {reg}", p + 2, [mop, rop])

    # MOV r/m, imm (C6, C7)
    if op in (0xC6, 0xC7) and p < n:
        is_word = op == 0xC7
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        ip = p + clen
        if is_word and ip + 2 <= n:
            imm, end = struct.unpack_from("<H", code, ip)[0], ip + 2
        elif not is_word and ip + 1 <= n:
            imm, end = code[ip], ip + 1
        else:
            imm, end = 0, ip
        return _ret("mov", f"{rm_s}, {_fmt_imm(imm)}", end, [rm_op, DecodedOp("imm", _fmt_imm(imm), imm=imm)])

    # Shifts Group 2 (C0, C1, D0..D3)
    if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and p < n:
        sh = _SHIFT_OPS[(code[p] >> 3) & 7]
        is_word = bool(op & 1)
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        ip = p + clen
        if op in (0xC0, 0xC1) and ip + 1 <= n:
            cnt = code[ip]
            return _ret(sh, f"{rm_s}, {_fmt_imm(cnt)}", ip + 1, [rm_op, DecodedOp("imm", _fmt_imm(cnt), imm=cnt, size=1)])
        if op in (0xD0, 0xD1):
            return _ret(sh, f"{rm_s}, 1", ip, [rm_op, DecodedOp("imm", "1", imm=1, size=1)])
        return _ret(sh, f"{rm_s}, cl", ip, [rm_op, DecodedOp("reg", "cl", size=1)])

    # Group 3 (F6, F7): TEST imm, NOT, NEG, MUL, IMUL, DIV, IDIV
    if op in (0xF6, 0xF7) and p < n:
        sub = (code[p] >> 3) & 7
        is_word = op == 0xF7
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        ip = p + clen
        if sub in (0, 1):
            if is_word and ip + 2 <= n:
                imm, end = struct.unpack_from("<H", code, ip)[0], ip + 2
            elif not is_word and ip + 1 <= n:
                imm, end = code[ip], ip + 1
            else:
                imm, end = 0, ip
            return _ret("test", f"{rm_s}, {_fmt_imm(imm)}", end, [rm_op, DecodedOp("imm", _fmt_imm(imm), imm=imm)])
        g3_map = {2: "not", 3: "neg", 4: "mul", 5: "imul", 6: "div", 7: "idiv"}
        return _ret(g3_map[sub], rm_s, ip, [rm_op])

    # Group 4/5 (FE, FF): INC, DEC, CALL r/m, CALL far m, JMP r/m, PUSH r/m
    if op in (0xFE, 0xFF) and p < n:
        sub = (code[p] >> 3) & 7
        is_word = op == 0xFF
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, is_word)
        g5 = {0: "inc", 1: "dec", 2: "call", 3: "lcall", 4: "jmp", 5: "ljmp", 6: "push"}
        return _ret(g5.get(sub, "db"), rm_s, p + clen, [rm_op])

    # LES / LDS (C4, C5)
    if op in (0xC4, 0xC5) and p < n:
        r = _REG16[(code[p] >> 3) & 7]
        rm_s, clen, rm_op = _decode_rm_operand(code, p, seg_override, True)
        return _ret("les" if op == 0xC4 else "lds", f"{r}, {rm_s}", p + clen, [DecodedOp("reg", r), rm_op])

    # Two-byte 0F opcodes (0F 80..8F near Jcc, 0F AF imul)
    if op == 0x0F and p < n:
        op2 = code[p]
        if 0x80 <= op2 <= 0x8F and p + 3 <= n:
            rel = struct.unpack_from("<h", code, p + 1)[0]
            tgt = (p + 3 + rel) & 0xFFFF
            return _ret(_JCC[op2 - 0x80], f"0x{tgt:x}", p + 3, [DecodedOp("imm", f"0x{tgt:x}", imm=tgt)])
        if op2 == 0xAF and p + 1 < n:
            r = _REG16[(code[p + 1] >> 3) & 7]
            rm_s, clen, rm_op = _decode_rm_operand(code, p + 1, seg_override, True)
            return _ret("imul", f"{r}, {rm_s}", p + 1 + clen, [DecodedOp("reg", r), rm_op])

    return DecodedInsn(start, 1, "db", f"0x{code[start]:02x}", code[start : start + 1])


# ---------------------------------------------------------------------------
# Unified Public Disassembler Entry Point
# ---------------------------------------------------------------------------

_CS_SINGLETON: Any = None
_CS_DETAIL_SINGLETON: Any = None


def _get_capstone(detail: bool = False) -> Any:
    global _CS_SINGLETON, _CS_DETAIL_SINGLETON
    from capstone import CS_ARCH_X86, CS_MODE_16, Cs

    if detail:
        if _CS_DETAIL_SINGLETON is None:
            md = Cs(CS_ARCH_X86, CS_MODE_16)
            md.detail = True
            _CS_DETAIL_SINGLETON = md
        return _CS_DETAIL_SINGLETON
    if _CS_SINGLETON is None:
        md = Cs(CS_ARCH_X86, CS_MODE_16)
        md.detail = False
        _CS_SINGLETON = md
    return _CS_SINGLETON


def disasm_one_16(code: bytes, pos: int, *, detail: bool = False) -> DecodedInsn:
    """Decode one 16-bit x86/x87 instruction at `pos` (using Capstone when available, else pure Python)."""
    # Always decode MS Pascal INT 34h-3Dh & patched x87 FPU sequences consistently in BOTH modes!
    x87 = decode_x87_or_int34_3d(code, pos)
    if x87 is not None:
        return x87

    if not has_capstone():
        return decode_pure_python_16(code, pos)

    md = _get_capstone(detail=detail)
    decoded = list(md.disasm(code[pos : min(len(code), pos + 15)], pos, count=1))
    if not decoded:
        return decode_pure_python_16(code, pos)
    ci = decoded[0]
    ops: list[DecodedOp] = []
    if detail:
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

        for op in ci.operands:
            if op.type == X86_OP_IMM:
                ops.append(DecodedOp("imm", f"0x{op.imm & 0xFFFF:x}", imm=op.imm, size=op.size))
            elif op.type == X86_OP_REG:
                ops.append(DecodedOp("reg", ci.reg_name(op.reg), size=op.size))
            elif op.type == X86_OP_MEM:
                bname = ci.reg_name(op.mem.base) if op.mem.base else ""
                iname = ci.reg_name(op.mem.index) if op.mem.index else ""
                sname = ci.reg_name(op.mem.segment) if op.mem.segment else ("ss" if bname == "bp" else "ds")
                ops.append(
                    DecodedOp(
                        "mem",
                        "",
                        mem_seg=sname,
                        mem_base=bname,
                        mem_index=iname,
                        mem_disp=op.mem.disp,
                        size=op.size,
                    )
                )
    return DecodedInsn(
        offset=pos,
        size=ci.size,
        mnemonic=ci.mnemonic.lower(),
        op_str=ci.op_str,
        raw_bytes=bytes(ci.bytes),
        operands=ops,
    )
