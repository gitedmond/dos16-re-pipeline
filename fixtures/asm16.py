"""Verified 16-bit x86 real-mode assembler helper (Keystone + 16-bit opcode hygiene + Capstone check)."""

from __future__ import annotations

import re
import struct

from capstone import CS_ARCH_X86, CS_MODE_16, Cs
from keystone import KS_ARCH_X86, KS_MODE_16, Ks

_KS = Ks(KS_ARCH_X86, KS_MODE_16)
_CS = Cs(CS_ARCH_X86, CS_MODE_16)

_JCC_SHORT_OPCODES = {
    "je": 0x74,
    "jz": 0x74,
    "jne": 0x75,
    "jnz": 0x75,
    "jl": 0x7C,
    "jnge": 0x7C,
    "jle": 0x7E,
    "jng": 0x7E,
    "jg": 0x7F,
    "jnle": 0x7F,
    "jge": 0x7D,
    "jnl": 0x7D,
    "jb": 0x72,
    "jc": 0x72,
    "jbe": 0x76,
    "jna": 0x76,
    "ja": 0x77,
    "jnbe": 0x77,
    "jae": 0x73,
    "jnc": 0x73,
    "js": 0x78,
    "jns": 0x79,
    "loop": 0xE2,
}


def _parse_int(tok: str) -> int:
    t = tok.strip().rstrip("hH") if tok.strip().endswith(("h", "H")) and not tok.strip().startswith("0x") else tok.strip()
    if tok.strip().lower().endswith("h") and not tok.strip().lower().startswith("0x"):
        return int(t, 16)
    return int(t, 16) if t.lower().startswith("0x") else int(t)


def assemble_16bit(source: str, base_offset: int = 0) -> tuple[bytes, dict[str, int]]:
    """Two-pass 16-bit x86 assembler emitting authentic 8086/286 bytes (zero 32-bit 0x66 prefixes).

    Supported pseudo-instructions:
      - `label:`                    define local label
      - `retf` / `retf N`           pure 16-bit far return (CB / CA imm16)
      - `ret` / `ret N`             pure 16-bit near return (C3 / C2 imm16)
      - `call_far SEG, OFF`         pure 16-bit far call (9A off16 seg16)
      - `int3f OVL_ID, OFF`         5-byte RTLink / INT 3Fh thunk stub (CD 3F ovl8 off16)
      - `db b1, b2, ...`            raw bytes
      - Standard 16-bit x86 instructions + symbolic jumps (`jmp lbl`, `jcc lbl`, `call lbl`, `loop lbl`)
    """
    lines: list[str] = []
    for raw_line in source.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if line:
            lines.append(line)

    # Pass 1: compute label offsets using fixed branch sizes (near jmp/call = 3B, jcc = 2B or 5B)
    # Use a 2-iteration convergence pass so short vs near jumps settle accurately.
    labels: dict[str, int] = {}
    for _pass in range(3):
        cur_off = base_offset
        out_chunks: list[bytes] = []
        for line in lines:
            if line.endswith(":"):
                lbl = line[:-1].strip()
                labels[lbl] = cur_off
                continue
            chunk = _encode_line(line, cur_off, labels, strict=(_pass == 2))
            out_chunks.append(chunk)
            cur_off += len(chunk)

    code = b"".join(out_chunks)
    return code, labels


def _encode_line(line: str, cur_off: int, labels: dict[str, int], strict: bool) -> bytes:
    parts = line.split(None, 1)
    mnem = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if mnem == "db":
        return bytes(_parse_int(x) & 0xFF for x in arg.split(","))

    if mnem == "retf":
        if not arg:
            return b"\xCB"
        return b"\xCA" + struct.pack("<H", _parse_int(arg) & 0xFFFF)

    if mnem == "ret":
        if not arg:
            return b"\xC3"
        return b"\xC2" + struct.pack("<H", _parse_int(arg) & 0xFFFF)

    if mnem == "push" and re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+|[0-9a-fA-F]+[hH])", arg):
        return b"\x68" + struct.pack("<H", _parse_int(arg) & 0xFFFF)

    if mnem == "call_far":
        seg_s, off_s = [p.strip() for p in arg.split(",")]
        seg = _parse_int(seg_s)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", off_s):
            if off_s not in labels and strict:
                raise ValueError(f"Unresolved label in call_far: {off_s!r}")
            off = labels.get(off_s, 0)
        else:
            off = _parse_int(off_s)
        return b"\x9A" + struct.pack("<HH", off & 0xFFFF, seg & 0xFFFF)

    if mnem == "int3f":
        ovl_s, off_s = [p.strip() for p in arg.split(",")]
        ovl_id = _parse_int(ovl_s)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", off_s):
            if off_s not in labels and strict:
                raise ValueError(f"Unresolved label in int3f: {off_s!r}")
            off = labels.get(off_s, 0)
        else:
            off = _parse_int(off_s)
        return b"\xCD\x3F" + struct.pack("<BH", ovl_id & 0xFF, off & 0xFFFF)

    if mnem == "jmp" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
        tgt = labels.get(arg, cur_off + 3)
        rel = (tgt - (cur_off + 3)) & 0xFFFF
        return b"\xE9" + struct.pack("<H", rel)

    if mnem == "call" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
        tgt = labels.get(arg, cur_off + 3)
        rel = (tgt - (cur_off + 3)) & 0xFFFF
        return b"\xE8" + struct.pack("<H", rel)

    if mnem in _JCC_SHORT_OPCODES and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", arg):
        tgt = labels.get(arg, cur_off + 2)
        rel = tgt - (cur_off + 2)
        if not (-128 <= rel <= 127) and strict:
            raise ValueError(f"Short branch {line!r} out of range (rel={rel})")
        return bytes([_JCC_SHORT_OPCODES[mnem], rel & 0xFF])

    # Assemble regular 16-bit x86 instruction via Keystone
    enc, _ = _KS.asm(line, cur_off)
    if enc is None:
        raise ValueError(f"Keystone failed to assemble 16-bit line: {line!r}")
    raw = bytes(enc)
    if raw and raw[0] == 0x66 and strict:
        raise ValueError(f"Unexpected 32-bit 0x66 prefix emitted for 16-bit instruction: {line!r} -> {raw.hex()}")
    return raw


def verify_disasm_16bit(code: bytes, skip_ranges: list[tuple[int, int]] | None = None) -> int:
    """Verify assembled 16-bit code decodes cleanly with Capstone CS_MODE_16."""
    skips = skip_ranges or []
    pos = 0
    count = 0
    while pos < len(code):
        skipped = False
        for s, e in skips:
            if s <= pos < e:
                pos = e
                skipped = True
                break
        if skipped:
            continue
        if pos + 5 <= len(code) and code[pos] == 0xCD and code[pos + 1] == 0x3F:
            pos += 5
            count += 1
            continue
        insns = list(_CS.disasm(code[pos : pos + 15], pos, count=1))
        if not insns:
            raise ValueError(f"Invalid 16-bit opcode at offset 0x{pos:04X}: {code[pos:pos+4].hex()}")
        pos += insns[0].size
        count += 1
    return count
