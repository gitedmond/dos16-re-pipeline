"""Bit-exact codecs and idiom detectors for 16-bit DOS legacy numeric and date formats.

Supports:
  - Microsoft Binary Format (MBF) 32-bit and 64-bit floats (QuickBASIC / early MS compilers)
  - Turbo/Borland Pascal 48-bit 6-byte `Real`
  - Packed BCD (signed and unsigned) fixed-point currency
  - MS-DOS/FAT 16-bit packed dates and Julian/epoch day counters
"""

from __future__ import annotations

import datetime
import math
from decimal import Decimal
from typing import Any


def mbf32_to_float(raw: bytes) -> float:
    """Decode a 4-byte little-endian Microsoft Binary Format single-precision float."""
    if len(raw) != 4:
        raise ValueError(f"MBF32 requires exactly 4 bytes, got {len(raw)}")
    exp = raw[3]
    if exp == 0:
        return 0.0
    sign = -1.0 if (raw[2] & 0x80) else 1.0
    mant = ((raw[2] & 0x7F) << 16) | (raw[1] << 8) | raw[0]
    frac = 1.0 + (mant / float(1 << 23))
    return sign * math.ldexp(frac, exp - 129)


def float_to_mbf32(val: float) -> bytes:
    """Encode a Python float into a 4-byte little-endian MBF32 value."""
    if val == 0.0:
        return b"\x00\x00\x00\x00"
    sign_bit = 0x80 if val < 0 else 0
    m, e = math.frexp(abs(val))  # abs(val) = m * 2^e, 0.5 <= m < 1.0
    exp = e + 128
    if exp <= 0:
        return b"\x00\x00\x00\x00"
    if exp > 255:
        raise OverflowError(f"Value {val} overflows MBF32")
    # m in [0.5, 1.0) -> (m * 2.0 - 1.0) in [0.0, 1.0)
    mant = int(round((m * 2.0 - 1.0) * (1 << 23)))
    if mant >= (1 << 23):
        mant = 0
        exp += 1
        if exp > 255:
            raise OverflowError(f"Value {val} overflows MBF32")
    b0 = mant & 0xFF
    b1 = (mant >> 8) & 0xFF
    b2 = ((mant >> 16) & 0x7F) | sign_bit
    return bytes([b0, b1, b2, exp & 0xFF])


def mbf64_to_float(raw: bytes) -> float:
    """Decode an 8-byte little-endian Microsoft Binary Format double-precision float."""
    if len(raw) != 8:
        raise ValueError(f"MBF64 requires exactly 8 bytes, got {len(raw)}")
    exp = raw[7]
    if exp == 0:
        return 0.0
    sign = -1.0 if (raw[6] & 0x80) else 1.0
    mant = (raw[6] & 0x7F)
    for idx in range(5, -1, -1):
        mant = (mant << 8) | raw[idx]
    frac = 1.0 + (mant / float(1 << 55))
    return sign * math.ldexp(frac, exp - 129)


def float_to_mbf64(val: float) -> bytes:
    """Encode a Python float into an 8-byte little-endian MBF64 value."""
    if val == 0.0:
        return b"\x00" * 8
    sign_bit = 0x80 if val < 0 else 0
    m, e = math.frexp(abs(val))
    exp = e + 128
    if exp <= 0:
        return b"\x00" * 8
    if exp > 255:
        raise OverflowError(f"Value {val} overflows MBF64")
    mant = int(round((m * 2.0 - 1.0) * (1 << 55)))
    if mant >= (1 << 55):
        mant = 0
        exp += 1
        if exp > 255:
            raise OverflowError(f"Value {val} overflows MBF64")
    out = bytearray(8)
    for idx in range(6):
        out[idx] = (mant >> (8 * idx)) & 0xFF
    out[6] = ((mant >> 48) & 0x7F) | sign_bit
    out[7] = exp & 0xFF
    return bytes(out)


def real48_to_float(raw: bytes) -> float:
    """Decode a 6-byte Turbo/Borland Pascal 48-bit `Real` float."""
    if len(raw) != 6:
        raise ValueError(f"Real48 requires exactly 6 bytes, got {len(raw)}")
    exp = raw[0]
    if exp == 0:
        return 0.0
    sign = -1.0 if (raw[5] & 0x80) else 1.0
    mant = (
        ((raw[5] & 0x7F) << 32)
        | (raw[4] << 24)
        | (raw[3] << 16)
        | (raw[2] << 8)
        | raw[1]
    )
    frac = 1.0 + (mant / float(1 << 39))
    return sign * math.ldexp(frac, exp - 129)


def float_to_real48(val: float) -> bytes:
    """Encode a Python float into a 6-byte Turbo/Borland Pascal `Real` value."""
    if val == 0.0:
        return b"\x00" * 6
    sign_bit = 0x80 if val < 0 else 0
    m, e = math.frexp(abs(val))
    exp = e + 128
    if exp <= 0:
        return b"\x00" * 6
    if exp > 255:
        raise OverflowError(f"Value {val} overflows Real48")
    mant = int(round((m * 2.0 - 1.0) * (1 << 39)))
    if mant >= (1 << 39):
        mant = 0
        exp += 1
        if exp > 255:
            raise OverflowError(f"Value {val} overflows Real48")
    return bytes([
        exp & 0xFF,
        mant & 0xFF,
        (mant >> 8) & 0xFF,
        (mant >> 16) & 0xFF,
        (mant >> 24) & 0xFF,
        ((mant >> 32) & 0x7F) | sign_bit,
    ])


def bcd_to_decimal(raw: bytes, scale: int = 0) -> Decimal:
    """Decode packed BCD bytes into an exact Decimal.

    Supports both unsigned packed BCD (all nibbles 0..9) and IBM/COBOL/Pascal
    signed packed BCD (final low nibble 0xD = negative, 0xC/0xF = positive).
    """
    if not raw:
        return Decimal(0)
    nibbles: list[int] = []
    for b in raw:
        nibbles.append((b >> 4) & 0xF)
        nibbles.append(b & 0xF)

    neg = False
    last = nibbles[-1]
    if last in (0xC, 0xD, 0xF):
        neg = last == 0xD
        nibbles = nibbles[:-1]

    digits: list[str] = []
    for nib in nibbles:
        if nib > 9:
            raise ValueError(f"Invalid BCD nibble 0x{nib:X} in {raw.hex()}")
        digits.append(str(nib))

    int_val = int("".join(digits) or "0")
    if neg:
        int_val = -int_val
    return Decimal(int_val).scaleb(-scale) if scale else Decimal(int_val)


def decimal_to_bcd(val: Decimal | str | int, num_bytes: int, scale: int = 0, signed: bool = True) -> bytes:
    """Encode a Decimal/int into packed BCD bytes."""
    d = val if isinstance(val, Decimal) else Decimal(str(val))
    neg = d < 0
    scaled = int(abs(d).scaleb(scale).to_integral_value())
    digit_slots = num_bytes * 2 - (1 if signed else 0)
    s = str(scaled)
    if len(s) > digit_slots:
        raise OverflowError(f"Value {val} does not fit in {num_bytes}-byte packed BCD")
    s = s.zfill(digit_slots)
    nibbles = [int(ch) for ch in s]
    if signed:
        nibbles.append(0xD if neg else 0xC)
    out = bytearray()
    for i in range(0, len(nibbles), 2):
        out.append((nibbles[i] << 4) | nibbles[i + 1])
    return bytes(out)


def dos_date_to_iso(word: int) -> str:
    """Decode a 16-bit MS-DOS/FAT packed date word (`YYYYYYYMMMMDDDDD`) to `YYYY-MM-DD`."""
    year = ((word >> 9) & 0x7F) + 1980
    month = (word >> 5) & 0x0F
    day = word & 0x1F
    if not (1 <= month <= 12 and 1 <= day <= 31):
        raise ValueError(f"Invalid DOS packed date word: 0x{word:04X}")
    return f"{year:04d}-{month:02d}-{day:02d}"


def iso_to_dos_date(iso: str) -> int:
    """Encode `YYYY-MM-DD` to a 16-bit MS-DOS/FAT packed date word."""
    parts = iso.strip().split("-")
    if len(parts) != 3:
        raise ValueError(f"Expected YYYY-MM-DD, got {iso!r}")
    y, m, d = int(parts[0]), int(parts[1]), int(parts[2])
    if not (1980 <= y <= 2107 and 1 <= m <= 12 and 1 <= d <= 31):
        raise ValueError(f"Date out of DOS range: {iso!r}")
    return ((y - 1980) << 9) | (m << 5) | d


def julian_day_to_iso(days: int, epoch: str = "1900-01-01") -> str:
    """Convert an integer day count relative to `epoch` (default 1900-01-01) to `YYYY-MM-DD`."""
    base = datetime.date.fromisoformat(epoch)
    return (base + datetime.timedelta(days=int(days))).isoformat()


def detect_legacy_numeric_idioms(code: bytes) -> list[dict[str, Any]]:
    """Scan raw 16-bit x86 code for hardware BCD / packed-decimal opcodes."""
    findings: list[dict[str, Any]] = []
    n = len(code)
    i = 0
    while i < n:
        b = code[i]
        if b == 0x27:
            findings.append({"offset": i, "mnemonic": "daa", "format": "packed_bcd"})
        elif b == 0x2F:
            findings.append({"offset": i, "mnemonic": "das", "format": "packed_bcd"})
        elif b == 0xD4 and i + 1 < n and code[i + 1] == 0x0A:
            findings.append({"offset": i, "mnemonic": "aam", "format": "unpacked_bcd"})
            i += 1
        elif b == 0xD5 and i + 1 < n and code[i + 1] == 0x0A:
            findings.append({"offset": i, "mnemonic": "aad", "format": "unpacked_bcd"})
            i += 1
        elif b == 0xDF and i + 1 < n:
            reg_op = (code[i + 1] >> 3) & 7
            if reg_op == 4:
                findings.append({"offset": i, "mnemonic": "fbld", "format": "x87_bcd80"})
                i += 1
            elif reg_op == 6:
                findings.append({"offset": i, "mnemonic": "fbstp", "format": "x87_bcd80"})
                i += 1
        i += 1
    return findings
