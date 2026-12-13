"""Tests for Component 1: Legacy DOS numeric & date format codecs and C/Python runtime helpers."""

from __future__ import annotations

from decimal import Decimal
import math
import shutil

import pytest

from dos16re.abi.legacy_numeric import (
    bcd_to_decimal,
    decimal_to_bcd,
    detect_legacy_numeric_idioms,
    dos_date_to_iso,
    float_to_mbf32,
    float_to_mbf64,
    float_to_real48,
    iso_to_dos_date,
    julian_day_to_iso,
    mbf32_to_float,
    mbf64_to_float,
    real48_to_float,
)
from dos16re.verify.c_eval import CEvaluator
from dos16re.verify.native_c_backend import NativeCCompiledLibrary, NativeCEvaluator


def test_mbf32_and_mbf64_bit_exact_roundtrip() -> None:
    # Known MBF32 reference vectors: 1.0 -> 00 00 00 81, -2.0 -> 00 00 80 82
    assert float_to_mbf32(1.0) == b"\x00\x00\x00\x81"
    assert float_to_mbf32(-2.0) == b"\x00\x00\x80\x82"
    assert mbf32_to_float(b"\x00\x00\x00\x81") == 1.0
    assert mbf32_to_float(b"\x00\x00\x80\x82") == -2.0
    assert mbf32_to_float(b"\x00\x00\x00\x00") == 0.0

    for val in (0.0, 1.0, -1.0, 10.5, -123.75, 0.00390625, 99999.25):
        assert math.isclose(mbf32_to_float(float_to_mbf32(val)), val, rel_tol=1e-6)
        assert math.isclose(mbf64_to_float(float_to_mbf64(val)), val, rel_tol=1e-14)


def test_turbo_pascal_real48_roundtrip() -> None:
    # 1.0 in Turbo Pascal Real48: exp=0x81, mant=0, sign=0
    assert float_to_real48(1.0) == b"\x81\x00\x00\x00\x00\x00"
    assert real48_to_float(b"\x81\x00\x00\x00\x00\x00") == 1.0
    assert real48_to_float(b"\x00\x00\x00\x00\x00\x00") == 0.0

    for val in (0.0, 1.0, -2.5, 42.125, 123456.789, -0.00125):
        enc = float_to_real48(val)
        assert len(enc) == 6
        assert math.isclose(real48_to_float(enc), val, rel_tol=1e-11)


def test_packed_bcd_and_dates_and_idiom_detection() -> None:
    enc_pos = decimal_to_bcd(Decimal("1234.56"), num_bytes=4, scale=2, signed=True)
    assert bcd_to_decimal(enc_pos, scale=2) == Decimal("1234.56")

    enc_neg = decimal_to_bcd(Decimal("-98.75"), num_bytes=3, scale=2, signed=True)
    assert bcd_to_decimal(enc_neg, scale=2) == Decimal("-98.75")

    enc_unsigned = decimal_to_bcd(4209, num_bytes=2, scale=0, signed=False)
    assert bcd_to_decimal(enc_unsigned) == Decimal(4209)

    w = iso_to_dos_date("1988-10-14")
    assert dos_date_to_iso(w) == "1988-10-14"
    assert julian_day_to_iso(365, epoch="1988-01-01") == "1988-12-31"

    idioms = detect_legacy_numeric_idioms(b"\x27\x2F\xD4\x0A\xD5\x0A\xDF\x26\xDF\x36")
    mnems = [x["mnemonic"] for x in idioms]
    assert mnems == ["daa", "das", "aam", "aad", "fbld", "fbstp"]


def test_legacy_numeric_parity_between_python_and_native_c() -> None:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")

    c_src = """
    int16_t decode_all(int16_t date_word) {
        int16_t r1 = pascal_trunc_f64(real48_to_f64(0x10));
        int16_t r2 = pascal_trunc_f64(mbf32_to_f64(0x20));
        int16_t r3 = pascal_trunc_f64(mbf64_to_f64(0x30));
        int16_t r4 = bcd_to_i32(0x40, 3);
        int16_t y = dos_date_year(date_word);
        return r1 + r2 + r3 + r4 + (y - 1980);
    }
    """
    mem = bytearray(256)
    mem[0x10:0x16] = float_to_real48(12.75)
    mem[0x20:0x24] = float_to_mbf32(7.5)
    mem[0x30:0x38] = float_to_mbf64(3.25)
    mem[0x40:0x43] = decimal_to_bcd(100, num_bytes=3, scale=0, signed=True)
    date_w = iso_to_dos_date("1988-05-01")  # year - 1980 = 8

    py_ev = CEvaluator([c_src], data_memory=bytes(mem))
    py_res = int(py_ev.call("decode_all", [date_w]))

    lib = NativeCCompiledLibrary([c_src], compiler="gcc")
    try:
        nat_ev = NativeCEvaluator(lib, data_memory=bytes(mem))
        nat_res = int(nat_ev.call("decode_all", [date_w]))
    finally:
        lib.close()

    # 12 + 7 + 3 + 100 + 8 = 130
    assert py_res == 130
    assert nat_res == py_res
