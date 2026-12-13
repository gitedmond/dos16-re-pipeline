#!/usr/bin/env python3
"""Convert a raw HP LaserJet PCL .prn file to clean UTF-8 text.

Strips PCL escape sequences (two-character ESC sequences and parameterized
ESC sequences, including binary raster/download payloads specified by W/V
byte counts), decodes printable text from CP437, normalizes CRLF to LF, and
preserves form feeds (0x0C) as explicit page breaks.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys


# Parameterized PCL escape sequence:
# ESC followed by a punctuation char (0x21..0x2F), optional group char (0x60..0x7E),
# then zero or more parameter+lowercase-terminator groups, ending with an uppercase
# terminator (0x40..0x5E).
_TWO_CHAR_ESC = re.compile(rb"\x1b[0-9=<>EHYZ9]")


def strip_pcl(raw: bytes) -> bytes:
    """Strip HP PCL escape sequences from raw printer output while keeping text and FF (0x0C)."""
    out = bytearray()
    n = len(raw)
    i = 0

    while i < n:
        b = raw[i]
        if b != 0x1B:
            out.append(b)
            i += 1
            continue

        # Start of escape sequence
        if i + 1 >= n:
            break
        c1 = raw[i + 1]

        # Parameterized PCL sequence: ESC [0x21..0x2F] ...
        if 0x21 <= c1 <= 0x2F:
            j = i + 2
            # Optional group character (0x60..0x7E)
            if j < n and 0x60 <= raw[j] <= 0x7E:
                j += 1
            # Walk parameter sequences until uppercase terminator (0x40..0x5E)
            binary_skip = 0
            while j < n:
                # Optional sign/value digits/decimal
                num_start = j
                while j < n and (0x30 <= raw[j] <= 0x39 or raw[j] in (0x2B, 0x2D, 0x2E)):
                    j += 1
                num_bytes = raw[num_start:j]
                if j >= n:
                    break
                term = raw[j]
                j += 1
                if 0x40 <= term <= 0x5E:
                    # Uppercase terminator ends parameterized sequence.
                    # If it is 'W' or 'V' (e.g. ESC*b#W raster data or ESC)s#W font data),
                    # skip the following binary payload bytes.
                    if term in (ord("W"), ord("V")) and num_bytes:
                        try:
                            val = int(num_bytes)
                            if val > 0:
                                binary_skip = val
                        except ValueError:
                            pass
                    break
                if 0x60 <= term <= 0x7E:
                    # Lowercase terminator continues combined sequence
                    continue
                # Unexpected byte, stop escape sequence here
                break
            i = j + binary_skip
            continue

        # Standard two-character escape sequence (e.g. ESC E reset, ESC 9 margin)
        i += 2

    return bytes(out)


def prn_bytes_to_text(raw: bytes, encoding: str = "cp437") -> str:
    """Convert raw PCL .prn bytes into clean UTF-8 text preserving form feeds."""
    stripped = strip_pcl(raw)
    # Normalize CRLF and bare CR (overstrike lines -> keep latest or newline cleanly)
    text = stripped.decode(encoding, errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    # Remove NULs and stray non-printable control chars except \n, \t, \x0c (FF)
    cleaned_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\n", "\t", "\x0c") or code >= 0x20:
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars)
    # Trim trailing whitespace on each line while preserving form feeds
    pages = cleaned.split("\x0c")
    norm_pages: list[str] = []
    for page in pages:
        lines = [line.rstrip(" \t") for line in page.split("\n")]
        norm_pages.append("\n".join(lines))
    return "\x0c".join(norm_pages)


def convert_file(in_path: pathlib.Path, out_path: pathlib.Path, encoding: str = "cp437") -> str:
    raw = in_path.read_bytes()
    text = prn_bytes_to_text(raw, encoding=encoding)
    out_path.write_text(text, encoding="utf-8", newline="\n")
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Strip HP PCL escapes from a .prn file and output UTF-8 text.")
    parser.add_argument("input", type=pathlib.Path, help="Input .prn file")
    parser.add_argument("output", type=pathlib.Path, nargs="?", help="Output .txt file (defaults to stdout)")
    parser.add_argument("--encoding", default="cp437", help="Source DOS codepage (default: cp437)")
    args = parser.parse_args(argv)

    text = prn_bytes_to_text(args.input.read_bytes(), encoding=args.encoding)
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
