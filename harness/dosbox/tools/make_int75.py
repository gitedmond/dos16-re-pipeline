#!/usr/bin/env python3
"""Generate INT75.COM (exact 33-byte DOS TSR for IRQ 13 / FPU exceptions).

DOSBox-X leaves the INT 75h vector null, causing an FPU exception to jump into
the IVT and appear to hang. A real PC/AT BIOS routes IRQ 13 to INT 2 (NMI):
  1. Clear the x87 FPU busy latch:  out 0F0h, 0
  2. Send EOI to slave PIC:         out 0A0h, 20h
  3. Send EOI to master PIC:        out 020h, 20h
  4. Invoke INT 2:                  int 02h
  5. Return from interrupt:         iret

Layout (ORG 0100h, total 33 bytes):
  0100: EB 0F       jmp  short 0111h     ; jump to installer
  0102: 50          push ax              ; --- INT 75h ISR (15 bytes) ---
  0103: B0 00       mov  al, 00h
  0105: E6 F0       out  0F0h, al
  0107: B0 20       mov  al, 20h
  0109: E6 A0       out  0A0h, al
  010B: E6 20       out  020h, al
  010D: 58          pop  ax
  010E: CD 02       int  02h
  0110: CF          iret
  0111: BA 02 01    mov  dx, 0102h       ; --- Installer (16 bytes) ---
  0114: B8 75 25    mov  ax, 2575h       ; AH=25h (Set Int Vector), AL=75h
  0117: CD 21       int  21h
  0119: BA 12 00    mov  dx, 0012h       ; 18 paragraphs (288 bytes >= 0111h)
  011C: B8 00 31    mov  ax, 3100h       ; AH=31h (TSR), AL=00h
  011F: CD 21       int  21h
"""

from __future__ import annotations

import pathlib
import sys


INT75_BYTES = bytes([
    0xEB, 0x0F,              # jmp short 0111h
    0x50,                    # push ax
    0xB0, 0x00,              # mov al, 00h
    0xE6, 0xF0,              # out 0F0h, al
    0xB0, 0x20,              # mov al, 20h
    0xE6, 0xA0,              # out 0A0h, al
    0xE6, 0x20,              # out 020h, al
    0x58,                    # pop ax
    0xCD, 0x02,              # int 02h
    0xCF,                    # iret
    0xBA, 0x02, 0x01,        # mov dx, 0102h
    0xB8, 0x75, 0x25,        # mov ax, 2575h
    0xCD, 0x21,              # int 21h
    0xBA, 0x12, 0x00,        # mov dx, 0012h
    0xB8, 0x00, 0x31,        # mov ax, 3100h
    0xCD, 0x21,              # int 21h
])


def build_int75(out_path: pathlib.Path) -> pathlib.Path:
    assert len(INT75_BYTES) == 33, f"Expected 33 bytes, got {len(INT75_BYTES)}"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(INT75_BYTES)
    return out_path


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    out = pathlib.Path(argv[0]) if argv else pathlib.Path(__file__).with_name("INT75.COM")
    build_int75(out)
    print(f"Wrote {out} ({len(INT75_BYTES)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
