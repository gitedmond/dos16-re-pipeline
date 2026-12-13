#!/usr/bin/env python3
"""Generate SETPRN.COM, a tiny DOS utility that rebinds the parent shell's
standard printer handle 4 (stdprn) to LPT1 (or a device passed on the command
line, e.g. `SETPRN LPT1`).

Mechanism (ORG 0100h, CS=DS=SS=our PSP):
  1. Inspect PSP command tail at [0080h] (count) and [0081h..] (chars).
     Skip leading spaces/tabs. If a non-empty token is present, NUL-terminate
     it at the first space/tab/CR and point DX at it; otherwise point DX at
     the built-in "LPT1\\0" string.
  2. Open the device write-only: AX=3D01h, INT 21h.
     If CF=1, exit with return code 1 (AX=4C01h, INT 21h).
  3. Read the SFT index for the opened handle from our own PSP JFT at
     [0018h + AX], clear our own JFT slot to 0FFh so DOS does not close the
     SFT entry on our exit, and write that SFT index into the parent shell's
     PSP JFT slot for handle 4 (ES=[0016h], ES:[001Ch]).
  4. Exit with return code 0 (AX=4C00h, INT 21h).
"""

from __future__ import annotations

import pathlib
import struct
import sys


def assemble_setprn() -> bytes:
    """Assemble SETPRN.COM with exact verified relative displacements."""
    code = bytearray()
    labels: dict[str, int] = {}
    fixups_rel8: list[tuple[int, str]] = []
    fixups_imm16: list[tuple[int, str]] = []

    def pc() -> int:
        return 0x0100 + len(code)

    def emit(*bs: int) -> None:
        code.extend(bs)

    def jcc_rel8(opcode: int, target: str) -> None:
        emit(opcode)
        fixups_rel8.append((len(code), target))
        emit(0x00)

    def mov_dx_label(target: str) -> None:
        emit(0xBA)
        fixups_imm16.append((len(code), target))
        emit(0x00, 0x00)

    # Parse command line at PSP:0080h
    emit(0xBE, 0x81, 0x00)          # mov si, 0081h
    emit(0x8A, 0x0E, 0x80, 0x00)    # mov cl, [0080h]
    emit(0x30, 0xED)                # xor ch, ch
    emit(0xE3)                      # jcxz use_default
    fixups_rel8.append((len(code), "use_default"))
    emit(0x00)

    labels["skip_ws"] = pc()
    emit(0x8A, 0x04)                # mov al, [si]
    emit(0x3C, 0x20)                # cmp al, ' '
    jcc_rel8(0x74, "adv_ws")        # je adv_ws
    emit(0x3C, 0x09)                # cmp al, '\t'
    jcc_rel8(0x74, "adv_ws")        # je adv_ws
    emit(0x3C, 0x0D)                # cmp al, '\r'
    jcc_rel8(0x74, "use_default")   # je use_default
    jcc_rel8(0xEB, "got_start")     # jmp short got_start

    labels["adv_ws"] = pc()
    emit(0x46)                      # inc si
    emit(0xE2)                      # loop skip_ws
    fixups_rel8.append((len(code), "skip_ws"))
    emit(0x00)
    jcc_rel8(0xEB, "use_default")   # jmp short use_default

    labels["got_start"] = pc()
    emit(0x89, 0xF2)                # mov dx, si  (DX = start of device name)

    labels["scan_end"] = pc()
    emit(0x8A, 0x04)                # mov al, [si]
    emit(0x3C, 0x20)                # cmp al, ' '
    jcc_rel8(0x76, "term_arg")      # jbe term_arg (<= space includes CR, LF, TAB, SPACE)
    emit(0x46)                      # inc si
    emit(0xE2)                      # loop scan_end
    fixups_rel8.append((len(code), "scan_end"))
    emit(0x00)

    labels["term_arg"] = pc()
    emit(0xC6, 0x04, 0x00)          # mov byte ptr [si], 0
    jcc_rel8(0xEB, "open_dev")      # jmp short open_dev

    labels["use_default"] = pc()
    mov_dx_label("default_dev")

    labels["open_dev"] = pc()
    emit(0xB8, 0x01, 0x3D)          # mov ax, 3D01h (open write-only)
    emit(0xCD, 0x21)                # int 21h
    jcc_rel8(0x72, "fail")          # jc fail

    # AX = opened handle in our PSP
    emit(0x89, 0xC3)                # mov bx, ax
    emit(0x8A, 0x87, 0x18, 0x00)    # mov al, [bx+0018h] (our JFT -> SFT index)
    emit(0xC6, 0x87, 0x18, 0x00, 0xFF)  # mov byte ptr [bx+0018h], 0FFh (detach from our PSP)
    emit(0x8E, 0x06, 0x16, 0x00)    # mov es, [0016h] (parent PSP segment)
    emit(0x26, 0xA2, 0x1C, 0x00)    # mov es:[001Ch], al (parent handle 4 = 0018h + 4)

    emit(0xB8, 0x00, 0x4C)          # mov ax, 4C00h (exit 0)
    emit(0xCD, 0x21)                # int 21h

    labels["fail"] = pc()
    emit(0xB8, 0x01, 0x4C)          # mov ax, 4C01h (exit 1)
    emit(0xCD, 0x21)                # int 21h

    labels["default_dev"] = pc()
    code.extend(b"LPT1\x00")

    for pos, target in fixups_rel8:
        next_ip = 0x0100 + pos + 1
        disp = labels[target] - next_ip
        if not (-128 <= disp <= 127):
            raise ValueError(f"rel8 out of range for {target}: {disp}")
        code[pos] = disp & 0xFF

    for pos, target in fixups_imm16:
        code[pos : pos + 2] = struct.pack("<H", labels[target])

    return bytes(code)


def build_setprn(out_path: pathlib.Path) -> pathlib.Path:
    data = assemble_setprn()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    return out_path


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    out = pathlib.Path(argv[0]) if argv else pathlib.Path(__file__).with_name("SETPRN.COM")
    data = assemble_setprn()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(f"Wrote {out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
