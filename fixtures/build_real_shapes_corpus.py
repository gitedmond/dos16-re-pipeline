"""Synthetic real-world-shaped fixtures mirroring Texas commercial-insurance RTLink + MS Pascal field trials.

Zero third-party binaries or dumps: every byte is synthetically assembled to reproduce exact field shapes:
  - Shape A (CXXISAK0 / WC): 116-entry E8/EA/idx16 (10-byte) thunk table at non-paragraph linear 0x48AB7,
    program CS=0x0D15, 13 overlays.
  - Shape B (CXXISAI4 / GL): 107-entry E8/EA/idx16 thunk table at linear 0x3C181, Overlay 1 resident at 0x3E6F
    (~95% byte match), Overlay 2 resident at 0x4668 (100% match), Overlay 12 (file ~0x410B0) resident at 0x560F
    (~92% match) containing function at 560F:038C, plus a borderline (~78% match) Overlay 11 at 0x5A00 to test
    `--overlay-seg` seeding, and a second dump with a swapped resident set.
  - Shape C (CXXISAD2 / crime): packed root (0 relocs, high entropy), 74 thunks, thunk-referenced overlays
    including a 1-target overlay surrounded by decoy prologues, PLUS raw unreferenced FORM I/J overlays
    (NO `RTLO` header!) after the last thunked overlay, reached via far call from a thunked overlay and
    resident in dump RAM.
  - Shape D (trace & const-prop): DS:3B58 written by `4F18:7BED mov byte ptr [di+20h], cl` in fn `4F18:7A65`,
    plus intra-function (`mov bx, 0x3B38; mov di, bx; mov [di+20h], cl`) and inter-procedural
    (`caller loads di=0x3B38 -> calls callee writing [di+20h]`) static constant-propagation cases, plus
    DOSBox-X memory-watch log.
  - Shape E (scale benchmark): 1 MB dump + 105 overlays for `< 30s` `--no-emu` performance testing.
"""

from __future__ import annotations

import json
import random
import struct
from pathlib import Path
from typing import Any

from dos16re.ingest.mz import build_mz_executable
from dos16re.ingest.rtlink import build_rtlink_e8_ea_thunk
from fixtures.asm16 import assemble_16bit
from fixtures.build_real_rtlink import _patch_int34_to_x87


def _make_packed_root(seed: int, size: int = 2048) -> bytes:
    """Create a signatureless packed MZ root (0 relocs, high entropy ~6.95, realistic real-mode stub)."""
    rng = random.Random(seed)
    compressed = bytes(rng.randrange(128) + 0x40 for _ in range(size))
    stub = b"\x0E\x1F\x31\xF6\xB9\x00\x04\xEB\x02\x90\x90" + compressed
    return build_mz_executable(code_image=stub, initial_cs=0, initial_ip=0, relocations=[])


def _make_distinct_overlay(ovl_id: int, fn_count: int = 3, *, extra_x87: bool = False, pad_to: int = 0x100) -> tuple[bytes, list[int]]:
    """Assemble an overlay with distinct arithmetic constants per overlay_id so bytes never collide."""
    lines: list[str] = []
    for k in range(fn_count):
        c1 = (ovl_id * 37 + k * 13 + 7) & 0x7FFF
        c2 = (ovl_id * 53 + k * 19 + 11) & 0x7FFF
        lines.append(f"ovl{ovl_id}_fn{k}:")
        lines.append("    push bp")
        lines.append("    mov bp, sp")
        lines.append(f"    sub sp, {2 + (k * 2)}")
        lines.append(f"    mov ax, word ptr [bp + 6]")
        lines.append(f"    add ax, 0x{c1:04X}")
        lines.append(f"    xor ax, 0x{c2:04X}")
        lines.append(f"    mov dx, 0x{((ovl_id << 8) | (k + 1)):04X}")
        if extra_x87 and k == 0:
            lines.append("    db 0xCD, 0x39, 0x06, 0xC0, 0x01")
            lines.append("    db 0xCD, 0x38, 0x06, 0xA0, 0x01")
            lines.append("    db 0xCD, 0x3B, 0x1E, 0xC8, 0x01")
            lines.append("    db 0xCD, 0x3D")
        lines.append("    mov sp, bp")
        lines.append("    pop bp")
        lines.append("    retf 2")
    code, lbls = assemble_16bit("\n".join(lines), base_offset=0)
    eps = [lbls[f"ovl{ovl_id}_fn{k}"] for k in range(fn_count)]
    padded = code.ljust(max(pad_to, ((len(code) + 15) // 16) * 16), b"\x00")
    return padded, eps


# ---------------------------------------------------------------------------
# Shape A: CXXISAK0 (WC) — 116-entry E8/EA/idx16 table at linear 0x48AB7, CS=0x0D15, 13 overlays
# ---------------------------------------------------------------------------

def build_cxxisak0_fixture(out_dir: str | Path) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    prog_cs = 0x0D15
    prog_ds = 0x2000
    prog_ss = 0x7000
    table_phys = 0x48AB7  # Non-paragraph-aligned linear address, far outside CS=0x0D15!
    tbl_seg = table_phys >> 4      # 0x48AB
    tbl_off = table_phys & 0xF     # 0x0007
    mgr_off = 0x0800

    # Build 13 distinct overlays
    ovl_blobs: list[bytes] = []
    ovl_eps: dict[int, list[int]] = {}
    for oid in range(1, 14):
        blob, eps = _make_distinct_overlay(oid, fn_count=3, pad_to=0x100)
        ovl_blobs.append(blob)
        ovl_eps[oid] = eps

    # Build 116-entry E8/EA/idx16 (10-byte stride!) thunk table at linear 0x48AB7
    all_targets: list[tuple[int, int, int]] = []
    for oid in range(1, 14):
        for ep in ovl_eps[oid]:
            all_targets.append((oid, ep, 0x5000))

    table_bytes = bytearray()
    for i in range(116):
        oid, ep, tseg = all_targets[i % len(all_targets)]
        entry_off = tbl_off + i * 10
        table_bytes.extend(build_rtlink_e8_ea_thunk(entry_off, mgr_off, ep, tseg, oid, idx_size=2))

    # Resident entry at CS=0x0D15:0000 calls thunk 0 at 48AB:0007
    entry_code, _ = assemble_16bit(
        f"""
        wc_entry:
            push bp
            mov bp, sp
            push 10
            call_far 0x{tbl_seg:04X}, 0x{tbl_off:04X}
            pop bp
            retf
        """,
        base_offset=0,
    )

    mz = _make_packed_root(seed=1001, size=2048)
    pad_mz = (16 - (len(mz) % 16)) % 16
    exe_bytes = bytearray(mz + b"\x00" * pad_mz)
    ovl_file_offs: dict[int, int] = {}
    for oid, blob in enumerate(ovl_blobs, start=1):
        ovl_file_offs[oid] = len(exe_bytes)
        exe_bytes.extend(blob)
    exe_path = out / "cxxisak0_synth.exe"
    exe_path.write_bytes(bytes(exe_bytes))

    dump = bytearray(0x10_0000)
    dump[prog_cs << 4 : (prog_cs << 4) + len(entry_code)] = entry_code
    dump[table_phys : table_phys + len(table_bytes)] = table_bytes
    # Put Overlay 1 resident at 0x5200
    dump[0x5200 << 4 : (0x5200 << 4) + len(ovl_blobs[0])] = ovl_blobs[0]
    dump_path = out / "cxxisak0_dump.bin"
    dump_path.write_bytes(bytes(dump))

    return {
        "exe_path": str(exe_path),
        "dump_path": str(dump_path),
        "cs": prog_cs,
        "ds": prog_ds,
        "ss": prog_ss,
        "expected": {
            "table_phys": table_phys,
            "entry_count": 116,
            "overlay_count": 13,
            "ovl_file_offs": ovl_file_offs,
        },
    }


# ---------------------------------------------------------------------------
# Shape B: CXXISAI4 (GL) — 107-entry table at 0x3C181, ovl1@3E6F (95%), ovl2@4668 (100%),
#          ovl12@560F (~92%, fn at 560F:038C!), borderline ovl11@5A00 (~78% for --overlay-seg),
#          plus indirect/jump-table/trampoline reachability shapes & dump2 with swapped residents!
# ---------------------------------------------------------------------------

def build_cxxisai4_fixture(out_dir: str | Path) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    prog_cs = 0x0E00
    prog_ds = 0x2200
    prog_ss = 0x7200
    table_phys = 0x3C181  # Non-paragraph-aligned linear address!
    tbl_seg = table_phys >> 4      # 0x3C18
    tbl_off = table_phys & 0xF     # 0x0001
    mgr_off = 0x0900

    ovl1_seg = 0x3E6F
    ovl2_seg = 0x4668
    ovl11_seg = 0x5A00
    ovl12_seg = 0x560F

    # Build Overlays 1..11 (distinct code)
    ovl_blobs: dict[int, bytes] = {}
    ovl_eps: dict[int, list[int]] = {}
    for oid in range(1, 12):
        blob, eps = _make_distinct_overlay(oid, fn_count=3, extra_x87=(oid == 1), pad_to=0x180)
        ovl_blobs[oid] = blob
        ovl_eps[oid] = eps

    # Build Overlay 12 specifically with a real function at offset 0x038C (`560F:038C`!)
    # Plus an indirect-only target `ovl12_indirect_handler` stored in a far pointer table in DS,
    # and a genuine dead function `ovl12_truly_dead`!
    ovl12_head, ovl12_head_lbl = assemble_16bit(
        """
        ovl12_init:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 6]
            add ax, 0x1234
            mov dx, 0x0C01
            pop bp
            retf 2

        ovl12_indirect_handler:
            push bp
            mov bp, sp
            mov ax, 0x4444
            add ax, word ptr [bp + 6]
            pop bp
            retf 2

        ovl12_truly_dead:
            push bp
            mov bp, sp
            mov ax, 0xDEAD
            pop bp
            retf
        """,
        base_offset=0,
    )
    # Fill padding from len(ovl12_head) up to 0x038C with distinct NOP/helper functions so 0x038C is valid
    ovl12_buf = bytearray(0x0480)
    ovl12_buf[0 : len(ovl12_head)] = ovl12_head
    # Place distinct filler code between 0x0080 and 0x0380 so Overlay 12 has realistic ~1 KB body
    rng12 = random.Random(1212)
    filler_asm_lines: list[str] = []
    for k in range(12):
        filler_asm_lines.extend([
            f"ovl12_pad_{k}:",
            "    push bp",
            "    mov bp, sp",
            f"    mov ax, 0x{rng12.randrange(0x1000, 0x7FFF):04X}",
            f"    add ax, 0x{rng12.randrange(0x100, 0x7FF):04X}",
            f"    xor ax, 0x{rng12.randrange(0x100, 0x7FF):04X}",
            "    pop bp",
            "    retf",
        ])
    filler_code, _ = assemble_16bit("\n".join(filler_asm_lines), base_offset=0x0080)
    assert 0x0080 + len(filler_code) < 0x038C
    ovl12_buf[0x0080 : 0x0080 + len(filler_code)] = filler_code

    # Function at EXACT offset 0x038C (`560F:038C`)! References UI string at DS:0x0060 and writes DS:0x0140!
    fn_038c_code, _ = assemble_16bit(
        """
        ovl12_gl_rule_038c:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 6]
            cmp ax, 1
            jne gl_skip
            mov si, 0x0060
            mov byte ptr [0x0140], 1
            mov ax, 1
            jmp gl_done
        gl_skip:
            xor ax, ax
        gl_done:
            pop bp
            retf 2
        """,
        base_offset=0x038C,
    )
    ovl12_buf[0x038C : 0x038C + len(fn_038c_code)] = fn_038c_code
    ovl_blobs[12] = bytes(ovl12_buf)
    ovl_eps[12] = [ovl12_head_lbl["ovl12_init"], 0x038C]

    # Build 107-entry E8/EA/idx16 thunk table at linear 0x3C181!
    # Put thunk #0 -> ovl1:ep0, thunk #1 -> ovl2:ep0, thunk #2 -> ovl12:0x038C, thunk #3 -> ovl12:init
    # Notice `ovl12_gl_rule_038c` (0x038C) is targeted by thunk idx 2, and thunk idx 0..106 cover overlays 1..12!
    # Importantly, `t.target_seg` in the table is a generic pool seg `0x3000` (NOT 3E6F / 4668 / 560F!),
    # so residency at 3E6F, 4668, 560F MUST be discovered by scanning the whole 1 MB dump!
    thunk_targets: list[tuple[int, int, int]] = [
        (1, ovl_eps[1][0], 0x3000),
        (2, ovl_eps[2][0], 0x3000),
        (12, 0x038C, 0x3000),
        (12, ovl12_head_lbl["ovl12_init"], 0x3000),
    ]
    for oid in range(1, 12):
        for ep in ovl_eps[oid]:
            thunk_targets.append((oid, ep, 0x3000))

    table_bytes = bytearray()
    for i in range(107):
        oid, ep, tseg = thunk_targets[i % len(thunk_targets)]
        table_bytes.extend(build_rtlink_e8_ea_thunk(tbl_off + i * 10, mgr_off, ep, tseg, oid, idx_size=2))

    # Resident entry at prog_cs:0000 is a classic DOS startup trampoline (`jmp gl_real_main`)!
    # `gl_real_main` calls thunk #0 (ovl1) and thunk #1 (ovl2), and performs an indirect call via DS:0x0180 (`lcall [0x0180]`)
    # Note: thunk #2 (`560F:038C`) has NO direct static call from gl_real_main, only thunk idx 2!
    res_code, res_lbls = assemble_16bit(
        f"""
        gl_startup_stub:
            jmp gl_real_main

        gl_real_main:
            push bp
            mov bp, sp
            push 1
            call_far 0x{tbl_seg:04X}, 0x{tbl_off:04X}
            push 2
            call_far 0x{tbl_seg:04X}, 0x{tbl_off + 10:04X}
            mov bx, 0x0180
            call word ptr [bx]
            pop bp
            retf
        """,
        base_offset=0,
    )

    # Data segment: UI string at 0x0060 + stored far pointer to `ovl12_indirect_handler` at 0x0180!
    data_buf = bytearray(0x0400)
    ui_msg = b"GL Experience Rating Notice"
    data_buf[0x0060] = len(ui_msg)
    data_buf[0x0061 : 0x0061 + len(ui_msg)] = ui_msg
    struct.pack_into("<HH", data_buf, 0x0180, ovl12_head_lbl["ovl12_indirect_handler"], ovl12_seg)

    # Build packed EXE with overlays 1..12 (place Overlay 12 at a realistic file offset >= 0x410B0 if desired, or compact!)
    mz = _make_packed_root(seed=2002, size=2048)
    pad_mz = (16 - (len(mz) % 16)) % 16
    exe_bytes = bytearray(mz + b"\x00" * pad_mz)
    ovl_file_offs: dict[int, int] = {}
    for oid in range(1, 12):
        ovl_file_offs[oid] = len(exe_bytes)
        exe_bytes.extend(ovl_blobs[oid])
    # Pad up to 0x410B0 for Overlay 12 (exact CXXISAI4 file offset shape!)
    if len(exe_bytes) < 0x410B0:
        exe_bytes.extend(b"\x00" * (0x410B0 - len(exe_bytes)))
    ovl_file_offs[12] = len(exe_bytes)
    exe_bytes.extend(ovl_blobs[12])

    exe_path = out / "cxxisai4_synth.exe"
    exe_path.write_bytes(bytes(exe_bytes))

    # Dump 1:
    # - Overlay 1 at 0x3E6F with patched x87 + ~5% mutated non-zero bytes (~95% match)
    # - Overlay 2 at 0x4668 verbatim (100% match)
    # - Overlay 12 at 0x560F with ~8% mutated bytes (~92% match — exact CXXISAI4 shape!)
    # - Overlay 11 at 0x5A00 with ~22% mutated bytes (~78% match — below 85% auto threshold,
    #   so `--overlay-seg 5A00` seeding demonstrably changes the result!)
    dump1 = bytearray(0x10_0000)
    dump1[prog_cs << 4 : (prog_cs << 4) + len(res_code)] = res_code
    dump1[prog_ds << 4 : (prog_ds << 4) + len(data_buf)] = data_buf
    dump1[table_phys : table_phys + len(table_bytes)] = table_bytes

    ovl1_ram = bytearray(_patch_int34_to_x87(ovl_blobs[1]))
    # Mutate ~4% of non-zero bytes near tail of ovl1 (~95% match)
    nz1 = [i for i, b in enumerate(ovl1_ram) if b != 0]
    for idx in nz1[-max(1, len(nz1) // 25) :]:
        ovl1_ram[idx] ^= 0x11
    dump1[ovl1_seg << 4 : (ovl1_seg << 4) + len(ovl1_ram)] = ovl1_ram

    dump1[ovl2_seg << 4 : (ovl2_seg << 4) + len(ovl_blobs[2])] = ovl_blobs[2]

    ovl12_ram = bytearray(ovl_blobs[12])
    nz12 = [i for i, b in enumerate(ovl12_ram) if b != 0 and i >= 0x0080 and i < 0x0380]
    # Mutate ~7% of non-zero bytes inside filler section (keep 0x038C intact -> ~92% match!)
    step12 = max(1, len(nz12) // max(1, int(len(nz12) * 0.08)))
    for k in range(0, len(nz12), max(1, step12)):
        if k // max(1, step12) < int(len(nz12) * 0.08):
            ovl12_ram[nz12[k]] ^= 0x22
    dump1[ovl12_seg << 4 : (ovl12_seg << 4) + len(ovl12_ram)] = ovl12_ram

    # Borderline Overlay 11 (~78% match) at 0x5A00
    ovl11_ram = bytearray(ovl_blobs[11])
    nz11 = [i for i, b in enumerate(ovl11_ram) if b != 0]
    for idx in nz11[-max(1, int(len(nz11) * 0.22)) :]:
        ovl11_ram[idx] ^= 0x33
    dump1[ovl11_seg << 4 : (ovl11_seg << 4) + len(ovl11_ram)] = ovl11_ram

    # Dump 2: different resident set — Overlay 3 swapped into 0x560F, Overlay 4 at 0x3E6F!
    dump2 = bytearray(dump1)
    dump2[ovl12_seg << 4 : (ovl12_seg << 4) + len(ovl_blobs[12])] = b"\x00" * len(ovl_blobs[12])
    dump2[ovl12_seg << 4 : (ovl12_seg << 4) + len(ovl_blobs[3])] = ovl_blobs[3]
    dump2[ovl1_seg << 4 : (ovl1_seg << 4) + len(ovl_blobs[1])] = b"\x00" * len(ovl_blobs[1])
    dump2[ovl1_seg << 4 : (ovl1_seg << 4) + len(ovl_blobs[4])] = ovl_blobs[4]

    dump1_path = out / "cxxisai4_dump1.bin"
    dump2_path = out / "cxxisai4_dump2.bin"
    dump1_path.write_bytes(bytes(dump1))
    dump2_path.write_bytes(bytes(dump2))

    return {
        "exe_path": str(exe_path),
        "dump1_path": str(dump1_path),
        "dump2_path": str(dump2_path),
        "cs": prog_cs,
        "ds": prog_ds,
        "ss": prog_ss,
        "expected": {
            "table_phys": table_phys,
            "entry_count": 107,
            "ovl1_seg": ovl1_seg,
            "ovl2_seg": ovl2_seg,
            "ovl11_seg": ovl11_seg,
            "ovl12_seg": ovl12_seg,
            "ovl12_file_off": 0x410B0,
            "fn_038c_seg_off": f"{ovl12_seg:04X}:038C",
            "indirect_fn_seg_off": f"{ovl12_seg:04X}:{ovl12_head_lbl['ovl12_indirect_handler']:04X}",
            "dead_fn_seg_off": f"{ovl12_seg:04X}:{ovl12_head_lbl['ovl12_truly_dead']:04X}",
            "ovl_file_offs": ovl_file_offs,
        },
    }


# ---------------------------------------------------------------------------
# Shape C: CXXISAD2 (crime) — 74 thunks, 1-target overlay disambiguation, packed root,
#          AND raw unreferenced FORM I/J overlays (NO RTLO header!) after last thunked overlay
# ---------------------------------------------------------------------------

def build_cxxisad2_fixture(out_dir: str | Path) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    prog_cs = 0x1000
    prog_ds = 0x2400
    prog_ss = 0x7400
    table_phys = 0x32000
    tbl_seg = table_phys >> 4
    tbl_off = 0
    mgr_off = 0x0500

    form_seg = 0x6400  # Runtime segment where unreferenced FORM I/J overlay loads!

    # Build 6 thunk-referenced overlays:
    # - Overlay 1 calls the unreferenced FORM I/J handler at `call_far 0x6400, 0x0000`!
    # - Overlays 2..4 have 3 thunk targets each
    # - Overlay 5 is a 1-TARGET overlay (tests 1-target disambiguation among many prologues!)
    # - Overlay 6 has 3 targets
    ovl1_code, ovl1_lbl = assemble_16bit(
        f"""
        crime_dispatch_forms:
            push bp
            mov bp, sp
            push word ptr [bp + 6]
            call_far 0x{form_seg:04X}, 0x0000
            add ax, 10
            pop bp
            retf 2

        crime_helper_b:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 6]
            add ax, 0x0111
            pop bp
            retf 2
        """,
        base_offset=0,
    )
    ovl1_padded = ovl1_code.ljust(0x100, b"\x00")
    ovl2_padded, ovl2_eps = _make_distinct_overlay(2, fn_count=3, pad_to=0x100)
    ovl3_padded, ovl3_eps = _make_distinct_overlay(3, fn_count=3, pad_to=0x100)
    ovl4_padded, ovl4_eps = _make_distinct_overlay(4, fn_count=3, pad_to=0x100)

    # 1-target Overlay 5: single entry at offset 0x0000, calls thunk 0 (cross-overlay call-target consistency!)
    ovl5_code, _ = assemble_16bit(
        f"""
        crime_single_target_fn:
            push bp
            mov bp, sp
            sub sp, 4
            push 5
            call_far 0x{tbl_seg:04X}, 0x0000
            add ax, 0x0555
            mov sp, bp
            pop bp
            retf 2
        """,
        base_offset=0,
    )
    ovl5_padded = ovl5_code.ljust(0x100, b"\x00")
    ovl6_padded, ovl6_eps = _make_distinct_overlay(6, fn_count=3, pad_to=0x100)

    # RAW UNREFERENCED FORM I/J OVERLAY (NO `RTLO` header! Separated by >64 zero bytes after ovl6!)
    form_ij_code, form_ij_lbl = assemble_16bit(
        """
        form_i_handler:
            push bp
            mov bp, sp
            sub sp, 2
            mov ax, word ptr [bp + 6]
            add ax, 0x0401
            mov word ptr [bp - 2], ax
            mov ax, word ptr [bp - 2]
            mov sp, bp
            pop bp
            retf 2

        form_j_handler:
            push bp
            mov bp, sp
            mov ax, word ptr [bp + 6]
            add ax, 0x0402
            pop bp
            retf 2
        """,
        base_offset=0,
    )
    form_ij_padded = form_ij_code.ljust(0x100, b"\x00")

    # 74-entry thunk table (referencing ONLY Overlays 1..6 — NEVER referencing FORM I/J!)
    # Overlay 5 gets ONLY 1 target offset (0x0000)!
    targets = [
        (1, ovl1_lbl["crime_dispatch_forms"], 0x4000),
        (1, ovl1_lbl["crime_helper_b"], 0x4000),
        (2, ovl2_eps[0], 0x4000),
        (2, ovl2_eps[1], 0x4000),
        (2, ovl2_eps[2], 0x4000),
        (3, ovl3_eps[0], 0x4000),
        (3, ovl3_eps[1], 0x4000),
        (3, ovl3_eps[2], 0x4000),
        (4, ovl4_eps[0], 0x4000),
        (4, ovl4_eps[1], 0x4000),
        (4, ovl4_eps[2], 0x4000),
        (5, 0x0000, 0x4000),  # 1-target overlay!
        (6, ovl6_eps[0], 0x4000),
        (6, ovl6_eps[1], 0x4000),
        (6, ovl6_eps[2], 0x4000),
    ]
    table_bytes = bytearray()
    for i in range(74):
        oid, ep, tseg = targets[i % len(targets)]
        table_bytes.extend(build_rtlink_e8_ea_thunk(i * 10, mgr_off, ep, tseg, oid, idx_size=2))

    entry_code, _ = assemble_16bit(
        f"""
        crime_main:
            push bp
            mov bp, sp
            push 9
            call_far 0x{tbl_seg:04X}, 0x0000
            pop bp
            retf
        """,
        base_offset=0,
    )

    mz = _make_packed_root(seed=3003, size=2048)
    pad_mz = (16 - (len(mz) % 16)) % 16
    exe_bytes = bytearray(mz + b"\x00" * pad_mz)
    ovl_file_offs: dict[int, int] = {}
    for oid, blob in [
        (1, ovl1_padded),
        (2, ovl2_padded),
        (3, ovl3_padded),
        (4, ovl4_padded),
        (5, ovl5_padded),
        (6, ovl6_padded),
    ]:
        ovl_file_offs[oid] = len(exe_bytes)
        exe_bytes.extend(blob)

    # Gap of 0x200 zeros (NO RTLO header!) before raw unreferenced FORM I/J overlay!
    exe_bytes.extend(b"\x00" * 0x200)
    form_ij_file_off = len(exe_bytes)
    exe_bytes.extend(form_ij_padded)

    exe_path = out / "cxxisad2_synth.exe"
    exe_path.write_bytes(bytes(exe_bytes))

    # Dump has resident entry, thunk table, Overlay 1 @ 0x4000, Overlay 5 @ 0x4800, AND FORM I/J @ 0x6400!
    dump = bytearray(0x10_0000)
    dump[prog_cs << 4 : (prog_cs << 4) + len(entry_code)] = entry_code
    dump[table_phys : table_phys + len(table_bytes)] = table_bytes
    dump[0x4000 << 4 : (0x4000 << 4) + len(ovl1_padded)] = ovl1_padded
    dump[0x4800 << 4 : (0x4800 << 4) + len(ovl5_padded)] = ovl5_padded
    dump[form_seg << 4 : (form_seg << 4) + len(form_ij_padded)] = form_ij_padded

    dump_path = out / "cxxisad2_dump.bin"
    dump_path.write_bytes(bytes(dump))

    return {
        "exe_path": str(exe_path),
        "dump_path": str(dump_path),
        "cs": prog_cs,
        "ds": prog_ds,
        "ss": prog_ss,
        "expected": {
            "thunks": 74,
            "ovl5_file_off": ovl_file_offs[5],
            "form_ij_file_off": form_ij_file_off,
            "form_seg": form_seg,
            "form_i_seg_off": f"{form_seg:04X}:0000",
            "form_j_seg_off": f"{form_seg:04X}:{form_ij_lbl['form_j_handler']:04X}",
            "ovl_file_offs": ovl_file_offs,
        },
    }


# ---------------------------------------------------------------------------
# Shape D: `who-writes` & `trace-field` (DS:3B58, real writer 4F18:7BED in fn 4F18:7A65,
#          intra-function + inter-procedural DI/SI/BX constant propagation, DOSBox-X log)
# ---------------------------------------------------------------------------

def build_trace_field_fixture(out_dir: str | Path) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    prog_cs = 0x1000
    prog_ds = 0x3000
    prog_ss = 0x7000
    table_phys = 0x18000
    tbl_seg = table_phys >> 4
    flatten_seg = 0x5729
    exec_seg = 0x4F18
    target_off = 0x3B58
    struct_base = 0x3B38

    # Overlay 1:
    # - `caller_sets_di_interproc`: sets `mov di, 0x3B38` and calls `callee_writes_di_20` (inter-procedural const-prop!)
    # - `callee_writes_di_20`: writes `mov byte ptr [di + 0x20], cl` without loading `di` itself!
    # - `intra_prop_writer`: `mov bx, 0x3B00; add bx, 0x38; mov di, bx; mov byte ptr [di + 0x20], cl` (multi-step intra-fn const-prop!)
    # - `field_reader_fn`: reads `mov al, byte ptr [0x3B58]`
    # - `noise_writers`: 40 unrelated `[bx + disp]` writes
    ovl1_asm_lines = [
        "caller_sets_di_interproc:",
        "    push bp",
        "    mov bp, sp",
        f"    mov di, 0x{struct_base:04X}",
        "    mov cl, 1",
        "    call callee_writes_di_20",
        "    pop bp",
        "    retf",
        "",
        "callee_writes_di_20:",
        "    push bp",
        "    mov bp, sp",
        "    mov byte ptr [di + 0x20], cl",
        "    pop bp",
        "    ret",
        "",
        "intra_prop_writer:",
        "    push bp",
        "    mov bp, sp",
        "    mov bx, 0x3B00",
        "    add bx, 0x38",
        "    mov di, bx",
        "    mov cl, 1",
        "    mov byte ptr [di + 0x20], cl",
        "    pop bp",
        "    retf",
        "",
        "field_reader_fn:",
        "    push bp",
        "    mov bp, sp",
        f"    mov al, byte ptr [0x{target_off:04X}]",
        "    xor ah, ah",
        "    pop bp",
        "    retf",
        "",
        "noise_writers:",
        "    push bp",
        "    mov bp, sp",
    ]
    for k in range(40):
        ovl1_asm_lines.append(f"    mov byte ptr [bx + 0x{(k * 2 + 2):02X}], 0")
    ovl1_asm_lines.extend(["    pop bp", "    retf"])

    ovl1_code, ovl1_lbl = assemble_16bit("\n".join(ovl1_asm_lines), base_offset=0)
    ovl1_padded = ovl1_code.ljust(0x200, b"\x00")

    # Overlay 2: mirror the exact real-world address layout `4F18:7A65` function containing `4F18:7BED mov byte ptr [di+20h], cl`!
    ovl2_buf = bytearray(0x7C20)
    # Put a small stub at 0x0000 and the target function at EXACT offset 0x7A65!
    ovl2_stub, _ = assemble_16bit("push bp\nmov bp, sp\nxor ax, ax\npop bp\nretf", base_offset=0)
    ovl2_buf[0 : len(ovl2_stub)] = ovl2_stub
    # Function at 0x7A65 with NOP sled reaching exact 0x7BED for `mov byte ptr [di + 0x20], cl`!
    pad_count = 0x7BED - 0x7A65 - 3  # `push bp; mov bp, sp` is 3 bytes
    fn_7a65_body = b"\x55\x89\xE5" + (b"\x90" * pad_count) + b"\x88\x4D\x20\x5D\xCB"
    assert len(b"\x55\x89\xE5" + (b"\x90" * pad_count)) == (0x7BED - 0x7A65)
    ovl2_buf[0x7A65 : 0x7A65 + len(fn_7a65_body)] = fn_7a65_body
    ovl2_bytes = bytes(ovl2_buf)

    # Thunk table pointing to ovl1 and ovl2 (using flatten_seg=0x5729!)
    t_list = [
        (1, ovl1_lbl["caller_sets_di_interproc"], flatten_seg),
        (1, ovl1_lbl["intra_prop_writer"], flatten_seg),
        (1, ovl1_lbl["field_reader_fn"], flatten_seg),
        (1, ovl1_lbl["noise_writers"], flatten_seg),
        (2, 0x0000, flatten_seg),
        (2, 0x7A65, flatten_seg),
    ]
    tbl = bytearray()
    for i, (oid, ep, tseg) in enumerate(t_list):
        tbl.extend(build_rtlink_e8_ea_thunk(i * 10, 0x0300, ep, tseg, oid, idx_size=2))

    res_code, _ = assemble_16bit(
        f"""
        tf_main:
            push bp
            mov bp, sp
            call_far 0x{tbl_seg:04X}, 0x0000
            call_far 0x{tbl_seg:04X}, 0x0032
            pop bp
            retf
        """,
        base_offset=0,
    )

    mz = _make_packed_root(seed=4004, size=1024)
    pad_mz = (16 - (len(mz) % 16)) % 16
    exe_bytes = mz + (b"\x00" * pad_mz) + ovl1_padded + ovl2_bytes
    exe_path = out / "trace_field_synth.exe"
    exe_path.write_bytes(exe_bytes)

    dump = bytearray(0x10_0000)
    dump[prog_cs << 4 : (prog_cs << 4) + len(res_code)] = res_code
    dump[table_phys : table_phys + len(tbl)] = tbl
    dump[0x4200 << 4 : (0x4200 << 4) + len(ovl1_padded)] = ovl1_padded
    # Overlay 2 is ACTUALLY loaded at runtime segment 0x4F18 (NOT flatten_seg 0x5729!)
    dump[exec_seg << 4 : (exec_seg << 4) + len(ovl2_bytes)] = ovl2_bytes
    dump_path = out / "trace_field_dump.bin"
    dump_path.write_bytes(bytes(dump))

    # DOSBox-X memory watch log showing the exact field-trial write `4F18:7BED mov byte ptr [di+20h], cl`!
    dosbox_log = (
        f"4F18:7BED  mov byte [di+20],cl   DS:3B58=01  W  DI=3B38 DS={prog_ds:04X} ES={prog_ds:04X} SS={prog_ss:04X}\n"
        f"4200:{ovl1_lbl['field_reader_fn'] + 3:04X}  mov al,byte [3B58]   DS:3B58=01  R  DS={prog_ds:04X} ES={prog_ds:04X} SS={prog_ss:04X}\n"
    )
    dosbox_log_path = out / "dosbox_watch.log"
    dosbox_log_path.write_text(dosbox_log, encoding="utf-8")

    # Canonical JSONL watch trace too
    jsonl_path = out / "trace_field.jsonl"
    jsonl_path.write_text(
        json.dumps(
            {
                "seq": 1,
                "cs": f"0x{exec_seg:04X}",
                "ip": "0x7BED",
                "op": "w",
                "seg": f"0x{prog_ds:04X}",
                "off": f"0x{target_off:04X}",
                "size": 1,
                "value": 1,
                "dump_id": "dump1",
                "regs": {"di": f"0x{struct_base:04X}", "ds": f"0x{prog_ds:04X}"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    symbols = {
        "tf_main": {"kind": "code", "overlay_id": None, "offset": "0x0000"},
        "caller_sets_di_interproc": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['caller_sets_di_interproc']:04X}"},
        "callee_writes_di_20": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['callee_writes_di_20']:04X}"},
        "intra_prop_writer": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['intra_prop_writer']:04X}"},
        "field_reader_fn": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['field_reader_fn']:04X}"},
        "noise_writers": {"kind": "code", "overlay_id": 1, "offset": f"0x{ovl1_lbl['noise_writers']:04X}"},
        "ovl2_real_writer_7a65": {"kind": "code", "overlay_id": 2, "offset": "0x7A65"},
        "UI_exp_flag": {"kind": "data", "offset": f"0x{target_off:04X}", "struct": "UIState", "field": "exp_flag", "struct_base": f"0x{struct_base:04X}"},
    }
    sym_path = out / "trace_field_symbols.json"
    sym_path.write_text(json.dumps(symbols, indent=2), encoding="utf-8")

    return {
        "exe_path": str(exe_path),
        "dump_path": str(dump_path),
        "dosbox_log_path": str(dosbox_log_path),
        "jsonl_path": str(jsonl_path),
        "symbols_path": str(sym_path),
        "cs": prog_cs,
        "ds": prog_ds,
        "ss": prog_ss,
        "expected": {
            "exec_seg": exec_seg,
            "flatten_seg": flatten_seg,
            "write_ip": 0x7BED,
            "fn_off": 0x7A65,
            "target_off": target_off,
        },
    }


# ---------------------------------------------------------------------------
# Shape E: Scale benchmark (1 MB dump + 105 overlays -> must finish < 30s in --no-emu!)
# ---------------------------------------------------------------------------

def build_scale_105_overlays_fixture(out_dir: str | Path) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    prog_cs = 0x1000
    prog_ds = 0x2000
    prog_ss = 0x7000
    table_phys = 0x28000
    tbl_seg = table_phys >> 4
    mgr_off = 0x0900

    # Assemble 105 distinct compact overlays (each 0x60 bytes with 2 prologues using fast byte templates!)
    # Pure byte encoding of `push bp; mov bp, sp; mov ax, <c1>; xor ax, <c2>; pop bp; retf 2`
    # avoids 105 Keystone invocations so fixture generation itself takes <0.05s!
    ovl_blobs: list[bytes] = []
    ovl_eps: list[list[int]] = []
    for oid in range(1, 106):
        c1 = (oid * 257 + 17) & 0xFFFF
        c2 = (oid * 131 + 43) & 0xFFFF
        c3 = (oid * 97 + 71) & 0xFFFF
        c4 = (oid * 193 + 19) & 0xFFFF
        fn0 = b"\x55\x8B\xEC\xB8" + struct.pack("<H", c1) + b"\x35" + struct.pack("<H", c2) + b"\x5D\xCA\x02\x00"
        fn1 = b"\x55\x8B\xEC\xB8" + struct.pack("<H", c3) + b"\x35" + struct.pack("<H", c4) + b"\x5D\xCA\x02\x00"
        blob = (fn0.ljust(0x20, b"\x90") + fn1).ljust(0x40, b"\x00")
        ovl_blobs.append(blob)
        ovl_eps.append([0x0000, 0x0020])

    # 210 thunks (2 per overlay)
    tbl = bytearray()
    idx = 0
    for oid in range(1, 106):
        for ep in ovl_eps[oid - 1]:
            tbl.extend(build_rtlink_e8_ea_thunk(idx * 10, mgr_off, ep, 0x4000, oid, idx_size=2))
            idx += 1

    entry_code = b"\x55\x8B\xEC\x9A\x00\x00" + struct.pack("<H", tbl_seg) + b"\x5D\xCB"

    mz = _make_packed_root(seed=5005, size=1024)
    pad_mz = (16 - (len(mz) % 16)) % 16
    exe_bytes = bytearray(mz + b"\x00" * pad_mz)
    for blob in ovl_blobs:
        exe_bytes.extend(blob)
    exe_path = out / "scale_105_ovls.exe"
    exe_path.write_bytes(bytes(exe_bytes))

    dump = bytearray(0x10_0000)
    dump[prog_cs << 4 : (prog_cs << 4) + len(entry_code)] = entry_code
    dump[table_phys : table_phys + len(tbl)] = tbl
    # Make 5 overlays resident at different segments across the 1 MB dump
    for k, seg in enumerate([0x4000, 0x4800, 0x5000, 0x5800, 0x6000]):
        ovl_idx = k * 20
        dump[seg << 4 : (seg << 4) + len(ovl_blobs[ovl_idx])] = ovl_blobs[ovl_idx]

    dump_path = out / "scale_105_dump.bin"
    dump_path.write_bytes(bytes(dump))

    return {
        "exe_path": str(exe_path),
        "dump_path": str(dump_path),
        "cs": prog_cs,
        "ds": prog_ds,
        "ss": prog_ss,
        "overlay_count": 105,
        "thunk_count": 210,
    }
