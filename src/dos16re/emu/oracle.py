"""Built-in Unicorn 16-bit real-mode x86 emulator oracle with dynamic RTLink overlay swapping."""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, field
from typing import Any

from dos16re.disasm16 import disasm_one_16
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.models import TraceEvent, TraceMemAccess
from dos16re.runtime_cfg import EmulationUnavailableError, has_unicorn, is_no_emu

_MEM_SIZE = 0x10_0000  # 1 MiB 8086 real-mode address space
_STACK_SEG = 0x5000
_STACK_INIT_SP = 0x8000
_HALT_SEG = 0x6000
_HALT_OFF = 0x0000
_HALT_PHYS = (_HALT_SEG << 4) + _HALT_OFF
_RET_TRAMP_OFF = 0xFF00  # Inside resident segment: INT 3Eh overlay-restore trampoline

_INDIRECT_OP_RE = re.compile(
    r"(?:(ds|es|ss|cs):)?\[(di|si|bx)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\]",
    re.IGNORECASE,
)


def pascal_round_half_away(val: float) -> int:
    """Pascal-style round-half-away-from-zero."""
    if val >= 0.0:
        return int(math.floor(val + 0.5))
    return int(math.ceil(val - 0.5))


@dataclass
class EmulationResult:
    """Result of executing a 16-bit function on the Unicorn real-mode oracle."""

    ax: int
    dx: int
    dx_ax_u32: int
    dx_ax_i32: int
    ax_i16: int
    float32_return: float
    eflags: int
    regs: dict[str, int]
    data_bytes: bytes
    traces: list[TraceEvent] = field(default_factory=list)
    dos_output: list[str] = field(default_factory=list)
    overlays_loaded: list[int] = field(default_factory=list)
    instructions_executed: int = 0


class Dos16Oracle:
    """16-bit real-mode x86 emulator with live RTLink overlay swapping and MS Pascal FP hooks."""

    def __init__(self, program: FlattenedProgram) -> None:
        self.program = program

    def call_function(
        self,
        func_flat_addr: int,
        args: list[tuple[int, int]] | None = None,
        *,
        is_far: bool = True,
        initial_regs: dict[str, int] | None = None,
        data_overrides: dict[int, bytes] | None = None,
        record_trace: bool = False,
        max_insns: int = 50_000,
    ) -> EmulationResult:
        """Execute a 16-bit function by flattened address with real-mode overlay swapping.

        `args`: list of `(value, byte_size)` pushed LEFT-TO-RIGHT (MS Pascal convention).
                `byte_size` may be 2 (16-bit word), 4 (32-bit dword/REAL4), or 8 (64-bit REAL8).
        """
        if is_no_emu() or not has_unicorn():
            raise EmulationUnavailableError(
                "Emulation is disabled (--no-emu) or the unicorn native wheel is not installed. "
                "Static commands (inspect, flatten, xrefs, decompile, who-writes, reachable, gate, "
                "strings, export-ghidra, report) work without Unicorn."
            )

        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_CODE,
            UC_HOOK_INTR,
            UC_HOOK_MEM_READ,
            UC_HOOK_MEM_WRITE,
            UC_MEM_WRITE,
            UC_MODE_16,
            UC_PROT_ALL,
            Uc,
        )
        from unicorn.x86_const import (
            UC_X86_REG_AX,
            UC_X86_REG_BP,
            UC_X86_REG_BX,
            UC_X86_REG_CS,
            UC_X86_REG_CX,
            UC_X86_REG_DI,
            UC_X86_REG_DS,
            UC_X86_REG_DX,
            UC_X86_REG_EFLAGS,
            UC_X86_REG_ES,
            UC_X86_REG_IP,
            UC_X86_REG_SI,
            UC_X86_REG_SP,
            UC_X86_REG_SS,
        )

        reg = self.program.region_for_flat_addr(func_flat_addr)
        if reg is None or reg.kind == "data":
            raise ValueError(f"Address 0x{func_flat_addr:08X} is not in an executable region")

        uc = Uc(UC_ARCH_X86, UC_MODE_16)
        uc.mem_map(0, _MEM_SIZE, UC_PROT_ALL)

        res_reg = self.program.resident_region
        data_reg = self.program.data_region
        res_phys = res_reg.runtime_segment << 4
        data_phys = data_reg.runtime_segment << 4

        # Write resident code and data segment into real-mode RAM
        if res_reg.data:
            uc.mem_write(res_phys, res_reg.data)
        if data_reg.data:
            uc.mem_write(data_phys, data_reg.data)
        for off, patch in (data_overrides or {}).items():
            uc.mem_write(data_phys + off, patch)

        # Install halt sentinel (HLT) at _HALT_SEG:_HALT_OFF and overlay-restore trampoline (INT 3Eh)
        uc.mem_write(_HALT_PHYS, b"\xF4\xF4")
        tramp_phys = res_phys + _RET_TRAMP_OFF
        uc.mem_write(tramp_phys, b"\xCD\x3E")  # INT 3Eh

        active_overlay_id: list[int | None] = [None]
        overlay_stack: list[tuple[int | None, int, int]] = []  # (prev_ovl_id, ret_cs, ret_ip)
        overlays_loaded: list[int] = []
        dos_output: list[str] = []
        traces: list[TraceEvent] = []
        insn_count = [0]
        last_pc_info: list[tuple[int | None, int, int, str, str]] = [(None, 0, 0, "", "")]

        max_ovl_size = max((r.size for r in self.program.overlay_regions.values()), default=0)

        def _load_overlay(ovl_id: int) -> int:
            ovl_region = self.program.overlay_regions.get(ovl_id)
            if ovl_region is None:
                raise RuntimeError(f"RTLink requested unknown overlay_id={ovl_id}")
            phys = ovl_region.runtime_segment << 4
            # Zero out any leftover tail from a larger previous overlay, write new code, and flush TCG JIT cache!
            clear_len = max(max_ovl_size, ovl_region.size, 0x100)
            padded = ovl_region.data.ljust(clear_len, b"\x00")
            uc.mem_write(phys, padded)
            uc.ctl_remove_cache(phys, phys + clear_len)
            active_overlay_id[0] = ovl_id
            overlays_loaded.append(ovl_id)
            return ovl_region.runtime_segment

        # If target function is itself in an overlay, swap that overlay in now
        if reg.kind == "overlay" and reg.overlay_id is not None:
            start_seg = _load_overlay(reg.overlay_id)
        else:
            start_seg = res_reg.runtime_segment
        start_off = func_flat_addr - reg.flat_base

        # Set up segment registers & stack
        uc.reg_write(UC_X86_REG_DS, data_reg.runtime_segment)
        uc.reg_write(UC_X86_REG_ES, data_reg.runtime_segment)
        uc.reg_write(UC_X86_REG_SS, _STACK_SEG)
        sp = _STACK_INIT_SP

        def _push16(val: int) -> None:
            nonlocal sp
            sp = (sp - 2) & 0xFFFF
            uc.mem_write((_STACK_SEG << 4) + sp, struct.pack("<H", val & 0xFFFF))

        def _pop16() -> int:
            nonlocal sp
            cur_sp = uc.reg_read(UC_X86_REG_SP) & 0xFFFF
            val = struct.unpack("<H", bytes(uc.mem_read((_STACK_SEG << 4) + cur_sp, 2)))[0]
            uc.reg_write(UC_X86_REG_SP, (cur_sp + 2) & 0xFFFF)
            sp = (cur_sp + 2) & 0xFFFF
            return val

        # Push MS Pascal arguments LEFT-TO-RIGHT (for 32/64-bit values, high word first so low word is at lower address)
        for val, sz in args or []:
            if sz == 2:
                _push16(val & 0xFFFF)
            elif sz == 4:
                _push16((val >> 16) & 0xFFFF)
                _push16(val & 0xFFFF)
            elif sz == 8:
                for shift in (48, 32, 16, 0):
                    _push16((val >> shift) & 0xFFFF)
            else:
                raise ValueError(f"Unsupported Pascal arg byte size: {sz}")

        # Push sentinel return address
        if is_far:
            _push16(_HALT_SEG)
            _push16(_HALT_OFF)
        else:
            # Put HLT sentinel in same segment at 0xFF80 for near calls
            near_halt_off = 0xFF80
            uc.mem_write((start_seg << 4) + near_halt_off, b"\xF4\xF4")
            _push16(near_halt_off)

        uc.reg_write(UC_X86_REG_SP, sp)
        uc.reg_write(UC_X86_REG_BP, 0)
        uc.reg_write(UC_X86_REG_CS, start_seg)
        uc.reg_write(UC_X86_REG_IP, start_off)

        # Apply optional initial general-purpose / segment registers
        reg_map = {
            "ax": UC_X86_REG_AX,
            "bx": UC_X86_REG_BX,
            "cx": UC_X86_REG_CX,
            "dx": UC_X86_REG_DX,
            "si": UC_X86_REG_SI,
            "di": UC_X86_REG_DI,
            "bp": UC_X86_REG_BP,
            "ds": UC_X86_REG_DS,
            "es": UC_X86_REG_ES,
        }
        for rname, rval in (initial_regs or {}).items():
            if rname.lower() in reg_map:
                uc.reg_write(reg_map[rname.lower()], rval & 0xFFFF)

        # Interrupt handler: RTLink INT 3Fh, overlay restore INT 3Eh, MS Pascal FP INT 34h/35h, DOS INT 21h/10h
        def _hook_intr(u: Uc, intno: int, _user_data: Any) -> None:
            cs = u.reg_read(UC_X86_REG_CS) & 0xFFFF
            ip = u.reg_read(UC_X86_REG_IP) & 0xFFFF
            ss = u.reg_read(UC_X86_REG_SS) & 0xFFFF
            cur_sp = u.reg_read(UC_X86_REG_SP) & 0xFFFF
            bp = u.reg_read(UC_X86_REG_BP) & 0xFFFF

            if intno == 0x3F:
                # RTLink / MS Overlay Manager thunk call:
                # Bytes at CS:IP right after `CD 3F` are: DB overlay_id, DW target_offset
                stub_phys = (cs << 4) + ip
                ovl_id = bytes(u.mem_read(stub_phys, 1))[0]
                target_off = struct.unpack("<H", bytes(u.mem_read(stub_phys + 1, 2)))[0]

                # Check if INT 3Fh was inside a resident thunk stub (called via CALL FAR thunk)
                # vs inline inside caller code.
                res_stub_off = ip - 2
                is_thunk_slot = (
                    cs == res_reg.runtime_segment
                    and res_stub_off in self.program.thunk_by_resident_offset
                )

                if is_thunk_slot:
                    # Caller's far return address (IP, CS) is on top of stack; intercept it with trampoline
                    caller_ip = struct.unpack("<H", bytes(u.mem_read((ss << 4) + cur_sp, 2)))[0]
                    caller_cs = struct.unpack("<H", bytes(u.mem_read((ss << 4) + cur_sp + 2, 2)))[0]
                    overlay_stack.append((active_overlay_id[0], caller_cs, caller_ip))
                    # Replace return address on stack with resident trampoline (INT 3Eh)
                    u.mem_write((ss << 4) + cur_sp, struct.pack("<HH", _RET_TRAMP_OFF, res_reg.runtime_segment))
                else:
                    # Inline INT 3Fh: push trampoline far return address, save caller's continuation IP+3
                    overlay_stack.append((active_overlay_id[0], cs, (ip + 3) & 0xFFFF))
                    new_sp = (cur_sp - 4) & 0xFFFF
                    u.mem_write((ss << 4) + new_sp, struct.pack("<HH", _RET_TRAMP_OFF, res_reg.runtime_segment))
                    u.reg_write(UC_X86_REG_SP, new_sp)

                if record_trace:
                    traces.append(
                        TraceEvent(
                            pc_overlay_id=active_overlay_id[0],
                            pc_seg=cs,
                            pc_off=(ip - 2) & 0xFFFF,
                            ds=u.reg_read(UC_X86_REG_DS) & 0xFFFF,
                            es=u.reg_read(UC_X86_REG_ES) & 0xFFFF,
                            ss=ss,
                            sp=cur_sp,
                            bp=bp,
                            target_overlay_id=ovl_id,
                            target_off=target_off,
                        )
                    )

                new_cs = _load_overlay(ovl_id)
                u.reg_write(UC_X86_REG_CS, new_cs)
                u.reg_write(UC_X86_REG_IP, target_off)
                return

            if intno == 0x3E:
                # Overlay return trampoline: restore caller's overlay and jump back to caller_cs:caller_ip
                if not overlay_stack:
                    u.emu_stop()
                    return
                prev_ovl, ret_cs, ret_ip = overlay_stack.pop()
                if prev_ovl is not None:
                    _load_overlay(prev_ovl)
                else:
                    active_overlay_id[0] = None
                u.reg_write(UC_X86_REG_CS, ret_cs)
                u.reg_write(UC_X86_REG_IP, ret_ip)
                return

            if intno == 0x34:
                # MS Pascal 4-byte REAL (IEEE-754 float32) software helper interrupt
                subop = u.reg_read(UC_X86_REG_AX) & 0xFF
                bp_phys = (ss << 4) + bp
                if subop in (1, 2, 3, 4, 6):
                    # Binary REAL4 ops: Pascal pushes left-to-right => arg1 at [bp+10], arg2 at [bp+6] (far call)
                    b_raw = bytes(u.mem_read(bp_phys + 6, 4))
                    a_raw = bytes(u.mem_read(bp_phys + 10, 4))
                    a_val = struct.unpack("<f", a_raw)[0]
                    b_val = struct.unpack("<f", b_raw)[0]
                    if subop == 1:
                        res_f = a_val + b_val
                    elif subop == 2:
                        res_f = a_val - b_val
                    elif subop == 3:
                        res_f = a_val * b_val
                    elif subop == 4:
                        res_f = a_val / b_val if b_val != 0.0 else 0.0
                    else:  # subop == 6: compare
                        cmp_r = -1 if a_val < b_val else (1 if a_val > b_val else 0)
                        u.reg_write(UC_X86_REG_AX, cmp_r & 0xFFFF)
                        return
                    packed = struct.pack("<f", res_f)
                    lo, hi = struct.unpack("<HH", packed)
                    u.reg_write(UC_X86_REG_AX, lo)
                    u.reg_write(UC_X86_REG_DX, hi)
                    return
                if subop == 5:
                    # Unary REAL4 round -> int16 in AX
                    a_raw = bytes(u.mem_read(bp_phys + 6, 4))
                    a_val = struct.unpack("<f", a_raw)[0]
                    rounded = pascal_round_half_away(a_val)
                    u.reg_write(UC_X86_REG_AX, rounded & 0xFFFF)
                    return

            if intno == 0x35:
                # MS Pascal 8-byte REAL8/DOUBLE software helper interrupt
                # Takes pointers DS:SI (arg1), DS:DI (arg2), ES:BX (result out) OR stack for round
                subop = u.reg_read(UC_X86_REG_AX) & 0xFF
                ds_v = u.reg_read(UC_X86_REG_DS) & 0xFFFF
                es_v = u.reg_read(UC_X86_REG_ES) & 0xFFFF
                si_v = u.reg_read(UC_X86_REG_SI) & 0xFFFF
                di_v = u.reg_read(UC_X86_REG_DI) & 0xFFFF
                bx_v = u.reg_read(UC_X86_REG_BX) & 0xFFFF
                if subop in (1, 2, 3, 4):
                    a_val = struct.unpack("<d", bytes(u.mem_read((ds_v << 4) + si_v, 8)))[0]
                    b_val = struct.unpack("<d", bytes(u.mem_read((ds_v << 4) + di_v, 8)))[0]
                    if subop == 1:
                        res_d = a_val + b_val
                    elif subop == 2:
                        res_d = a_val - b_val
                    elif subop == 3:
                        res_d = a_val * b_val
                    else:
                        res_d = a_val / b_val if b_val != 0.0 else 0.0
                    u.mem_write((es_v << 4) + bx_v, struct.pack("<d", res_d))
                    return
                if subop == 5:
                    # Round REAL8 at DS:SI -> int32 in DX:AX
                    a_val = struct.unpack("<d", bytes(u.mem_read((ds_v << 4) + si_v, 8)))[0]
                    rounded = pascal_round_half_away(a_val)
                    u.reg_write(UC_X86_REG_AX, rounded & 0xFFFF)
                    u.reg_write(UC_X86_REG_DX, (rounded >> 16) & 0xFFFF)
                    return

            if intno == 0x21:
                ah = (u.reg_read(UC_X86_REG_AX) >> 8) & 0xFF
                if ah == 0x09:
                    ds_v = u.reg_read(UC_X86_REG_DS) & 0xFFFF
                    dx_v = u.reg_read(UC_X86_REG_DX) & 0xFFFF
                    raw_s = bytes(u.mem_read((ds_v << 4) + dx_v, 128))
                    end_i = raw_s.find(b"$")
                    txt = raw_s[: end_i if end_i >= 0 else 64].decode("ascii", errors="replace")
                    dos_output.append(txt)
                    return
                if ah == 0x4C:
                    u.emu_stop()
                    return

            if intno == 0x10:
                dos_output.append(f"INT10(AX=0x{u.reg_read(UC_X86_REG_AX) & 0xFFFF:04X})")
                return

        uc.hook_add(UC_HOOK_INTR, _hook_intr)

        # Collect RTLink E8/EA/idx overlay manager offsets so E8/EA/idx thunks swap overlays live!
        rtlink_mgr_phys: set[int] = {
            res_phys + t.manager_offset
            for t in self.program.thunks
            if t.manager_offset is not None
        }

        # Code execution hook: enforce instruction budget, stop at HLT, handle RTLink E8/EA mgr, record traces
        def _hook_code(u: Uc, address: int, size: int, _user_data: Any) -> None:
            if address == _HALT_PHYS or (not is_far and address == ((start_seg << 4) + 0xFF80)):
                u.emu_stop()
                return
            if address in rtlink_mgr_phys:
                # Entered RTLink overlay manager from `E8 rel16` inside a thunk stub:
                # Stack top = near return IP (entry_off + 3); below it = caller's far (IP, CS)
                ss = u.reg_read(UC_X86_REG_SS) & 0xFFFF
                cur_sp = u.reg_read(UC_X86_REG_SP) & 0xFFFF
                near_ret = struct.unpack("<H", bytes(u.mem_read((ss << 4) + cur_sp, 2)))[0]
                entry_off = (near_ret - 3) & 0xFFFF
                thunk = self.program.thunk_by_resident_offset.get(entry_off)
                if thunk is not None:
                    new_sp = (cur_sp + 2) & 0xFFFF
                    u.reg_write(UC_X86_REG_SP, new_sp)
                    caller_ip, caller_cs = struct.unpack("<HH", bytes(u.mem_read((ss << 4) + new_sp, 4)))
                    overlay_stack.append((active_overlay_id[0], caller_cs, caller_ip))
                    u.mem_write((ss << 4) + new_sp, struct.pack("<HH", _RET_TRAMP_OFF, res_reg.runtime_segment))
                    new_cs = _load_overlay(thunk.target_overlay_id)
                    u.reg_write(UC_X86_REG_CS, new_cs)
                    u.reg_write(UC_X86_REG_IP, thunk.target_offset)
                    return
            insn_count[0] += 1
            if insn_count[0] > max_insns:
                u.emu_stop()
                return

            if record_trace:
                cs_v = u.reg_read(UC_X86_REG_CS) & 0xFFFF
                ip_v = u.reg_read(UC_X86_REG_IP) & 0xFFFF
                raw_b = bytes(u.mem_read(address, min(size, 15)))
                dec = disasm_one_16(raw_b, 0, detail=False)
                mnem = dec.mnemonic
                op_s = dec.op_str
                last_pc_info[0] = (active_overlay_id[0], cs_v, ip_v, mnem, op_s)
                traces.append(
                    TraceEvent(
                        pc_overlay_id=active_overlay_id[0],
                        pc_seg=cs_v,
                        pc_off=ip_v,
                        ds=u.reg_read(UC_X86_REG_DS) & 0xFFFF,
                        es=u.reg_read(UC_X86_REG_ES) & 0xFFFF,
                        ss=u.reg_read(UC_X86_REG_SS) & 0xFFFF,
                        sp=u.reg_read(UC_X86_REG_SP) & 0xFFFF,
                        bp=u.reg_read(UC_X86_REG_BP) & 0xFFFF,
                        regs={
                            "ax": u.reg_read(UC_X86_REG_AX) & 0xFFFF,
                            "bx": u.reg_read(UC_X86_REG_BX) & 0xFFFF,
                            "cx": u.reg_read(UC_X86_REG_CX) & 0xFFFF,
                            "dx": u.reg_read(UC_X86_REG_DX) & 0xFFFF,
                            "si": u.reg_read(UC_X86_REG_SI) & 0xFFFF,
                            "di": u.reg_read(UC_X86_REG_DI) & 0xFFFF,
                        },
                    )
                )

        uc.hook_add(UC_HOOK_CODE, _hook_code)

        # Memory watchpoint hooks for capturing indirect [di+xx] / [si+xx] / [bx+xx] accesses
        if record_trace:
            def _hook_mem(u: Uc, access: int, address: int, size: int, value: int, _user_data: Any) -> None:
                ovl_id, cs_v, ip_v, mnem, op_s = last_pc_info[0]
                m = _INDIRECT_OP_RE.search(op_s)
                if not m:
                    return
                seg_reg = (m.group(1) or "ds").lower()
                base_reg = m.group(2).lower()
                sign = m.group(3)
                disp_s = m.group(4)
                disp = 0
                if disp_s:
                    disp = int(disp_s, 16) if disp_s.lower().startswith("0x") else int(disp_s)
                    if sign == "-":
                        disp = -disp
                seg_val = u.reg_read(
                    {"ds": UC_X86_REG_DS, "es": UC_X86_REG_ES, "ss": UC_X86_REG_SS, "cs": UC_X86_REG_CS}[seg_reg]
                ) & 0xFFFF
                # Skip stack-frame accesses when instruction is addressing DS/ES data
                if seg_reg != "ss" and (_STACK_SEG << 4) <= address < ((_STACK_SEG << 4) + 0x10000):
                    return
                base_val = u.reg_read(
                    {"di": UC_X86_REG_DI, "si": UC_X86_REG_SI, "bx": UC_X86_REG_BX}[base_reg]
                ) & 0xFFFF
                eff_off = (address - (seg_val << 4)) & 0xFFFF
                kind = "write" if access == UC_MEM_WRITE else "read"
                if kind == "read":
                    try:
                        val = int.from_bytes(bytes(u.mem_read(address, size)), "little")
                    except Exception:
                        val = 0
                else:
                    val = value
                ma = TraceMemAccess(
                    pc_overlay_id=ovl_id,
                    pc_seg=cs_v,
                    pc_off=ip_v,
                    access_kind=kind,
                    seg_reg=seg_reg,
                    seg_value=seg_val,
                    base_reg=base_reg,
                    base_value=base_val,
                    displacement=disp,
                    effective_offset=eff_off,
                    size=size,
                    value=val,
                )
                if traces:
                    traces[-1].mem_accesses.append(ma)

            uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _hook_mem)

        # Start real-mode execution and always release native Unicorn handle cleanly
        start_phys = (start_seg << 4) + start_off
        try:
            uc.emu_start(start_phys, _HALT_PHYS)

            ax = uc.reg_read(UC_X86_REG_AX) & 0xFFFF
            dx = uc.reg_read(UC_X86_REG_DX) & 0xFFFF
            dx_ax_u32 = (dx << 16) | ax
            dx_ax_i32 = struct.unpack("<i", struct.pack("<I", dx_ax_u32))[0]
            ax_i16 = struct.unpack("<h", struct.pack("<H", ax))[0]
            float32_ret = struct.unpack("<f", struct.pack("<I", dx_ax_u32))[0]
            eflags = uc.reg_read(UC_X86_REG_EFLAGS) & 0xFFFF

            final_data = bytes(uc.mem_read(data_phys, len(data_reg.data))) if data_reg.data else b""
            regs_out = {
                "ax": ax,
                "bx": uc.reg_read(UC_X86_REG_BX) & 0xFFFF,
                "cx": uc.reg_read(UC_X86_REG_CX) & 0xFFFF,
                "dx": dx,
                "si": uc.reg_read(UC_X86_REG_SI) & 0xFFFF,
                "di": uc.reg_read(UC_X86_REG_DI) & 0xFFFF,
                "bp": uc.reg_read(UC_X86_REG_BP) & 0xFFFF,
                "sp": uc.reg_read(UC_X86_REG_SP) & 0xFFFF,
                "ds": uc.reg_read(UC_X86_REG_DS) & 0xFFFF,
                "es": uc.reg_read(UC_X86_REG_ES) & 0xFFFF,
            }
        finally:
            del uc

        return EmulationResult(
            ax=ax,
            dx=dx,
            dx_ax_u32=dx_ax_u32,
            dx_ax_i32=dx_ax_i32,
            ax_i16=ax_i16,
            float32_return=float32_ret,
            eflags=eflags,
            regs=regs_out,
            data_bytes=final_data,
            traces=traces,
            dos_output=dos_output,
            overlays_loaded=overlays_loaded,
            instructions_executed=insn_count[0],
        )
