"""16-bit x86 Capstone disassembly, string discovery, call graph, and XREF database."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from dos16re.disasm16 import disasm_one_16
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.models import FlatRegion, XRef

_FAR_PTR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]+)\s*(?::|,)\s*(?:0x)?([0-9a-fA-F]+)$")
_INDIRECT_RE = re.compile(
    r"(?:(ds|es|ss|cs):)?\[(di|si|bx)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\]",
    re.IGNORECASE,
)


@dataclass
class DisasmInsn:
    """One decoded 16-bit x86 instruction (or synthetic inline INT 3Fh thunk call)."""

    flat_addr: int
    region_id: str
    overlay_id: int | None
    offset: int
    size: int
    mnemonic: str
    op_str: str
    raw_bytes: bytes
    inline_thunk_overlay: int | None = None
    inline_thunk_offset: int | None = None
    resolved_target: int | None = None


@dataclass
class DiscoveredString:
    """A length-prefixed Pascal LSTRING or null-terminated C string found in the data segment."""

    flat_addr: int
    data_offset: int
    kind: str  # "lstring" or "cstring"
    value: str
    raw_length: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "flat_addr": f"0x{self.flat_addr:08X}",
            "data_offset": f"0x{self.data_offset:04X}",
            "kind": self.kind,
            "value": self.value,
            "raw_length": self.raw_length,
        }


@dataclass
class XRefDatabase:
    """Queryable cross-reference, string, and call-graph index for a flattened program."""

    program: FlattenedProgram
    instructions_by_region: dict[str, list[DisasmInsn]] = field(default_factory=dict)
    insn_by_flat_addr: dict[int, DisasmInsn] = field(default_factory=dict)
    xrefs: list[XRef] = field(default_factory=list)
    strings: dict[int, DiscoveredString] = field(default_factory=dict)
    call_graph: dict[int, set[int]] = field(default_factory=dict)

    def xrefs_to(self, flat_addr: int) -> list[XRef]:
        return [x for x in self.xrefs if x.to_addr == flat_addr]

    def xrefs_from(self, flat_addr: int) -> list[XRef]:
        return [x for x in self.xrefs if x.from_addr == flat_addr]

    def find_string_xrefs(self, substring: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        sub_l = substring.lower()
        for faddr, s in self.strings.items():
            if sub_l in s.value.lower():
                refs = self.xrefs_to(faddr)
                results.append(
                    {
                        "string": s.to_dict(),
                        "xrefs": [r.to_dict() for r in refs],
                    }
                )
        return results

    def unresolved_indirects(self) -> list[XRef]:
        return [
            x
            for x in self.xrefs
            if x.kind in ("indirect_read", "indirect_write") and x.to_addr == 0
        ]

    def summary(self) -> dict[str, Any]:
        by_kind: dict[str, int] = {}
        for x in self.xrefs:
            by_kind[x.kind] = by_kind.get(x.kind, 0) + 1
        return {
            "total_instructions": len(self.insn_by_flat_addr),
            "total_xrefs": len(self.xrefs),
            "xrefs_by_kind": by_kind,
            "strings_discovered": len(self.strings),
            "unresolved_indirect_count": len(self.unresolved_indirects()),
            "call_edges": sum(len(v) for v in self.call_graph.values()),
        }


def discover_strings(data_region: FlatRegion, min_len: int = 2) -> dict[int, DiscoveredString]:
    """Scan data segment for Pascal length-prefixed LSTRINGs and C null-terminated strings."""
    buf = data_region.data
    found: dict[int, DiscoveredString] = {}
    n = len(buf)
    pos = 0

    while pos < n:
        # Check Pascal 1-byte length-prefixed LSTRING (length >= 2 if surrounded by NULs, else >= 3)
        length = buf[pos]
        if min_len <= length <= 128 and pos + 1 + length <= n:
            payload = buf[pos + 1 : pos + 1 + length]
            if all(0x20 <= b <= 0x7E for b in payload):
                prev_ok = pos == 0 or buf[pos - 1] == 0
                next_ok = (pos + 1 + length == n) or buf[pos + 1 + length] == 0
                if (length >= 3 and (pos == 0 or buf[pos - 1] < 0x20 or buf[pos - 1] > 0x7E)) or (
                    length == 2 and prev_ok and next_ok and all(chr(b).isalpha() for b in payload)
                ):
                    faddr = data_region.flat_base + pos
                    found[faddr] = DiscoveredString(
                        flat_addr=faddr,
                        data_offset=pos,
                        kind="lstring",
                        value=payload.decode("ascii"),
                        raw_length=length + 1,
                    )
                    pos += length + 1
                    continue

        # Check null-terminated C string
        if 0x20 <= buf[pos] <= 0x7E:
            end = pos
            while end < n and 0x20 <= buf[end] <= 0x7E:
                end += 1
            if end < n and buf[end] == 0 and (end - pos) >= min_len:
                faddr = data_region.flat_base + pos
                found[faddr] = DiscoveredString(
                    flat_addr=faddr,
                    data_offset=pos,
                    kind="cstring",
                    value=buf[pos:end].decode("ascii"),
                    raw_length=(end - pos) + 1,
                )
                pos = end + 1
                continue

        pos += 1

    return found


def disassemble_region(program: FlattenedProgram, region: FlatRegion) -> list[DisasmInsn]:
    """Disassemble a 16-bit code region while cleanly handling RTLink thunk stubs, INT 3Fh, and INT 34h-3Dh FPU."""
    code = region.data
    insns: list[DisasmInsn] = []
    pos = 0
    n = len(code)

    # Precompute thunk stub spans to skip raw thunk table bytes in resident code
    thunk_spans: dict[int, int] = {}
    if region.kind == "resident":
        for t in program.thunks:
            if t.resident_segment == region.runtime_segment:
                thunk_spans[t.resident_offset] = t.stub_size

    # Known code resync boundaries (symbols, entry points, thunk targets) so inter-function NUL padding never desyncs decoding
    resync_offsets: set[int] = set()
    for faddr in program.symbols_by_flat_addr:
        if region.contains_flat(faddr):
            resync_offsets.add(faddr - region.flat_base)
    if region.kind == "resident":
        resync_offsets.add(program.image.entry_point.offset)
    elif region.overlay_id is not None:
        for ovl in program.image.overlays:
            if ovl.overlay_id == region.overlay_id:
                resync_offsets.update(ovl.entry_points)
        for t in program.thunks:
            if t.target_overlay_id == region.overlay_id:
                resync_offsets.add(t.target_offset)

    after_terminator = False
    while pos < n:
        if pos in thunk_spans:
            pos += thunk_spans[pos]
            after_terminator = True
            continue

        # Skip inter-function 0x00 padding after ret/retf/jmp or thunk tables so linear sweep stays aligned
        if after_terminator and code[pos] == 0x00 and pos not in resync_offsets:
            pos += 1
            continue
        after_terminator = False

        # Handle inline INT 3Fh <ovl_id:u8> <off:u16> overlay calls
        if pos + 5 <= n and code[pos] == 0xCD and code[pos + 1] == 0x3F:
            ovl_id = code[pos + 2]
            target_off = int.from_bytes(code[pos + 3 : pos + 5], "little")
            if ovl_id in program.overlay_regions:
                resolved = program.overlay_flat_addr(ovl_id, target_off)
                insns.append(
                    DisasmInsn(
                        flat_addr=region.flat_base + pos,
                        region_id=region.region_id,
                        overlay_id=region.overlay_id,
                        offset=pos,
                        size=5,
                        mnemonic="int3f_call",
                        op_str=f"ovl{ovl_id}:0x{target_off:04X}",
                        raw_bytes=code[pos : pos + 5],
                        inline_thunk_overlay=ovl_id,
                        inline_thunk_offset=target_off,
                        resolved_target=resolved,
                    )
                )
                pos += 5
                continue

        # Decode a single 16-bit instruction (Capstone or pure-Python fallback in --no-emu mode)
        dec = disasm_one_16(code, pos, detail=False)
        insns.append(
            DisasmInsn(
                flat_addr=region.flat_base + pos,
                region_id=region.region_id,
                overlay_id=region.overlay_id,
                offset=pos,
                size=dec.size,
                mnemonic=dec.mnemonic,
                op_str=dec.op_str,
                raw_bytes=dec.raw_bytes,
            )
        )
        if dec.mnemonic in ("ret", "retf", "iret", "jmp", "ljmp"):
            after_terminator = True
        pos += max(1, dec.size)

    return insns


def _parse_int_literal(s: str) -> int | None:
    s = s.strip()
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s)
    except ValueError:
        return None


def build_xref_database(program: FlattenedProgram) -> XRefDatabase:
    """Disassemble all code regions and construct the full XREF & call-graph database."""
    db = XRefDatabase(program=program)
    db.strings = discover_strings(program.data_region)
    string_by_data_off = {s.data_offset: s for s in db.strings.values()}

    code_regions = [program.resident_region, *program.overlay_regions.values()]
    for region in code_regions:
        insns = disassemble_region(program, region)
        db.instructions_by_region[region.region_id] = insns
        for insn in insns:
            db.insn_by_flat_addr[insn.flat_addr] = insn

    for region in code_regions:
        for insn in db.instructions_by_region[region.region_id]:
            # 1. Inline INT 3Fh overlay call
            if insn.mnemonic == "int3f_call" and insn.resolved_target is not None:
                t_reg = program.region_for_flat_addr(insn.resolved_target)
                db.xrefs.append(
                    XRef(
                        from_addr=insn.flat_addr,
                        to_addr=insn.resolved_target,
                        kind="thunk_call",
                        from_region=region.region_id,
                        to_region=t_reg.region_id if t_reg else "unknown",
                        note=f"inline INT 3Fh -> {insn.op_str}",
                    )
                )
                db.call_graph.setdefault(insn.flat_addr, set()).add(insn.resolved_target)
                continue

            # 2. Direct CALL / JMP / Jcc analysis
            if insn.mnemonic in ("call", "lcall", "jmp", "ljmp") or insn.mnemonic.startswith("j"):
                op = insn.op_str.strip()
                far_m = _FAR_PTR_RE.match(op)
                if far_m:
                    seg = int(far_m.group(1), 16)
                    off = int(far_m.group(2), 16)
                    resolved, thunk = program.resolve_call_target(region, off, target_segment=seg)
                    if resolved is not None:
                        insn.resolved_target = resolved
                        t_reg = program.region_for_flat_addr(resolved)
                        kind = "thunk_call" if thunk else ("call" if "call" in insn.mnemonic else "jump")
                        db.xrefs.append(
                            XRef(
                                from_addr=insn.flat_addr,
                                to_addr=resolved,
                                kind=kind,
                                from_region=region.region_id,
                                to_region=t_reg.region_id if t_reg else "unknown",
                                via_thunk_id=thunk.thunk_id if thunk else None,
                                note=f"via thunk #{thunk.thunk_id}" if thunk else "",
                            )
                        )
                        if "call" in insn.mnemonic:
                            db.call_graph.setdefault(insn.flat_addr, set()).add(resolved)
                    continue

                imm = _parse_int_literal(op)
                if imm is not None:
                    resolved, thunk = program.resolve_call_target(region, imm, target_segment=None)
                    if resolved is not None:
                        insn.resolved_target = resolved
                        t_reg = program.region_for_flat_addr(resolved)
                        kind = "thunk_call" if thunk else ("call" if "call" in insn.mnemonic else "jump")
                        db.xrefs.append(
                            XRef(
                                from_addr=insn.flat_addr,
                                to_addr=resolved,
                                kind=kind,
                                from_region=region.region_id,
                                to_region=t_reg.region_id if t_reg else "unknown",
                                via_thunk_id=thunk.thunk_id if thunk else None,
                                note=f"via thunk #{thunk.thunk_id}" if thunk else "",
                            )
                        )
                        if "call" in insn.mnemonic:
                            db.call_graph.setdefault(insn.flat_addr, set()).add(resolved)
                    continue

            # 3. Data, string, and indirect register-relative XREFs via unified 16-bit detailed decode
            dec_d = disasm_one_16(insn.raw_bytes, 0, detail=True)
            ops = dec_d.operands

            # Check immediate references to strings in data segment (e.g., mov si, 0x0040 / push 0x0040)
            for op in ops:
                if op.kind == "imm" and op.imm is not None:
                    val = op.imm & 0xFFFF
                    if val in string_by_data_off:
                        s = string_by_data_off[val]
                        db.xrefs.append(
                            XRef(
                                from_addr=insn.flat_addr,
                                to_addr=s.flat_addr,
                                kind="string",
                                from_region=region.region_id,
                                to_region="data",
                                note=f'{s.kind} "{s.value}"',
                            )
                        )

            # Check direct memory accesses `[imm16]` and indirect `[di+disp]`/`[si+disp]`/`[bx+disp]`
            for idx, op in enumerate(ops):
                if op.kind != "mem":
                    continue
                is_write = idx == 0 and insn.mnemonic in (
                    "mov",
                    "add",
                    "sub",
                    "or",
                    "and",
                    "xor",
                    "inc",
                    "dec",
                    "stosb",
                    "stosw",
                    "fst",
                    "fstp",
                    "fist",
                    "fistp",
                )
                base_name = op.mem_base
                index_name = op.mem_index
                disp = op.mem_disp

                # Direct global offset `[0x0010]` (supports both initialized data and BSS/zero-trimmed DS offsets)
                if not base_name and not index_name:
                    off = disp & 0xFFFF
                    data_flat = program.data_flat_addr(off)
                    if data_flat is None:
                        data_flat = program.data_region.flat_base + off
                    kind = "data_write" if is_write else "data_read"
                    if off in string_by_data_off:
                        kind = "string"
                    db.xrefs.append(
                        XRef(
                            from_addr=insn.flat_addr,
                            to_addr=data_flat,
                            kind=kind,
                            from_region=region.region_id,
                            to_region="data",
                            note=f"{op.mem_seg}:[0x{off:04X}]",
                        )
                    )
                else:
                    # Check indirect register-relative access via DI, SI, BX (non-BP stack)
                    m = _INDIRECT_RE.search(insn.op_str)
                    if m:
                        seg_reg = (m.group(1) or "ds").lower()
                        base_reg = m.group(2).lower()
                        sign = m.group(3)
                        disp_str = m.group(4)
                        disp_val = _parse_int_literal(disp_str) or 0 if disp_str else 0
                        if sign == "-":
                            disp_val = -disp_val
                        kind = "indirect_write" if is_write else "indirect_read"
                        db.xrefs.append(
                            XRef(
                                from_addr=insn.flat_addr,
                                to_addr=0,  # Unresolved statically — trace enrichment resolves this!
                                kind=kind,
                                from_region=region.region_id,
                                to_region="unresolved",
                                note=f"unresolved {seg_reg}:[{base_reg}{disp_val:+d}] (disp=0x{disp_val & 0xFFFF:02X})",
                            )
                        )

    return db
