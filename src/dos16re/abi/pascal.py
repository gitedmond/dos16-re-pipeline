"""1988 Microsoft Pascal 4.0 ABI analyzer: function discovery, Pascal params/locals, and nested static links."""

from __future__ import annotations

import re
from pathlib import Path

from dos16re.abi.runtime_sigs import RuntimeSignatureMatcher
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import DisasmInsn, XRefDatabase
from dos16re.models import FlatRegion, FunctionInfo, LocalVarInfo, ParamInfo

_BP_MEM_RE = re.compile(r"(byte|word|dword|qword)?\s*(?:ptr\s+)?(?:ss:)?\[bp\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)
_PARENT_MEM_RE = re.compile(r"(?:ss:)?\[(bx|si|di)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)
_SIZE_MAP = {"byte": 1, "word": 2, "dword": 4, "qword": 8}


def _parse_int(s: str) -> int:
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def discover_and_analyze_functions(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    extra_sig_paths: list[str | Path] | None = None,
) -> dict[int, FunctionInfo]:
    """Discover all functions across resident + flattened overlays and analyze their MS Pascal ABI."""
    sig_matcher = RuntimeSignatureMatcher(extra_sig_paths=extra_sig_paths)
    code_regions = [program.resident_region, *program.overlay_regions.values()]
    region_starts: dict[str, set[int]] = {r.region_id: set() for r in code_regions}

    # Seed 1: Entry point
    ep_flat = program.overlay_flat_addr(None, program.image.entry_point.offset)
    if ep_flat is not None and ep_flat in xref_db.insn_by_flat_addr:
        region_starts["resident"].add(ep_flat)

    # Seed 2: All resolved RTLink thunk targets
    for thunk in program.thunks:
        if thunk.resolved_flat_addr is not None:
            reg = program.region_for_flat_addr(thunk.resolved_flat_addr)
            if reg and reg.kind != "data":
                region_starts[reg.region_id].add(thunk.resolved_flat_addr)

    # Seed 3: Explicit overlay entry points
    for ovl in program.image.overlays:
        reg = program.overlay_regions.get(ovl.overlay_id)
        if reg:
            for ep in ovl.entry_points:
                faddr = reg.flat_base + ep
                if reg.contains_flat(faddr):
                    region_starts[reg.region_id].add(faddr)

    # Seed 4: All call / thunk_call targets from XRefDatabase
    for xref in xref_db.xrefs:
        if xref.kind in ("call", "thunk_call"):
            reg = program.region_for_flat_addr(xref.to_addr)
            if reg and reg.kind != "data":
                region_starts[reg.region_id].add(xref.to_addr)

    # Seed 5: Known code symbols
    for faddr in program.symbols_by_flat_addr:
        reg = program.region_for_flat_addr(faddr)
        if reg and reg.kind != "data":
            region_starts[reg.region_id].add(faddr)

    # Seed 6: Standard MS Pascal / 16-bit prologues (`push bp; mov bp, sp`)
    for reg in code_regions:
        insns = xref_db.instructions_by_region.get(reg.region_id, [])
        for idx in range(len(insns) - 1):
            i0, i1 = insns[idx], insns[idx + 1]
            if i0.mnemonic == "push" and i0.op_str.strip().lower() == "bp":
                if i1.mnemonic == "mov" and i1.op_str.replace(" ", "").lower() == "bp,sp":
                    region_starts[reg.region_id].add(i0.flat_addr)

    functions: dict[int, FunctionInfo] = {}
    used_names: set[str] = set()

    for reg in code_regions:
        insns = xref_db.instructions_by_region.get(reg.region_id, [])
        if not insns:
            continue
        sorted_starts = sorted(region_starts[reg.region_id])
        if not sorted_starts:
            continue

        addr_to_idx = {ins.flat_addr: i for i, ins in enumerate(insns)}

        for s_idx, start_addr in enumerate(sorted_starts):
            if start_addr not in addr_to_idx:
                continue
            next_start = sorted_starts[s_idx + 1] if s_idx + 1 < len(sorted_starts) else reg.flat_end
            start_i = addr_to_idx[start_addr]

            # Gather instructions belonging to this function up to next_start (stopping after terminal ret if no forward branch crosses it)
            func_insns = _collect_function_insns(insns, start_i, next_start)
            if not func_insns:
                continue

            func_end = func_insns[-1].flat_addr + func_insns[-1].size
            func_size = func_end - start_addr
            orig_off = start_addr - reg.flat_base
            func_bytes = reg.data[orig_off : orig_off + func_size]

            sym_name = program.symbols_by_flat_addr.get(start_addr)
            if not sym_name:
                # Check if a thunk names this target
                for t in program.thunks:
                    if t.resolved_flat_addr == start_addr and t.target_name:
                        sym_name = t.target_name
                        break

            sig = sig_matcher.match_function(func_bytes, func_insns, symbol_name=sym_name)
            if sym_name:
                name = sym_name
            elif sig:
                name = sig.name
            else:
                prefix = f"ovl{reg.overlay_id}_sub" if reg.overlay_id is not None else "sub"
                name = f"{prefix}_{orig_off:04X}"

            if name in used_names:
                cand = f"{name}_{orig_off:04X}"
                if cand in used_names:
                    cand = f"{name}_{start_addr:05X}"
                name = cand
            used_names.add(name)

            info = _analyze_function_abi(
                name=name,
                start_addr=start_addr,
                func_size=func_size,
                reg=reg,
                func_insns=func_insns,
                xref_db=xref_db,
            )

            if sig:
                info.runtime_helper = sig.name
                info.runtime_category = sig.category
                info.return_type = sig.return_type

            functions[start_addr] = info

    return functions


def _collect_function_insns(
    insns: list[DisasmInsn],
    start_i: int,
    next_start: int,
) -> list[DisasmInsn]:
    """Collect instructions belonging to a single function, respecting intra-function branches."""
    collected: list[DisasmInsn] = []
    max_branch_target = insns[start_i].flat_addr
    reg_base = insns[start_i].flat_addr - insns[start_i].offset

    for i in range(start_i, len(insns)):
        ins = insns[i]
        if ins.flat_addr >= next_start:
            break
        collected.append(ins)

        # Track furthest intra-function forward jump target
        if ins.mnemonic.startswith("j") and ins.mnemonic != "ljmp":
            try:
                tgt_off = _parse_int(ins.op_str)
                tgt_flat = reg_base + tgt_off
                if ins.flat_addr < tgt_flat < next_start:
                    max_branch_target = max(max_branch_target, tgt_flat)
            except ValueError:
                pass

        # Terminal return instruction (only stop if no forward branch jumps past it)
        if ins.mnemonic in ("ret", "retf", "iret") and ins.flat_addr >= max_branch_target:
            break

    return collected


def _analyze_function_abi(
    name: str,
    start_addr: int,
    func_size: int,
    reg: FlatRegion,
    func_insns: list[DisasmInsn],
    xref_db: XRefDatabase,
) -> FunctionInfo:
    """Analyze MS Pascal calling convention, parameters, locals, and nested static links."""
    orig_off = start_addr - reg.flat_base
    has_bp_frame = False
    is_far = False
    stack_cleanup = 0

    if len(func_insns) >= 2:
        i0, i1 = func_insns[0], func_insns[1]
        if i0.mnemonic == "push" and i0.op_str.strip().lower() == "bp":
            if i1.mnemonic == "mov" and i1.op_str.replace(" ", "").lower() == "bp,sp":
                has_bp_frame = True

    for ins in func_insns:
        if ins.mnemonic == "retf":
            is_far = True
            if ins.op_str.strip():
                try:
                    val = _parse_int(ins.op_str)
                    if 0 < val <= 64 and val % 2 == 0:
                        stack_cleanup = max(stack_cleanup, val)
                except ValueError:
                    pass
        elif ins.mnemonic == "ret":
            if ins.op_str.strip():
                try:
                    val = _parse_int(ins.op_str)
                    if 0 < val <= 64 and val % 2 == 0:
                        stack_cleanup = max(stack_cleanup, val)
                except ValueError:
                    pass

    # Detect calling convention: MS C 5/6 uses `cdecl` (caller cleans stack with `add sp, N`), MS Pascal uses `pascal` (`ret/retf N`)
    is_msc_cdecl = (
        stack_cleanup == 0
        and xref_db.program.image.target_kind in ("dos16_msc_small", "dos16_msc_medium")
    )
    calling_conv = "cdecl" if is_msc_cdecl else ("pascal" if stack_cleanup > 0 else ("pascal" if has_bp_frame else "unknown"))

    # Collect BP-relative accesses: positive = params, negative = locals
    param_sizes: dict[int, int] = {}
    local_sizes: dict[int, int] = {}
    first_param_bp = 6 if is_far else 4

    for ins in func_insns:
        for m in _BP_MEM_RE.finditer(ins.op_str):
            size_kw = (m.group(1) or "").lower()
            sign = m.group(2)
            val = _parse_int(m.group(3))
            bp_off = val if sign == "+" else -val
            sz = _SIZE_MAP.get(size_kw, 2)
            # Infer byte size if register operand is 8-bit
            if not size_kw and any(r in ins.op_str.lower() for r in ("al", "ah", "bl", "bh", "cl", "ch", "dl", "dh")):
                sz = 1
            if bp_off >= first_param_bp:
                param_sizes[bp_off] = max(param_sizes.get(bp_off, 0), sz)
            elif bp_off < 0:
                local_sizes[bp_off] = max(local_sizes.get(bp_off, 0), sz)

    # Detect nested procedure static-link pattern:
    # Pattern: `mov bx, [bp+4]` / `mov bx, [bp+6]` / `mov bx, [bp-2]` followed by `ss:[bx +/- disp]`
    is_nested = False
    static_link_bp_offset: int | None = None
    parent_accesses: list[int] = []
    static_link_reg: str | None = None

    for ins in func_insns:
        op_l = ins.op_str.lower()
        if ins.mnemonic == "mov":
            parts = [p.strip() for p in op_l.split(",")]
            if len(parts) == 2 and parts[0] in ("bx", "si", "di"):
                bp_m = _BP_MEM_RE.search(parts[1])
                if bp_m:
                    sign = bp_m.group(2)
                    val = _parse_int(bp_m.group(3))
                    cand_off = val if sign == "+" else -val
                    # Static link can be passed at any `[bp + n]` param slot OR saved at `[bp - 2]`
                    if cand_off >= first_param_bp or cand_off == -2:
                        static_link_reg = parts[0]
                        static_link_bp_offset = cand_off
        if static_link_reg and "ss:" in op_l:
            pm = _PARENT_MEM_RE.search(op_l)
            if pm and pm.group(1).lower() == static_link_reg:
                sign = pm.group(2)
                disp = _parse_int(pm.group(3))
                parent_off = disp if sign == "+" else -disp
                is_nested = True
                if parent_off not in parent_accesses:
                    parent_accesses.append(parent_off)

    if not is_nested:
        static_link_bp_offset = None

    # Build parameter list: Pascal pushes left-to-right (highest BP offset = arg_1); cdecl pushes right-to-left (lowest BP offset = arg_1)
    if stack_cleanup > 0 and not param_sizes:
        for off in range(first_param_bp, first_param_bp + stack_cleanup, 2):
            param_sizes[off] = 2

    params: list[ParamInfo] = []
    sorted_param_offs = sorted(param_sizes.keys(), reverse=(calling_conv != "cdecl"))
    arg_idx = 1
    for bp_off in sorted_param_offs:
        is_sl = is_nested and bp_off == static_link_bp_offset
        sz = param_sizes[bp_off]
        pname = "static_link" if is_sl else f"arg_{arg_idx}"
        if not is_sl:
            arg_idx += 1
        thint = "void*" if is_sl else ("uint8_t" if sz == 1 else ("int32_t" if sz == 4 else "int16_t"))
        params.append(
            ParamInfo(
                name=pname,
                bp_offset=bp_off,
                size=sz,
                type_hint=thint,
                is_static_link=is_sl,
            )
        )

    locals_list: list[LocalVarInfo] = []
    for idx, bp_off in enumerate(sorted(local_sizes.keys(), reverse=True), start=1):
        sz = local_sizes[bp_off]
        thint = "uint8_t" if sz == 1 else ("int32_t" if sz == 4 else "int16_t")
        locals_list.append(LocalVarInfo(name=f"local_{idx}", bp_offset=bp_off, size=sz, type_hint=thint))

    # Callees within this function
    callees: list[int] = []
    for ins in func_insns:
        if ins.resolved_target is not None and ("call" in ins.mnemonic or ins.mnemonic == "int3f_call"):
            if ins.resolved_target not in callees:
                callees.append(ins.resolved_target)

    # Infer return type: if DX is written alongside AX before ret (e.g., DX:AX 32-bit return), mark int32_t
    ret_type = "int16_t"
    tail = func_insns[-6:] if len(func_insns) >= 6 else func_insns
    writes_ax = any(
        i.mnemonic in ("mov", "add", "sub", "xor", "or", "and", "imul", "idiv", "mul", "div", "inc", "dec", "neg", "cwd", "cbw", "call", "lcall", "int3f_call")
        and (i.op_str.lower().startswith(("ax", "al")) or i.mnemonic in ("cwd", "cbw", "call", "lcall", "int3f_call"))
        for i in tail
    )
    writes_dx_with_ax = any(
        i.mnemonic in ("cwd", "mov") and (i.mnemonic == "cwd" or i.op_str.lower().startswith("dx,"))
        for i in tail
    )
    if writes_dx_with_ax and writes_ax:
        ret_type = "int32_t"
    elif not writes_ax and not any(i.mnemonic in ("call", "lcall", "int3f_call") for i in func_insns):
        ret_type = "void"

    return FunctionInfo(
        name=name,
        flat_addr=start_addr,
        size=func_size,
        region_id=reg.region_id,
        overlay_id=reg.overlay_id,
        orig_seg=reg.runtime_segment,
        orig_off=orig_off,
        is_far=is_far,
        calling_convention=calling_conv,
        stack_cleanup_bytes=stack_cleanup,
        has_bp_frame=has_bp_frame,
        is_nested=is_nested,
        static_link_bp_offset=static_link_bp_offset,
        parent_frame_accesses=parent_accesses,
        params=params,
        locals=locals_list,
        return_type=ret_type,
        callees=callees,
    )
