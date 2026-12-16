"""Relocation- and overlay-invariant binary version diff for 16-bit DOS MZ + OVR/RTLink programs."""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dos16re.abi import discover_and_analyze_functions
from dos16re.decompile import decompile_function
from dos16re.disasm16 import DecodedOp, disasm_one_16
from dos16re.flatten import FlattenedProgram, XRefDatabase, build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.models import FunctionInfo, XRef

_AUTO_FUNC_NAME_RE = re.compile(r"^(?:ovl\d+_)?sub_[0-9A-Fa-f]{4,8}(?:_[0-9A-Fa-f]+)?$")
_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_LABEL_RE = re.compile(r"\bL_([0-9A-Fa-f]{8})\b")
_ASM_COMMENT_ADDR_RE = re.compile(r"/\* asm @ 0x[0-9A-Fa-f]+: ")
_INDIRECT_CALL_NAME_RE = re.compile(r"\bindirect_call_[0-9A-Fa-f]{4}\b")
_DIRECT_MEM_FALLBACK_RE = re.compile(
    r"(?:(?:byte|word|dword|qword|tbyte)\s+ptr\s+)?(?:ds:)?\[(?:0x[0-9a-fA-F]+|\d+)\]",
    re.IGNORECASE,
)

_CALL_MNEMS = {"call", "lcall", "int3f_call"}
_TERM_MNEMS = {"ret", "retf", "iret"}
_COND_JUMP_EXTRA = {"loop", "loope", "loopz", "loopne", "loopnz", "jcxz"}
_STRING_MNEMS = {
    "movsb", "movsw", "cmpsb", "cmpsw", "stosb", "stosw", "lodsb", "lodsw", "scasb", "scasw",
}
_MNEM_CANON = {
    "cdq": "cwd",
    "cwde": "cbw",
    "rep movsb": "repe movsb",
    "rep movsw": "repe movsw",
    "rep stosb": "repe stosb",
    "rep stosw": "repe stosw",
    "rep lodsb": "repe lodsb",
    "rep lodsw": "repe lodsw",
    "repz cmpsb": "repe cmpsb",
    "repz cmpsw": "repe cmpsw",
    "repz scasb": "repe scasb",
    "repz scasw": "repe scasw",
    "repnz cmpsb": "repne cmpsb",
    "repnz cmpsw": "repne cmpsw",
    "repnz scasb": "repne scasb",
    "repnz scasw": "repne scasw",
}
_SIZE_KW_MAP = {1: "byte ptr ", 2: "word ptr ", 4: "dword ptr ", 8: "qword ptr ", 10: "tbyte ptr "}


@dataclass
class FunctionSignature:
    """Relocation- and overlay-invariant structural fingerprint for a discovered 16-bit function."""

    flat_addr: int
    name: str
    region_id: str
    overlay_id: int | None
    orig_seg: int
    orig_off: int
    size: int
    norm_tokens: list[str]
    norm_hash: str
    trigrams: Counter[tuple[str, ...]]
    cfg_stats: tuple[int, int, int, int]  # (block_count, cond_jump_count, call_count, stack_cleanup_bytes)
    constants: list[str] = field(default_factory=list)
    non_string_imms: set[int] = field(default_factory=set)
    referenced_strings: set[str] = field(default_factory=set)
    string_offsets: dict[int, str] = field(default_factory=dict)
    callees: list[int] = field(default_factory=list)
    callee_labels: list[str] = field(default_factory=list)
    ds_offsets: list[int] = field(default_factory=list)


def _try_int(s: str) -> int | None:
    st = s.strip()
    if not st:
        return None
    try:
        if st.lower().startswith(("0x", "-0x", "+0x")):
            return int(st, 16)
        return int(st, 10)
    except ValueError:
        return None


def _is_auto_name(name: str) -> bool:
    return bool(_AUTO_FUNC_NAME_RE.match(name))


def _canon_mnemonic(mnem: str) -> str:
    m = " ".join(mnem.lower().split())
    return _MNEM_CANON.get(m, m)


def _is_jump_branch(mnem: str) -> bool:
    base = mnem.split()[-1] if " " in mnem else mnem
    return base.startswith("j") or base in _COND_JUMP_EXTRA


def _is_cond_jump(mnem: str) -> bool:
    base = mnem.split()[-1] if " " in mnem else mnem
    if base in ("jmp", "ljmp"):
        return False
    return base.startswith("j") or base in _COND_JUMP_EXTRA


def _fmt_constant(val: int) -> str:
    if val >= 16:
        return f"{val} (0x{val:X})"
    return str(val)


def _fmt_mem_op(dop: DecodedOp, *, omit_size: bool = False) -> str:
    if not dop.mem_base and not dop.mem_index:
        if dop.mem_seg in ("ds", ""):
            return "[DS_MEM]"
        return f"{dop.mem_seg.lower()}:[MEM]"

    sz_kw = "" if omit_size else _SIZE_KW_MAP.get(dop.size, "")
    base_l = dop.mem_base.lower()
    index_l = dop.mem_index.lower()
    seg_l = dop.mem_seg.lower()
    seg_prefix = f"{seg_l}:" if seg_l not in ("ds", "") and not (seg_l == "ss" and base_l == "bp") else ""
    parts = [p for p in (base_l, index_l) if p]
    base_expr = " + ".join(parts)
    if dop.mem_disp > 0:
        disp_s = f"0x{dop.mem_disp:x}" if dop.mem_disp >= 10 else str(dop.mem_disp)
        inner = f"{base_expr} + {disp_s}"
    elif dop.mem_disp < 0:
        ad = -dop.mem_disp
        disp_s = f"0x{ad:x}" if ad >= 10 else str(ad)
        inner = f"{base_expr} - {disp_s}"
    else:
        inner = base_expr
    return f"{sz_kw}{seg_prefix}[{inner}]"


def _build_xrefs_from_map(xref_db: XRefDatabase) -> dict[int, list[XRef]]:
    out: dict[int, list[XRef]] = {}
    for xr in xref_db.xrefs:
        out.setdefault(xr.from_addr, []).append(xr)
    return out


def fingerprint_function(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    fn: FunctionInfo,
    *,
    xrefs_from_map: dict[int, list[XRef]] | None = None,
) -> FunctionSignature:
    """Extract a relocation- and overlay-invariant structural fingerprint for `fn`."""
    region_insns = xref_db.instructions_by_region.get(fn.region_id, [])
    fn_end = fn.flat_addr + fn.size
    func_insns = [ins for ins in region_insns if fn.flat_addr <= ins.flat_addr < fn_end]
    reg = program.region_for_flat_addr(fn.flat_addr)
    data_base = program.data_region.flat_base

    if xrefs_from_map is None:
        xrefs_from_map = _build_xrefs_from_map(xref_db)

    norm_tokens: list[str] = []
    mnems: list[str] = []
    constants: list[str] = []
    non_string_imms: set[int] = set()
    referenced_strings: set[str] = set()
    string_offsets: dict[int, str] = {}
    callees: list[int] = []
    callee_labels: list[str] = []
    ds_offsets: list[int] = []

    cond_jump_count = 0
    call_count = 0
    leaders: set[int] = {func_insns[0].flat_addr} if func_insns else set()
    insn_addrs = {ins.flat_addr for ins in func_insns}

    # Include any string xrefs originating anywhere within [fn.flat_addr, fn_end)
    for xr in xref_db.xrefs:
        if fn.flat_addr <= xr.from_addr < fn_end and xr.kind == "string":
            if xr.to_addr in xref_db.strings:
                s_obj = xref_db.strings[xr.to_addr]
                referenced_strings.add(s_obj.value)
                string_offsets[s_obj.data_offset] = s_obj.value
            else:
                qm = _QUOTED_STR_RE.search(xr.note)
                if qm:
                    referenced_strings.add(qm.group(1))
                    string_offsets[(xr.to_addr - data_base) & 0xFFFF] = qm.group(1)

    for idx, ins in enumerate(func_insns):
        mnem = _canon_mnemonic(ins.mnemonic)
        mnems.append(mnem)
        op_s = ins.op_str.strip()

        ins_xrs = xrefs_from_map.get(ins.flat_addr, [])
        ins_str_offs: set[int] = set()
        for xr in ins_xrs:
            if xr.kind == "string":
                if xr.to_addr in xref_db.strings:
                    s_obj = xref_db.strings[xr.to_addr]
                    referenced_strings.add(s_obj.value)
                    string_offsets[s_obj.data_offset] = s_obj.value
                    ins_str_offs.add(s_obj.data_offset)
                else:
                    s_off = (xr.to_addr - data_base) & 0xFFFF
                    qm = _QUOTED_STR_RE.search(xr.note)
                    if qm:
                        referenced_strings.add(qm.group(1))
                        string_offsets[s_off] = qm.group(1)
                    ins_str_offs.add(s_off)

        # 1. External / thunk / inline INT 3Fh calls
        if mnem in _CALL_MNEMS:
            call_count += 1
            tgt = ins.resolved_target
            callee = functions.get(tgt) if tgt is not None else None
            if tgt is not None:
                if tgt not in callees:
                    callees.append(tgt)
                lbl = callee.name if callee is not None else f"sub_{tgt:08X}"
            else:
                lbl = f"indirect:{op_s}"
            if lbl not in callee_labels:
                callee_labels.append(lbl)

            if callee is not None and callee.runtime_helper:
                norm_tokens.append(f"CALL_RT_{callee.runtime_helper}")
            else:
                norm_tokens.append("CALL_EXT")
            continue

        # 2. Jumps & conditional branches
        if _is_jump_branch(mnem):
            if _is_cond_jump(mnem):
                cond_jump_count += 1
            tgt = ins.resolved_target
            if tgt is None and reg is not None:
                imm_tgt = _try_int(op_s)
                if imm_tgt is not None:
                    tgt = reg.flat_base + imm_tgt

            if tgt is not None and fn.flat_addr <= tgt < fn_end:
                leaders.add(tgt)
                if idx + 1 < len(func_insns):
                    leaders.add(func_insns[idx + 1].flat_addr)
                norm_tokens.append(f"{mnem} JREL_{tgt - fn.flat_addr}")
                continue
            if idx + 1 < len(func_insns):
                leaders.add(func_insns[idx + 1].flat_addr)
            if tgt is not None:
                norm_tokens.append(f"{mnem} JMP_EXT")
                continue
            # Indirect jump (e.g. jump table or register jump): fall through to operand normalization

        # 3. Returns
        if mnem in _TERM_MNEMS:
            if idx + 1 < len(func_insns):
                leaders.add(func_insns[idx + 1].flat_addr)
            if op_s:
                imm_r = _try_int(op_s)
                norm_tokens.append(f"{mnem} {imm_r}" if imm_r is not None else f"{mnem} {op_s.lower()}")
            else:
                norm_tokens.append(mnem)
            continue

        # 4. Software interrupts & stack-frame setup/cleanup
        if mnem == "int":
            imm_i = _try_int(op_s)
            norm_tokens.append(f"int 0x{imm_i:02x}" if imm_i is not None else f"int {op_s.lower()}")
            continue

        if mnem == "enter":
            norm_tokens.append(f"enter {op_s.lower()}")
            continue

        base_mnem = mnem.split()[-1] if " " in mnem else mnem
        if base_mnem in _STRING_MNEMS:
            norm_tokens.append(mnem)
            continue

        dec = disasm_one_16(ins.raw_bytes, 0, detail=True)
        ops = dec.operands
        raw_ops = [p.strip() for p in op_s.split(",")] if op_s else []

        # Stack pointer adjustments (`sub sp, 4` / `add sp, 4`) are ABI mechanics, not data constants
        if mnem in ("add", "sub") and len(ops) == 2 and ops[0].kind == "reg" and ops[0].text.lower() == "sp":
            if ops[1].kind == "imm" and ops[1].imm is not None:
                norm_tokens.append(f"{mnem} sp, {ops[1].imm}")
                continue

        if ops and len(ops) == len(raw_ops):
            norm_ops: list[str] = []
            for dop in ops:
                if dop.kind == "mem":
                    if not dop.mem_base and not dop.mem_index and dop.mem_seg.lower() in ("ds", ""):
                        off = dop.mem_disp & 0xFFFF
                        if off not in ds_offsets:
                            ds_offsets.append(off)
                    norm_ops.append(_fmt_mem_op(dop, omit_size=(mnem == "lea")))
                elif dop.kind == "imm" and dop.imm is not None:
                    u16 = dop.imm & 0xFFFF
                    if u16 in ins_str_offs:
                        norm_ops.append("STR_REF")
                    else:
                        constants.append(_fmt_constant(dop.imm))
                        non_string_imms.add(u16)
                        norm_ops.append("IMM")
                elif dop.kind == "reg":
                    norm_ops.append(dop.text.lower())
                else:
                    norm_ops.append(dop.text.lower())
            norm_tokens.append(f"{mnem} {', '.join(norm_ops)}" if norm_ops else mnem)
        else:
            # Fallback regex normalization for rare instructions without matching operand count
            norm_op = _DIRECT_MEM_FALLBACK_RE.sub("[DS_MEM]", op_s.lower())
            if mnem == "lea":
                norm_op = re.sub(r"\b(?:byte|word|dword)\s+ptr\s+", "", norm_op)
            norm_tokens.append(f"{mnem} {norm_op}".strip() if norm_op else mnem)

    if len(mnems) >= 3:
        trigrams: Counter[tuple[str, ...]] = Counter(
            (mnems[i], mnems[i + 1], mnems[i + 2]) for i in range(len(mnems) - 2)
        )
    elif mnems:
        trigrams = Counter((m,) for m in mnems)
    else:
        trigrams = Counter()

    block_count = len(leaders & insn_addrs) if func_insns else 0
    cfg_stats = (block_count, cond_jump_count, call_count, fn.stack_cleanup_bytes)
    norm_stream = "\n".join(norm_tokens)
    norm_hash = hashlib.sha256(norm_stream.encode("utf-8")).hexdigest()

    return FunctionSignature(
        flat_addr=fn.flat_addr,
        name=fn.name,
        region_id=fn.region_id,
        overlay_id=fn.overlay_id,
        orig_seg=fn.orig_seg,
        orig_off=fn.orig_off,
        size=fn.size,
        norm_tokens=norm_tokens,
        norm_hash=norm_hash,
        trigrams=trigrams,
        cfg_stats=cfg_stats,
        constants=constants,
        non_string_imms=non_string_imms,
        referenced_strings=referenced_strings,
        string_offsets=string_offsets,
        callees=callees,
        callee_labels=callee_labels,
        ds_offsets=ds_offsets,
    )


def fingerprint_program(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
) -> dict[int, FunctionSignature]:
    """Extract relocation- and overlay-invariant fingerprints for all discovered functions."""
    xrefs_from_map = _build_xrefs_from_map(xref_db)
    return {
        addr: fingerprint_function(program, xref_db, functions, fn, xrefs_from_map=xrefs_from_map)
        for addr, fn in sorted(functions.items())
    }


def _counter_jaccard(c1: Counter[Any], c2: Counter[Any]) -> float:
    if not c1 and not c2:
        return 1.0
    if not c1 or not c2:
        return 0.0
    inter = sum((c1 & c2).values())
    union = sum((c1 | c2).values())
    return (inter / union) if union > 0 else 0.0


def _set_jaccard(s1: set[str], s2: set[str]) -> float:
    if not s1 and not s2:
        return 1.0
    if not s1 or not s2:
        return 0.0
    return len(s1 & s2) / len(s1 | s2)


def _scalar_sim(a: int, b: int) -> float:
    if a == b:
        return 1.0
    mx = max(a, b)
    return (min(a, b) / mx) if mx > 0 else 1.0


def _cfg_similarity(c1: tuple[int, int, int, int], c2: tuple[int, int, int, int]) -> float:
    return sum(_scalar_sim(x, y) for x, y in zip(c1, c2)) / 4.0


def _abi_similarity(fn_a: FunctionInfo, fn_b: FunctionInfo) -> float:
    cc_sim = 1.0 if fn_a.calling_convention == fn_b.calling_convention else 0.0
    far_sim = 1.0 if fn_a.is_far == fn_b.is_far else 0.0
    cleanup_sim = _scalar_sim(fn_a.stack_cleanup_bytes, fn_b.stack_cleanup_bytes)
    param_sim = _scalar_sim(len(fn_a.params), len(fn_b.params))
    ret_sim = 1.0 if fn_a.return_type == fn_b.return_type else 0.0
    return (cc_sim + far_sim + cleanup_sim + param_sim + ret_sim) / 5.0


def _diff_multiset_ordered(seq_a: list[str], seq_b: list[str]) -> dict[str, list[str]]:
    ca = Counter(seq_a)
    cb = Counter(seq_b)
    rem_counts = ca - cb
    add_counts = cb - ca
    removed: list[str] = []
    for item in seq_a:
        if rem_counts[item] > 0:
            removed.append(item)
            rem_counts[item] -= 1
    added: list[str] = []
    for item in seq_b:
        if add_counts[item] > 0:
            added.append(item)
            add_counts[item] -= 1
    return {"removed": removed, "added": added}


def _strip_provenance_header(c_code: str) -> list[str]:
    lines = c_code.splitlines()
    if lines and lines[0].startswith("/* Function:"):
        idx = 0
        while idx < len(lines):
            if lines[idx].rstrip().endswith("*/"):
                return lines[idx + 1 :]
            idx += 1
    return lines


def _normalize_c_for_diff(
    c_code: str,
    fn: FunctionInfo,
    sig: FunctionSignature,
    name_map: dict[str, str],
) -> list[str]:
    lines = _strip_provenance_header(c_code)
    text = "\n".join(lines)

    # 1. Replace matched auto-generated internal symbol names with canonical @matched_fn_K
    if name_map:
        pat = re.compile(
            r"\b(" + "|".join(re.escape(k) for k in sorted(name_map.keys(), key=len, reverse=True)) + r")\b"
        )
        text = pat.sub(lambda m: name_map[m.group(1)], text)

    # 2. Relativize internal CFG labels (L_XXXXXXXX -> L_REL_XXXX)
    fn_end = fn.flat_addr + fn.size

    def _rel_label(m: re.Match[str]) -> str:
        addr = int(m.group(1), 16)
        if fn.flat_addr <= addr < fn_end:
            return f"L_REL_{addr - fn.flat_addr:04X}"
        return m.group(0)

    text = _LABEL_RE.sub(_rel_label, text)

    # 3. Strip offset noise in fallback assembly comments and indirect_call_XXXX names
    text = _ASM_COMMENT_ADDR_RE.sub("/* asm: ", text)
    text = _INDIRECT_CALL_NAME_RE.sub("indirect_call", text)

    # 4. Substitute unambiguous referenced string DS offsets (>= 0x10) with string literals
    #    so DS string-table shifts do not cause noise while string text edits appear cleanly.
    for off, s_val in sorted(sig.string_offsets.items(), key=lambda kv: -kv[0]):
        if off >= 16 and off not in sig.non_string_imms:
            hex_lit = f"0x{off:X}"
            lit_pat = re.compile(rf"\b{re.escape(hex_lit)}\b")
            text = lit_pat.sub(lambda _m, sv=s_val: json.dumps(sv), text)

    return text.splitlines()


def _fn_summary(sig: FunctionSignature, fn: FunctionInfo) -> dict[str, Any]:
    return {
        "name": fn.name,
        "flat_addr": f"0x{fn.flat_addr:08X}",
        "region_id": fn.region_id,
        "overlay_id": fn.overlay_id,
        "provenance": fn.provenance(),
        "orig_seg": f"0x{fn.orig_seg:04X}",
        "orig_off": f"0x{fn.orig_off:04X}",
        "size": fn.size,
        "calling_convention": fn.calling_convention,
        "is_far": fn.is_far,
        "stack_cleanup_bytes": fn.stack_cleanup_bytes,
        "runtime_helper": fn.runtime_helper,
        "norm_hash": sig.norm_hash,
    }


def _safe_decompile_c(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    fn: FunctionInfo,
) -> str:
    if program.image.metadata.get("stop_decompilation"):
        return f"int16_t {fn.name}(void) {{\n    /* stopped: {program.image.metadata.get('stop_reason', 'non-native target')} */\n}}"
    try:
        dec = decompile_function(program, xref_db, functions, fn, style="c")
        return dec.c_code
    except Exception as exc:
        return f"int16_t {fn.name}(void) {{\n    /* decompile_error: {exc} */\n}}"


def diff_programs(
    prog_a: FlattenedProgram,
    xrefs_a: XRefDatabase,
    funcs_a: dict[int, FunctionInfo],
    prog_b: FlattenedProgram,
    xrefs_b: XRefDatabase,
    funcs_b: dict[int, FunctionInfo],
) -> dict[str, Any]:
    """Compare two flattened/analyzed 16-bit DOS programs via multi-tier bipartite matching and semantic C diff."""
    sigs_a = fingerprint_program(prog_a, xrefs_a, funcs_a)
    sigs_b = fingerprint_program(prog_b, xrefs_b, funcs_b)

    matched_pairs: list[dict[str, Any]] = []
    used_a: set[int] = set()
    used_b: set[int] = set()

    # -----------------------------------------------------------------------
    # Tier 1: Exact match (norm_hash, referenced_strings, constants)
    # -----------------------------------------------------------------------
    buckets_a_t1: dict[tuple[str, frozenset[str], tuple[str, ...]], list[int]] = {}
    buckets_b_t1: dict[tuple[str, frozenset[str], tuple[str, ...]], list[int]] = {}
    for addr, sig in sigs_a.items():
        key = (sig.norm_hash, frozenset(sig.referenced_strings), tuple(sig.constants))
        buckets_a_t1.setdefault(key, []).append(addr)
    for addr, sig in sigs_b.items():
        key = (sig.norm_hash, frozenset(sig.referenced_strings), tuple(sig.constants))
        buckets_b_t1.setdefault(key, []).append(addr)

    for key, addrs_a in buckets_a_t1.items():
        addrs_b = buckets_b_t1.get(key)
        if not addrs_b:
            continue
        t1_cands: list[tuple[tuple[int, int, int, int], int, int]] = []
        for aa in addrs_a:
            fn_a = funcs_a[aa]
            sa = sigs_a[aa]
            for ab in addrs_b:
                fn_b = funcs_b[ab]
                sb = sigs_b[ab]
                same_name = 1 if (not _is_auto_name(fn_a.name) and not _is_auto_name(fn_b.name) and fn_a.name == fn_b.name) else 0
                same_loc = 1 if (fn_a.overlay_id == fn_b.overlay_id and fn_a.orig_off == fn_b.orig_off) else 0
                same_ovl = 1 if fn_a.overlay_id == fn_b.overlay_id else 0
                t1_cands.append(((same_name, same_loc, same_ovl, -abs(sa.orig_off - sb.orig_off)), aa, ab))
        t1_cands.sort(key=lambda x: x[0], reverse=True)
        for _prio, aa, ab in t1_cands:
            if aa in used_a or ab in used_b:
                continue
            used_a.add(aa)
            used_b.add(ab)
            fn_a, fn_b = funcs_a[aa], funcs_b[ab]
            relocated = (fn_a.overlay_id != fn_b.overlay_id) or (fn_a.orig_off != fn_b.orig_off)
            matched_pairs.append(
                {
                    "addr_a": aa,
                    "addr_b": ab,
                    "status": "identical",
                    "relocated": relocated,
                    "tier": 1,
                    "similarity": 1.0,
                    "score_breakdown": {"norm_hash_match": 1.0},
                }
            )

    # -----------------------------------------------------------------------
    # Tier 2: Same norm_hash, changed constants or strings (similarity = 0.95)
    # -----------------------------------------------------------------------
    buckets_a_t2: dict[str, list[int]] = {}
    buckets_b_t2: dict[str, list[int]] = {}
    for addr, sig in sigs_a.items():
        if addr not in used_a:
            buckets_a_t2.setdefault(sig.norm_hash, []).append(addr)
    for addr, sig in sigs_b.items():
        if addr not in used_b:
            buckets_b_t2.setdefault(sig.norm_hash, []).append(addr)

    for nh, addrs_a in buckets_a_t2.items():
        addrs_b = buckets_b_t2.get(nh)
        if not addrs_b:
            continue
        t2_cands: list[tuple[tuple[int, float, float, int, int], int, int]] = []
        for aa in addrs_a:
            fn_a = funcs_a[aa]
            sa = sigs_a[aa]
            for ab in addrs_b:
                fn_b = funcs_b[ab]
                sb = sigs_b[ab]
                same_name = 1 if (not _is_auto_name(fn_a.name) and not _is_auto_name(fn_b.name) and fn_a.name == fn_b.name) else 0
                str_sim = _set_jaccard(sa.referenced_strings, sb.referenced_strings)
                const_sim = _counter_jaccard(Counter(sa.constants), Counter(sb.constants))
                same_ovl = 1 if fn_a.overlay_id == fn_b.overlay_id else 0
                t2_cands.append(((same_name, str_sim, const_sim, same_ovl, -abs(sa.orig_off - sb.orig_off)), aa, ab))
        t2_cands.sort(key=lambda x: x[0], reverse=True)
        for _prio, aa, ab in t2_cands:
            if aa in used_a or ab in used_b:
                continue
            used_a.add(aa)
            used_b.add(ab)
            fn_a, fn_b = funcs_a[aa], funcs_b[ab]
            relocated = (fn_a.overlay_id != fn_b.overlay_id) or (fn_a.orig_off != fn_b.orig_off)
            matched_pairs.append(
                {
                    "addr_a": aa,
                    "addr_b": ab,
                    "status": "modified",
                    "relocated": relocated,
                    "tier": 2,
                    "similarity": 0.95,
                    "score_breakdown": {"norm_hash_match": 1.0},
                }
            )

    # -----------------------------------------------------------------------
    # Tier 3: Structural similarity bipartite matching (score >= 0.55)
    # -----------------------------------------------------------------------
    rem_a = [addr for addr in sorted(funcs_a.keys()) if addr not in used_a]
    rem_b = [addr for addr in sorted(funcs_b.keys()) if addr not in used_b]

    t3_cands: list[tuple[float, tuple[int, int, int], int, int, dict[str, float]]] = []
    for aa in rem_a:
        fn_a = funcs_a[aa]
        sa = sigs_a[aa]
        for ab in rem_b:
            fn_b = funcs_b[ab]
            sb = sigs_b[ab]
            tri_sim = _counter_jaccard(sa.trigrams, sb.trigrams)
            cfg_sim = _cfg_similarity(sa.cfg_stats, sb.cfg_stats)
            abi_sim = _abi_similarity(fn_a, fn_b)
            if not sa.referenced_strings and not sb.referenced_strings:
                str_sim = 1.0 if tri_sim >= 0.7 else 0.0
                score = 0.60 * tri_sim + 0.20 * cfg_sim + 0.20 * abi_sim
            else:
                str_sim = _set_jaccard(sa.referenced_strings, sb.referenced_strings)
                score = 0.45 * tri_sim + 0.25 * str_sim + 0.15 * cfg_sim + 0.15 * abi_sim

            if score >= 0.55:
                same_name = 1 if (not _is_auto_name(fn_a.name) and not _is_auto_name(fn_b.name) and fn_a.name == fn_b.name) else 0
                same_ovl = 1 if fn_a.overlay_id == fn_b.overlay_id else 0
                tie = (same_name, same_ovl, -abs(sa.orig_off - sb.orig_off))
                breakdown = {
                    "trigram_jaccard": round(tri_sim, 4),
                    "string_jaccard": round(str_sim, 4),
                    "cfg_sim": round(cfg_sim, 4),
                    "abi_sim": round(abi_sim, 4),
                }
                t3_cands.append((score, tie, aa, ab, breakdown))

    t3_cands.sort(key=lambda x: (round(x[0], 9), x[1]), reverse=True)
    for score, _tie, aa, ab, breakdown in t3_cands:
        if aa in used_a or ab in used_b:
            continue
        used_a.add(aa)
        used_b.add(ab)
        fn_a, fn_b = funcs_a[aa], funcs_b[ab]
        relocated = (fn_a.overlay_id != fn_b.overlay_id) or (fn_a.orig_off != fn_b.orig_off)
        matched_pairs.append(
            {
                "addr_a": aa,
                "addr_b": ab,
                "status": "modified",
                "relocated": relocated,
                "tier": 3,
                "similarity": score,
                "score_breakdown": breakdown,
            }
        )

    # Sort matched pairs deterministically by A address
    matched_pairs.sort(key=lambda m: m["addr_a"])

    # -----------------------------------------------------------------------
    # Build canonical symbol mappings for matched pairs (for clean C & callee diffs)
    # -----------------------------------------------------------------------
    canon_name_map_a: dict[str, str] = {}
    canon_name_map_b: dict[str, str] = {}
    canon_by_addr_a: dict[int, str] = {}
    canon_by_addr_b: dict[int, str] = {}
    pair_canonical_names: dict[tuple[int, int], str] = {}

    for k_idx, mp in enumerate(matched_pairs):
        aa, ab = mp["addr_a"], mp["addr_b"]
        fn_a, fn_b = funcs_a[aa], funcs_b[ab]
        if _is_auto_name(fn_a.name) or _is_auto_name(fn_b.name):
            cname = f"@matched_fn_{k_idx}"
            canon_name_map_a[fn_a.name] = cname
            canon_name_map_b[fn_b.name] = cname
        elif fn_a.name == fn_b.name:
            cname = fn_a.name
        else:
            cname = f"{fn_a.name} -> {fn_b.name}"
        canon_by_addr_a[aa] = cname
        canon_by_addr_b[ab] = cname
        pair_canonical_names[(aa, ab)] = cname

    def _canonical_callees(sig: FunctionSignature, funcs: dict[int, FunctionInfo], addr_canon: dict[int, str]) -> list[str]:
        out: list[str] = []
        for c_addr in sig.callees:
            if c_addr in addr_canon:
                out.append(addr_canon[c_addr])
            elif c_addr in funcs:
                out.append(funcs[c_addr].name)
            else:
                out.append(f"sub_{c_addr:08X}")
        for lbl in sig.callee_labels:
            if lbl.startswith("indirect:"):
                out.append(lbl)
        return out

    # -----------------------------------------------------------------------
    # Materialize output lists + semantic C99 diffs for modified functions
    # -----------------------------------------------------------------------
    identical_functions: list[dict[str, Any]] = []
    modified_functions: list[dict[str, Any]] = []

    for mp in matched_pairs:
        aa, ab = mp["addr_a"], mp["addr_b"]
        fn_a, fn_b = funcs_a[aa], funcs_b[ab]
        sig_a, sig_b = sigs_a[aa], sigs_b[ab]
        cname = pair_canonical_names[(aa, ab)]

        if mp["status"] == "identical":
            identical_functions.append(
                {
                    "status": "identical",
                    "relocated": mp["relocated"],
                    "overlay_moved": fn_a.overlay_id != fn_b.overlay_id,
                    "similarity": 1.0,
                    "tier": 1,
                    "canonical_name": cname,
                    "func_a": _fn_summary(sig_a, fn_a),
                    "func_b": _fn_summary(sig_b, fn_b),
                }
            )
            continue

        # Modified function: decompile both and compute semantic C99 diff
        raw_c_a = _safe_decompile_c(prog_a, xrefs_a, funcs_a, fn_a)
        raw_c_b = _safe_decompile_c(prog_b, xrefs_b, funcs_b, fn_b)
        norm_c_a = _normalize_c_for_diff(raw_c_a, fn_a, sig_a, canon_name_map_a)
        norm_c_b = _normalize_c_for_diff(raw_c_b, fn_b, sig_b, canon_name_map_b)

        diff_lines = list(
            difflib.unified_diff(
                norm_c_a,
                norm_c_b,
                fromfile=f"a/{fn_a.name}.c",
                tofile=f"b/{fn_b.name}.c",
                lineterm="",
            )
        )
        unified_c_diff = "\n".join(diff_lines)

        changed_constants = _diff_multiset_ordered(sig_a.constants, sig_b.constants)
        changed_strings = {
            "removed": sorted(sig_a.referenced_strings - sig_b.referenced_strings),
            "added": sorted(sig_b.referenced_strings - sig_a.referenced_strings),
        }
        callees_a = _canonical_callees(sig_a, funcs_a, canon_by_addr_a)
        callees_b = _canonical_callees(sig_b, funcs_b, canon_by_addr_b)
        changed_callees = _diff_multiset_ordered(callees_a, callees_b)

        modified_functions.append(
            {
                "status": "modified",
                "relocated": mp["relocated"],
                "overlay_moved": fn_a.overlay_id != fn_b.overlay_id,
                "similarity": round(float(mp["similarity"]), 4),
                "tier": mp["tier"],
                "score_breakdown": mp["score_breakdown"],
                "canonical_name": cname,
                "func_a": _fn_summary(sig_a, fn_a),
                "func_b": _fn_summary(sig_b, fn_b),
                "changed_constants": changed_constants,
                "changed_strings": changed_strings,
                "changed_callees": changed_callees,
                "unified_c_diff": unified_c_diff,
            }
        )

    removed_functions: list[dict[str, Any]] = []
    for aa in sorted(funcs_a.keys()):
        if aa in used_a:
            continue
        fn_a = funcs_a[aa]
        sig_a = sigs_a[aa]
        removed_functions.append(
            {
                "status": "removed",
                "func": _fn_summary(sig_a, fn_a),
                "constants": list(sig_a.constants),
                "referenced_strings": sorted(sig_a.referenced_strings),
                "callees": list(sig_a.callee_labels),
            }
        )

    added_functions: list[dict[str, Any]] = []
    for ab in sorted(funcs_b.keys()):
        if ab in used_b:
            continue
        fn_b = funcs_b[ab]
        sig_b = sigs_b[ab]
        added_functions.append(
            {
                "status": "added",
                "func": _fn_summary(sig_b, fn_b),
                "constants": list(sig_b.constants),
                "referenced_strings": sorted(sig_b.referenced_strings),
                "callees": list(sig_b.callee_labels),
            }
        )

    relocated_count = sum(1 for item in identical_functions if item["relocated"])

    return {
        "target_a": prog_a.image.source_path,
        "target_b": prog_b.image.source_path,
        "summary": {
            "total_a": len(funcs_a),
            "total_b": len(funcs_b),
            "identical": len(identical_functions),
            "relocated": relocated_count,
            "modified": len(modified_functions),
            "added": len(added_functions),
            "removed": len(removed_functions),
        },
        "identical_functions": identical_functions,
        "modified_functions": modified_functions,
        "added_functions": added_functions,
        "removed_functions": removed_functions,
    }


def _load_analyzed_target(
    target: str | Path,
    *,
    overlay_file: str | Path | None = None,
) -> tuple[FlattenedProgram, XRefDatabase, dict[int, FunctionInfo]]:
    image, traces = load_target(target, overlay_file=overlay_file)
    program = flatten_program(image)
    xref_db = build_xref_database(program)
    functions = discover_and_analyze_functions(program, xref_db)
    if traces:
        from dos16re.emu.trace_enrich import enrich_with_traces

        enrich_with_traces(program, xref_db, functions, traces)
    return program, xref_db, functions


def diff_targets(
    target_a: str | Path,
    target_b: str | Path,
    *,
    overlay_a: str | None = None,
    overlay_b: str | None = None,
) -> dict[str, Any]:
    """Load, flatten, analyze, and diff two 16-bit DOS targets (MZ+OVR/RTLink or live dump manifests)."""
    prog_a, xrefs_a, funcs_a = _load_analyzed_target(target_a, overlay_file=overlay_a)
    prog_b, xrefs_b, funcs_b = _load_analyzed_target(target_b, overlay_file=overlay_b)
    report = diff_programs(prog_a, xrefs_a, funcs_a, prog_b, xrefs_b, funcs_b)
    report["target_a"] = str(target_a)
    report["target_b"] = str(target_b)
    return report


def render_binary_diff_markdown(report: dict[str, Any]) -> str:
    """Render a binary version diff report dictionary as auditable Markdown."""
    sm = report["summary"]
    lines = [
        "# Binary Version Diff Report",
        "",
        f"- **Target A:** `{report.get('target_a', 'unknown')}` ({sm['total_a']} functions)",
        f"- **Target B:** `{report.get('target_b', 'unknown')}` ({sm['total_b']} functions)",
        "",
        "## Summary",
        "",
        "| Category | Count |",
        "| --- | ---: |",
        f"| Identical (total) | {sm['identical']} |",
        f"| Identical (relocated) | {sm['relocated']} |",
        f"| Modified | {sm['modified']} |",
        f"| Added | {sm['added']} |",
        f"| Removed | {sm['removed']} |",
        "",
        "## Modified Functions",
        "",
    ]

    modified = report.get("modified_functions", [])
    if modified:
        for mod in modified:
            fa = mod["func_a"]
            fb = mod["func_b"]
            lines.append(
                f"### `{fa['name']}` -> `{fb['name']}` "
                f"(tier={mod['tier']}, similarity={mod['similarity']:.4f})"
            )
            lines.append("")
            lines.append(f"- **A:** `{fa['provenance']}` ({fa['size']}B)")
            lines.append(f"- **B:** `{fb['provenance']}` ({fb['size']}B)")
            if mod["relocated"]:
                lines.append("- **Relocated:** `True`")
            cc = mod["changed_constants"]
            if cc["removed"] or cc["added"]:
                lines.append(f"- **Changed constants:** removed={cc['removed']}, added={cc['added']}")
            cs = mod["changed_strings"]
            if cs["removed"] or cs["added"]:
                lines.append(f"- **Changed strings:** removed={cs['removed']}, added={cs['added']}")
            ck = mod["changed_callees"]
            if ck["removed"] or ck["added"]:
                lines.append(f"- **Changed callees:** removed={ck['removed']}, added={ck['added']}")
            if mod["unified_c_diff"]:
                lines.extend(["", "```diff", mod["unified_c_diff"], "```"])
            lines.append("")
    else:
        lines.extend(["- (none)", ""])

    lines.extend(["## Identical Functions", ""])
    identical = report.get("identical_functions", [])
    if identical:
        for ident in identical:
            fa = ident["func_a"]
            fb = ident["func_b"]
            tag = " [RELOCATED]" if ident["relocated"] else ""
            lines.append(
                f"- `{fa['name']}` `{fa['provenance']}` -> `{fb['name']}` `{fb['provenance']}`{tag}"
            )
    else:
        lines.append("- (none)")

    lines.extend(["", "## Added Functions", ""])
    added = report.get("added_functions", [])
    if added:
        for item in added:
            fn = item["func"]
            lines.append(f"- `{fn['name']}` `{fn['provenance']}` ({fn['size']}B)")
    else:
        lines.append("- (none)")

    lines.extend(["", "## Removed Functions", ""])
    removed = report.get("removed_functions", [])
    if removed:
        for item in removed:
            fn = item["func"]
            lines.append(f"- `{fn['name']}` `{fn['provenance']}` ({fn['size']}B)")
    else:
        lines.append("- (none)")

    return "\n".join(lines) + "\n"
