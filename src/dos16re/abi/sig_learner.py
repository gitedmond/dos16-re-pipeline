"""Signature learner: learns masked byte patterns from 1-2 user-named runtime helper examples."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from dos16re.disasm16 import disasm_one_16
from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo


def extract_masked_signature(func_bytes: bytes, max_bytes: int = 24) -> str:
    """Create a reloc-tolerant hex pattern (with `??` wildcards on immediates/displacements/branches)."""
    tokens: list[str] = []
    pos = 0
    limit = min(len(func_bytes), max_bytes)
    while pos < limit:
        dec = disasm_one_16(func_bytes, pos, detail=False)
        raw = dec.raw_bytes
        if not raw:
            break
        # Keep opcode byte(s) exact; mask relative targets / 16-bit addresses / displacements
        if dec.mnemonic in ("call", "jmp", "lcall", "ljmp") or dec.mnemonic.startswith("j"):
            tokens.append(f"{raw[0]:02X}")
            tokens.extend(["??"] * (len(raw) - 1))
        elif len(raw) >= 3 and raw[0] in (0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0x68):
            tokens.append(f"{raw[0]:02X}")
            tokens.extend(["??"] * (len(raw) - 1))
        elif len(raw) >= 4 and dec.mnemonic in ("mov", "add", "sub", "cmp", "fld", "fadd", "fmul", "fistp", "fstp"):
            # Keep opcode + ModR/M, mask trailing displacement/immediate
            tokens.append(f"{raw[0]:02X}")
            tokens.append(f"{raw[1]:02X}")
            tokens.extend(["??"] * (len(raw) - 2))
        else:
            tokens.extend(f"{b:02X}" for b in raw)
        pos += max(1, dec.size)
        if len(tokens) >= max_bytes:
            break
    return " ".join(tokens[:max_bytes])


def learn_signatures_from_examples(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    examples: list[tuple[int, str, str]],  # (flat_addr, sig_name, category)
    *,
    out_yaml_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Learn reusable YAML signature entries from 1-2 user-named functions in a binary."""
    learned: list[dict[str, Any]] = []
    for faddr, sig_name, category in examples:
        fn = functions.get(faddr)
        if fn is None:
            raise ValueError(f"Function at 0x{faddr:08X} not found in analyzed functions")
        reg = program.region_for_flat_addr(faddr)
        assert reg is not None
        off = faddr - reg.flat_base
        raw = reg.data[off : off + fn.size]
        pattern = extract_masked_signature(raw, max_bytes=min(24, max(8, len(raw))))
        learned.append(
            {
                "name": sig_name,
                "category": category,
                "semantic_op": sig_name.lower(),
                "return_type": fn.return_type,
                "arity": len(fn.params),
                "param_types": [p.type_hint for p in fn.params],
                "pattern_hex": pattern,
                "description": f"Learned from {fn.name} {fn.provenance()} ({fn.size}B)",
            }
        )

    if out_yaml_path is not None:
        out_p = Path(out_yaml_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(yaml.safe_dump({"signatures": learned}, sort_keys=False), encoding="utf-8")

    return learned
