"""User-extensible 1988 Microsoft Pascal runtime helper signature recognizer."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from dos16re.flatten.xrefs import DisasmInsn


@dataclass
class RuntimeSignature:
    """Signature rule for recognizing an MS Pascal / DOS runtime helper function."""

    name: str
    category: str
    semantic_op: str
    return_type: str = "int16_t"
    arity: int = 0
    param_types: list[str] = field(default_factory=list)
    pattern_hex: str | None = None
    heuristic_int: list[int] | None = None  # [int_num, subop_imm_in_al_or_ah]
    heuristic_tag: str | None = None
    description: str = ""

    def matches_bytes(self, raw: bytes) -> bool:
        if not self.pattern_hex:
            return False
        tokens = self.pattern_hex.strip().split()
        if len(tokens) > len(raw):
            return False
        for i, tok in enumerate(tokens):
            if tok == "??":
                continue
            if raw[i] != int(tok, 16):
                return False
        return True


class RuntimeSignatureMatcher:
    """Matches 1988 MS Pascal runtime routines using byte patterns, heuristics, and symbols."""

    def __init__(self, extra_sig_paths: list[str | Path] | None = None) -> None:
        self.signatures: list[RuntimeSignature] = []
        self._by_name: dict[str, RuntimeSignature] = {}
        default_path = Path(__file__).with_name("default_signatures.yaml")
        self.load_file(default_path)
        for p in extra_sig_paths or []:
            self.load_file(p)

    def load_file(self, path: str | Path) -> None:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        items = raw.get("signatures", raw) if isinstance(raw, dict) else raw
        for item in items or []:
            sig = RuntimeSignature(
                name=str(item["name"]),
                category=str(item.get("category", "runtime")),
                semantic_op=str(item.get("semantic_op", item["name"].lower())),
                return_type=str(item.get("return_type", "int16_t")),
                arity=int(item.get("arity", 0)),
                param_types=list(item.get("param_types", [])),
                pattern_hex=item.get("pattern_hex"),
                heuristic_int=item.get("heuristic_int"),
                heuristic_tag=item.get("heuristic_tag"),
                description=str(item.get("description", "")),
            )
            self._by_name[sig.name] = sig
            self.signatures = list(self._by_name.values())

    def get(self, name: str) -> RuntimeSignature | None:
        return self._by_name.get(name)

    def match_function(
        self,
        func_bytes: bytes,
        insns: list[DisasmInsn],
        symbol_name: str | None = None,
    ) -> RuntimeSignature | None:
        """Identify whether a function matches a known MS Pascal runtime helper."""
        # 1. Direct symbol hint match
        if symbol_name:
            upper = symbol_name.upper()
            if upper in self._by_name:
                return self._by_name[upper]
            for sig in self.signatures:
                if sig.semantic_op.upper() in upper or sig.name in upper:
                    return sig

        # 2. Interrupt + sub-opcode heuristic (e.g., MS 8087 emulator INT 34h/35h + subop)
        int_ops = self._extract_int_subops(insns)
        for sig in self.signatures:
            if sig.heuristic_int and len(sig.heuristic_int) == 2:
                want_int, want_sub = sig.heuristic_int
                if (want_int, want_sub) in int_ops:
                    return sig

        # 3. Structural instruction heuristics (LSTRING ops, DOS INT 21h / INT 10h)
        heur = self._detect_structural_heuristic(insns)
        if heur:
            for sig in self.signatures:
                if sig.heuristic_tag == heur:
                    return sig

        # 4. Raw hex byte pattern match (only when no more specific interrupt subop required)
        for sig in self.signatures:
            if sig.pattern_hex and not sig.heuristic_int and sig.matches_bytes(func_bytes):
                return sig

        return None

    @staticmethod
    def _extract_int_subops(insns: list[DisasmInsn]) -> set[tuple[int, int]]:
        found: set[tuple[int, int]] = set()
        last_al: int | None = None
        last_ah: int | None = None
        for insn in insns:
            m = insn.mnemonic
            op = insn.op_str.lower()
            if m == "mov":
                parts = [p.strip() for p in op.split(",")]
                if len(parts) == 2:
                    dst, src = parts
                    val = _try_int(src)
                    if val is not None:
                        if dst == "al":
                            last_al = val & 0xFF
                        elif dst == "ah":
                            last_ah = val & 0xFF
                        elif dst == "ax":
                            last_al = val & 0xFF
                            last_ah = (val >> 8) & 0xFF
            elif m == "int":
                int_num = _try_int(op)
                if int_num is not None:
                    if last_al is not None:
                        found.add((int_num, last_al))
                    if last_ah is not None:
                        found.add((int_num, last_ah))
        return found

    @staticmethod
    def _detect_structural_heuristic(insns: list[DisasmInsn]) -> str | None:
        mnems = [i.mnemonic for i in insns]
        ops = [i.op_str.lower() for i in insns]
        text = "\n".join(f"{m} {o}" for m, o in zip(mnems, ops))

        # DOS INT 21h print wrapper (small function invoking int 0x21 with ah=9 or ah=0x40)
        if "int 0x21" in text and len(insns) <= 16:
            if "mov ah, 9" in text or "mov ah, 0x9" in text or "mov ah, 0x40" in text:
                return "int21_print"

        # BIOS INT 10h video/popup wrapper
        if "int 0x10" in text and len(insns) <= 20:
            return "int10_video"

        # LSTRING length-only helper: tiny function reading byte ptr [si]/[bx]/[di] into al/ax
        if len(insns) <= 8 and any("byte ptr [" in o and ("al," in o or "cl," in o) for o in ops):
            if "xor ah, ah" in text and "repe cmpsb" not in text and "loop" not in text:
                return "lstr_len"

        # LSTRING equality / compare helper: loads byte lengths and compares bytes with repe cmpsb
        if "repe cmpsb" in text or "cmpsb" in text:
            if any("byte ptr [si]" in o or "byte ptr [bx]" in o for o in ops):
                return "lstr_eq"

        # MS Pascal SET membership helper: `shr reg, 3` + `and reg, 7` + `shl ..., cl`
        if "shr " in text and ", 3" in text and "and " in text and ", 7" in text and "shl " in text and ", cl" in text:
            return "pas_set_in"

        return None


def _try_int(s: str) -> int | None:
    s = s.strip()
    try:
        return int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return None
