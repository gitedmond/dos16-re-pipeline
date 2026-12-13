"""Live headless Ghidra integration test (and always-on Ghidra API execution test).

When `GHIDRA_INSTALL_DIR` (or `analyzeHeadless` on PATH) is available,
`test_live_headless_ghidra_jvm_import` executes `import_dos16re_to_ghidra.py`
and `verify_dos16re_ghidra_import.py` inside a real Ghidra JVM via
`analyzeHeadless`.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

from dos16re.cli import main
from dos16re.export.ghidra_export import (
    build_ghidra_headless_command,
    find_ghidra_headless,
)
from fixtures.build_real_rtlink import build_real_rtlink_corpus


class _FakeAddr:
    def __init__(self, space: str, value: int) -> None:
        self.space = space
        self.value = value

    def add(self, delta: int) -> "_FakeAddr":
        return _FakeAddr(self.space, self.value + delta)

    def __str__(self) -> str:
        return f"{self.space}:0x{self.value:04X}"


class _FakeBlock:
    def __init__(self, name: str, start: _FakeAddr, raw: bytes, overlay: bool) -> None:
        self._name = name
        self._start = _FakeAddr(name if overlay else start.space, start.value)
        self._raw = raw
        self._overlay = overlay
        self.read = False
        self.write = False
        self.execute = False
        self.comment = ""

    def getName(self) -> str:
        return self._name

    def getStart(self) -> _FakeAddr:
        return self._start

    def getSize(self) -> int:
        return len(self._raw)

    def isOverlay(self) -> bool:
        return self._overlay

    def setRead(self, v: bool) -> None:
        self.read = v

    def setWrite(self, v: bool) -> None:
        self.write = v

    def setExecute(self, v: bool) -> None:
        self.execute = v

    def setComment(self, c: str) -> None:
        self.comment = c


class _FakeIter:
    def __init__(self, items: list) -> None:
        self._items = list(items)
        self._idx = 0

    def hasNext(self) -> bool:
        return self._idx < len(self._items)

    def next(self):
        v = self._items[self._idx]
        self._idx += 1
        return v


class _FakeGhidraProgram:
    def __init__(self) -> None:
        self.blocks: dict[str, _FakeBlock] = {}
        self.labels: list[tuple[_FakeAddr, str]] = []
        self.functions: list[tuple[_FakeAddr, str]] = []
        self.comments: list[tuple[_FakeAddr, int, str]] = []
        self.refs: list[tuple[_FakeAddr, _FakeAddr, str, str, int]] = []
        self.PLATE_COMMENT = 3
        self.EOL_COMMENT = 0

    def getName(self) -> str:
        return "resident.bin"

    def getLanguageID(self) -> str:
        return "x86:LE:16:Real Mode"

    def getMinAddress(self) -> _FakeAddr:
        return _FakeAddr("ram", 0)

    def getAddressFactory(self):
        prog = self

        class _AF:
            def getDefaultAddressSpace(self):
                class _Space:
                    def getAddress(self, s: str) -> _FakeAddr:
                        seg_s, off_s = s.split(":")
                        return _FakeAddr("ram", (int(seg_s, 16) << 4) + int(off_s, 16))

                return _Space()

        return _AF()

    def getMemory(self):
        prog = self

        class _Mem:
            def getBlock(self, name: str):
                return prog.blocks.get(name)

            def getBlocks(self):
                return list(prog.blocks.values())

            def createInitializedBlock(self, name: str, start: _FakeAddr, raw: bytes, overlay: bool):
                blk = _FakeBlock(name, start, raw, overlay)
                prog.blocks[name] = blk
                return blk

        return _Mem()

    def getListing(self):
        return self

    def setComment(self, addr: _FakeAddr, kind: int, text: str) -> None:
        self.comments.append((addr, kind, text))

    def getSymbolTable(self):
        prog = self

        class _Sym:
            def __init__(self, name: str) -> None:
                self._name = name

            def getName(self) -> str:
                return self._name

            def isExternal(self) -> bool:
                return False

        class _SymTab:
            def getAllSymbols(self, include_dynamic: bool):
                return _FakeIter([_Sym(name) for _a, name in prog.labels])

        return _SymTab()

    def getReferenceManager(self):
        prog = self

        class _RefMgr:
            def addMemoryReference(self, src, dst, rtype, stype, op_idx):
                prog.refs.append((src, dst, str(rtype), str(stype), op_idx))

            def getReferenceIterator(self, start_addr):
                return _FakeIter(prog.refs)

        return _RefMgr()


def test_ghidra_import_and_verify_scripts_execute_against_ghidra_api_model(
    tmp_path: Path, capsys
) -> None:
    """Execute both generated Ghidra scripts against a faithful Ghidra API model."""
    corpus = build_real_rtlink_corpus(tmp_path / "ghidra_sim")
    out_dir = tmp_path / "ghidra_out"
    rc = main(["--no-emu", "export-ghidra", corpus["manifest_path"], "--out", str(out_dir), "--json"])
    assert rc == 0
    capsys.readouterr()

    import_script = (out_dir / "import_dos16re_to_ghidra.py").read_text(encoding="utf-8")
    verify_script = (out_dir / "verify_dos16re_ghidra_import.py").read_text(encoding="utf-8")
    ast.parse(import_script)
    ast.parse(verify_script)

    # Install lightweight stub for `ghidra.program.model.symbol`
    gh_mod = types.ModuleType("ghidra")
    gh_prog = types.ModuleType("ghidra.program")
    gh_model = types.ModuleType("ghidra.program.model")
    gh_sym = types.ModuleType("ghidra.program.model.symbol")

    class RefType:
        UNCONDITIONAL_CALL = "UNCONDITIONAL_CALL"
        DATA = "DATA"

    class SourceType:
        USER_DEFINED = "USER_DEFINED"

    gh_sym.RefType = RefType  # type: ignore[attr-defined]
    gh_sym.SourceType = SourceType  # type: ignore[attr-defined]
    saved_modules = {}
    for k, m in [
        ("ghidra", gh_mod),
        ("ghidra.program", gh_prog),
        ("ghidra.program.model", gh_model),
        ("ghidra.program.model.symbol", gh_sym),
    ]:
        saved_modules[k] = sys.modules.get(k)
        sys.modules[k] = m

    try:
        prog = _FakeGhidraProgram()
        printed: list[str] = []

        common_globals = {
            "__name__": "__main__",
            "currentProgram": prog,
            "monitor": None,
            "toAddr": lambda v: _FakeAddr("ram", int(v)),
            "createLabel": lambda a, n, primary: prog.labels.append((a, n)),
            "createFunction": lambda a, n: prog.functions.append((a, n)),
            "println": lambda msg: printed.append(str(msg)),
        }

        # Run import_dos16re_to_ghidra.py with headless script arg
        imp_globals = dict(common_globals)
        imp_globals["getScriptArgs"] = lambda: [str(out_dir / "ghidra_bundle.json")]
        exec(compile(import_script, str(out_dir / "import_dos16re_to_ghidra.py"), "exec"), imp_globals)

        # Run verify_dos16re_ghidra_import.py with output JSON arg
        verify_json = tmp_path / "verify_result.json"
        ver_globals = dict(common_globals)
        ver_globals["getScriptArgs"] = lambda: [str(verify_json)]
        exec(compile(verify_script, str(out_dir / "verify_dos16re_ghidra_import.py"), "exec"), ver_globals)

        assert verify_json.exists()
        res = json.loads(verify_json.read_text(encoding="utf-8"))
        assert len(res["overlay_blocks"]) == 3
        assert res["label_count"] > 0
        assert res["reference_count"] > 0

        # Also validate headless CLI command builder
        cmd = build_ghidra_headless_command(
            Path("/opt/ghidra/support/analyzeHeadless"),
            tmp_path / "proj",
            out_dir,
            out_dir / "verify_dos16re_ghidra_import.py",
            verify_json,
        )
        assert "x86:LE:16:Real Mode" in cmd
        assert "import_dos16re_to_ghidra.py" in cmd
        assert "verify_dos16re_ghidra_import.py" in cmd
    finally:
        for k, prev in saved_modules.items():
            if prev is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = prev


def test_live_headless_ghidra_jvm_import(tmp_path: Path, capsys) -> None:
    """Execute import_dos16re_to_ghidra.py inside a REAL Ghidra JVM via analyzeHeadless."""
    analyze_headless = find_ghidra_headless()
    if analyze_headless is None:
        pytest.skip("GHIDRA_INSTALL_DIR / analyzeHeadless not installed in this environment")

    corpus = build_real_rtlink_corpus(tmp_path / "live_ghidra")
    out_dir = tmp_path / "ghidra_bundle"
    rc = main(["--no-emu", "export-ghidra", corpus["manifest_path"], "--out", str(out_dir), "--json"])
    assert rc == 0
    capsys.readouterr()

    proj_dir = tmp_path / "ghidra_proj"
    proj_dir.mkdir()
    verify_json = tmp_path / "ghidra_live_verify.json"
    cmd = build_ghidra_headless_command(
        analyze_headless,
        proj_dir,
        out_dir,
        out_dir / "verify_dos16re_ghidra_import.py",
        verify_json,
    )
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, f"analyzeHeadless failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert verify_json.exists(), f"Verification JSON missing.\nSTDOUT:\n{proc.stdout}"

    data = json.loads(verify_json.read_text(encoding="utf-8"))
    assert len(data["overlay_blocks"]) >= 3, f"Expected >= 3 Ghidra OVERLAY blocks, got: {data}"
    assert data["label_count"] > 0, f"No labels created: {data}\nSTDOUT:\n{proc.stdout}"
    assert data["reference_count"] > 0, f"No references created: {data}\nSTDOUT:\n{proc.stdout}"
