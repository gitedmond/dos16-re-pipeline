"""Tests for Layers 1, 2, 2b, and 3 harness artifacts that can run on Linux."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HARNESS = REPO_ROOT / "harness"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_int75_com_is_exact_33_bytes_and_matches_spec(tmp_path: pathlib.Path) -> None:
    mod = _load_module("make_int75", HARNESS / "dosbox" / "tools" / "make_int75.py")
    out = mod.build_int75(tmp_path / "INT75.COM")
    data = out.read_bytes()
    assert len(data) == 33
    assert data == (HARNESS / "dosbox" / "tools" / "INT75.COM").read_bytes()
    # Verify key opcodes: out F0h (E6 F0), out A0h (E6 A0), out 20h (E6 20), int 2 (CD 02), iret (CF)
    assert b"\xE6\xF0" in data
    assert b"\xE6\xA0" in data
    assert b"\xE6\x20" in data
    assert b"\xCD\x02\xCF" in data
    # Verify INT 21h AH=25h AL=75h and AH=31h TSR
    assert b"\xB8\x75\x25\xCD\x21" in data
    assert b"\xB8\x00\x31\xCD\x21" in data


def test_setprn_com_assembles_and_matches_binary(tmp_path: pathlib.Path) -> None:
    mod = _load_module("make_setprn", HARNESS / "dosbox" / "tools" / "make_setprn.py")
    out = mod.build_setprn(tmp_path / "SETPRN.COM")
    data = out.read_bytes()
    assert data == (HARNESS / "dosbox" / "tools" / "SETPRN.COM").read_bytes()
    assert data.endswith(b"LPT1\x00")
    # Open write-only (AX=3D01h, INT 21h) and parent PSP handle 4 (es:[001Ch])
    assert b"\xB8\x01\x3D\xCD\x21" in data
    assert b"\x26\xA2\x1C\x00" in data


def test_prn2txt_strips_pcl_and_keeps_form_feeds() -> None:
    mod = _load_module("prn2txt", HARNESS / "dosbox" / "tools" / "prn2txt.py")
    raw = (
        b"\x1bE"                        # Reset
        b"\x1b&l0O\x1b(s0p10h12v0s0b3T" # Orientation + font selection
        b"POLICY QUOTE #12345\r\n"
        b"\x1b*b4W\xDE\xAD\xBE\xEF"     # 4-byte binary raster payload
        b"TOTAL PREMIUM: $500.00   \r\n"
        b"\x0c"                         # Page break (FF)
        b"PAGE 2 SUMMARY\r\n"
    )
    txt = mod.prn_bytes_to_text(raw)
    assert "\x1b" not in txt
    assert "\x0c" in txt
    pages = txt.split("\x0c")
    assert len(pages) == 2
    assert "POLICY QUOTE #12345" in pages[0]
    assert "TOTAL PREMIUM: $500.00" in pages[0]
    assert "PAGE 2 SUMMARY" in pages[1]


def test_powershell_scripts_are_ascii_51_safe_and_no_host_input() -> None:
    ps1_files = [
        HARNESS / "dosbox-x-patch" / "Apply-DosboxPatch.ps1",
        HARNESS / "analysis" / "Invoke-LegacyScript.ps1",
        HARNESS / "analysis" / "Invoke-ParityScenario.ps1",
    ]
    banned = ["SendKeys", "AppActivate", "SetForegroundWindow", "SendInput", "keybd_event"]
    for pf in ps1_files:
        raw = pf.read_bytes()
        non_ascii = [b for b in raw if b >= 128]
        assert not non_ascii, f"Non-ASCII bytes found in {pf}: {non_ascii[:5]}"
        text = raw.decode("ascii")
        for api in banned:
            assert api not in text, f"Banned host-input API {api} found in {pf}"
        # No semicolon inside an if (...) condition on a single line
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = re.search(r"\bif\s*\(([^)]*)\)", line)
            if m:
                assert ";" not in m.group(1), f"Semicolon in if() at {pf}:{lineno}"


def test_iw_automation_cpp_compiles_against_dosbox_x_stub_headers(tmp_path: pathlib.Path) -> None:
    """Compile iw_automation.cpp with g++ -std=c++17 against minimal DOSBox-X API stubs."""
    inc = tmp_path / "stub_inc"
    inc.mkdir()
    (inc / "dosbox.h").write_text(
        "#pragma once\n#include <cstdint>\n#include <cstddef>\n"
        "using Bitu = uintptr_t;\nusing PhysPt = uint32_t;\n"
    )
    (inc / "pic.h").write_text(
        "#pragma once\n#include \"dosbox.h\"\n"
        "typedef void (*PIC_EventHandler)(Bitu val);\n"
        "double PIC_FullIndex(void);\n"
        "void PIC_AddEvent(PIC_EventHandler handler, double delay, Bitu val = 0);\n"
        "void PIC_RemoveEvents(PIC_EventHandler handler);\n"
    )
    (inc / "mem.h").write_text(
        "#pragma once\n#include \"dosbox.h\"\n"
        "uint8_t phys_readb(PhysPt addr);\n"
        "uint16_t phys_readw(PhysPt addr);\n"
    )
    (inc / "regs.h").write_text(
        "#pragma once\n#include <cstdint>\n"
        "enum SegNames { es=0, cs=1, ss=2, ds=3 };\n"
        "extern uint16_t reg_ax, reg_bx, reg_cx, reg_dx, reg_si, reg_di, reg_bp, reg_sp, reg_ip, reg_flags;\n"
        "extern uint8_t reg_ah, reg_al;\n"
        "uint16_t SegValue(SegNames s);\n"
    )
    (inc / "keyboard.h").write_text(
        "#pragma once\n"
        "enum KBD_KEYS {\n"
        "  KBD_NONE, KBD_a, KBD_b, KBD_c, KBD_d, KBD_e, KBD_f, KBD_g, KBD_h, KBD_i,\n"
        "  KBD_j, KBD_k, KBD_l, KBD_m, KBD_n, KBD_o, KBD_p, KBD_q, KBD_r, KBD_s,\n"
        "  KBD_t, KBD_u, KBD_v, KBD_w, KBD_x, KBD_y, KBD_z,\n"
        "  KBD_0, KBD_1, KBD_2, KBD_3, KBD_4, KBD_5, KBD_6, KBD_7, KBD_8, KBD_9,\n"
        "  KBD_f1, KBD_f2, KBD_f3, KBD_f4, KBD_f5, KBD_f6, KBD_f7, KBD_f8, KBD_f9, KBD_f10, KBD_f11, KBD_f12,\n"
        "  KBD_enter, KBD_esc, KBD_tab, KBD_backspace, KBD_space,\n"
        "  KBD_up, KBD_down, KBD_left, KBD_right, KBD_home, KBD_end, KBD_pageup, KBD_pagedown,\n"
        "  KBD_insert, KBD_delete, KBD_minus, KBD_equals, KBD_leftbracket, KBD_rightbracket,\n"
        "  KBD_semicolon, KBD_quote, KBD_grave, KBD_backslash, KBD_comma, KBD_period, KBD_slash,\n"
        "  KBD_leftshift, KBD_leftctrl, KBD_leftalt\n"
        "};\n"
        "void KEYBOARD_AddKey(KBD_KEYS keytype, bool pressed);\n"
    )
    (inc / "dos_inc.h").write_text(
        "#pragma once\n#include <cstdint>\n"
        "struct DOS_File { const char* GetName() const; };\n"
        "static constexpr int DOS_FILES = 127;\n"
        "extern DOS_File* Files[DOS_FILES];\n"
        "struct DOS_PSP { explicit DOS_PSP(uint16_t); uint8_t GetFileHandle(uint16_t) const; };\n"
        "struct DOS_Block { uint16_t psp() const; };\n"
        "extern DOS_Block dos;\n"
        "struct DOS_InfoBlock { uint16_t GetFirstMCB() const; };\n"
        "extern DOS_InfoBlock dos_infoblock;\n"
    )
    (inc / "bios.h").write_text("#pragma once\n")

    obj = tmp_path / "iw_automation.o"
    res = subprocess.run(
        [
            "g++",
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            str(inc),
            "-I",
            str(HARNESS / "dosbox-x-patch" / "include"),
            "-c",
            str(HARNESS / "dosbox-x-patch" / "src" / "misc" / "iw_automation.cpp"),
            "-o",
            str(obj),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"g++ compile failed:\n{res.stderr}"
    assert obj.exists()


def test_parity_diff_instrument_and_classification(tmp_path: pathlib.Path) -> None:
    mod = _load_module("parity_diff", HARNESS / "analysis" / "parity_diff.py")

    script = [
        "# header",
        "wait MAIN MENU",
        "key down enter",
        "type ABC",
        "exit",
    ]
    inst = mod.instrument_script(script)
    assert inst == [
        "# header",
        "wait MAIN MENU",
        "key down enter",
        "idle",
        "snap step-001",
        "type ABC",
        "idle",
        "snap step-002",
        "exit",
    ]

    leg = tmp_path / "legacy"
    mod_dir = tmp_path / "modern"
    leg.mkdir()
    mod_dir.mkdir()
    (leg / "status.txt").write_text("DONE\n", encoding="utf-8")
    (mod_dir / "status.txt").write_text("DONE\n", encoding="utf-8")

    def _snap(lines: list[str], row: int, col: int, attr_byte: int = 0x07) -> str:
        padded = (lines + [""] * 25)[:25]
        body = "\n".join(ln.ljust(80) for ln in padded) + "\n"
        grid = "\n".join((f"{attr_byte:02X}" * 80) for _ in range(25)) + "\n"
        return body + f"--- cursor row={row} col={col}\n" + grid

    # 1. same (with box-drawing normalization + free-space strip + colour diff!)
    (leg / "step-001.txt").write_text(
        _snap(["\u250c\u2500 MENU \u2500\u2510", "123,456 bytes free"], 1, 5, 0x1F),
        encoding="utf-8",
    )
    (mod_dir / "step-001.txt").write_text(
        _snap(["   MENU   ", "[MODERN BUILD 0.1]", "999,999 bytes free"], 1, 5, 0x07),
        encoding="utf-8",
    )

    # 2. cursor diff
    (leg / "step-002.txt").write_text(_snap(["HELLO WORLD"], 2, 3), encoding="utf-8")
    (mod_dir / "step-002.txt").write_text(_snap(["HELLO WORLD"], 4, 8), encoding="utf-8")

    # 3. layout diff (same words, different columns)
    (leg / "step-003.txt").write_text(_snap(["ALPHA   BETA"], 0, 0), encoding="utf-8")
    (mod_dir / "step-003.txt").write_text(_snap(["ALPHA        BETA"], 0, 0), encoding="utf-8")

    # 4. content diff
    (leg / "step-004.txt").write_text(_snap(["PREMIUM 100"], 0, 0), encoding="utf-8")
    (mod_dir / "step-004.txt").write_text(_snap(["PREMIUM 200"], 0, 0), encoding="utf-8")

    # 5. missing on modern
    (leg / "step-005.txt").write_text(_snap(["EXTRA SCREEN"], 0, 0), encoding="utf-8")

    allow = {
        "banner_patterns": [r"^\s*\[MODERN BUILD"],
        "screens": {"step-002": {"type": "cursor", "reason": "known cursor offset"}},
        "colour": {},
    }
    results, summary = mod.compare_directories(leg, mod_dir, allow)
    by_name = {r.name: r for r in results}

    assert by_name["step-001"].classification == "same"
    assert len(by_name["step-001"].colour_runs) == 25  # colour reported separately without changing `same`
    assert by_name["step-002"].classification == "cursor"
    assert by_name["step-002"].allowed is True
    assert by_name["step-003"].classification == "layout"
    assert by_name["step-004"].classification == "content"
    assert by_name["step-005"].classification == "missing"

    assert summary["counts"] == {"same": 1, "cursor": 1, "layout": 1, "content": 1, "missing": 1}
    assert summary["open_counts"] == {"same": 0, "cursor": 0, "layout": 1, "content": 1, "missing": 1}


def test_modern_runner_executes_pty_script_end_to_end(tmp_path: pathlib.Path) -> None:
    mod = _load_module("modern_runner", HARNESS / "analysis" / "modern_runner.py")
    pdiff = _load_module("parity_diff2", HARNESS / "analysis" / "parity_diff.py")

    fake_app = tmp_path / "fake_modern.py"
    fake_app.write_text(
        "import sys\n"
        "sys.stdout.write('\\x1b[2J\\x1b[1;1H\\x1b[37;44mMAIN MENU\\x1b[0m\\r\\nPress key: ')\n"
        "sys.stdout.flush()\n"
        "ch = sys.stdin.readline().strip()\n"
        "sys.stdout.write('\\x1b[2J\\x1b[1;1HNEXT SCREEN got=' + ch + '\\r\\n')\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )

    script = tmp_path / "run.txt"
    script.write_text(
        "timeout 5\n"
        "settle 100\n"
        "wait MAIN MENU\n"
        "snap main\n"
        "key x enter\n"
        "wait NEXT SCREEN\n"
        "snap next\n"
        "exit\n",
        encoding="utf-8",
    )

    cap_dir = tmp_path / "captures" / "demo-modern"
    status = mod.run_modern_script(
        name="demo",
        script_path=script,
        exe_cmd=[sys.executable, str(fake_app)],
        cap_dir=cap_dir,
    )
    assert status == "DONE"
    assert (cap_dir / "status.txt").read_text(encoding="utf-8").strip() == "DONE"

    snap_main = pdiff.parse_snapshot(cap_dir / "main.txt")
    assert "MAIN MENU" in snap_main.raw_lines[0]
    assert snap_main.cursor is not None
    assert snap_main.attrs is not None
    assert len(snap_main.attrs) == 25
    assert snap_main.attrs[0][0] == 0x17  # blue bg (1) + light gray fg (7)

    snap_next = pdiff.parse_snapshot(cap_dir / "next.txt")
    assert "NEXT SCREEN got=x" in snap_next.raw_lines[0]
