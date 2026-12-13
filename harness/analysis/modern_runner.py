#!/usr/bin/env python3
"""Layer 3 modern application runner under Windows ConPTY (or POSIX PTY on Linux).

Usage:
  modern_runner.py <Name> <script> [--exe <path>] [--base <dir>] [--subst <drive:>]
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import pathlib
import subprocess
import sys
import threading
import time
from typing import Callable


SCREEN_ROWS = 25
SCREEN_COLS = 80

# Map standard ANSI SGR 0..7 colours to DOS CGA 3-bit colour indices (RGB -> BGR)
_ANSI_TO_DOS = [0, 4, 2, 6, 1, 5, 3, 7]

KEY_TO_VT: dict[str, bytes] = {
    "enter": b"\r",
    "return": b"\r",
    "esc": b"\x1b",
    "escape": b"\x1b",
    "tab": b"\t",
    "backspace": b"\x7f",
    "bs": b"\x7f",
    "space": b" ",
    "up": b"\x1b[A",
    "down": b"\x1b[B",
    "right": b"\x1b[C",
    "left": b"\x1b[D",
    "home": b"\x1b[H",
    "end": b"\x1b[F",
    "pgup": b"\x1b[5~",
    "pageup": b"\x1b[5~",
    "pgdn": b"\x1b[6~",
    "pagedown": b"\x1b[6~",
    "ins": b"\x1b[2~",
    "insert": b"\x1b[2~",
    "del": b"\x1b[3~",
    "delete": b"\x1b[3~",
    "f1": b"\x1bOP",
    "f2": b"\x1bOQ",
    "f3": b"\x1bOR",
    "f4": b"\x1bOS",
    "f5": b"\x1b[15~",
    "f6": b"\x1b[17~",
    "f7": b"\x1b[18~",
    "f8": b"\x1b[19~",
    "f9": b"\x1b[20~",
    "f10": b"\x1b[21~",
    "f11": b"\x1b[23~",
    "f12": b"\x1b[24~",
    "minus": b"-",
    "period": b".",
    "comma": b",",
    "slash": b"/",
}


def encode_key_token(token: str) -> bytes:
    """Convert a harness key token (with optional shift+/ctrl+/alt+) to VT bytes."""
    low = token.lower()
    shift = False
    ctrl = False
    alt = False
    while True:
        if low.startswith("shift+"):
            shift = True
            low = low[6:]
        elif low.startswith("ctrl+"):
            ctrl = True
            low = low[5:]
        elif low.startswith("alt+"):
            alt = True
            low = low[4:]
        else:
            break

    if low in KEY_TO_VT:
        seq = KEY_TO_VT[low]
        if low == "tab" and shift:
            return b"\x1b[Z"
        return (b"\x1b" + seq) if alt else seq

    if len(low) == 1:
        ch = low
        if ctrl and "a" <= ch <= "z":
            b = bytes([ord(ch) - ord("a") + 1])
            return (b"\x1b" + b) if alt else b
        if shift and "a" <= ch <= "z":
            ch = ch.upper()
        b = ch.encode("ascii")
        return (b"\x1b" + b) if alt else b

    raise ValueError(f"Unknown key token: {token}")


class VT80x25Screen:
    """Minimal 80x25 VT100/ANSI screen buffer tracking text, cursor, and DOS attributes."""

    def __init__(self, rows: int = SCREEN_ROWS, cols: int = SCREEN_COLS) -> None:
        self.rows = rows
        self.cols = cols
        self.chars: list[list[str]] = [[" "] * cols for _ in range(rows)]
        self.attrs: list[list[int]] = [[0x07] * cols for _ in range(rows)]
        self.cur_row = 0
        self.cur_col = 0
        self.fg = 7
        self.bg = 0
        self.bright = False
        self.reverse = False
        self._state = "normal"
        self._csi_buf = ""
        self._lock = threading.Lock()
        self.last_output_time = time.monotonic()

    def _current_attr(self) -> int:
        fg = self.fg | (8 if self.bright else 0)
        bg = self.bg
        if self.reverse:
            fg, bg = bg, fg
        return ((bg & 0x0F) << 4) | (fg & 0x0F)

    def _scroll_up(self) -> None:
        self.chars.pop(0)
        self.chars.append([" "] * self.cols)
        self.attrs.pop(0)
        self.attrs.append([0x07] * self.cols)

    def _put_char(self, ch: str) -> None:
        if self.cur_col >= self.cols:
            self.cur_col = 0
            self.cur_row += 1
            if self.cur_row >= self.rows:
                self._scroll_up()
                self.cur_row = self.rows - 1
        self.chars[self.cur_row][self.cur_col] = ch
        self.attrs[self.cur_row][self.cur_col] = self._current_attr()
        self.cur_col += 1

    def _handle_csi(self, params_str: str, cmd: str) -> None:
        clean = params_str.lstrip("?><=")
        parts = [int(p) if p.isdigit() else 0 for p in clean.split(";")] if clean else []

        if cmd in ("H", "f"):
            r = (parts[0] - 1) if len(parts) >= 1 and parts[0] > 0 else 0
            c = (parts[1] - 1) if len(parts) >= 2 and parts[1] > 0 else 0
            self.cur_row = max(0, min(self.rows - 1, r))
            self.cur_col = max(0, min(self.cols - 1, c))
        elif cmd == "A":
            n = parts[0] if parts and parts[0] > 0 else 1
            self.cur_row = max(0, self.cur_row - n)
        elif cmd == "B":
            n = parts[0] if parts and parts[0] > 0 else 1
            self.cur_row = min(self.rows - 1, self.cur_row + n)
        elif cmd == "C":
            n = parts[0] if parts and parts[0] > 0 else 1
            self.cur_col = min(self.cols - 1, self.cur_col + n)
        elif cmd == "D":
            n = parts[0] if parts and parts[0] > 0 else 1
            self.cur_col = max(0, self.cur_col - n)
        elif cmd == "J":
            mode = parts[0] if parts else 0
            attr = self._current_attr()
            if mode in (2, 3):
                for r in range(self.rows):
                    self.chars[r] = [" "] * self.cols
                    self.attrs[r] = [attr] * self.cols
            elif mode == 0:
                for c in range(self.cur_col, self.cols):
                    self.chars[self.cur_row][c] = " "
                    self.attrs[self.cur_row][c] = attr
                for r in range(self.cur_row + 1, self.rows):
                    self.chars[r] = [" "] * self.cols
                    self.attrs[r] = [attr] * self.cols
        elif cmd == "K":
            mode = parts[0] if parts else 0
            attr = self._current_attr()
            if mode == 0:
                for c in range(self.cur_col, self.cols):
                    self.chars[self.cur_row][c] = " "
                    self.attrs[self.cur_row][c] = attr
            elif mode == 2:
                self.chars[self.cur_row] = [" "] * self.cols
                self.attrs[self.cur_row] = [attr] * self.cols
        elif cmd == "m":
            if not parts:
                parts = [0]
            for code in parts:
                if code == 0:
                    self.fg, self.bg, self.bright, self.reverse = 7, 0, False, False
                elif code == 1:
                    self.bright = True
                elif code == 22:
                    self.bright = False
                elif code == 7:
                    self.reverse = True
                elif code == 27:
                    self.reverse = False
                elif 30 <= code <= 37:
                    self.fg = _ANSI_TO_DOS[code - 30]
                elif 40 <= code <= 47:
                    self.bg = _ANSI_TO_DOS[code - 40]
                elif 90 <= code <= 97:
                    self.fg = _ANSI_TO_DOS[code - 90]
                    self.bright = True
                elif 100 <= code <= 107:
                    self.bg = _ANSI_TO_DOS[code - 100] | 8

    def feed(self, text: str) -> None:
        with self._lock:
            self.last_output_time = time.monotonic()
            for ch in text:
                if self._state == "normal":
                    if ch == "\x1b":
                        self._state = "esc"
                    elif ch == "\r":
                        self.cur_col = 0
                    elif ch == "\n":
                        self.cur_row += 1
                        if self.cur_row >= self.rows:
                            self._scroll_up()
                            self.cur_row = self.rows - 1
                    elif ch == "\b":
                        if self.cur_col > 0:
                            self.cur_col -= 1
                    elif ch == "\t":
                        self.cur_col = min(self.cols - 1, (self.cur_col + 8) & ~7)
                    elif ord(ch) >= 0x20:
                        self._put_char(ch)
                elif self._state == "esc":
                    if ch == "[":
                        self._state = "csi"
                        self._csi_buf = ""
                    elif ch == "]":
                        self._state = "osc"
                    else:
                        self._state = "normal"
                elif self._state == "csi":
                    if 0x40 <= ord(ch) <= 0x7E:
                        self._handle_csi(self._csi_buf, ch)
                        self._state = "normal"
                    else:
                        self._csi_buf += ch
                elif self._state == "osc":
                    if ch == "\x07":
                        self._state = "normal"

    def snapshot(self) -> tuple[str, tuple[int, int], str, str]:
        """Return (utf8_text, (row, col), full_snapshot_file_text, sha256_hex)."""
        with self._lock:
            text_lines = ["".join(row) for row in self.chars]
            utf8_text = "\n".join(text_lines) + "\n"
            cursor = (self.cur_row, self.cur_col)
            attr_lines = ["".join(f"{a:02X}" for a in row) for row in self.attrs]
            full = (
                utf8_text
                + f"--- cursor row={cursor[0]} col={cursor[1]}\n"
                + "\n".join(attr_lines)
                + "\n"
            )
            digest = hashlib.sha256(full.encode("utf-8")).hexdigest()
            return utf8_text, cursor, full, digest


def write_atomic(path: pathlib.Path, content: str) -> None:
    tmp = pathlib.Path(str(path) + ".tmp")
    tmp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


class PtySession:
    """Cross-platform PTY session: Windows ConPTY (pywinpty / kernel32) or POSIX pty."""

    def __init__(self, cmd: list[str], cwd: str | None = None) -> None:
        self.cmd = cmd
        self.cwd = cwd
        self._closed = False
        self._read_fn: Callable[[int], bytes]
        self._write_fn: Callable[[bytes], None]
        self._alive_fn: Callable[[], bool]
        self._close_fn: Callable[[], None]

        if os.name == "nt":
            self._start_windows_conpty()
        else:
            self._start_posix_pty()

    def _start_posix_pty(self) -> None:
        import pty
        import select

        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen(
            self.cmd,
            cwd=self.cwd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)

        def _read(n: int) -> bytes:
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if not r:
                return b""
            try:
                return os.read(master_fd, n)
            except OSError:
                return b""

        def _write(data: bytes) -> None:
            os.write(master_fd, data)

        def _alive() -> bool:
            return proc.poll() is None

        def _close() -> None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            try:
                os.close(master_fd)
            except OSError:
                pass

        self._read_fn = _read
        self._write_fn = _write
        self._alive_fn = _alive
        self._close_fn = _close

    def _start_windows_conpty(self) -> None:
        try:
            from winpty import PtyProcess  # type: ignore

            pty_proc = PtyProcess.spawn(self.cmd, cwd=self.cwd, dimensions=(SCREEN_ROWS, SCREEN_COLS))

            def _read(n: int) -> bytes:
                try:
                    s = pty_proc.read(n)
                    return s.encode("utf-8", errors="replace") if isinstance(s, str) else s
                except EOFError:
                    return b""

            def _write(data: bytes) -> None:
                pty_proc.write(data.decode("latin1"))

            def _alive() -> bool:
                return bool(pty_proc.isalive())

            def _close() -> None:
                try:
                    pty_proc.close(force=True)
                except Exception:
                    pass

            self._read_fn = _read
            self._write_fn = _write
            self._alive_fn = _alive
            self._close_fn = _close
            return
        except ImportError:
            pass

        # Pure ctypes Windows ConPTY fallback (CreatePseudoConsole on Windows 10 1809+)
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        h_in_read = ctypes.c_void_p()
        h_in_write = ctypes.c_void_p()
        h_out_read = ctypes.c_void_p()
        h_out_write = ctypes.c_void_p()
        if not kernel32.CreatePipe(ctypes.byref(h_in_read), ctypes.byref(h_in_write), None, 0):
            raise OSError("CreatePipe(in) failed")
        if not kernel32.CreatePipe(ctypes.byref(h_out_read), ctypes.byref(h_out_write), None, 0):
            raise OSError("CreatePipe(out) failed")

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        hpc = ctypes.c_void_p()
        size = COORD(SCREEN_COLS, SCREEN_ROWS)
        hr = kernel32.CreatePseudoConsole(size, h_in_read, h_out_write, 0, ctypes.byref(hpc))
        if hr != 0:
            raise OSError(f"CreatePseudoConsole failed with HRESULT 0x{hr & 0xFFFFFFFF:08X}")

        # Launch via subprocess with pipes attached to ConPTY handles if pywinpty is absent
        # (Full PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE requiresSTARTUPINFOEX; recommend pywinpty for production.)
        proc = subprocess.Popen(
            self.cmd,
            cwd=self.cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        def _read(n: int) -> bytes:
            assert proc.stdout is not None
            return proc.stdout.read(1)

        def _write(data: bytes) -> None:
            assert proc.stdin is not None
            # Over raw pipes on Windows (without ConPTY), translate bare CR to CRLF so readline() wakes up
            payload = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            proc.stdin.write(payload)
            proc.stdin.flush()

        def _alive() -> bool:
            return proc.poll() is None

        def _close() -> None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            kernel32.ClosePseudoConsole(hpc)

        self._read_fn = _read
        self._write_fn = _write
        self._alive_fn = _alive
        self._close_fn = _close

    def read(self, n: int = 4096) -> bytes:
        return self._read_fn(n)

    def write(self, data: bytes) -> None:
        self._write_fn(data)

    def is_alive(self) -> bool:
        return self._alive_fn()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._close_fn()


def preprocess_modern_script(lines: list[str]) -> list[tuple[int, str, str, str]]:
    """Filter legacy-only lines, strip modern-only prefixes, and parse commands."""
    cmds: list[tuple[int, str, str, str]] = []
    for idx, raw in enumerate(lines, start=1):
        t = raw.strip()
        if not t or t.startswith("#"):
            continue
        low = t.lower()
        if low.startswith("legacy-only "):
            continue
        if low.startswith("modern-only "):
            t = t[len("modern-only ") :].strip()
        parts = t.split(None, 1)
        op = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""
        cmds.append((idx, t, op, arg))
    return cmds


def run_modern_script(
    name: str,
    script_path: pathlib.Path,
    exe_cmd: list[str],
    cap_dir: pathlib.Path,
    cwd: str | None = None,
) -> str:
    """Execute script against modern CLI app and write snapshots + status.txt."""
    cap_dir.mkdir(parents=True, exist_ok=True)
    raw_lines = script_path.read_text(encoding="utf-8").splitlines()
    cmds = preprocess_modern_script(raw_lines)
    (cap_dir / "script.txt").write_text(
        "\n".join(c[1] for c in cmds) + "\n", encoding="utf-8", newline="\n"
    )

    screen = VT80x25Screen()
    session = PtySession(exe_cmd, cwd=cwd)
    stop_reader = threading.Event()

    def _reader_loop() -> None:
        while not stop_reader.is_set():
            chunk = session.read(4096)
            if chunk:
                screen.feed(chunk.decode("utf-8", errors="replace"))
            elif not session.is_alive():
                break
            else:
                time.sleep(0.01)

    reader = threading.Thread(target=_reader_loop, daemon=True)
    reader.start()

    timeout_sec = 600.0
    settle_ms = 300.0
    status = "FAIL INCOMPLETE"
    run_log_path = cap_dir / "run.log"
    t0 = time.monotonic()

    def _log(msg: str) -> None:
        elapsed = (time.monotonic() - t0) * 1000.0
        with run_log_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"[wall={elapsed:9.1f}ms] {msg}\n")

    def _wait_stable(deadline: float, predicate: Callable[[str], bool] | None = None) -> tuple[str, tuple[int, int], str]:
        last_digest = ""
        stable_since = time.monotonic()
        while True:
            text, cursor, full, digest = screen.snapshot()
            now = time.monotonic()
            if digest != last_digest:
                last_digest = digest
                stable_since = now
            settled = (now - stable_since) * 1000.0 >= settle_ms
            if settled and (predicate is None or predicate(text)):
                write_atomic(cap_dir / "screen.txt", text)
                return text, cursor, full
            if now > deadline:
                raise TimeoutError("Timed out waiting for screen condition")
            time.sleep(0.02)

    try:
        write_atomic(cap_dir / "status.txt", f"RUNNING 0/{len(cmds)} init\n")
        for idx, (line_no, raw, op, arg) in enumerate(cmds, start=1):
            write_atomic(cap_dir / "status.txt", f"RUNNING {idx}/{len(cmds)} {raw}\n")
            _log(f"START #{idx}: {raw}")
            deadline = time.monotonic() + timeout_sec

            if op == "wait":
                needle = arg.lower()
                _wait_stable(deadline, lambda txt: needle in txt.lower())
            elif op == "waitgone":
                needle = arg.lower()
                _wait_stable(deadline, lambda txt: needle not in txt.lower())
            elif op == "expect":
                text, _, _, _ = screen.snapshot()
                if arg.lower() not in text.lower():
                    status = f"FAIL EXPECT line {line_no}: missing '{arg}'"
                    write_atomic(cap_dir / "status.txt", status + "\n")
                    return status
            elif op == "idle":
                _wait_stable(deadline)
            elif op == "key":
                for tok in arg.split():
                    session.write(encode_key_token(tok))
                    time.sleep(0.02)
            elif op == "type":
                for ch in arg:
                    session.write(ch.encode("utf-8"))
                    time.sleep(0.01)
            elif op == "snap":
                _, _, full, _ = screen.snapshot()
                write_atomic(cap_dir / f"{arg}.txt", full)
            elif op == "sleep":
                time.sleep(max(0.0, float(arg) / 1000.0))
            elif op == "timeout":
                timeout_sec = max(1.0, float(arg))
            elif op == "settle":
                settle_ms = max(0.0, float(arg))
            elif op in ("poll", "fileio", "dump", "dumpon"):
                _log(f"SKIP legacy-only directive: {raw}")
            elif op == "log":
                _log(f"NOTE: {arg}")
            elif op == "exit":
                status = "DONE"
                write_atomic(cap_dir / "status.txt", "DONE\n")
                return status
            else:
                status = f"FAIL UNKNOWN_CMD line {line_no}: {op}"
                write_atomic(cap_dir / "status.txt", status + "\n")
                return status

        status = "DONE"
        write_atomic(cap_dir / "status.txt", "DONE\n")
        return status
    except Exception as exc:
        status = f"FAIL {type(exc).__name__}: {exc}"
        write_atomic(cap_dir / "status.txt", status + "\n")
        return status
    finally:
        stop_reader.set()
        session.close()
        reader.join(timeout=1.0)
        if not status.startswith(("DONE", "FAIL")):
            write_atomic(cap_dir / "status.txt", "FAIL ABORTED\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run modern app under PTY with harness script.")
    parser.add_argument("name", help="Scenario name (writes to captures/<Name>-modern)")
    parser.add_argument("script", type=pathlib.Path, help="Script file path")
    parser.add_argument("--exe", required=True, help="Modern application executable path")
    parser.add_argument("--base", default=None, help="Working directory / base data path")
    parser.add_argument("--subst", default=None, help="Optional Windows SUBST drive (e.g. X:)")
    parser.add_argument("--captures-dir", type=pathlib.Path, default=None, help="Override captures root")
    args = parser.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parent.parent
    cap_root = args.captures_dir or (root / "captures")
    cap_dir = cap_root / f"{args.name}-modern"

    subst_created = False
    if os.name == "nt" and args.subst and args.base:
        subprocess.run(["subst", args.subst, args.base], check=False)
        subst_created = True

    try:
        status = run_modern_script(
            name=args.name,
            script_path=args.script,
            exe_cmd=[args.exe],
            cap_dir=cap_dir,
            cwd=args.base,
        )
        print(f"modern status: {status}")
        return 0 if status.startswith("DONE") else 1
    finally:
        if subst_created and args.subst:
            subprocess.run(["subst", args.subst, "/D"], check=False)


if __name__ == "__main__":
    raise SystemExit(main())
