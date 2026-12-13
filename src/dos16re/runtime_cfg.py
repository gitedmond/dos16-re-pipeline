"""Runtime feature flags for `--no-emu` (pure-Python static mode without native wheels)."""

from __future__ import annotations

import importlib.util
import os

_NO_EMU_OVERRIDE: bool | None = None


def set_no_emu(enabled: bool) -> None:
    """Explicitly enable or disable `--no-emu` mode for the current process."""
    global _NO_EMU_OVERRIDE
    _NO_EMU_OVERRIDE = enabled


def is_no_emu() -> bool:
    """Return True if `--no-emu` mode is active via CLI flag or `DOS16RE_NO_EMU=1`."""
    if _NO_EMU_OVERRIDE is not None:
        return _NO_EMU_OVERRIDE
    return os.environ.get("DOS16RE_NO_EMU", "").strip().lower() in ("1", "true", "yes")


def has_capstone() -> bool:
    if is_no_emu():
        return False
    return importlib.util.find_spec("capstone") is not None


def has_unicorn() -> bool:
    if is_no_emu():
        return False
    return importlib.util.find_spec("unicorn") is not None


class EmulationUnavailableError(RuntimeError):
    """Raised when an emulation-dependent command is invoked in `--no-emu` mode or without Unicorn."""
