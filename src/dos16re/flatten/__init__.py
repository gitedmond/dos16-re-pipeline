"""Overlay flattener and XREF database exports."""

from dos16re.flatten.flattener import (
    DATA_FLAT_BASE,
    OVERLAY_FLAT_BASE_START,
    OVERLAY_FLAT_STRIDE,
    RESIDENT_FLAT_BASE,
    FlattenedProgram,
    flatten_program,
)
from dos16re.flatten.xrefs import (
    DisasmInsn,
    DiscoveredString,
    XRefDatabase,
    build_xref_database,
    disassemble_region,
    discover_strings,
)

__all__ = [
    "RESIDENT_FLAT_BASE",
    "DATA_FLAT_BASE",
    "OVERLAY_FLAT_BASE_START",
    "OVERLAY_FLAT_STRIDE",
    "FlattenedProgram",
    "flatten_program",
    "DisasmInsn",
    "DiscoveredString",
    "XRefDatabase",
    "build_xref_database",
    "disassemble_region",
    "discover_strings",
]
