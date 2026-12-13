"""Core data models shared across all pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SegAddr:
    """A 16-bit real-mode segmented address (segment:offset)."""

    segment: int
    offset: int

    def physical(self) -> int:
        return ((self.segment & 0xFFFF) << 4) + (self.offset & 0xFFFF)

    def __str__(self) -> str:
        return f"{self.segment:04X}:{self.offset:04X}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "segment": self.segment,
            "offset": self.offset,
            "formatted": str(self),
            "physical": self.physical(),
        }


@dataclass
class MZHeader:
    """Standard 28-byte DOS MZ executable header."""

    signature: bytes
    bytes_in_last_page: int
    pages_in_file: int
    reloc_count: int
    header_paragraphs: int
    min_alloc: int
    max_alloc: int
    initial_ss: int
    initial_sp: int
    checksum: int
    initial_ip: int
    initial_cs: int
    reloc_table_offset: int
    overlay_number: int

    @property
    def header_size(self) -> int:
        return self.header_paragraphs * 16

    @property
    def image_size(self) -> int:
        total = self.pages_in_file * 512
        if self.bytes_in_last_page != 0:
            total -= 512 - self.bytes_in_last_page
        return max(0, total - self.header_size)

    @property
    def image_end_offset(self) -> int:
        return self.header_size + self.image_size

    def to_dict(self) -> dict[str, Any]:
        return {
            "signature": self.signature.decode("ascii", errors="replace"),
            "bytes_in_last_page": self.bytes_in_last_page,
            "pages_in_file": self.pages_in_file,
            "reloc_count": self.reloc_count,
            "header_paragraphs": self.header_paragraphs,
            "header_size": self.header_size,
            "image_size": self.image_size,
            "image_end_offset": self.image_end_offset,
            "initial_cs_ip": f"{self.initial_cs:04X}:{self.initial_ip:04X}",
            "initial_ss_sp": f"{self.initial_ss:04X}:{self.initial_sp:04X}",
            "reloc_table_offset": self.reloc_table_offset,
            "overlay_number": self.overlay_number,
        }


@dataclass
class RelocationEntry:
    """Single DOS MZ relocation item (offset, segment)."""

    offset: int
    segment: int

    def linear_offset(self) -> int:
        return ((self.segment & 0xFFFF) << 4) + (self.offset & 0xFFFF)


@dataclass
class OverlayDescriptor:
    """Describes one RTLink / DOS overlay code block."""

    overlay_id: int
    name: str
    pool_id: int
    runtime_segment: int
    file_offset: int
    size: int
    code: bytes
    relocations: list[RelocationEntry] = field(default_factory=list)
    entry_points: list[int] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "overlay_id": self.overlay_id,
            "name": self.name,
            "pool_id": self.pool_id,
            "runtime_segment": self.runtime_segment,
            "file_offset": self.file_offset,
            "size": self.size,
            "relocation_count": len(self.relocations),
            "entry_points": [f"0x{ep:04X}" for ep in self.entry_points],
            "metadata": self.metadata,
        }


@dataclass
class ThunkEntry:
    """Describes an RTLink / INT 3Fh thunk stub redirecting into an overlay."""

    thunk_id: int
    resident_segment: int
    resident_offset: int
    stub_size: int
    pattern_name: str
    target_overlay_id: int
    target_offset: int
    resolved_flat_addr: int | None = None
    target_name: str | None = None

    @property
    def resident_addr(self) -> SegAddr:
        return SegAddr(self.resident_segment, self.resident_offset)

    def to_dict(self) -> dict[str, Any]:
        return {
            "thunk_id": self.thunk_id,
            "resident_addr": str(self.resident_addr),
            "stub_size": self.stub_size,
            "pattern_name": self.pattern_name,
            "target_overlay_id": self.target_overlay_id,
            "target_offset": f"0x{self.target_offset:04X}",
            "resolved_flat_addr": (
                f"0x{self.resolved_flat_addr:08X}"
                if self.resolved_flat_addr is not None
                else None
            ),
            "target_name": self.target_name,
        }


@dataclass
class BinaryImage:
    """Unified ingested representation of a 16-bit DOS + RTLink binary or live dump."""

    source_path: str
    source_kind: str  # "mz_binary" or "live_dump"
    load_segment: int
    resident_code: bytes
    data_segment: int
    data_bytes: bytes
    mz_header: MZHeader | None = None
    relocations: list[RelocationEntry] = field(default_factory=list)
    overlays: list[OverlayDescriptor] = field(default_factory=list)
    thunks: list[ThunkEntry] = field(default_factory=list)
    entry_point: SegAddr = field(default_factory=lambda: SegAddr(0, 0))
    packer_detected: str | None = None
    unpacked: bool = False
    symbols: dict[str, dict[str, Any]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class FlatRegion:
    """A contiguous, non-overlapping region in the flattened 32-bit virtual address space."""

    region_id: str
    kind: str  # "resident", "overlay", "data"
    overlay_id: int | None  # None for resident/data
    flat_base: int
    size: int
    runtime_segment: int
    data: bytes
    pool_id: int = 0

    @property
    def flat_end(self) -> int:
        return self.flat_base + self.size

    def contains_flat(self, addr: int) -> bool:
        return self.flat_base <= addr < self.flat_end

    def to_dict(self) -> dict[str, Any]:
        return {
            "region_id": self.region_id,
            "kind": self.kind,
            "overlay_id": self.overlay_id,
            "flat_base": f"0x{self.flat_base:08X}",
            "flat_end": f"0x{self.flat_end:08X}",
            "size": self.size,
            "runtime_segment": f"0x{self.runtime_segment:04X}",
            "pool_id": self.pool_id,
        }


@dataclass
class XRef:
    """Cross-reference between two flattened addresses or an address and a data/string symbol."""

    from_addr: int
    to_addr: int
    kind: str  # "call", "thunk_call", "jump", "data_read", "data_write", "string", "indirect_read", "indirect_write"
    from_region: str
    to_region: str
    via_thunk_id: int | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "from_addr": f"0x{self.from_addr:08X}",
            "to_addr": f"0x{self.to_addr:08X}",
            "kind": self.kind,
            "from_region": self.from_region,
            "to_region": self.to_region,
            "via_thunk_id": self.via_thunk_id,
            "note": self.note,
        }


@dataclass
class ParamInfo:
    """Detected stack parameter of a 16-bit Pascal/C procedure."""

    name: str
    bp_offset: int
    size: int
    type_hint: str = "int16_t"
    is_static_link: bool = False


@dataclass
class LocalVarInfo:
    """Detected stack local variable ([bp - offset])."""

    name: str
    bp_offset: int  # negative offset, e.g. -2
    size: int
    type_hint: str = "int16_t"


@dataclass
class FunctionInfo:
    """Analyzed 16-bit function metadata."""

    name: str
    flat_addr: int
    size: int
    region_id: str
    overlay_id: int | None
    orig_seg: int
    orig_off: int
    is_far: bool = True
    calling_convention: str = "pascal"
    stack_cleanup_bytes: int = 0
    has_bp_frame: bool = False
    is_nested: bool = False
    static_link_bp_offset: int | None = None
    parent_frame_accesses: list[int] = field(default_factory=list)
    params: list[ParamInfo] = field(default_factory=list)
    locals: list[LocalVarInfo] = field(default_factory=list)
    return_type: str = "int16_t"
    runtime_helper: str | None = None
    runtime_category: str | None = None
    callees: list[int] = field(default_factory=list)
    observed_ds: int | None = None
    indirect_accesses: list[dict[str, Any]] = field(default_factory=list)

    def provenance(self) -> str:
        ovl = f"ovl{self.overlay_id}" if self.overlay_id is not None else "resident"
        return f"({ovl}, {self.orig_seg:04X}:{self.orig_off:04X})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "flat_addr": f"0x{self.flat_addr:08X}",
            "size": self.size,
            "region_id": self.region_id,
            "overlay_id": self.overlay_id,
            "provenance": self.provenance(),
            "is_far": self.is_far,
            "calling_convention": self.calling_convention,
            "stack_cleanup_bytes": self.stack_cleanup_bytes,
            "has_bp_frame": self.has_bp_frame,
            "is_nested": self.is_nested,
            "static_link_bp_offset": self.static_link_bp_offset,
            "parent_frame_accesses": self.parent_frame_accesses,
            "params": [
                {
                    "name": p.name,
                    "bp_offset": p.bp_offset,
                    "size": p.size,
                    "type_hint": p.type_hint,
                    "is_static_link": p.is_static_link,
                }
                for p in self.params
            ],
            "locals": [
                {
                    "name": lv.name,
                    "bp_offset": lv.bp_offset,
                    "size": lv.size,
                    "type_hint": lv.type_hint,
                }
                for lv in self.locals
            ],
            "return_type": self.return_type,
            "runtime_helper": self.runtime_helper,
            "runtime_category": self.runtime_category,
            "observed_ds": f"0x{self.observed_ds:04X}" if self.observed_ds is not None else None,
            "indirect_accesses": self.indirect_accesses,
        }


@dataclass
class TraceMemAccess:
    """Single observed dynamic memory access (from Unicorn or DOSBox-X trace)."""

    pc_overlay_id: int | None
    pc_seg: int
    pc_off: int
    access_kind: str  # "read" or "write"
    seg_reg: str  # "ds", "es", "ss", "cs"
    seg_value: int
    base_reg: str  # e.g. "di", "si", "bx"
    base_value: int
    displacement: int
    effective_offset: int
    size: int
    value: int
    struct_name: str | None = None
    field_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "pc_overlay_id": self.pc_overlay_id,
            "pc": f"{self.pc_seg:04X}:{self.pc_off:04X}",
            "access_kind": self.access_kind,
            "seg_reg": self.seg_reg,
            "seg_value": f"0x{self.seg_value:04X}",
            "base_reg": self.base_reg,
            "base_value": f"0x{self.base_value:04X}",
            "displacement": self.displacement,
            "effective_offset": f"0x{self.effective_offset:04X}",
            "size": self.size,
            "value": self.value,
            "struct_name": self.struct_name,
            "field_name": self.field_name,
        }


@dataclass
class TraceEvent:
    """Dynamic execution trace event for a function call or instruction."""

    pc_overlay_id: int | None
    pc_seg: int
    pc_off: int
    ds: int
    es: int
    ss: int
    sp: int
    bp: int
    regs: dict[str, int] = field(default_factory=dict)
    mem_accesses: list[TraceMemAccess] = field(default_factory=list)
    target_overlay_id: int | None = None
    target_off: int | None = None
