"""RTLink overlay flattener: maps overlapping 16-bit overlays into a flat 32-bit address space."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dos16re.ingest.rtlink import apply_overlay_relocations
from dos16re.models import BinaryImage, DumpMapping, FlatRegion, OverlayDescriptor, ThunkEntry

RESIDENT_FLAT_BASE = 0x0001_0000
DATA_FLAT_BASE = 0x0002_0000
OVERLAY_FLAT_BASE_START = 0x0010_0000
OVERLAY_FLAT_STRIDE = 0x0001_0000  # 64 KiB per overlay (exact 16-bit segment ceiling)


@dataclass
class FlattenedProgram:
    """A de-segmented, non-overlapping representation of a 16-bit DOS + RTLink program."""

    image: BinaryImage
    resident_region: FlatRegion
    data_region: FlatRegion
    overlay_regions: dict[int, FlatRegion]
    all_regions: list[FlatRegion]
    thunks: list[ThunkEntry]
    thunk_by_flat_addr: dict[int, ThunkEntry]
    thunk_by_resident_offset: dict[int, ThunkEntry]
    thunk_by_seg_off: dict[tuple[int, int], ThunkEntry] = field(default_factory=dict)
    thunk_by_phys: dict[int, ThunkEntry] = field(default_factory=dict)
    unresolved_thunks: list[ThunkEntry] = field(default_factory=list)
    symbols_by_flat_addr: dict[int, str] = field(default_factory=dict)
    flat_addr_by_symbol: dict[str, int] = field(default_factory=dict)
    dump_mappings: list[DumpMapping] = field(default_factory=list)
    overlay_relocations_applied: dict[int, int] = field(default_factory=dict)

    def resolve_dump_pc(self, dump_id: str | None, seg: int, off: int) -> tuple[int | None, int | None]:
        """Resolve `(dump_id, cs, ip)` into `(overlay_id, flat_addr)` using per-dump resident overlay maps."""
        if seg == self.resident_region.runtime_segment and 0 <= off < self.resident_region.size:
            return None, self.resident_region.flat_base + off
        if dump_id:
            for dm in self.dump_mappings:
                if dm.dump_id == dump_id and seg in dm.resident_overlays:
                    ovl_id = dm.resident_overlays[seg]
                    return ovl_id, self.overlay_flat_addr(ovl_id, off)
        # Check any dump mapping where `seg` is a known resident overlay segment
        for dm in self.dump_mappings:
            if seg in dm.resident_overlays:
                ovl_id = dm.resident_overlays[seg]
                faddr = self.overlay_flat_addr(ovl_id, off)
                if faddr is not None:
                    return ovl_id, faddr
        # Fallback if unique overlay uses this segment
        matching = [r for r in self.overlay_regions.values() if r.runtime_segment == seg]
        if len(matching) == 1 and 0 <= off < matching[0].size:
            return matching[0].overlay_id, matching[0].flat_base + off
        return None, None

    def resolve_seg_off_to_flat(
        self,
        seg: int,
        off: int,
        *,
        dump_id: str | None = None,
    ) -> tuple[int | None, str]:
        """Resolve ANY 16-bit `SEG:OFF` (resident, dump-resident overlay, thunk, or data) into `(flat_addr, kind)`."""
        s = seg & 0xFFFF
        o = off & 0xFFFF

        # 1. Dump-resident overlay segments (preferring specified dump_id if provided)
        ordered_dumps = sorted(
            self.dump_mappings,
            key=lambda dm: 0 if (dump_id and dm.dump_id == dump_id) else 1,
        )
        for dm in ordered_dumps:
            if s in dm.resident_overlays:
                ovl_id = dm.resident_overlays[s]
                faddr = self.overlay_flat_addr(ovl_id, o)
                if faddr is not None:
                    return faddr, f"ovl{ovl_id}"

        # 2. Resident code segment
        if s == self.resident_region.runtime_segment and 0 <= o < self.resident_region.size:
            return self.resident_region.flat_base + o, "resident"

        # 3. Thunk entry at (seg, off) or physical alias
        thunk = self.thunk_by_seg_off.get((s, o)) or self.thunk_by_phys.get((s << 4) + o)
        if thunk is not None and thunk.resolved_flat_addr is not None:
            return thunk.resolved_flat_addr, "thunk"

        # 4. Overlay region by flatten-time runtime_segment
        matching_ovls = [r for r in self.overlay_regions.values() if r.runtime_segment == s and 0 <= o < r.size]
        if len(matching_ovls) == 1:
            return matching_ovls[0].flat_base + o, matching_ovls[0].region_id
        if len(matching_ovls) > 1:
            for r in matching_ovls:
                ovl_desc = next((ov for ov in self.image.overlays if ov.overlay_id == r.overlay_id), None)
                if ovl_desc and o in ovl_desc.entry_points:
                    return r.flat_base + o, r.region_id
            return matching_ovls[0].flat_base + o, matching_ovls[0].region_id

        # 5. Data segment
        if s == self.data_region.runtime_segment:
            return self.data_region.flat_base + o, "data"

        # 6. Physical address alias into any dump-resident overlay (handles shifted segment bases)
        target_phys = (s << 4) + o
        for dm in ordered_dumps:
            for r_seg, ovl_id in dm.resident_overlays.items():
                reg = self.overlay_regions.get(ovl_id)
                if reg is None:
                    continue
                base_phys = r_seg << 4
                if base_phys <= target_phys < base_phys + reg.size:
                    return reg.flat_base + (target_phys - base_phys), f"ovl{ovl_id}"

        return None, "unresolved"

    def region_for_flat_addr(self, addr: int) -> FlatRegion | None:
        for reg in self.all_regions:
            if reg.contains_flat(addr):
                return reg
        return None

    def overlay_flat_addr(self, overlay_id: int | None, offset: int) -> int | None:
        if overlay_id is None:
            if 0 <= offset < self.resident_region.size:
                return self.resident_region.flat_base + offset
            return None
        reg = self.overlay_regions.get(overlay_id)
        if reg is None or not (0 <= offset < reg.size):
            return None
        return reg.flat_base + offset

    def data_flat_addr(self, offset: int) -> int | None:
        if 0 <= offset < self.data_region.size:
            return self.data_region.flat_base + offset
        return None

    def provenance_for_flat_addr(self, addr: int) -> tuple[int | None, int, int]:
        """Return `(overlay_id, orig_seg, orig_off)` for a flattened address."""
        reg = self.region_for_flat_addr(addr)
        if reg is None:
            return (None, 0, addr & 0xFFFF)
        return (reg.overlay_id, reg.runtime_segment, addr - reg.flat_base)

    def resolve_call_target(
        self,
        caller_region: FlatRegion,
        target_offset: int,
        target_segment: int | None = None,
    ) -> tuple[int | None, ThunkEntry | None]:
        """Resolve a near or far call target into a flattened address, chasing RTLink thunks."""
        if target_segment is None:
            # Near call within caller's region (or thunk table if caller is resident)
            cand_flat = caller_region.flat_base + (target_offset & 0xFFFF)
            if cand_flat in self.thunk_by_flat_addr:
                thunk = self.thunk_by_flat_addr[cand_flat]
                return thunk.resolved_flat_addr, thunk
            if caller_region.contains_flat(cand_flat):
                return cand_flat, None
            return None, None

        # Far call: check thunk table by (segment, offset) or physical address first (covers thunk tables outside entry CS!)
        t_off = target_offset & 0xFFFF
        t_seg = target_segment & 0xFFFF
        thunk = self.thunk_by_seg_off.get((t_seg, t_off))
        if thunk is None:
            thunk = self.thunk_by_phys.get((t_seg << 4) + t_off)
        if thunk is not None:
            return thunk.resolved_flat_addr, thunk

        # Far call: check resident segment next
        if t_seg == self.resident_region.runtime_segment:
            cand_flat = self.resident_region.flat_base + t_off
            if cand_flat in self.thunk_by_flat_addr:
                thunk = self.thunk_by_flat_addr[cand_flat]
                return thunk.resolved_flat_addr, thunk
            if self.resident_region.contains_flat(cand_flat):
                return cand_flat, None

        # Check if caller calls within its own overlay's runtime segment
        if caller_region.kind == "overlay" and target_segment == caller_region.runtime_segment:
            cand_flat = caller_region.flat_base + (target_offset & 0xFFFF)
            if caller_region.contains_flat(cand_flat):
                return cand_flat, None

        # Check unique overlay matching runtime_segment (if non-overlapping)
        matching_ovls = [
            reg for reg in self.overlay_regions.values() if reg.runtime_segment == target_segment
        ]
        if len(matching_ovls) == 1 and 0 <= target_offset < matching_ovls[0].size:
            return matching_ovls[0].flat_base + target_offset, None

        return None, None

    def summary(self) -> dict[str, Any]:
        resolved_count = sum(1 for t in self.thunks if t.resolved_flat_addr is not None)
        return {
            "source_path": self.image.source_path,
            "source_kind": self.image.source_kind,
            "target_kind": self.image.target_kind,
            "packer_detected": self.image.packer_detected,
            "packer_status": self.image.packer_status,
            "unpacked": self.image.unpacked,
            "resident_region": self.resident_region.to_dict(),
            "data_region": self.data_region.to_dict(),
            "overlay_count": len(self.overlay_regions),
            "overlays": [r.to_dict() for r in self.overlay_regions.values()],
            "overlay_relocations_applied": self.overlay_relocations_applied,
            "dumps": [d.to_dict() for d in self.dump_mappings],
            "thunk_total": len(self.thunks),
            "thunk_resolved": resolved_count,
            "thunk_unresolved": len(self.unresolved_thunks),
            "thunks": [t.to_dict() for t in self.thunks],
        }


def flatten_program(image: BinaryImage) -> FlattenedProgram:
    """Flatten a 16-bit DOS + RTLink program into a non-overlapping 32-bit address map."""
    resident_region = FlatRegion(
        region_id="resident",
        kind="resident",
        overlay_id=None,
        flat_base=RESIDENT_FLAT_BASE,
        size=len(image.resident_code),
        runtime_segment=image.load_segment,
        data=image.resident_code,
        pool_id=0,
    )

    data_region = FlatRegion(
        region_id="data",
        kind="data",
        overlay_id=None,
        flat_base=DATA_FLAT_BASE,
        size=len(image.data_bytes),
        runtime_segment=image.data_segment,
        data=image.data_bytes,
        pool_id=0,
    )

    overlay_regions: dict[int, FlatRegion] = {}
    overlay_relocs_applied: dict[int, int] = {}
    sorted_overlays: list[OverlayDescriptor] = sorted(image.overlays, key=lambda o: o.overlay_id)
    for ovl in sorted_overlays:
        flat_base = OVERLAY_FLAT_BASE_START + ovl.overlay_id * OVERLAY_FLAT_STRIDE
        # Apply per-overlay segment relocations at load/flatten time
        relocated_code = apply_overlay_relocations(ovl.code, ovl.relocations, image.load_segment)
        overlay_relocs_applied[ovl.overlay_id] = len(ovl.relocations)
        overlay_regions[ovl.overlay_id] = FlatRegion(
            region_id=f"ovl{ovl.overlay_id}",
            kind="overlay",
            overlay_id=ovl.overlay_id,
            flat_base=flat_base,
            size=len(relocated_code),
            runtime_segment=ovl.runtime_segment,
            data=relocated_code,
            pool_id=ovl.pool_id,
        )

    all_regions = [resident_region, data_region, *overlay_regions.values()]

    thunk_by_flat: dict[int, ThunkEntry] = {}
    thunk_by_res_off: dict[int, ThunkEntry] = {}
    thunk_by_seg_off: dict[tuple[int, int], ThunkEntry] = {}
    thunk_by_phys: dict[int, ThunkEntry] = {}
    unresolved: list[ThunkEntry] = []

    for thunk in image.thunks:
        ovl_reg = overlay_regions.get(thunk.target_overlay_id)
        if ovl_reg is not None and 0 <= thunk.target_offset < ovl_reg.size:
            thunk.resolved_flat_addr = ovl_reg.flat_base + thunk.target_offset
            if not thunk.target_name:
                thunk.target_name = f"ovl{thunk.target_overlay_id}_sub_{thunk.target_offset:04X}"
        else:
            thunk.resolved_flat_addr = None
            unresolved.append(thunk)
        thunk_by_seg_off[(thunk.resident_segment & 0xFFFF, thunk.resident_offset & 0xFFFF)] = thunk
        thunk_by_phys[((thunk.resident_segment & 0xFFFF) << 4) + (thunk.resident_offset & 0xFFFF)] = thunk
        if thunk.resident_segment == resident_region.runtime_segment:
            res_flat = resident_region.flat_base + thunk.resident_offset
            thunk_by_flat[res_flat] = thunk
            thunk_by_res_off[thunk.resident_offset] = thunk

    # Resolve any optional symbols provided in metadata/manifest
    symbols_by_flat: dict[int, str] = {}
    flat_by_symbol: dict[str, int] = {}
    for sym_name, sym_info in image.symbols.items():
        kind = sym_info.get("kind", "code")
        off_raw = sym_info.get("offset", 0)
        off = int(off_raw, 16) if isinstance(off_raw, str) else int(off_raw)
        if kind == "data":
            faddr = data_region.flat_base + off
        elif "overlay_id" in sym_info and sym_info["overlay_id"] is not None:
            ovl_id = int(sym_info["overlay_id"])
            reg = overlay_regions.get(ovl_id)
            faddr = (reg.flat_base + off) if reg else None
        else:
            faddr = resident_region.flat_base + off
        if faddr is not None:
            symbols_by_flat[faddr] = sym_name
            flat_by_symbol[sym_name] = faddr

    # Propagate known target names onto thunks
    for thunk in image.thunks:
        if thunk.resolved_flat_addr is not None and thunk.resolved_flat_addr in symbols_by_flat:
            thunk.target_name = symbols_by_flat[thunk.resolved_flat_addr]

    return FlattenedProgram(
        image=image,
        resident_region=resident_region,
        data_region=data_region,
        overlay_regions=overlay_regions,
        all_regions=all_regions,
        thunks=list(image.thunks),
        thunk_by_flat_addr=thunk_by_flat,
        thunk_by_resident_offset=thunk_by_res_off,
        thunk_by_seg_off=thunk_by_seg_off,
        thunk_by_phys=thunk_by_phys,
        unresolved_thunks=unresolved,
        symbols_by_flat_addr=symbols_by_flat,
        flat_addr_by_symbol=flat_by_symbol,
        dump_mappings=list(image.dumps),
        overlay_relocations_applied=overlay_relocs_applied,
    )
