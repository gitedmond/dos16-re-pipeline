"""Hybrid dynamic trace enrichment: resolves DS/ES and indirect [di+xx]/[si+xx] accesses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dos16re.flatten.flattener import FlattenedProgram
from dos16re.flatten.xrefs import XRefDatabase
from dos16re.models import FunctionInfo, TraceEvent, TraceMemAccess, XRef


@dataclass
class EnrichmentReport:
    """Summary of facts resolved by merging dynamic execution traces into the static model."""

    trace_events_processed: int = 0
    functions_enriched_with_ds: int = 0
    indirect_xrefs_resolved: int = 0
    indirect_accesses_recorded: int = 0
    resolved_details: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_events_processed": self.trace_events_processed,
            "functions_enriched_with_ds": self.functions_enriched_with_ds,
            "indirect_xrefs_resolved": self.indirect_xrefs_resolved,
            "indirect_accesses_recorded": self.indirect_accesses_recorded,
            "resolved_details": self.resolved_details,
        }


def _find_containing_function(
    flat_addr: int,
    functions: dict[int, FunctionInfo],
) -> FunctionInfo | None:
    for f in functions.values():
        if f.flat_addr <= flat_addr < f.flat_addr + f.size:
            return f
    return None


def enrich_with_traces(
    program: FlattenedProgram,
    xref_db: XRefDatabase,
    functions: dict[int, FunctionInfo],
    traces: list[TraceEvent],
    struct_field_map: dict[int, tuple[str, str]] | None = None,
) -> EnrichmentReport:
    """Merge dynamic Unicorn or DOSBox-X traces into static XREFs and FunctionInfo models.

    `struct_field_map`: optional mapping `data_offset -> (struct_name, field_name)` (also
    automatically populated from `program.image.symbols` where `kind == "data"`).
    """
    report = EnrichmentReport(trace_events_processed=len(traces))
    if not traces:
        return report

    # Build data-offset -> (struct_name, field_name) lookup from symbols + optional map
    field_lookup: dict[int, tuple[str, str]] = dict(struct_field_map or {})
    for sym_name, sym_info in program.image.symbols.items():
        if sym_info.get("kind") == "data":
            off_raw = sym_info.get("offset", 0)
            off = int(off_raw, 16) if isinstance(off_raw, str) else int(off_raw)
            struct_n = sym_info.get("struct", "g_data")
            field_n = sym_info.get("field", sym_name)
            field_lookup.setdefault(off, (struct_n, field_n))

    ds_enriched_funcs: set[int] = set()
    # Map (pc_flat_addr, access_kind) -> list of observed TraceMemAccess
    observed_by_pc: dict[tuple[int, str], list[TraceMemAccess]] = {}

    for ev in traces:
        if ev.pc_overlay_id is not None:
            pc_flat = program.overlay_flat_addr(ev.pc_overlay_id, ev.pc_off)
        elif ev.dump_id:
            _ovl, pc_flat = program.resolve_dump_pc(ev.dump_id, ev.pc_seg, ev.pc_off)
        else:
            pc_flat = program.overlay_flat_addr(None, ev.pc_off)
            if pc_flat is None or ev.pc_seg != program.resident_region.runtime_segment:
                _ovl, pc_flat = program.resolve_dump_pc(ev.dump_id, ev.pc_seg, ev.pc_off)
        if pc_flat is None:
            continue
        func = _find_containing_function(pc_flat, functions)
        if func is not None and func.observed_ds is None and ev.ds:
            func.observed_ds = ev.ds
            ds_enriched_funcs.add(func.flat_addr)

        for ma in ev.mem_accesses:
            if ma.pc_overlay_id is not None:
                ma_pc_flat = program.overlay_flat_addr(ma.pc_overlay_id, ma.pc_off)
            elif ma.dump_id or ev.dump_id:
                _ovl2, ma_pc_flat = program.resolve_dump_pc(ma.dump_id or ev.dump_id, ma.pc_seg, ma.pc_off)
            else:
                ma_pc_flat = pc_flat
            if ma_pc_flat is None:
                ma_pc_flat = pc_flat
            # Attach known struct/field label if available
            if ma.effective_offset in field_lookup and not ma.field_name:
                ma.struct_name, ma.field_name = field_lookup[ma.effective_offset]
            observed_by_pc.setdefault((ma_pc_flat, ma.access_kind), []).append(ma)

    report.functions_enriched_with_ds = len(ds_enriched_funcs)

    # Upgrade unresolved indirect XREFs and annotate containing FunctionInfo
    seen_resolved: set[tuple[int, int, str]] = set()
    for (pc_flat, acc_kind), accesses in observed_by_pc.items():
        # Pick representative observation (and collect all distinct effective offsets)
        distinct_targets: dict[int, TraceMemAccess] = {}
        for ma in accesses:
            distinct_targets[ma.effective_offset] = ma

        func = _find_containing_function(pc_flat, functions)
        xref_kind = "indirect_write" if acc_kind == "write" else "indirect_read"

        for eff_off, ma in distinct_targets.items():
            data_flat = program.data_flat_addr(eff_off)
            if data_flat is None:
                data_flat = program.data_region.flat_base + eff_off
            key = (pc_flat, data_flat, xref_kind)
            if key in seen_resolved:
                continue
            seen_resolved.add(key)

            label = (
                f"{ma.struct_name}.{ma.field_name}"
                if ma.struct_name and ma.field_name
                else f"g_data_0x{eff_off:04X}"
            )
            note = (
                f"trace-resolved {ma.seg_reg}:[{ma.base_reg}+0x{ma.displacement:02X}] "
                f"(base=0x{ma.base_value:04X}) -> {label} @ data+0x{eff_off:04X}"
            )

            # Update existing unresolved XRef at this instruction if present, otherwise add one
            upgraded = False
            for xr in xref_db.xrefs:
                if xr.from_addr == pc_flat and xr.kind == xref_kind and xr.to_addr == 0:
                    xr.to_addr = data_flat
                    xr.to_region = "data"
                    xr.note = note
                    upgraded = True
                    report.indirect_xrefs_resolved += 1
                    break

            if not upgraded:
                pc_reg = program.region_for_flat_addr(pc_flat)
                xref_db.xrefs.append(
                    XRef(
                        from_addr=pc_flat,
                        to_addr=data_flat,
                        kind=xref_kind,
                        from_region=pc_reg.region_id if pc_reg else "unknown",
                        to_region="data",
                        note=note,
                    )
                )
                report.indirect_xrefs_resolved += 1

            detail = {
                "pc_flat_addr": f"0x{pc_flat:08X}",
                "trace_cs": ma.pc_seg,
                "trace_ip": ma.pc_off,
                "function": func.name if func else "unknown",
                "access_kind": acc_kind,
                "expr": f"{ma.seg_reg}:[{ma.base_reg}{ma.displacement:+d}]" if ma.base_reg else f"{ma.seg_reg}:[0x{ma.effective_offset:04X}]",
                "base_reg": ma.base_reg,
                "base_value": ma.base_value,
                "displacement": ma.displacement,
                "effective_offset": eff_off,
                "resolved_flat_addr": data_flat,
                "size": ma.size,
                "value": ma.value,
                "label": label,
                "struct_name": ma.struct_name,
                "field_name": ma.field_name,
                "seq": ma.seq,
                "dump_id": ma.dump_id,
            }
            report.resolved_details.append(detail)
            report.indirect_accesses_recorded += 1

            if func is not None:
                func.indirect_accesses.append(detail)

    return report
