"""Overlay and function reverse-engineering coverage reporter for dos16re."""

from __future__ import annotations

from typing import Any

from dos16re.flatten.flattener import FlattenedProgram
from dos16re.models import FunctionInfo, TraceMemAccess


def compute_re_coverage(
    program: FlattenedProgram,
    functions: dict[int, FunctionInfo],
    *,
    traces: list[TraceMemAccess] | None = None,
) -> dict[str, Any]:
    """Compute overlay residency coverage and dynamic function execution coverage."""
    overlay_regions = [r for r in program.all_regions if r.kind == "overlay" and r.overlay_id is not None]
    total_overlays = len(overlay_regions)
    covered_ovl_ids: set[int] = set()
    for dm in program.dump_mappings:
        for oid, info in dm.overlay_residency_report.items():
            if info.get("matched"):
                covered_ovl_ids.add(int(oid))
        for _seg, oid in dm.resident_overlays.items():
            covered_ovl_ids.add(int(oid))

    uncovered_overlays = sorted(
        r.overlay_id for r in overlay_regions if r.overlay_id is not None and r.overlay_id not in covered_ovl_ids
    )

    exercised_funcs: set[str] = set()
    for fn in functions.values():
        if fn.indirect_accesses:
            exercised_funcs.add(fn.name)

    for tr in traces or []:
        for reg in program.all_regions:
            if reg.runtime_segment == tr.cs and 0 <= tr.ip < reg.size:
                flat_pc = reg.flat_base + tr.ip
                for fn in functions.values():
                    if fn.flat_addr <= flat_pc < fn.flat_addr + fn.size:
                        exercised_funcs.add(fn.name)
                        break

    all_func_names = sorted(fn.name for fn in functions.values())
    uncovered_funcs = [n for n in all_func_names if n not in exercised_funcs]

    ovl_pct = round((len(covered_ovl_ids) / total_overlays) * 100.0, 2) if total_overlays else 100.0
    fn_pct = round((len(exercised_funcs) / len(all_func_names)) * 100.0, 2) if all_func_names else 100.0

    return {
        "dumps_count": len(program.dump_mappings),
        "total_overlays": total_overlays,
        "covered_overlays": len(covered_ovl_ids),
        "overlay_coverage_pct": ovl_pct,
        "covered_overlay_ids": sorted(covered_ovl_ids),
        "uncovered_overlay_ids": uncovered_overlays,
        "total_functions": len(all_func_names),
        "exercised_functions": len(exercised_funcs),
        "function_coverage_pct": fn_pct,
        "exercised_function_names": sorted(exercised_funcs),
        "uncovered_function_names": uncovered_funcs,
    }


def render_coverage_markdown(cov: dict[str, Any]) -> str:
    lines = [
        "# Reverse-Engineering Coverage Report",
        "",
        f"- **Dumps analyzed:** `{cov['dumps_count']}`",
        f"- **Overlay residency coverage:** `{cov['covered_overlays']}/{cov['total_overlays']}` ({cov['overlay_coverage_pct']}%)",
        f"- **Dynamic function coverage:** `{cov['exercised_functions']}/{cov['total_functions']}` ({cov['function_coverage_pct']}%)",
        "",
        "## Uncovered Overlays",
        "",
        f"- `{cov['uncovered_overlay_ids'] or 'none'}`",
        "",
        "## Exercised Functions",
        "",
    ]
    for fn in cov["exercised_function_names"]:
        lines.append(f"- `{fn}`")
    if not cov["exercised_function_names"]:
        lines.append("- (none)")
    return "\n".join(lines) + "\n"
