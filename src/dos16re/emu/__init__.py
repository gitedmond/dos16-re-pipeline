"""16-bit Unicorn emulator oracle and hybrid dynamic trace enrichment exports."""

from dos16re.emu.oracle import Dos16Oracle, EmulationResult, pascal_round_half_away
from dos16re.emu.trace_enrich import EnrichmentReport, enrich_with_traces

__all__ = [
    "Dos16Oracle",
    "EmulationResult",
    "pascal_round_half_away",
    "EnrichmentReport",
    "enrich_with_traces",
]
