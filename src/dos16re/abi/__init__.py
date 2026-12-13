"""1988 Microsoft Pascal ABI and runtime signature exports."""

from dos16re.abi.pascal import discover_and_analyze_functions
from dos16re.abi.runtime_sigs import RuntimeSignature, RuntimeSignatureMatcher

__all__ = [
    "discover_and_analyze_functions",
    "RuntimeSignature",
    "RuntimeSignatureMatcher",
]
