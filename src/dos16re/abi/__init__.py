"""1988 Microsoft Pascal ABI and runtime signature exports."""

from dos16re.abi.pascal import discover_and_analyze_functions
from dos16re.abi.runtime_sigs import RuntimeSignature, RuntimeSignatureMatcher
from dos16re.abi.sig_learner import extract_masked_signature, learn_signatures_from_examples

__all__ = [
    "discover_and_analyze_functions",
    "RuntimeSignature",
    "RuntimeSignatureMatcher",
    "extract_masked_signature",
    "learn_signatures_from_examples",
]
