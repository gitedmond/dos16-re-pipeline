"""Synthetic example external-oracle harness mapping screen inputs -> lifted C calls -> observed UI/rating outputs."""

from __future__ import annotations

import struct
from typing import Any

from dos16re.verify.c_eval import CEvaluator


def run_case(evaluator: CEvaluator, case_input: dict[str, Any]) -> dict[str, Any]:
    """Execute lifted MS Pascal rating + UI popup logic for one captured real-application screen case."""
    # Write captured screen inputs into the data segment layout
    state_opt = int(case_input["state_option"])
    company = str(case_input["company_code"]).encode("ascii")
    raw_rate = float(case_input["raw_rate"])

    evaluator.data_mem[0x0124] = state_opt & 0xFF
    evaluator.data_mem[0x0130] = len(company)
    evaluator.data_mem[0x0131 : 0x0131 + len(company)] = company
    struct.pack_into("<d", evaluator.data_mem, 0x01C0, raw_rate)

    # Run lifted functions:
    rounded = int(evaluator.call("ovl1_round_half_up_501", []))
    # `show_popup_box` may call dos_int_21h; register stub if not present
    popup_shown = int(evaluator.call("ovl2_guarded_exp_popup", []))
    evaluator.call("ovl2_set_exp_flag_indirect", [popup_shown], initial_regs={"di": 0x3B38})
    flag_byte = int(evaluator.data_mem[0x3B58])

    return {
        "rounded_rate": rounded,
        "popup_shown": popup_shown,
        "exp_rating_flag": flag_byte,
    }
