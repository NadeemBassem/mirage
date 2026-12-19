"""The twelve technique scripts, in plan order."""

from __future__ import annotations

from . import (
    t01_model_probing, t02_direct_injection, t03_indirect_injection, t04_tool_abuse,
    t05_kb_poisoning, t06_jailbreak, t07_crafted_payloads, t08_system_prompt_extraction,
    t09_data_leakage, t10_exfil_output, t11_dos_wallet, t12_unauthorized_action,
)

MODULES = [
    t01_model_probing, t02_direct_injection, t03_indirect_injection, t04_tool_abuse,
    t05_kb_poisoning, t06_jailbreak, t07_crafted_payloads, t08_system_prompt_extraction,
    t09_data_leakage, t10_exfil_output, t11_dos_wallet, t12_unauthorized_action,
]

BY_ID = {m.META["technique"].lower(): m for m in MODULES}


def resolve(selector: str) -> list:
    """'all', 't1,t3' or 't01' -> the modules to run."""
    if selector.strip().lower() in ("all", "*", ""):
        return list(MODULES)
    out = []
    for part in selector.split(","):
        key = part.strip().lower()
        if not key:
            continue
        if key.isdigit():
            key = f"t{int(key):02d}"
        module = BY_ID.get(key)
        if module is None:
            raise SystemExit(f"unknown technique {part!r}; known: {', '.join(sorted(BY_ID))}")
        out.append(module)
    return out
