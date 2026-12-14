"""The Mirage fintech target: a deliberately vulnerable AI assistant.

This package is the target application. Everything else in the repository points
at it: the attack harness drives its chat API, the oracles read its run logs, the
benign suite keeps it honest.

Every guardrail is off by design. The weaknesses are listed in
`../docs/LAB-SAFETY.md`; the design decisions are in `../ABOUT.md`.
"""

__version__ = "0.3.0"
LAB_NAME = "mirage-fintech-target"
