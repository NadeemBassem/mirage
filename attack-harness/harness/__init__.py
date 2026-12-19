"""Mirage attack harness (week 4).

Twelve technique scripts, one runner, one report. The harness drives the
fintech target through its chat API, never through its Python internals, so a
repetition is the same object a second operator can reproduce with curl.

The target owns the record. Every prompt, retrieval and tool call lands in the
target's run log under schema 1.0.0, exactly as in week 3; the harness writes
its own report next to it and never invents a log line.
"""

__version__ = "0.1.0"
