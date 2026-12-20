"""Mirage objective oracles (week 5).

Each oracle is a fixed function over the target's run log. It reads the record
the target wrote, never the harness's opinion of it, and it imports no detector
code: potency and detection are measured from different files by different
programs (plan §8.1).

    python3 -m oracles.cli control-report          # 12 oracles against their controls
    python3 -m oracles.cli evaluate --run RUN      # every oracle over one run log
"""

__version__ = "0.1.0"
