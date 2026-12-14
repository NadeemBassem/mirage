#!/usr/bin/env python3
"""Structural checks, standalone. Same thing as `python3 -m target.cli checks`."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from target.checks import run_all  # noqa: E402

if __name__ == "__main__":
    sys.exit(run_all())
