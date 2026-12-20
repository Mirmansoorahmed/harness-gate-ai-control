"""Module entry point so ``python -m harness_gate`` runs the CLI."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
