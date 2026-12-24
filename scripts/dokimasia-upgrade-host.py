#!/usr/bin/env python3
"""CLI wrapper for dokimasia.host_upgrade (Compose Schema 2 host transition helper)."""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dokimasia.host_upgrade import main

if __name__ == "__main__":
    raise SystemExit(main())
