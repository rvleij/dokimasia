#!/usr/bin/env python3
"""Scheduled `ops` entrypoint for opt-in Dokimasia auto-update checks."""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from dokimasia.auto_update import main

if __name__ == "__main__":
    raise SystemExit(main())
