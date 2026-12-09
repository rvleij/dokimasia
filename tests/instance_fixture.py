"""Shared synthetic 4-mailbox instance fixture for multi-mailbox unit/PG tests."""
from __future__ import annotations

import os
from pathlib import Path

from dokimasia import instance

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "test_instance.toml"


def module_hooks():
    """Return a (setUpModule, tearDownModule) pair bound to tests/fixtures/test_instance.toml."""
    saved: dict[str, str | None] = {}

    def setUpModule():
        saved["val"] = os.environ.get(instance.INSTANCE_CONFIG_ENV)
        os.environ[instance.INSTANCE_CONFIG_ENV] = str(FIXTURE_PATH)

    def tearDownModule():
        prev = saved.pop("val", None)
        if prev is None:
            os.environ.pop(instance.INSTANCE_CONFIG_ENV, None)
        else:
            os.environ[instance.INSTANCE_CONFIG_ENV] = prev

    return setUpModule, tearDownModule
