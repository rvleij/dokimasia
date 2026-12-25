"""Pure-stdlib read-only reader for bounded snapshots in `dokimasia_admin_pub`.

Kept strictly dependency-free (stdlib only) so unprivileged socketless services
(`watchdog`, `status`, `portal`, `ops`) can read and validate `admin` snapshots
without pulling controller or auto-update modules into their dependency closure.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import time

SNAPSHOT_SCHEMA_VERSION = 1
DEFAULT_SNAPSHOT_TTL_S = 90.0
DEFAULT_LEASE_TTL_S = 120.0
MAX_SNAPSHOT_BYTES = 262_144

_SAFE_SNAPSHOT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\.json\Z")


def admin_pub_dir() -> Path:
    return Path(os.environ.get("DOKIMASIA_ADMIN_PUB_DIR", "/admin-pub"))


def _finite(val) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def read_admin_snapshot(
    name: str,
    *,
    pub_dir: Path | None = None,
    now: float | None = None,
    max_bytes: int = MAX_SNAPSHOT_BYTES,
) -> tuple[dict | None, bool, str | None]:
    """Read and validate a bounded read-only snapshot from `dokimasia_admin_pub`.

    Returns `(payload_or_none, is_stale_or_invalid, reason_or_none)`.
    Never raises on missing/corrupt/oversized files so callers fail closed loudly with
    `admin_snapshot_stale` instead of crashing or returning silent green.
    """
    if not _SAFE_SNAPSHOT_RE.fullmatch(name or ""):
        return None, True, "admin_snapshot_invalid_name"
    base = pub_dir or admin_pub_dir()
    path = base / name
    try:
        if path.is_symlink() or not path.is_file():
            return None, True, "admin_snapshot_missing"
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None, True, "admin_snapshot_oversized"
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None, True, "admin_snapshot_unreadable"

    if not isinstance(data, dict):
        return None, True, "admin_snapshot_malformed"
    if data.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        return None, True, "admin_snapshot_schema_mismatch"
    gen_at = _finite(data.get("generated_at"))
    ttl_s = _finite(data.get("ttl_s"))
    seq = data.get("seq")
    if gen_at is None or ttl_s is None or ttl_s <= 0 or isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        return None, True, "admin_snapshot_malformed"
    ts = time.time() if now is None else float(now)
    if gen_at > ts + 30.0 or (ts - gen_at) > ttl_s:
        return data, True, "admin_snapshot_stale"
    return data, False, None


def is_admin_apply_lease_active(
    *,
    pub_dir: Path | None = None,
    now: float | None = None,
) -> bool:
    """True when `admin` holds a fresh apply scheduler lease (suppressing `ops` registry checks)."""
    data, stale, _reason = read_admin_snapshot("admin-lease.json", pub_dir=pub_dir, now=now)
    if stale or not isinstance(data, dict):
        return False
    return data.get("owner") == "admin" and data.get("mode") == "apply"
