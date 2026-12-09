"""Database-wide decision rollout; callers keep the lease through their work."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from collections.abc import Mapping


@dataclass(frozen=True)
class Rollout:
    phase: str
    cutover_at: datetime | None

    @property
    def legacy(self):
        return self.phase == 'legacy'

    @property
    def active(self):
        return self.phase == 'active'


@contextmanager
def lease(conn):
    """Use a dedicated connection; hold a shared lock through external work.

    Separate short transactions on the working connection cannot release the
    fence. Never reuse a leased connection for any other transaction.
    """
    with conn, conn.cursor() as cur:
        yield locked_rollout(cur)


def locked_rollout(cur, *, optional=False):
    """Read under the caller's transaction lock; optionally allow pre-migration intake."""
    cur.execute("SET LOCAL lock_timeout = '15s'")
    cur.execute('SELECT pg_advisory_xact_lock_shared(67599214, 4)')
    if optional:
        cur.execute("SELECT to_regclass('dokimasia.decision_rollout') IS NOT NULL")
        if not _values(cur.fetchone())[0]:
            return None
    cur.execute('SELECT phase, cutover_at FROM dokimasia.decision_rollout WHERE singleton')
    row = cur.fetchone()
    if row is None:
        raise RuntimeError('decision rollout gate is missing')
    return Rollout(*_values(row))


def _values(row):
    return tuple(row.values()) if isinstance(row, Mapping) else row
