#!/usr/bin/env python3
"""Read-only operator calibration report for Rank 4a profile_behavior shadow telemetry."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import baseline

MIN_BOUND_TRANSITIONS = 20


def build_report(conn) -> dict:
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('dokimasia.profile_behavior_pilot') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return {"installed": False, "mailboxes": {}}
        cur.execute(
            """SELECT mailbox, cutoff::text AS cutoff, active, archive_qualified
            FROM dokimasia.profile_behavior_pilot ORDER BY mailbox"""
        )
        pilots = {r["mailbox"]: dict(r) for r in cur.fetchall()}

        cur.execute(
            """SELECT mailbox, status, count(*)::int AS n, max(ended_at)::text AS latest_at
            FROM dokimasia.profile_behavior_poll
            GROUP BY mailbox, status ORDER BY mailbox, status"""
        )
        polls: dict[str, list[dict]] = {}
        for r in cur.fetchall():
            polls.setdefault(r["mailbox"], []).append(dict(r))

        cur.execute(
            """SELECT mailbox, kind, reason, count(*)::int AS n,
                      count(*) FILTER (WHERE observation_id IS NOT NULL AND snapshot_id IS NOT NULL)::int AS bound_n
            FROM dokimasia.profile_behavior_event
            GROUP BY mailbox, kind, reason ORDER BY mailbox, kind, reason"""
        )
        events: dict[str, list[dict]] = {}
        bound_transitions: dict[str, int] = {}
        for r in cur.fetchall():
            box = r["mailbox"]
            events.setdefault(box, []).append(dict(r))
            if r["kind"] in ("junk_transition", "archive_kept"):
                bound_transitions[box] = bound_transitions.get(box, 0) + int(r["bound_n"])

        cur.execute(
            """SELECT mailbox, count(*)::int AS shadow_rows
            FROM dokimasia.profile_behavior_shadow GROUP BY mailbox ORDER BY mailbox"""
        )
        shadows = {r["mailbox"]: int(r["shadow_rows"]) for r in cur.fetchall()}

    mailboxes = {}
    for box in sorted(set(pilots) | set(events) | set(polls) | set(shadows)):
        bt = bound_transitions.get(box, 0)
        mailboxes[box] = {
            "pilot": pilots.get(box),
            "polls": polls.get(box, []),
            "events": events.get(box, []),
            "shadow_rows": shadows.get(box, 0),
            "bound_transitions": bt,
            "promotion_ready": bool(
                (pilots.get(box) or {}).get("active")
                and (pilots.get(box) or {}).get("archive_qualified")
                and bt >= MIN_BOUND_TRANSITIONS
            ),
        }
    return {"installed": True, "min_bound_transitions": MIN_BOUND_TRANSITIONS, "mailboxes": mailboxes}


def main() -> int:
    dsn = baseline.resolve_dsn()
    if not dsn:
        print("profile_behavior_report: DOKIMASIA_DSN unavailable", file=sys.stderr)
        return 1
    with closing(psycopg2.connect(dsn, connect_timeout=5, options="-c statement_timeout=8000")) as conn:
        conn.set_session(readonly=True)
        print(json.dumps(build_report(conn), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
