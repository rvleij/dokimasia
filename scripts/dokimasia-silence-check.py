#!/usr/bin/env python3
"""Read-only live sampler. Red prints JSON and exits 1; green prints nothing.

No alert watermark: a pre-existing undelivered alert must not be hidden to pass
preflight. This command never acknowledges alerts, mutates mail, or advances a
cursor. Schedule only alongside a tested rollback/delivery supervisor; this CLI
alone is an observation, not a deployed unattended rollback system.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import sys
import time
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dokimasia.silence import evaluate

USERS = ('primary',)


def _active_mailboxes() -> tuple[str, ...]:
    """Return active mailbox addresses from instance.toml when configured, else fallback USERS."""
    from dokimasia import instance as _instance  # noqa: PLC0415
    if _instance.has_explicit_instance():
        return _instance.current_instance().mailbox_addresses
    return USERS


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--state', type=Path, required=True)
    ap.add_argument('--minutes', type=float, default=30)
    ap.add_argument('--delivery-seconds', type=float, default=120)
    ap.add_argument('--evidence', type=Path)
    args = ap.parse_args()
    try:
        import psycopg2
        from dokimasia.baseline import resolve_dsn
        previous = json.loads(args.state.read_text()) if args.state.exists() else {}
        samples = {}
        mailboxes = _active_mailboxes()
        # Explicitly read-only; no Store constructor/schema/cache migration.
        with psycopg2.connect(resolve_dsn(), connect_timeout=10) as conn:
            conn.set_session(readonly=True)
            with conn.cursor() as cur:
                cur.execute('SET LOCAL statement_timeout=10000')
                for mailbox in mailboxes:
                    cur.execute('SELECT v FROM dokimasia.meta WHERE k=%s', ('last_uid:'+mailbox,))
                    cursor = cur.fetchone()
                    cur.execute('SELECT count(*),max(first_seen) FROM dokimasia.mail WHERE mailbox=%s', (mailbox,))
                    aggregate = cur.fetchone()
                    if aggregate is None:
                        raise RuntimeError('missing aggregate row')
                    samples[mailbox] = {'cursor': cursor[0] if cursor else None,
                                        'mail_stamp': list(aggregate)}
                cur.execute(
                    "SELECT id,mailbox,created_at,printed_at,"
                    "COALESCE((to_jsonb(alerts)->>'suppress_push')::boolean,false) AS suppress_push "
                    "FROM dokimasia.alerts WHERE printed_at IS NULL ORDER BY id"
                )
                alerts = [dict(zip(('id','mailbox','created_at','printed_at','suppress_push'), row)) for row in cur.fetchall()]
        state, failures = evaluate(samples, alerts, previous, now=time.time(),
                                   silence_seconds=args.minutes*60,
                                   delivery_seconds=args.delivery_seconds)
        args.state.parent.mkdir(parents=True, exist_ok=True)
        tmp = args.state.with_suffix('.next')
        with tmp.open('w') as fh:
            os.chmod(tmp, 0o600)
            json.dump(state, fh, sort_keys=True)
        tmp.replace(args.state)
        result = {'samples': state, 'failures': failures, 'pending_alerts': alerts,
                  'silence_minutes': args.minutes, 'delivery_seconds': args.delivery_seconds}
        if args.evidence:
            args.evidence.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
        if failures:
            print(json.dumps({'failures': failures}, sort_keys=True))
            return 1
        return 0
    except Exception as exc:
        # Do not disclose DSNs, message bodies or credential-bearing exceptions.
        print(json.dumps({'failures': [{'reason': 'probe_failed', 'type': type(exc).__name__}]}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
