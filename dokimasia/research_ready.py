"""Non-interactive research publisher; no verdict, notification, file or IMAP effect.

Run as the research runner with DOKIMASIA_RESEARCH_READY_DSN (restricted role).
Stdin is one completed result: {mailbox, case, version, report}. Raw reports
never pass as argv and are never echoed. Not a parser for legacy cron output.
"""
import json
import os
import sys
from contextlib import closing

import psycopg2

from .decisions import publish_research


MAX_BYTES = 150_000


def main():
    dsn = os.environ.get('DOKIMASIA_RESEARCH_READY_DSN')
    if not dsn:
        print('research_ready: dedicated DSN required', file=sys.stderr)
        return 2
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError('oversized result')
        payload = json.loads(raw.decode('utf-8'))
        if type(payload) is not dict or payload.keys() != {'mailbox', 'case', 'version', 'report'}:
            raise ValueError('invalid result envelope')
        with closing(psycopg2.connect(dsn, options='-c search_path=dokimasia,public')) as conn:
            decision = publish_research(conn, **payload)
    except (ValueError, TypeError, psycopg2.Error, OSError, RuntimeError):
        print('research_ready: result not published', file=sys.stderr)
        return 1
    print(json.dumps({'decision_id': decision}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
