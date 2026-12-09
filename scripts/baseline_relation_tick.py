#!/usr/bin/env python3
"""Five-minute Rank-2 worker, invoked only by Ops, default off."""
from contextlib import closing
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import psycopg2
from dokimasia import baseline, relation_worker


def main():
    dsn = baseline.resolve_dsn()
    if not dsn:
        return 0
    # Separate deliberate route activation. No inherited classifier fallback/retries,
    # no generic .env copied into a daemon, no accidental host config resolution.
    url = os.environ.get('DOKIMASIA_RELATION_LABEL_BASE','')
    key = os.environ.get('DOKIMASIA_RELATION_LABEL_KEY','') if url else ''
    embed = os.environ.get('DOKIMASIA_RELATION_CORPUS_KEY','')
    with closing(psycopg2.connect(dsn,connect_timeout=3,options='-c statement_timeout=8000')) as db:
        report = relation_worker.tick(db,label_key=key,label_url=url,embed_key=embed)
    print(json.dumps(report or {'status':'uitgeschakeld'},sort_keys=True),flush=True)
    return 0


if __name__=='__main__':
    raise SystemExit(main())
