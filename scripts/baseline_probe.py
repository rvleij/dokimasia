#!/usr/bin/env python3
"""Fase D1 acceptance probe: EXPLAIN (ANALYZE, BUFFERS) + latency for `baseline.lookup`.

    python3 scripts/baseline_probe.py [--calls 200] [--schema dokimasia]

Prints, against the REAL baseline (read-only connection, nothing written):

1. `EXPLAIN (ANALYZE, BUFFERS)` of the exact lookup statement with a real address —
   the proof that it is index-driven (no sequential scan anywhere; `msg`/`msg_copy`
   are not even in the plan — the lookup never touches the message tables).
2. The measured wall-clock latency of `lookup()` over `--calls` calls, each with a
   real (mailbox, addr) pair from `contact` — median / p95 / max, in milliseconds.

Exits non-zero when the plan contains a `Seq Scan` node: the one round trip per mail
is only "cheap" when it is actually indexed.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dokimasia.baseline import Baseline                 # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=200)
    ap.add_argument("--schema", default="dokimasia")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN")
    args = ap.parse_args()

    dsn = os.environ.get(args.dsn_env, "").strip()
    if not dsn:
        print(f"{'nee'}: {args.dsn_env} is not set — the probe needs the live baseline")
        return 2
    bl = Baseline(dsn, args.schema)

    # --- real addresses: the N busiest contacts, alternating mailboxes -------------
    import psycopg2
    db = bl._connect()
    cur = db.cursor()
    cur.execute(f"SELECT mailbox, addr FROM {args.schema}.contact "
                "ORDER BY in_n + out_n DESC LIMIT %s", (args.calls,))
    pairs = cur.fetchall()
    cur.close()
    bl._close()
    print(f"{len(pairs)} echte (postvak, adres)-paren uit {args.schema}.contact")

    # --- measured latency --------------------------------------------------------------
    times: list[float] = []
    hits = 0
    for i in range(args.calls):
        mailbox, addr = pairs[i % len(pairs)]
        t0 = time.perf_counter()
        rel = bl.lookup(mailbox, addr, "")
        times.append((time.perf_counter() - t0) * 1000.0)
        hits += rel is not None
    times.sort()
    median = statistics.median(times)
    p95 = times[min(len(times) - 1, int(len(times) * 0.95))]
    print(f"lookup latency over {args.calls} calls ({hits} raak): "
          f"mediaan {median:.2f} ms | p95 {p95:.2f} ms | max {times[-1]:.2f} ms "
          f"| totaal {sum(times):.0f} ms")

    # --- the plan of the exact statement ----------------------------------------------
    db = bl._connect()
    cur = db.cursor()
    mailbox, addr = pairs[0]
    params = ("", mailbox, addr, mailbox, addr, "", "", mailbox, addr, None, None,
              mailbox, "")
    cur.execute("EXPLAIN (ANALYZE, BUFFERS) " + bl._sql, params)
    plan = [row[0] for row in cur.fetchall()]
    cur.close()
    bl._close()
    print("--- EXPLAIN (ANALYZE, BUFFERS) van het exacte lookup-statement ---")
    print("\n".join(plan))

    seq = [line for line in plan if "Seq Scan" in line]
    print(f"--- {'OK: geen Seq Scan' if not seq else 'SEQ SCAN GEVONDEN: ' + str(seq)} ---")
    return 1 if seq else 0


if __name__ == "__main__":
    raise SystemExit(main())
