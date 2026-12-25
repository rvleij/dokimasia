#!/usr/bin/env python3
"""Fase C2: the relation layer — answer behaviour, shape memory and deviations, derived
purely from the stored msg/msg_copy/msg_recip/contact rows. No IMAP, no bodies, no full
subjects: the only text this script reads are the already-derived store fields
(msg.shape / msg.intent / msg.subj_key).

Derived per (mailbox, addr) — the per-mailbox key is lesson 16 (an address that only ever
mails one family member must not exist as a relation inside every other mailbox):

  contact.reply_rate      = replied inbound threads / inbound threads, where a thread is
                            msg.thread of the contact's genuine inbound copies (the
                            rel_effective evidence buckets: inbox/archive/other). A thread
                            counts as replied when it holds an outbound (sent/draft) copy
                            in THIS mailbox addressed to the contact (a msg_recip row) that
                            FOLLOWS an inbound mid by sent_at — an owner-initiated thread
                            whose outbound mids all precede every inbound mid is not a
                            reply. NULL when the contact has no inbound threads.
  contact.reply_latency_h = median hours over the per-thread gaps: the first outbound mid
                            that follows an inbound mid, minus the latest inbound mid
                            before it (same thread, same mailbox).
  contact.initiations     = threads where the FIRST message in this mailbox is outbound
                            (every copy of that first mid in this mailbox is sent/draft);
                            population: every thread the contact participates in, so
                            out-only contacts get their count too.

  shape_seen (mailbox, addr, shape, first_at, last_at, n)
      the shapes the CONTACT sent into this mailbox: msg.shape over the contact's genuine
      inbound copies (mid-distinct; junk/trash excluded — those stay behavioural in
      contact.in_junk/in_trash). first/last_at from the mids' sent_at.

  rel_dev (mailbox, addr, kind, at, detail) — deviations the baseline can prove by itself,
      every row carrying its evidence (the stored mid hash + the previous value):
      eerste_contact            the contact's first genuine copy (no prior copy).
      nieuwe_vorm               a shape this contact never used before (the FIRST genuine
                                copy introduces its shape silently and carries
                                erste_contact instead; newer-vorm fires from the second).
      slapend                   >180 days since the contact's previous genuine copy.
      antwoordpatroon_gebroken  an inbound thread of a contact whose EVERY earlier inbound
                                thread got a reply, that got none — or the reverse (the
                                first reply of a contact whose earlier threads were never
                                answered). Fires only from a uniform prior: after a break
                                the pattern is 'mixed' and stays, so each direction fires
                                at most once per contact.
      intentie_verschuiving     an intent this contact never used before.

Contact rows are UPDATED, never replaced: kind/kind_source (the Fase C1 labels) and every
counter rebuild_derived.py owns stay untouched. reply_rate/latency/initiations of addresses
that LEFT the C2 event set (junk/trash-only contacts, e.g. after a re-label) are recomputed
to NULL/0 for full-derive semantics. Everything runs in ONE transaction (schema rekey, stats
update, shape_seen and rel_dev recompute) and is idempotent: a second run writes
byte-identical rows (digest printed at the end). --dry-run executes the whole derivation and
ROLLS BACK, so it proves the run end-to-end without writing.

The C2 tables ship as legacy (addr)-keyed shapes in schemas created before C2; this script
owns that rekey (mirroring how Fase B2 rekeyed contact inside its rebuild): detected legacy
PKs are dropped and re-added per-mailbox, and shape_vec gets its HNSW index. Fresh schemas
already carry the new shape from dokimasia/schema.sql and the rekey no-ops.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from baseline_harvest import BaselineWriter  # noqa: E402

# The rel_effective evidence buckets (junk and trash never count as relation evidence —
# references/baseline-relation-model.md).
IN_BUCKETS = ("inbox", "archive", "other")
OUT_CLASSES = ("sent", "draft")
SLAPEND_MIN = timedelta(days=180)
DEV_KINDS = ("eerste_contact", "nieuwe_vorm", "slapend",
             "antwoordpatroon_gebroken", "intentie_verschuiving")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
EMPTY_THREAD = ""                                    # normalised key for msg.thread IS NULL


def iso(at: datetime | None) -> str:
    return "" if at is None else at.replace(microsecond=0).isoformat()


def sort_key(mid: str, sent_at: datetime | None):
    """NULLS LAST, mid as the deterministic tiebreak (stable across runs)."""
    if sent_at is None:
        return (1, EPOCH, mid)
    return (0, sent_at, mid)


def _thread_reply(ins: list, outs: list) -> tuple[bool, timedelta | None]:
    """One thread: is it replied (an outbound mid that follows an inbound mid), and the
    gap. `ins`/`outs` are sorted, non-NULL (sent_at, ...) pairs. The outbound mid is keyed
    by time here; its mid does not matter for the verdict."""
    for out_at, _mid in outs:
        priors = [a for a in ins if a < out_at]
        if priors:
            return True, out_at - max(priors)
    return False, None


def _thread_pattern(in_threads: dict, thread_outs: dict):
    """Inbound threads in due order for the antwoordpatroon scan:
    [(due_time, thread, replied, last_inbound_mid)] sorted by due time."""
    ordered = []
    for thread, rows in in_threads.items():
        ins = sorted(a for a, _m in rows if a is not None)
        if not ins:
            continue                                  # nothing datable: not provable, skip
        outs = [(a, m) for a, m in thread_outs.get(thread, []) if a is not None]
        replied, _lat = _thread_reply(ins, outs)
        latest = max(rows, key=lambda r: sort_key(r[1], r[0]))[1]
        ordered.append((ins[-1], thread, replied, latest))
    ordered.sort(key=lambda t: t[0])
    return ordered


def derive_relation(events, outpairs, firstmids):
    """Pure derivation over pre-loaded rows. Returns (stats, shape_rows, dev_rows).

    events    — the contact's genuine inbound copies (inbox/archive/other; junk/trash never
                reaches this function), mid-distinct per (mailbox, addr): dicts with
                mailbox, addr, mid, sent_at, shape, intent, thread, folder_class.
    outpairs  — outbound mids addressed to the contact in this mailbox, client-duplicates
                suppressed at load time: mailbox, addr, mid, thread, sent_at.
    firstmids — per (mailbox, thread) the first mid by (sent_at, mid) and whether every
                copy of it in this mailbox is sent/draft (only_outb).
    """
    streams = defaultdict(list)                     # (mailbox, addr) -> events
    for ev in events:
        streams[(ev["mailbox"], ev["addr"])].append(ev)
    for evs in streams.values():                    # mid-distinct (client-duplicate copies)
        seen: set[tuple] = set()
        deduped = []
        for ev in sorted(evs, key=lambda e: (e["thread"] or EMPTY_THREAD, e["mid"],
                                             e["folder_class"])):
            key = (ev["mailbox"], ev["addr"], ev["mid"])
            if key not in seen:
                seen.add(key)
                deduped.append(ev)
        evs[:] = sorted(deduped, key=lambda e: sort_key(e["mid"], e["sent_at"]))

    outs: dict[tuple, dict] = defaultdict(dict)     # (mailbox, addr) -> thread -> [(sent_at, mid)]
    for op in outpairs:
        thread = op["thread"] or EMPTY_THREAD
        row = (op["sent_at"], op["mid"])
        existing = outs[(op["mailbox"], op["addr"])].setdefault(thread, [])
        if row not in existing:
            existing.append(row)
    for per_thread in outs.values():
        for rows in per_thread.values():
            rows.sort(key=lambda r: sort_key(r[1], r[0]))
    firstm = {fm["key"]: fm["only_outb"] for fm in firstmids}

    stats: dict[tuple, dict] = {}
    shape_rows: dict[tuple, dict] = {}
    dev_rows: list[dict] = []

    for (mailbox, addr) in sorted(set(streams) | set(outs)):
        evs = streams.get((mailbox, addr), [])     # out-only addresses: no events at all
        s = {"in_threads": 0, "replied": 0, "initiations": 0}

        in_threads: dict[str, list[tuple]] = {}
        for ev in evs:
            in_threads.setdefault(ev["thread"] or EMPTY_THREAD, []).append(
                (ev["sent_at"], ev["mid"]))

        thread_outs = outs.get((mailbox, addr), {})
        latencies: dict[str, timedelta] = {}
        for thread, ins_rows in in_threads.items():
            s["in_threads"] += 1
            ins = sorted(a for a, _m in ins_rows if a is not None)
            t_outs = [(a, m) for a, m in thread_outs.get(thread, []) if a is not None]
            replied, latency = _thread_reply(ins, t_outs)
            if replied:
                s["replied"] += 1
                latencies[thread] = latency

        # initiations: every thread the contact participates in, first message outbound
        for thread in set(list(in_threads.keys()) + list(thread_outs.keys())):
            if firstm.get((mailbox, thread)):
                s["initiations"] += 1

        if s["in_threads"]:
            s["reply_rate"] = s["replied"] / s["in_threads"]
            s["reply_latency_h"] = (statistics.median(
                g.total_seconds() / 3600 for g in latencies.values())
                if latencies else None)

        # --------------- shape memory + deviations: one chronological pass ------------
        shapes_seen: set[str] = set()
        intents_seen: set[str] = set()
        dev_kinds_at: set[tuple] = set()             # PK first-wins guard
        prev_at: datetime | None = None
        fireable_seen = False

        for ev in evs:                               # mid-distinct, NULLS-LAST chronological
            fireable = ev["sent_at"] is not None
            is_first_fire = fireable and not fireable_seen

            # shape_seen: every copy's shape (junk/trash already excluded at load time)
            key = (ev["mailbox"], ev["addr"], ev["shape"])
            row = shape_rows.setdefault(key, {"first_at": None, "last_at": None, "n": 0})
            if ev["sent_at"] is not None:
                row["first_at"] = (ev["sent_at"] if row["first_at"] is None
                                   else min(row["first_at"], ev["sent_at"]))
                row["last_at"] = (ev["sent_at"] if row["last_at"] is None
                                  else max(row["last_at"], ev["sent_at"]))
            row["n"] += 1

            if is_first_fire:
                fireable_seen = True                 # baseline copy: erste_contact only
                dev = _dev(mailbox, addr, "eerste_contact", ev["sent_at"],
                           f"mid={ev['mid']} prev=geen_eerdere_kopie "
                           f"cls={ev['folder_class']}", dev_kinds_at)
                if dev:
                    dev_rows.append(dev)
            elif fireable:                           # later copies may prove a deviation
                # every kind checks its own evidence; different kinds at one instant are
                # distinct PK rows and all fire
                if ev["shape"] not in shapes_seen:
                    dev = _dev(mailbox, addr, "nieuwe_vorm", ev["sent_at"],
                               f"mid={ev['mid']} shape={ev['shape']} "
                               f"prev={sorted(shapes_seen) or 'geen'}", dev_kinds_at)
                    if dev:
                        dev_rows.append(dev)
                if ev["intent"] and ev["intent"] not in intents_seen:
                    dev = _dev(mailbox, addr, "intentie_verschuiving", ev["sent_at"],
                               f"mid={ev['mid']} intent={ev['intent']} "
                               f"prev={sorted(intents_seen) or 'geen'}", dev_kinds_at)
                    if dev:
                        dev_rows.append(dev)
                if prev_at is not None and (ev["sent_at"] - prev_at) > SLAPEND_MIN:
                    gap = (ev["sent_at"] - prev_at).days
                    dev = _dev(mailbox, addr, "slapend", ev["sent_at"],
                               f"mid={ev['mid']} prev_at={iso(prev_at)} gap_d={gap}",
                               dev_kinds_at)
                    if dev:
                        dev_rows.append(dev)

            if ev["shape"]:
                shapes_seen.add(ev["shape"])
            if ev["intent"]:
                intents_seen.add(ev["intent"])
            if fireable:                             # sorted input: always the latest so far
                prev_at = ev["sent_at"]

        # --------------- antwoordpatroon_gebroken: thread outcomes in due order --------
        prior_replied = prior_unreplied = 0
        for due, thread, replied, last_mid in _thread_pattern(in_threads, thread_outs):
            fire = None
            if replied and prior_replied == 0 and prior_unreplied > 0:
                fire = (f"mid={last_mid} pattern=nooit_beantwoord->beantwoord "
                        f"replied_before=0 unreplied_before={prior_unreplied} "
                        f"thread={thread}")
            elif not replied and prior_replied > 0 and prior_unreplied == 0:
                fire = (f"mid={last_mid} pattern=altijd_beantwoord->niet_beantwoord "
                        f"replied_before={prior_replied} unreplied_before=0 "
                        f"thread={thread}")
            dev = _dev(mailbox, addr, "antwoordpatroon_gebroken", due, fire,
                       dev_kinds_at) if fire else None
            if dev:
                dev_rows.append(dev)
            prior_replied += int(replied)
            prior_unreplied += int(not replied)

        stats[(mailbox, addr)] = s
    return stats, shape_rows, dev_rows


def _dev(mailbox, addr, kind, at, detail, seen) -> dict | None:
    """One dev row; first-wins on (kind, at) — two same-instant events keep the first."""
    if (kind, at) in seen:
        return None
    seen.add((kind, at))
    return {"mailbox": mailbox, "addr": addr, "kind": kind, "at": at, "detail": detail}


def load_rows(writer, schema):
    """One read pass: genuine events, outbound pairs (client-duplicates suppressed), and
    each mailbox-thread's first mid."""
    cur = writer.db.cursor()
    cur.execute(
        f"SELECT c.mailbox, m.from_addr AS addr, m.mid, m.sent_at, m.shape, m.intent, "
        f"m.thread, c.folder_class FROM {schema}.msg_copy c "
        f"JOIN {schema}.msg m ON m.mid = c.mid "
        f"WHERE m.from_addr <> '' AND c.folder_class = ANY(%s)",
        (list(IN_BUCKETS),))
    events = [dict(zip(("mailbox", "addr", "mid", "sent_at", "shape", "intent", "thread",
                        "folder_class"), row)) for row in cur.fetchall()]
    # One rule in two places (lesson 19c): the client-duplicate suppression is
    # rebuild_derived.py's NOT-EXISTS — a mid that also has a genuine in-bucket copy in
    # the SAME mailbox credits nobody outbound.
    cur.execute(
        f"SELECT DISTINCT ON (c.mailbox, r.addr, m.mid) c.mailbox, r.addr, m.mid, m.thread, "
        f"m.sent_at FROM {schema}.msg_recip r JOIN {schema}.msg m ON m.mid = r.mid "
        f"JOIN {schema}.msg_copy c ON c.mid = m.mid AND c.mailbox = r.mailbox AND c.folder_class = ANY(%s) "
        f"WHERE r.addr <> '' AND NOT EXISTS (SELECT 1 FROM {schema}.msg_copy i "
        f"WHERE i.mailbox = c.mailbox AND i.mid = c.mid AND i.folder_class = ANY(%s))",
        (list(OUT_CLASSES), list(IN_BUCKETS)))
    outpairs = [dict(zip(("mailbox", "addr", "mid", "thread", "sent_at"), row))
                for row in cur.fetchall()]
    cur.execute(
        f"WITH firstm AS (SELECT DISTINCT ON (c.mailbox, m.thread) c.mailbox, m.thread, m.mid "
        f"FROM {schema}.msg_copy c JOIN {schema}.msg m ON m.mid = c.mid "
        f"ORDER BY c.mailbox, m.thread, m.sent_at NULLS LAST, m.mid) "
        f"SELECT f.mailbox, f.thread, f.mid, bool_and(c.folder_class = ANY(%s)) AS only_outb "
        f"FROM firstm f JOIN {schema}.msg_copy c ON c.mailbox = f.mailbox AND c.mid = f.mid "
        f"GROUP BY f.mailbox, f.thread, f.mid",
        (list(OUT_CLASSES),))
    firstmids = []
    for row in cur.fetchall():
        fm = dict(zip(("mailbox", "thread", "mid", "only_outb"), row))
        fm["key"] = (fm["mailbox"], fm["thread"] or EMPTY_THREAD)
        firstmids.append(fm)
    cur.close()
    return events, outpairs, firstmids


def _hnsw_index_exists(cur, schema) -> bool:
    cur.execute(
        "SELECT 1 FROM pg_index idx JOIN pg_class ic ON ic.oid = idx.indexrelid "
        "JOIN pg_am am ON am.oid = ic.relam JOIN pg_class tbl ON tbl.oid = idx.indrelid "
        "JOIN pg_namespace nsp ON nsp.oid = tbl.relnamespace WHERE nsp.nspname = %s "
        "AND tbl.relname = 'shape_vec' AND am.amname = 'hnsw' LIMIT 1", (schema,))
    return cur.fetchone() is not None


def ensure_c2_schema(cur, schema) -> list[str]:
    """Bring an older (pre-C2) schema's C2 tables to the per-mailbox shape. Fresh schemas
    already have it (schema.sql) and nothing happens. The tables ship EMPTY; if a legacy
    table somehow has rows they are backfilled from contact by addr before the NOT NULL —
    and the derivation below truncates + re-derives them anyway. (The shape_vec HNSW index
    is owned by schema.sql, applied on every writer open — one owner, no duplicate index.)"""
    changes: list[str] = []
    cur.execute("SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                f"WHERE conrelid = '{schema}.shape_seen'::regclass AND contype = 'p'")
    pk = cur.fetchone()
    if pk and pk[1] != "PRIMARY KEY (mailbox, addr, shape)":
        # columns first (the legacy table lacks them), then legacy rows backfilled per
        # mailbox, then the PK swap
        cur.execute(f"ALTER TABLE {schema}.shape_seen ADD COLUMN IF NOT EXISTS mailbox text")
        cur.execute(f"ALTER TABLE {schema}.shape_seen ADD COLUMN IF NOT EXISTS last_at timestamptz")
        cur.execute(f"SELECT count(*) FROM {schema}.shape_seen WHERE mailbox IS NULL "
                    f"AND addr IS NOT NULL")
        n_legacy = int(cur.fetchone()[0])
        if n_legacy:
            cur.execute(f"UPDATE {schema}.shape_seen s SET mailbox = c.mailbox "
                        f"FROM {schema}.contact c WHERE c.addr = s.addr AND s.mailbox IS NULL")
            changes.append(f"shape_seen: {n_legacy} legacy rows backfilled per mailbox")
        cur.execute(f"ALTER TABLE {schema}.shape_seen DROP CONSTRAINT {pk[0]}")
        cur.execute(f"ALTER TABLE {schema}.shape_seen ALTER COLUMN mailbox SET NOT NULL")
        cur.execute(f"ALTER TABLE {schema}.shape_seen ADD CONSTRAINT "
                    f"{schema}_shape_seen_pkey PRIMARY KEY (mailbox, addr, shape)")
        changes.append(f"shape_seen: legacy key {pk[0]} ({pk[1]}) -> (mailbox, addr, shape)")

    cur.execute("SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                f"WHERE conrelid = '{schema}.rel_dev'::regclass AND contype = 'p'")
    pk = cur.fetchone()
    if pk and pk[1] != "PRIMARY KEY (mailbox, addr, kind, at)":
        cur.execute(f"ALTER TABLE {schema}.rel_dev ADD COLUMN IF NOT EXISTS mailbox text")
        cur.execute(f"SELECT count(*) FROM {schema}.rel_dev WHERE mailbox IS NULL "
                    f"AND addr IS NOT NULL")
        n_legacy = int(cur.fetchone()[0])
        if n_legacy:
            cur.execute(f"UPDATE {schema}.rel_dev s SET mailbox = c.mailbox "
                        f"FROM {schema}.contact c WHERE c.addr = s.addr AND s.mailbox IS NULL")
            changes.append(f"rel_dev: {n_legacy} legacy rows backfilled per mailbox")
        cur.execute(f"ALTER TABLE {schema}.rel_dev DROP CONSTRAINT {pk[0]}")
        cur.execute(f"ALTER TABLE {schema}.rel_dev ALTER COLUMN mailbox SET NOT NULL")
        cur.execute(f"ALTER TABLE {schema}.rel_dev ADD CONSTRAINT "
                    f"{schema}_rel_dev_pkey PRIMARY KEY (mailbox, addr, kind, at)")
        changes.append(f"rel_dev: legacy key {pk[0]} ({pk[1]}) -> (mailbox, addr, kind, at)")

    # the HNSW index belongs to schema.sql (applied on every writer open); this is only a
    # last-resort safety net for an older schema whose writer predates the schema.sql line
    if not _hnsw_index_exists(cur, schema):
        cur.execute(f"CREATE INDEX shape_vec_hnsw ON {schema}.shape_vec "
                    f"USING hnsw (vec vector_cosine_ops)")
        changes.append("shape_vec: HNSW index created (schema.sql predates this writer)")
    return changes


def apply_relation(writer, schema, stats, shape_rows, dev_rows) -> dict:
    """One transaction: rekey if legacy, contact stats UPDATE (kinds preserved), shape_seen
    and rel_dev recomputed wholesale, addresses that left the C2 event set normalised."""
    cur = writer.db.cursor()
    try:
        changes = ensure_c2_schema(cur, schema)
        cur.execute(
            "CREATE TEMP TABLE c2_stats (mailbox text, addr text, reply_rate numeric, "
            "reply_latency_h numeric, initiations int, PRIMARY KEY (mailbox, addr))")
        cur.executemany(
            "INSERT INTO c2_stats VALUES (%s, %s, %s, %s, %s)",
            [(mailbox, addr, s.get("reply_rate"), s.get("reply_latency_h"),
              s["initiations"]) for (mailbox, addr), s in sorted(stats.items())])
        cur.execute(f"UPDATE {schema}.contact c SET reply_rate = s.reply_rate, "
                    "reply_latency_h = s.reply_latency_h, initiations = s.initiations "
                    "FROM c2_stats s WHERE s.mailbox = c.mailbox AND s.addr = c.addr")
        updated = cur.rowcount
        cur.execute(f"UPDATE {schema}.contact c SET reply_rate = NULL, "
                    "reply_latency_h = NULL, initiations = 0 WHERE NOT EXISTS "
                    "(SELECT 1 FROM c2_stats s WHERE s.mailbox = c.mailbox AND s.addr = c.addr)")
        reset = cur.rowcount
        cur.execute(f"TRUNCATE {schema}.shape_seen")
        cur.executemany(
            f"INSERT INTO {schema}.shape_seen (mailbox, addr, shape, first_at, last_at, n) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            [(k[0], k[1], k[2], r["first_at"], r["last_at"], r["n"])
             for k, r in sorted(shape_rows.items())])
        n_shapes = len(shape_rows)
        cur.execute(f"TRUNCATE {schema}.rel_dev")
        cur.executemany(
            f"INSERT INTO {schema}.rel_dev (mailbox, addr, kind, at, detail) "
            "VALUES (%s, %s, %s, %s, %s)",
            [(d["mailbox"], d["addr"], d["kind"], d["at"], d["detail"]) for d in dev_rows])
        cur.execute(f"SELECT count(*) FROM {schema}.rel_dev")
        n_devs = int(cur.fetchone()[0])
        return {"contact_updated": updated, "contact_reset": reset, "shapes": n_shapes,
                "devs": n_devs, "dev_dev_collisions": len(dev_rows) - n_devs,
                "schema_changes": changes}
    finally:
        cur.close()


def table_digest(writer, schema) -> str:
    """A stable digest over the C2 layer, for the idempotency proof (second run identical)."""
    cur = writer.db.cursor()
    sha = hashlib.sha256()
    for table, cols in (("shape_seen", "mailbox, addr, shape, first_at, last_at, n"),
                        ("rel_dev", "mailbox, addr, kind, at, detail"),
                        ("contact", "mailbox, addr, reply_rate, reply_latency_h, initiations")):
        cur.execute(f"SELECT {cols} FROM {schema}.{table} ORDER BY {cols}")
        for row in cur.fetchall():
            sha.update(repr(row).encode("utf-8"))
        sha.update(b"\0")
    cur.close()
    return sha.hexdigest()[:16]


def _print_mailbox_report(writer, schema) -> None:
    """Per mailbox: contacts, with_reply_rate, shapes, deviations by kind — plus the 10
    contacts with the most inbound mail and their reply behaviour."""
    cur = writer.db.cursor()
    cur.execute(f"SELECT mailbox, count(*) FROM {schema}.contact GROUP BY 1 ORDER BY 1")
    counts = {m: int(n) for m, n in cur.fetchall()}
    cur.execute(f"SELECT mailbox, count(*) FILTER (WHERE reply_rate IS NOT NULL) "
                f"FROM {schema}.contact GROUP BY 1 ORDER BY 1")
    with_rate = {m: int(n) for m, n in cur.fetchall()}
    cur.execute(f"SELECT mailbox, count(*) FROM {schema}.shape_seen GROUP BY 1 ORDER BY 1")
    shapes = {m: int(n) for m, n in cur.fetchall()}
    cur.execute(f"SELECT mailbox, kind, count(*) FROM {schema}.rel_dev GROUP BY 1, 2")
    devs: dict[str, dict[str, int]] = defaultdict(dict)
    for mailbox, kind, n in cur.fetchall():
        devs[mailbox][kind] = int(n)
    for mailbox in sorted(counts):
        kinds = ", ".join(f"{k}={v}" for k, v in sorted(devs.get(mailbox, {}).items()))
        print(f"  {mailbox}: contacts={counts[mailbox]} "
              f"with_reply_rate={with_rate.get(mailbox, 0)} shapes={shapes.get(mailbox, 0)} "
              f"deviations=[{kinds}]")
    cur.execute(f"SELECT mailbox, addr, in_n, reply_rate, reply_latency_h, initiations "
                f"FROM {schema}.contact WHERE in_n > 0 "
                f"ORDER BY in_n DESC, mailbox, addr LIMIT 10")
    print("top 10 contacts by inbound mail (reply_rate over inbound THREADS):")
    for mailbox, addr, in_n, rate, latency, inits in cur.fetchall():
        rate_s = "-" if rate is None else f"{float(rate):.2f}"
        lat_s = "-" if latency is None else f"{float(latency):.0f}h"
        print(f"  {mailbox} {addr}: in_n={in_n} reply_rate={rate_s} "
              f"reply_latency_h={lat_s} initiations={inits}")
    cur.close()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="derive the C2 relation layer (reply stats, "
                                             "shape memory, deviations) from the stored rows")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN")
    ap.add_argument("--schema", default="dokimasia", help="only used by tests")
    ap.add_argument("--dry-run", action="store_true",
                    help="derive, report and ROLL BACK: nothing is written")
    args = ap.parse_args(argv)

    dsn = os.environ.get(args.dsn_env, "")
    if not dsn:
        print(f"error: env var {args.dsn_env} is not set; the DSN is handed over by name, "
              "never as a CLI argument", file=sys.stderr)
        return 2
    try:
        writer = BaselineWriter(dsn, schema=args.schema)
    except Exception as exc:
        print(f"error: could not open the baseline database: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2
    try:
        events, outpairs, firstmids = load_rows(writer, args.schema)
        unlabelled = sum(1 for e in events if e["shape"] is None or e["intent"] is None)
        if unlabelled:
            print(f"error: {unlabelled} genuine copies lack shape/intent — run the Fase C1 "
                  "labeler first; the relation layer derives from labelled rows only",
                  file=sys.stderr)
            return 2
        stats, shape_rows, dev_rows = derive_relation(events, outpairs, firstmids)
        writes = apply_relation(writer, args.schema, stats, shape_rows, dev_rows)
        with_threads = sum(1 for s in stats.values() if s["in_threads"])
        print(f"derived: {len(events)} genuine copies -> {len(stats)} (mailbox, addr) "
              f"streams ({with_threads} with inbound threads), "
              f"{sum(s['in_threads'] for s in stats.values())} inbound threads, "
              f"{sum(r['n'] for r in shape_rows.values())} shape sightings")
        for change in writes["schema_changes"]:
            print(f"schema: {change}")
        print(f"after: contact stats updated={writes['contact_updated']} "
              f"normalized-out={writes['contact_reset']}, shape_seen={writes['shapes']}, "
              f"rel_dev={writes['devs']} (same-instant PK collisions first-wins: "
              f"{writes['dev_dev_collisions']})")
        print(f"digest: {table_digest(writer, args.schema)}")
        _print_mailbox_report(writer, args.schema)
        if args.dry_run:
            writer.db.rollback()
            print("dry-run: rolled back, nothing was written")
        else:
            writer.db.commit()
    finally:
        writer.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
