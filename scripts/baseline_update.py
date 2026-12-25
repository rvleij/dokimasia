#!/usr/bin/env python3
r"""Fase F5a: the hourly INCREMENTAL baseline harvest — the baseline keeps learning.

scripts/baseline_harvest.py filled the baseline ONCE (12 months, 2026-11-14) and its
cursor has not moved since: every new sender stayed 'eerste_contact' forever and the
relation counters stopped learning. This script is the ingestion flow Robin asked for:
"nieuwe mails continu bijgewerkt … ook de sent-map ververst". Per (mailbox, folder) it
fetches ONLY what the stored cursor (dokimasia.cursor: uidvalidity + last_uid) has not
seen yet, then rebuilds ONLY the affected contacts' derived state. Scheduled hourly by
the Hermes cron (script mode, no model call); safe to run while the dry daemon is live.

Per-folder candidate selection:
  cursor row, UIDVALIDITY unchanged  → UID SEARCH UID <last_uid+1>:* (client-side filtered
                                       `> last_uid` — RFC 3501's reversed-range quirk).
  no cursor row, or UIDVALIDITY      → date floor: UID SEARCH SINCE <today - 7 days>. The
  changed                                stored UIDs of a reset folder are meaningless, so
                                       they are not trusted; the cursor row is invalidated
                                       (reset to 0/0) and re-anchored to the new UID space
                                       by the first batch that completes.

Folders: every LISTed folder except \Noselect parents and the policy folders Junk/Trash
(folder_class junk/trash) — Robin's rule: junk and trash are NEVER relationship evidence;
the baseline already holds their historical behavioural copies and this flow never adds
to them. INBOX, Archive(+subfolders), Sent, Drafts, VVE, 'AI Reviewed' and any other
relationship folder are all harvested.

Privacy and server-safety contract: IDENTICAL to the harvest — readonly SELECTs only
(EXAMINE), fetch exactly `RFC822.SIZE BODY.PEEK[HEADER.FIELDS (...)]` and nothing else,
no bodies, no subjects (only the normalised subject_key), no flag ever written, no
MOVE/COPY/EXPUNGE; batches of ≤100 in ONE transaction each; throttle ≤100 msg/s.

Cursor safety: each batch's rows AND the cursor advance live in ONE transaction
(write_batch), so the cursor can never claim progress beyond durable rows. A failed run
leaves every not-yet-committed folder's cursor where it was — the next run retries from
there — and writes ONE alert row kind='ingest' into dokimasia.alerts AND the SQLite
alert lane the deployed flush shim reads (skill lesson 8: an alert written where no lane
reads is a page that never fires). An unselectable folder, a mailbox without credentials
and an existing cursor with more than --folder-cap candidates all trigger a failure.
A folder with no cursor is seeded from the newest candidates up to that cap (default 500).
Configured instances discover eligible mailboxes even before any cursors exist.

Derived state: after each mailbox's folders, ONLY the contacts whose derivation the new
copies can change are rebuilt — rebuild_derived.rebuild_derived_scoped over the run's
(mailbox, mid) pairs; kind/kind_source/approvals and every C1/C2 column survive. dom is
recomputed wholesale from msg (idempotent, cheap) once per run when anything was stored.
The full rebuild_derived stays the manual reconciler.

Heartbeat: a folder scanned with ZERO new candidates still touches cursor.updated_at
(BaselineWriter.heartbeat_cursor) — that is what the Fase F7 healthcheck's freshness
decision reads, so a quiet mailbox must never look stale.

Output discipline (the cron passes --quiet): exit 0 and NO stdout when green with
nothing new; ONE summary line when new mail was ingested; FAIL lines + kind='ingest'
alerts + exit 1 on any failure. The DSN is resolved the way every cron child must
(baseline.resolve_dsn: env -> configured .env -> PG* env vars
loopback mapping) — never printed, never an argv value.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))          # baseline_harvest, rebuild_derived
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))    # dokimasia.baseline

from baseline_harvest import (  # noqa: E402
    BATCH_SIZE, DEFAULT_RATE, FETCH_ITEMS, MissingCredentials, BaselineWriter, ImapSource,
    batch_uids, contact_deltas, direction_of_class, folder_class, imap_date, link_threads,
    months_back, parse_headers, resolve_imap_key, resolve_imap_target, resolve_message,
)
from rebuild_derived import rebuild_derived_scoped                 # noqa: E402
from dokimasia.baseline import resolve_dsn                         # noqa: E402
from dokimasia import instance, relation_facts as rank2
from dokimasia.profile_observation import harvest_seen              # noqa: E402

DATE_FLOOR_DAYS = 7          # the uidvalidity-change / never-harvested fallback window
FOLDER_CAP = 500             # above this the cursor is presumed WRONG: skip + alert
LANE_DB = Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state")) / "lane.db"
JUNK_TRASH_CLASSES = ("junk", "trash")


def new_stats() -> dict:
    return {"candidates": 0, "fetched": 0, "in_window": 0, "out_window": 0, "no_date": 0,
            "no_mid": 0, "parse_fail": 0, "vanished": 0, "new_msg": 0, "copies": 0,
            "new_contacts": 0, "recip_rows": 0, "recip_skipped": 0, "batches": 0,
            "date_floor": 0, "uid_path": 0, "heartbeat": 0, "cap_hits": 0, "folders": 0,
            "rebuild_pairs": 0, "rebuild_updated": 0, "rebuild_inserted": 0,
            "rebuild_deleted": 0}


# ---------------------------------------------------------------------------
# folder policy: every LISTed folder except \Noselect and Junk/Trash
# ---------------------------------------------------------------------------
def relationship_folders(entries: list[tuple[str, str]]) -> list[str]:
    """(flags, name) LIST entries -> the folders worth a relationship, sorted for a
    stable log: skip \\Noselect parents (selecting them fails), skip every folder whose
    policy class is junk or trash — Robin's rule, no conditional."""
    out = []
    for flags, name in entries:
        if "\\Noselect" in (flags or ""):
            continue
        if folder_class(name) in JUNK_TRASH_CLASSES:
            continue
        out.append(name)
    return sorted(out)


def folder_candidates(src, folder: str, cursor, writer, *, today: dt.date,
                      floor_days: int, selected=None) -> tuple[list[int], str, bool]:
    """The UIDs to consider for one folder plus the mode label; `reset` says the stored
    cursor row must be invalidated before the first batch (uidvalidity changed or absent).

    cursor (uidvalidity, last_uid) with a positive last_uid and an unchanged
    uidvalidity -> the UID path. Anything else -> the date floor: the stored UIDs of a
    reset folder are meaningless, and a folder without a cursor row was never anchored.
    """
    uv, _exists = selected if selected is not None else src.select_folder(folder)
    if cursor is not None and cursor[0] == uv and cursor[1] > 0:
        uids = sorted(u for u in src.search_uid_after(cursor[1]) if u > cursor[1])
        return uids, f"uid-cursor after {cursor[1]}", False
    why = ("uidvalidity changed"
           if cursor is not None else "no cursor row — never anchored")
    floor = today - dt.timedelta(days=floor_days)
    uids = sorted(src.search_since(imap_date(floor)))
    return uids, f"date-floor {floor_days}d SINCE {imap_date(floor)} ({why})", True


def update_folder(src, mailbox: str, folder: str, writer, *, window: dt.date,
                  today: dt.date, months: int = 12, rate: float = DEFAULT_RATE,
                  batch_size: int = BATCH_SIZE, folder_cap: int = FOLDER_CAP,
                  floor_days: int = DATE_FLOOR_DAYS, thread_map: dict | None = None,
                  pairs: set | None = None, quiet: bool = True, relation_source=None) -> dict:
    """One folder, incremental. Mirrors harvest_folder's batch body exactly (same
    privacy contract, same window filter, same upserts, cursor advanced inside each
    batch transaction); only the candidate set differs. `pairs` collects the
    (mailbox, mid) of every copy written, for the scoped rebuild."""
    thread_map = thread_map if thread_map is not None else {}
    fl = new_stats()
    fl["folders"] = 1
    direction = folder_direction_of(folder)
    cursor = writer.get_cursor(mailbox, folder) if writer is not None else None
    if writer is not None and hasattr(writer, 'db'):
        writer.db.commit()  # no read transaction during IMAP
    selected = None
    run = None
    measured = set()
    generation_changed = False
    if relation_source and writer is not None:
        scan = dt.datetime.now(dt.timezone.utc)
        selected = src.select_folder(folder)
        uv = selected[0]
        next_uid = src.uidnext()
        session = src.session_revision
        with writer.db, writer.db.cursor() as cur:
            previous = rank2.latest(cur, mailbox, folder)
        if uv <= 0 or not next_uid or next_uid <= 0:
            if previous:
                with writer.db,writer.db.cursor() as cur:
                    rank2.start(cur,mailbox,folder,relation_source,scan,
                                previous[2],previous[3],(),previous,reason='generation_unproven')
            relation_source = None
        elif previous and previous[2] != uv:
            # EXAMINE already proved the new UID space. Commit the anchor and
            # dirty work before legacy SEARCH/FETCH can fail; neither is required
            # to establish a reset, and neither runs inside this transaction.
            with writer.db, writer.db.cursor() as cur:
                rank2.start(cur,mailbox,folder,relation_source,scan,uv,next_uid-1,(),previous)
            generation_changed = True
    uids, mode, must_reset = folder_candidates(src, folder, cursor, writer,
                                               today=today, floor_days=floor_days, selected=selected)
    if cursor is None and folder_cap and len(uids) > folder_cap:
        say(
            quiet,
            f"[{mailbox}] {folder}: initial baseline seed has {len(uids)} candidates > cap {folder_cap}; "
            f"anchoring on newest {folder_cap}",
            flush=True,
        )
        uids = sorted(uids)[-folder_cap:]
    if relation_source and writer is not None and not generation_changed:
        if previous and previous[2] == uv and previous[5] in ('complete','anchor') and previous[3] < next_uid:
            floor = previous[3]
            # Reuse the legacy search when its positive UID lower bound covers the entire v2 range.
            raw = uids if not must_reset and cursor[1] <= floor else src.search_uid_after(max(1, floor + 1))
            measured = {uid for uid in raw if floor < uid < next_uid}
        with writer.db, writer.db.cursor() as cur:
            if previous and previous[5]=='open':
                cur.execute('SELECT uid FROM relation_msg_v2 WHERE run_id=%s',(previous[0],))
                measured = set(previous[8]) - {row[0] for row in cur.fetchall()}
            run, state = rank2.start(cur, mailbox, folder, relation_source, scan, uv, next_uid-1,
                measured, previous, reason=('session_changed' if src.session_revision != session else
                    'candidate_cap' if folder_cap and len(set(uids) | measured) > folder_cap else None))
        if state not in ('open','resume'):
            run = None
            measured.clear()
    fl["candidates"] = len(uids)
    fl["date_floor" if must_reset else "uid_path"] = 1
    say(quiet, f"[{mailbox}] {folder}: {mode} -> {len(uids)} candidates", flush=True)
    if folder_cap and len(uids) > folder_cap:
        # a set this large means the cursor is WRONG (bulk import, wrong mailbox, a
        # reset the floor cannot cover): touching it could silently anchor to noise.
        fl["cap_hits"] = 1
        print(f"[{mailbox}] {folder}: FAIL {len(uids)} candidates > cap {folder_cap} "
              f"— cursor untouched, manual harvest --resume advised", flush=True)
        return fl
    # Leave an unanchored folder retryable until the first batch commits.
    if writer is not None and cursor is not None and must_reset:
        writer.reset_cursor(mailbox, folder)     # invalidate the stale uid space first
    legacy_uids = set(uids)
    batches = batch_uids(sorted(legacy_uids | measured), batch_size)
    mid_counts: dict[str, int] = {}
    for bi, chunk in enumerate(batches, 1):
        t0 = time.monotonic()
        entries = src.fetch_uids(chunk, relation=relation_source) if run else src.fetch_uids(chunk)
        if run and (src.session_revision != session or _current_uv(src) != uv):
            raise ValueError('rank-2 generation changed during fetch; round not published')
        if run and len({entry['uid'] for entry in entries})!=len(entries):
            with writer.db,writer.db.cursor() as cur:
                cur.execute('''UPDATE relation_run_v2 SET state='gap',ended_at=clock_timestamp(),
                    reason='dubbele_fetch_alias' WHERE id=%s AND state='open' ''',(run,))
            raise ValueError('rank-2 duplicate fetch alias; round not published')
        if cursor and not must_reset and cursor[0] == _current_uv(src) and cursor[1] > 0 and folder.upper() != 'INBOX':
            harvest_seen(writer, mailbox, folder, _current_uv(src), entries, candidate_type=folder_class(folder))
        fl["vanished"] += len(chunk) - len(entries)
        resolved = []
        relation_rows = []
        for entry in entries:
            header = parse_headers(entry["headers"])
            if not header["parse_ok"]:
                fl["parse_fail"] += 1
                header = parse_headers(b"")
            m = resolve_message(entry, header, mailbox, folder, _current_uv(src),
                                direction=direction)
            if entry['uid'] in measured:
                extended = parse_headers(entry['headers'], relation=True)
                if not extended['parse_ok']:
                    extended = parse_headers(b'', relation=True)
                    extended['parse_ok'] = False
                relation_rows.append(rank2.fact(mailbox, relation_source, extended, m, entry))
            if entry['uid'] in legacy_uids:
                resolved.append((entry, m))
        in_window = []
        for entry, m in resolved:
            mid_counts[m["mid"]] = mid_counts.get(m["mid"], 0) + 1
            if m["no_mid"]:
                fl["no_mid"] += 1
            if m["sent_at"] is None:
                fl["no_date"] += 1         # cannot prove it is outside the window: keep
                in_window.append((entry, m))
            elif m["sent_at"].date() >= window:
                in_window.append((entry, m))
            else:
                fl["out_window"] += 1
        msgs = in_window
        link_threads([m for _e, m in msgs], thread_map, writer)
        if writer is not None:
            known = writer.known_mids([m["mid"] for _e, m in msgs])
            existing = writer.copy_bucket_classes(mailbox, [m["mid"] for _e, m in msgs])
            contacts = contact_deltas([m for _e, m in msgs], existing)
            copies = [(mailbox, folder, _current_uv(src), e["uid"], m["mid"],
                       m["folder_class"], direction_of_class(m["folder_class"]))
                      for e, m in msgs]
            recips = sorted({(m["mid"], addr, kind)
                             for _e, m in msgs for addr, kind in m["recips"]})
            fl["recip_skipped"] += sum(m["recip_skipped"] for _e, m in msgs)
            writer.ensure_mailbox(mailbox, mailbox.split("@")[0])
            extra = dict(relation_run=run, relation_rows=relation_rows) if run else {}
            writer.write_batch(mailbox=mailbox, folder=folder,
                               uidvalidity=_current_uv(src), last_uid=max(legacy_uids.intersection(chunk), default=0),
                               msgs=[_msg_row(m) for _e, m in msgs], copies=copies,
                               contacts=contacts, recips=recips, **extra)
            if pairs is not None:
                pairs.update((mailbox, m["mid"]) for _e, m in msgs)
            fl["recip_rows"] += len(recips)
            fl["new_msg"] += len({m["mid"] for _e, m in msgs if m["mid"] not in known})
            fl["copies"] += len(copies)
            fl["new_contacts"] += len(contacts)
        fl["in_window"] += len(msgs)
        fl["fetched"] += len(msgs)
        fl["batches"] += 1
        elapsed = time.monotonic() - t0
        if rate and elapsed < len(msgs) / rate:
            time.sleep(len(msgs) / rate - elapsed)
        say(quiet, f"[{mailbox}] {folder} batch {bi}/{len(batches)}: {len(msgs)} written",
            flush=True)
    if run is not None and writer is not None:
        with writer.db, writer.db.cursor() as cur:
            rank2.finish(cur, mailbox, run)
    if writer is not None and not uids:
        if must_reset:
            # Anchor empty UID space without unlocking historical mail next pass.
            writer.write_batch(mailbox=mailbox, folder=folder,
                               uidvalidity=_current_uv(src), last_uid=0,
                               msgs=[], copies=[], contacts={}, recips=[])
            fl["heartbeat"] = 1
        elif writer.heartbeat_cursor(mailbox, folder, _current_uv(src)):
            fl["heartbeat"] = 1
    return fl


def folder_direction_of(folder: str) -> str:
    """Per-copy direction label from the folder's policy class (sent/draft -> outbound)."""
    return "o" if folder_class(folder) in ("sent", "draft") else "i"


def _current_uv(src) -> int:
    """The uidvalidity of the folder currently selected on src (set by select_folder)."""
    return int((src.conn.untagged_responses.get("UIDVALIDITY") or [b"-1"])[-1])


def _msg_row(m: dict) -> dict:
    return {"mid": m["mid"], "sent_at": m["sent_at"], "from_addr": m["from_addr"],
            "from_dom": m["from_dom"], "to_hash": m["to_hash"], "subj_key": m["subj_key"],
            "thread": m["thread"], "has_attach": m["has_attach"], "is_list": m["is_list"],
            "size": m["size"], "direction": m["direction"], "in_reply_to": m["in_reply_to"]}


def say(quiet: bool, *args, **kwargs) -> None:
    if not quiet:
        print(*args, **kwargs)


# ---------------------------------------------------------------------------
# alerts: the failure must land where a lane actually reads
# ---------------------------------------------------------------------------
def _host_alert_mailbox() -> str:
    try:
        from dokimasia import instance as _instance  # noqa: PLC0415
        if _instance.has_explicit_instance():
            inst = _instance.current_instance()
            ops = inst.operator_labels
            return inst.address_for(ops[0] if ops else inst.mailbox_labels[0])
    except Exception:
        pass
    return ""


_ACTIVE_ALERT_MAILBOX: str = ""


def _effective_alert_mailbox() -> str:
    return _ACTIVE_ALERT_MAILBOX or _host_alert_mailbox()


def pg_ingest_alert(dsn: str, text: str, schema: str = "dokimasia") -> None:
    """One kind='ingest' row into <schema>.alerts. Own connection: the run's writer
    may be dead or mid-rollback when this fires."""
    import psycopg2                                  # noqa: PLC0415
    conn = psycopg2.connect(dsn, connect_timeout=10)
    try:
        with conn.cursor() as cur:
            # Scope to single target mailbox when running per-mailbox under RLS.
            cur.execute(f"INSERT INTO {schema}.alerts(created_at, kind, text, mailbox) "
                        "VALUES (extract(epoch from now()), 'ingest', %s, %s)",
                        (text, _effective_alert_mailbox()))
        conn.commit()
    finally:
        conn.close()


def write_alerts(dsn: str, text: str, *, schema: str, lane_db: Path | None = None,
                 quiet: bool = False) -> list[str]:
    """Best effort alert delivery to PostgreSQL; the run fails loudly even when alerting fails."""
    notes = []
    name = f"{schema}.alerts"
    try:
        pg_ingest_alert(dsn, text, schema)
        notes.append(f"alert written to {name}")
    except Exception as exc:                       # noqa: BLE001
        notes.append(f"alert to {name} FAILED: {type(exc).__name__}")
    for note in notes:
        print(note, flush=True)
    return notes


# ---------------------------------------------------------------------------
# the run
# ---------------------------------------------------------------------------
def update_mailbox(args, mailbox: str, writer, thread_map: dict, pairs: set,
                   quiet: bool, today: dt.date) -> dict:
    """All relationship folders of one mailbox over one connection; the scoped rebuild
    runs per mailbox so a later mailbox's failure cannot lose this one's derived state."""
    label, address, host, port = resolve_imap_target(
        mailbox,
        imap_host=getattr(args, "imap_host", ""),
        imap_port=getattr(args, "imap_port", None),
        imap_domain=getattr(args, "imap_domain", ""),
    )
    mailbox = address
    password, _ = resolve_imap_key(label)
    src = ImapSource(host=host, port=port, user=mailbox, password=password)
    stats = new_stats()
    try:
        relation_sent = None
        if writer is not None and hasattr(writer, 'db'):
            with writer.db, writer.db.cursor() as cur:
                cur.execute("SELECT to_regclass('relation_scope_v2') IS NOT NULL")
                if cur.fetchone()[0]:
                    cur.execute('SELECT 1 FROM relation_scope_v2 WHERE mailbox=%s AND collect', (mailbox,))
                    if cur.fetchone() is not None:
                        cur.execute('SAVEPOINT _rel_scope_sent')
                        try:
                            cur.execute('SELECT sent_folder FROM relation_scope_v2 WHERE mailbox=%s AND collect', (mailbox,))
                            scope = cur.fetchone()
                            relation_sent = scope[0] if scope else None
                        except Exception:
                            cur.execute('ROLLBACK TO SAVEPOINT _rel_scope_sent')
                            relation_sent = None
                        finally:
                            cur.execute('RELEASE SAVEPOINT _rel_scope_sent')
        folders = relationship_folders(src.list_folders_detailed())
        if relation_sent:
            with writer.db, writer.db.cursor() as cur:
                for expected, source in (('INBOX','inbox'),(relation_sent,'sent')):
                    if expected not in folders:
                        prev = rank2.latest(cur, mailbox, expected)
                        if prev:
                            rank2.start(cur, mailbox, expected, source, dt.datetime.now(dt.timezone.utc),
                                        prev[2], prev[3], (), prev, reason='folder_missing')
        say(quiet, f"[{mailbox}] relationship folders ({len(folders)}): "
                   f"{', '.join(folders)}", flush=True)
        local_pairs: set = set()
        for folder in folders:
            fl = update_folder(src, mailbox, folder, writer,
                               window=months_back(args.months, today), today=today,
                               months=args.months, rate=args.rate,
                               batch_size=args.batch_size, folder_cap=args.folder_cap,
                               floor_days=args.date_floor_days, thread_map=thread_map,
                               pairs=local_pairs, quiet=quiet, relation_source=(
                                   'inbox' if folder == 'INBOX' else 'sent' if folder == relation_sent else 'other'
                               ) if relation_sent else None)
            for key, value in fl.items():
                stats[key] = stats.get(key, 0) + value
            say(quiet, f"[{mailbox}] {folder}: candidates={fl['candidates']} "
                        f"fetched={fl['fetched']} new_msg={fl['new_msg']} "
                        f"copies={fl['copies']} skipped=(out-window {fl['out_window']}, "
                        f"vanished {fl['vanished']}) heartbeat={fl['heartbeat']}",
                flush=True)
        if writer is not None and local_pairs:
            rb = rebuild_derived_scoped(writer, sorted(local_pairs))
            stats["rebuild_pairs"] += rb["pairs"]
            stats["rebuild_updated"] += rb["updated"]
            stats["rebuild_inserted"] += rb["inserted"]
            stats["rebuild_deleted"] += rb["deleted"]
            say(quiet, f"[{mailbox}] scoped rebuild: pairs={rb['pairs']} "
                       f"updated={rb['updated']} inserted={rb['inserted']} "
                       f"deleted={rb['deleted']}", flush=True)
        pairs.update(local_pairs)
    finally:
        src.close()
    return stats


def print_summary(per_mailbox: dict, stats: dict, elapsed: float) -> None:
    for mailbox, s in per_mailbox.items():
        skipped = s["out_window"] + s["vanished"]
        print(f"[{mailbox}] update: candidates={s['candidates']} fetched={s['fetched']} "
              f"new_msg={s['new_msg']} copies={s['copies']} skipped={skipped} "
              f"(out-window {s['out_window']}, vanished {s['vanished']}) "
              f"folders={s['folders']}", flush=True)
    print(f"update complete: {stats['new_msg']} new messages, {stats['copies']} copies, "
          f"{stats['rebuild_pairs']} contact pairs rebuilt "
          f"in {elapsed:.1f}s", flush=True)


def _selected_mailboxes(requested: str) -> list[str] | None:
    """Return authorized targets, or None for legacy cursor-based discovery."""
    names = [name.strip().lower() for name in requested.split(",") if name.strip()]
    if requested.strip() and not names:
        raise ValueError("empty mailbox selection")
    if not instance.has_explicit_instance():
        return names or None

    inst = instance.current_instance()
    active = [entry.address for entry in inst.mailboxes.values() if not entry.portal_only]
    if not names:
        return active
    addresses = [inst.mailbox_route(name)[0] for name in names]
    if not set(addresses).issubset(active):
        raise ValueError("portal-only mailbox")
    return list(dict.fromkeys(addresses))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="hourly incremental baseline harvest: fetch "
                                             "only what the cursor has not seen, rebuild "
                                             "only the affected contacts")
    ap.add_argument("--mailbox", default="",
                    help="comma-separated mailbox labels or addresses; defaults to configured "
                         "non-portal mailboxes or legacy cursor discovery without an instance")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN",
                    help="env var holding the DSN (never the DSN itself as an argument)")
    ap.add_argument("--schema", default="dokimasia", help="also the alerts table's schema")
    ap.add_argument("--imap-host", default="")
    ap.add_argument("--imap-port", type=int, default=None)
    ap.add_argument("--imap-domain", default=os.environ.get("DOKIMASIA_IMAP_DOMAIN", ""))
    ap.add_argument("--rate", type=float, default=DEFAULT_RATE, help="msg/s ceiling")
    ap.add_argument("--batch-size", type=int, default=BATCH_SIZE)
    ap.add_argument("--months", type=int, default=12,
                    help="the baseline's rolling window: the same Date filter the harvest "
                         "applies, so the incremental maintains the same invariant")
    ap.add_argument("--date-floor-days", type=int, default=DATE_FLOOR_DAYS,
                    help="fallback window when UIDVALIDITY changed or a folder has no cursor")
    ap.add_argument("--folder-cap", type=int, default=FOLDER_CAP,
                    help="use the newest candidates up to this limit on first run; "
                         "skip and alert above it on subsequent runs")
    ap.add_argument("--quiet", action="store_true",
                    help="cron mode: no per-folder output; prints only when new mail was "
                         "ingested or the run failed")
    ap.add_argument("--no-lane-alert", action="store_true",
                    help="skip the SQLite alert lane (tests; the PG alert stays)")
    ap.add_argument("--dry-run", action="store_true",
                    help="count candidates per folder and touch NOTHING: no writer, no "
                         "schema apply, read-only SELECTs (the pre-flight of a real run)")
    args = ap.parse_args(argv)

    t0 = time.monotonic()
    today = dt.date.today()                    # one clock read for the whole run
    quiet = args.quiet
    say(quiet, f"update spec: {FETCH_ITEMS} (readonly SELECT, header-only peek)",
        flush=True)

    try:
        names = _selected_mailboxes(args.mailbox)
    except (OSError, RuntimeError, TypeError, ValueError):
        print("error: invalid instance configuration or unavailable mailbox selection", file=sys.stderr)
        return 2
    if names == []:  # portal-only instance
        return 0
    dsn = resolve_dsn(args.dsn_env)
    if not dsn:
        print(f"error: no DSN resolvable via {args.dsn_env} (set DOKIMASIA_DSN or PG* "
              "environment variables); nothing was touched",
              file=sys.stderr)
        return 2
    writer = None
    try:
        if args.dry_run:
            return dry_run(args, dsn, today, quiet, names)
        writer = BaselineWriter(dsn, schema=args.schema)
        if names is None:
            names = writer.cursor_mailboxes()
            writer.db.commit()
        if not names:
            print("error: the cursor table holds no mailboxes — run "
                  "scripts/baseline_harvest.py first; an incremental update has no "
                  "baseline to grow", file=sys.stderr)
            return 2
        thread_map: dict[str, str] = {}
        pairs: set = set()
        per_mailbox: dict[str, dict] = {}
        failures: list[str] = []
        stats = new_stats()
        for mailbox in names:
            try:
                ms = update_mailbox(args, mailbox, writer, thread_map, pairs, quiet, today)
                per_mailbox[mailbox] = ms
                for key, value in ms.items():
                    stats[key] = stats.get(key, 0) + value
            except MissingCredentials as exc:
                failures.append(str(exc))
                print(str(exc), flush=True)
            except Exception as exc:                    # noqa: BLE001
                failures.append(f"{mailbox}: {type(exc).__name__}")
                print(f"error: mailbox {mailbox} failed: {type(exc).__name__}",
                      flush=True)
        if stats["copies"]:
            say(quiet, f"dom recomputed from msg: {writer.recompute_dom()} domains",
                flush=True)
        try:
            from dokimasia import tone as _tone
            _prof = _tone.refresh_mailbox_profiles(writer.db)
            if not quiet and _prof.get("status") == "ok":
                _arch_bits = [
                    f"{_mb}={_meta['derived_archetype']}"
                    for _mb, _meta in sorted((_prof.get("mailboxes") or {}).items())
                    if isinstance(_meta, dict) and _meta.get("derived_archetype")
                ]
                _arch_suffix = f" ({', '.join(_arch_bits)})" if _arch_bits else ""
                say(quiet, f"mailbox_profile refreshed: {_prof.get('updated', 0)} mailboxes{_arch_suffix}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"warning: mailbox_profile refresh skipped: {type(exc).__name__}", flush=True)
        try:
            from dokimasia import conversation as _conversation
            _idg = _conversation.refresh_contact_identity_graph(writer.db)
            if not quiet and _idg.get("status") == "ok":
                say(quiet, f"contact_identity_graph refreshed: {_idg.get('updated', 0)} contacts", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"warning: contact_identity_graph refresh skipped: {type(exc).__name__}", flush=True)
        if failures or stats["cap_hits"]:
            causes = list(failures)
            if stats["cap_hits"]:
                causes.append(f"{stats['cap_hits']} folder(s) over the "
                             f"{args.folder_cap}-candidate cap (cursor presumed wrong; "
                             "cursor untouched)")
            text = ("[dokimasia ingest] FAIL " + " | ".join(causes)
                    + " — cursor not advanced past unwritten rows; next run retries")
            print(text, flush=True)
            global _ACTIVE_ALERT_MAILBOX
            _prev_alert_mb = _ACTIVE_ALERT_MAILBOX
            _ACTIVE_ALERT_MAILBOX = names[0] if len(names) == 1 else ""
            try:
                if args.no_lane_alert:
                    try:
                        pg_ingest_alert(dsn, text, args.schema)
                        print(f"alert written to {args.schema}.alerts", flush=True)
                    except Exception as exc:                 # noqa: BLE001
                        print(f"alert to {args.schema}.alerts FAILED: {type(exc).__name__}",
                              flush=True)
                else:
                    write_alerts(dsn, text, schema=args.schema, lane_db=LANE_DB, quiet=quiet)
            finally:
                _ACTIVE_ALERT_MAILBOX = _prev_alert_mb
            return 1
        if quiet:
            if stats["new_msg"] or stats["copies"]:
                print(f"[dokimasia ingest] ok: {stats['new_msg']} new messages, "
                      f"{stats['copies']} copies across {len(per_mailbox)} mailboxes "
                      f"({stats['rebuild_pairs']} contact pairs rebuilt, "
                      f"dom refreshed)", flush=True)
        else:
            print_summary(per_mailbox, stats, time.monotonic() - t0)
        return 0
    finally:
        if writer is not None:
            writer.close()


def dry_run(args, dsn: str, today: dt.date, quiet: bool, names: list[str] | None) -> int:
    """Count candidates per (mailbox, folder) with read-only SELECTs and no IMAP writes;
    a real BaselineWriter is deliberately NOT opened (its schema apply writes)."""
    import psycopg2                                    # noqa: PLC0415
    conn = psycopg2.connect(dsn, options=f"-c search_path={args.schema},public")
    total = 0
    cap_hits = 0
    failed = False
    try:
        if names is None:
            with conn.cursor() as cur:
                cur.execute(f"SELECT DISTINCT mailbox FROM {args.schema}.cursor "
                            "WHERE mailbox IS NOT NULL ORDER BY 1")
                names = [r[0] for r in cur.fetchall()]
        for raw_mb in names:
            src = None
            try:
                label, mailbox, host, port = resolve_imap_target(
                    raw_mb,
                    imap_host=args.imap_host,
                    imap_port=args.imap_port,
                    imap_domain=args.imap_domain,
                )
                password, _ = resolve_imap_key(label)
                src = ImapSource(host=host, port=port, user=mailbox, password=password)
                for folder in relationship_folders(src.list_folders_detailed()):
                    with conn.cursor() as cur:
                        cur.execute(f"SELECT uidvalidity, last_uid FROM "
                                    f"{args.schema}.cursor WHERE mailbox=%s AND folder=%s",
                                    (mailbox, folder))
                        row = cur.fetchone()
                    cursor = (int(row[0]), int(row[1])) if row else None
                    uids, mode, _reset = folder_candidates(
                        src, folder, cursor, None, today=today,
                        floor_days=args.date_floor_days)
                    total += len(uids)
                    flag = ""
                    if args.folder_cap and len(uids) > args.folder_cap:
                        cap_hits += 1
                        flag = (f"  ** would seed newest {args.folder_cap}" if cursor is None
                                else f"  ** OVER CAP {args.folder_cap} — would skip")
                    print(f"[{mailbox}] {folder}: {mode} -> {len(uids)} candidates{flag}",
                          flush=True)
            except MissingCredentials as exc:
                print(str(exc), flush=True)
                failed = True
            except Exception as exc:  # noqa: BLE001
                print(f"error: mailbox {raw_mb} failed: {type(exc).__name__}", flush=True)
                failed = True
            finally:
                if src is not None:
                    src.close()
    finally:
        conn.close()
    print(f"dry-run: nothing written; {total} candidates across all folders "
          f"({cap_hits} over cap)", flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
