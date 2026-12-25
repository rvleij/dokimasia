#!/usr/bin/env python3
r"""Fase B2/B3: --rebuild-derived — recompute dokimasia.contact and dokimasia.dom from the
stored msg + msg_copy + msg_recip rows. No IMAP, no re-fetch: since Fase B3 every counter
that CAN be derived IS derived, and out_n is one of them.

Derived (pure facts of the stored rows):
  in_n     — distinct Message-IDs per (mailbox, sender) with a copy whose folder_class is
             inbox/archive/other: a genuine relation sighting.
  in_junk  — distinct Message-IDs with a junk copy in that mailbox (behavioural evidence;
             never a relation).
  in_trash — distinct Message-IDs with a trash copy in that mailbox (behavioural evidence;
             never a relation).
  out_n    — distinct Message-IDs per (mailbox, recipient address) with a copy whose
             folder_class is sent/draft AND a msg_recip row for that address (Fase B3: the
             recipients of sent mail are stored in plain text). The reply in Sent is the
             proof of the relation. One deliberate exclusion, mirroring the harvest's
             bucket rule: a mid that ALSO has a genuine in-bucket copy (inbox/archive/
             other) in the SAME mailbox credits nobody outbound — a received mail that a
             client duplicated into Sent is not an outbound reply. (The junk/trash
             exclusion needs no condition here: a sent/draft copy can never be junk/trash.)
  first_seen / last_seen — over stored sightings: sender copies for the in-side, the
             addressed copies' sent_at for out-only rows.
  dom (per row) — the stored from_dom of the address's sender mails, for out-only rows the
             address's own registrable domain; the dom TABLE is recomputed wholesale from
             msg and stays global (registrable-domain counts are not per mailbox).

Junk/trash never count towards in_n/out_n. The legacy rel_effective view retains its
replied alias for compatibility (replied = out_n>0), not as proof of a Sent reply.
This script only fills the raw facts. Idempotent: a second run
reads its own output and writes it back unchanged. Everything happens in ONE transaction (a
crash leaves the previous state standing). msg, msg_copy, msg_recip, cursor, the ledger
tables and the daemon are never touched, and no network connection beyond PostgreSQL is
opened. B2 note kept for history: the very first B2 run rekeyed contact from the old global
(addr) schema and archived the legacy rows in contact_pre_b2 — with out_n now derived from
msg_recip (backfilled by scripts/baseline_harvest.py --backfill-recipients) the derivation
is a superset of what that preserve-era state held (49 out-only addresses included).
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from baseline_harvest import BaselineWriter, registrable_domain  # noqa: E402

# The rebuild does its work in one tx:
# 1. archive nothing-yet-known mailboxes out of the legacy rows (first B2 run only),
# 2. wipe + re-derive contact from msg_copy x msg (+ msg_recip for out_n, Fase B3),
# 3. key contact (mailbox, addr) if the legacy (addr) key is still in place,
# 4. recompute dom wholesale from msg (global, unchanged semantics),
# all committed atomically.
DERIVE_SQL = (
    # sender sightings: every stored copy joined to its Message-ID's sender facts;
    # out sightings: msg_recip rows joined to their copies' sent/draft folders, the
    # client-duplicate suppression NOT-EXISTS mirrors contact_deltas' bucket rule
    "WITH sender AS ("
    "  SELECT c.mailbox, m.mid, m.from_addr AS addr, m.sent_at, m.from_dom, "
    "         (c.folder_class IN ('inbox','archive','other')) AS genuine, "
    "         (c.folder_class = 'junk') AS is_junk, "
    "         (c.folder_class = 'trash') AS is_trash "
    "  FROM msg_copy c JOIN msg m ON m.mid = c.mid WHERE m.from_addr <> ''), "
    "outm AS (SELECT DISTINCT c.mailbox, r.addr, c.mid "
    "  FROM msg_recip r JOIN msg_copy c ON c.mailbox = r.mailbox AND c.mid = r.mid "
    "  WHERE c.folder_class IN ('sent','draft') "
    "    AND NOT EXISTS (SELECT 1 FROM msg_copy i WHERE i.mailbox = c.mailbox "
    "                    AND i.mid = c.mid AND i.folder_class IN ('inbox','archive','other'))), "
    "outn AS (SELECT o.mailbox, o.addr, count(*) AS out_n, min(m.sent_at) AS first_seen, "
    "         max(m.sent_at) AS last_seen "
    "  FROM outm o JOIN msg m ON m.mid = o.mid GROUP BY o.mailbox, o.addr), "
    "ev AS (SELECT mailbox, addr, "
    "  count(DISTINCT mid) FILTER (WHERE genuine) AS in_n, "
    "  count(DISTINCT mid) FILTER (WHERE is_junk) AS in_junk, "
    "  count(DISTINCT mid) FILTER (WHERE is_trash) AS in_trash, "
    "  min(sent_at) AS first_seen, max(sent_at) AS last_seen, min(from_dom) AS dom "
    "  FROM sender GROUP BY mailbox, addr) "
    "SELECT ev.mailbox, ev.addr, ev.dom, 'onbekend' AS kind, 'harvest' AS kind_source, "
    "       ev.first_seen, ev.last_seen, ev.in_n, COALESCE(o.out_n, 0) AS out_n, "
    "       ev.in_junk, ev.in_trash "
    "FROM ev LEFT JOIN outn o ON o.mailbox = ev.mailbox AND o.addr = ev.addr "
    "UNION ALL "
    "SELECT o.mailbox, o.addr, NULL, 'onbekend', 'harvest', "
    "       o.first_seen, o.last_seen, 0, o.out_n, 0, 0 "
    "FROM outn o "
    "WHERE NOT EXISTS (SELECT 1 FROM ev WHERE ev.mailbox = o.mailbox AND ev.addr = o.addr)",
    "TRUNCATE dom",
    "INSERT INTO dom (dom, first_seen, last_seen, n) "
    "SELECT from_dom, min(sent_at), max(sent_at), count(*) FROM msg "
    "WHERE from_dom <> '' GROUP BY from_dom",
)

# Fase F5a: the SCOPED counterpart — recompute the derived counters of ONLY the contacts
# whose derivation the newly-written copies can change, instead of full-rebuilding ~1.5k
# contacts every hour. Same facts, same CTEs as DERIVE_SQL, restricted to the affected
# (mailbox, addr) pairs; the pair closure is exact (no derivation change is possible
# outside it): every counter flows through either the sender of a written copy's mid or a
# msg_recip address of that mid — including the decrements, because out_n's client-duplicate
# suppression is re-evaluated per pair.
#
# Deliberate difference from the FULL rebuild: scoped PRESERVES every column the derivation
# does not own (kind, kind_source, approved_by, approved_at, reply_rate, initiations, ...).
# The full rebuild resets kind to 'onbekend' by design — that was right BEFORE Fase C1
# classified and Fase E approved; running it today would wipe the label layer. Scoped only
# ever touches in_n/out_n/in_junk/in_trash/first_seen/last_seen/dom.
_NO_EVIDENCE = (
    "EXISTS (SELECT 1 FROM {s}_sd_aff a WHERE a.mailbox = c.mailbox AND a.addr = c.addr) "
    "AND NOT EXISTS (SELECT 1 FROM {s}_sd_derived s "
    "                 WHERE s.mailbox = c.mailbox AND s.addr = c.addr)"
)
SCOPED_SQL = (
    # the (mailbox, mid) pairs whose copies this run wrote
    "CREATE TEMP TABLE {s}_sd_written ON COMMIT DROP AS "
    "SELECT DISTINCT u.mailbox, u.mid FROM unnest(%(mailboxes)s::text[], %(mids)s::text[]) "
    "AS u(mailbox, mid)",
    # the affected contact pairs: senders of those mids + all their stored recipients
    "CREATE TEMP TABLE {s}_sd_aff ON COMMIT DROP AS "
    "SELECT w.mailbox, m.from_addr AS addr FROM {s}_sd_written w "
    "JOIN msg m ON m.mid = w.mid WHERE m.from_addr <> '' "
    "UNION "
    "SELECT w.mailbox, r.addr FROM {s}_sd_written w JOIN msg_recip r ON r.mailbox = w.mailbox AND r.mid = w.mid",
    # the same derivation as DERIVE_SQL, restricted to the affected pairs
    "CREATE TEMP TABLE {s}_sd_derived ON COMMIT DROP AS "
    "WITH sender AS ("
    "  SELECT c.mailbox, m.mid, m.from_addr AS addr, m.sent_at, m.from_dom, "
    "         (c.folder_class IN ('inbox','archive','other')) AS genuine, "
    "         (c.folder_class = 'junk') AS is_junk, "
    "         (c.folder_class = 'trash') AS is_trash "
    "  FROM msg_copy c JOIN msg m ON m.mid = c.mid "
    "  JOIN {s}_sd_aff a ON a.mailbox = c.mailbox AND a.addr = m.from_addr "
    "  WHERE m.from_addr <> ''), "
    "outm AS (SELECT DISTINCT c.mailbox, r.addr, c.mid "
    "  FROM msg_recip r JOIN msg_copy c ON c.mailbox = r.mailbox AND c.mid = r.mid "
    "  JOIN {s}_sd_aff a ON a.mailbox = c.mailbox AND a.addr = r.addr "
    "  WHERE c.folder_class IN ('sent','draft') "
    "    AND NOT EXISTS (SELECT 1 FROM msg_copy i WHERE i.mailbox = c.mailbox "
    "                    AND i.mid = c.mid AND i.folder_class IN ('inbox','archive','other'))), "
    "outn AS (SELECT o.mailbox, o.addr, count(*) AS out_n, min(m.sent_at) AS first_seen, "
    "         max(m.sent_at) AS last_seen "
    "  FROM outm o JOIN msg m ON m.mid = o.mid GROUP BY o.mailbox, o.addr), "
    "ev AS (SELECT mailbox, addr, "
    "  count(DISTINCT mid) FILTER (WHERE genuine) AS in_n, "
    "  count(DISTINCT mid) FILTER (WHERE is_junk) AS in_junk, "
    "  count(DISTINCT mid) FILTER (WHERE is_trash) AS in_trash, "
    "  min(sent_at) AS first_seen, max(sent_at) AS last_seen, min(from_dom) AS dom "
    "  FROM sender GROUP BY mailbox, addr) "
    "SELECT ev.mailbox, ev.addr, ev.dom, ev.first_seen, ev.last_seen, ev.in_n, "
    "       COALESCE(o.out_n, 0) AS out_n, ev.in_junk, ev.in_trash "
    "FROM ev LEFT JOIN outn o ON o.mailbox = ev.mailbox AND o.addr = ev.addr "
    "UNION ALL "
    "SELECT o.mailbox, o.addr, NULL, o.first_seen, o.last_seen, 0, o.out_n, 0, 0 "
    "FROM outn o "
    "WHERE NOT EXISTS (SELECT 1 FROM ev WHERE ev.mailbox = o.mailbox AND ev.addr = o.addr)",
    # 1. existing rows: only the derived columns move, everything else is preserved
    "UPDATE contact c SET in_n = s.in_n, out_n = s.out_n, in_junk = s.in_junk, "
    "in_trash = s.in_trash, first_seen = s.first_seen, last_seen = s.last_seen, "
    "dom = COALESCE(s.dom, c.dom) "
    "FROM {s}_sd_derived s WHERE c.mailbox = s.mailbox AND c.addr = s.addr",
    # 2. pairs with evidence but no row yet: a brand-new contact, unclassified by definition
    "INSERT INTO contact (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, "
    "in_n, out_n, in_junk, in_trash) "
    "SELECT s.mailbox, s.addr, s.dom, 'onbekend', 'harvest', s.first_seen, s.last_seen, "
    "s.in_n, s.out_n, s.in_junk, s.in_trash "
    "FROM {s}_sd_derived s WHERE NOT EXISTS ("
    "  SELECT 1 FROM contact c WHERE c.mailbox = s.mailbox AND c.addr = s.addr)",
    # 3. A client duplicate can invalidate the last outbound credit. Clear stale
    #    counters, then remove only unlabelled harvest rows via the restricted view.
    "UPDATE contact c SET in_n=0, out_n=0, in_junk=0, in_trash=0 "
    "WHERE (in_n, out_n, in_junk, in_trash) IS DISTINCT FROM (0,0,0,0) AND " + _NO_EVIDENCE,
    "DELETE FROM contact_harvest_cleanup c WHERE " + _NO_EVIDENCE,
)


def rebuild_derived_scoped(writer: BaselineWriter, written: list[tuple[str, str]]) -> dict:
    """Recompute the derived counters of ONLY the contacts the `written` copies can change.

    `written` is the (mailbox, mid) list of copies a run just stored (typically
    scripts/baseline_update.py's per-run pair set). One transaction; a crash leaves the
    previous state standing; msg, msg_copy, msg_recip, cursor and every daemon table are
    untouched. Returns the touched/inserted/deleted counts plus the pair count.

    Equivalence with the full rebuild is the contract: for every affected pair the seven
    derived columns after this call equal what `rebuild_derived` would produce — with the
    ONE documented difference that kind/kind_source/approvals survive (the full rebuild
    predates Fase C1/E and resets them by design).
    """
    if not written:
        return {"pairs": 0, "updated": 0, "inserted": 0, "deleted": 0}
    mailboxes = [m for m, _mid in written]
    mids = [mid for _m, mid in written]
    out = {"pairs": 0, "updated": 0, "inserted": 0, "deleted": 0}
    cur = writer.db.cursor()
    try:
        for statement in SCOPED_SQL:
            cur.execute(statement.replace("{s}", writer.schema),
                        {"mailboxes": mailboxes, "mids": mids})
            if statement.startswith("UPDATE contact"):
                out["updated"] += cur.rowcount
            elif statement.startswith("INSERT INTO contact"):
                out["inserted"] = cur.rowcount
            elif statement.startswith("DELETE FROM contact_harvest_cleanup"):
                out["deleted"] = cur.rowcount
        cur.execute(f"SELECT count(*) FROM {writer.schema}_sd_aff")
        out["pairs"] = int(cur.fetchone()[0])
        # out-only rows carry no sender sighting: their dom is the address's own
        # registrable domain (same backfill as the full rebuild; the column is NOT NULL
        # in spirit and must never stay NULL)
        cur.execute(f"SELECT c.mailbox, c.addr FROM contact c "
                    f"JOIN {writer.schema}_sd_aff a ON a.mailbox = c.mailbox "
                    "AND a.addr = c.addr WHERE c.dom IS NULL")
        nulls = [(registrable_domain(addr.rsplit("@", 1)[-1] if "@" in addr else ""),
                  mailbox, addr) for mailbox, addr in cur.fetchall()]
        if nulls:
            cur.executemany("UPDATE contact SET dom = %s "
                            "WHERE mailbox = %s AND addr = %s", nulls)
        writer.db.commit()
    except Exception:
        writer.db.rollback()
        raise
    finally:
        # temp tables are ON COMMIT DROP, but a rollback keeps them: clear both ways
        try:
            for tbl in ("_sd_written", "_sd_aff", "_sd_derived"):
                cur.execute(f"DROP TABLE IF EXISTS {writer.schema}{tbl}")
            writer.db.commit()
        except Exception:
            writer.db.rollback()
        cur.close()
    return out


def rebuild_derived(writer: BaselineWriter) -> dict:
    """One atomic rebuild pass. Returns the after-state for the acceptance report.

    out_n provenance (Fase B3): DERIVED from msg_recip x msg_copy — the rows the harvest
    (and --backfill-recipients) stored. A rebuild never invents, never preserves: an
    address with no sent/draft copy holding it derives out_n=0, whatever a previous state
    said. out-only rows (never a sender sighting) still make a contact row: they carry the
    outbound half and their own first/last seen from the copies' sent_at.
    """
    cur = writer.db.cursor()
    try:
        t_contact, t_dom = writer._t("contact"), writer._t("dom")
        # the legacy global key, if still present: (addr)-only PRIMARY KEY
        cur.execute("SELECT c.conname, pg_get_constraintdef(c.oid) FROM pg_constraint c "
                    f"WHERE c.conrelid = '{writer.schema}.contact'::regclass "
                    "AND c.contype = 'p'")
        pkey = cur.fetchone()
        legacy_key = bool(pkey) and pkey[1] != "PRIMARY KEY (mailbox, addr)"

        cur.execute(f"DELETE FROM {t_contact}")
        if legacy_key:                          # drop the (addr)-key BEFORE the insert: derived
            cur.execute(f"ALTER TABLE {t_contact}"   # rows collide on addr across mailboxes
                        f" DROP CONSTRAINT \"{pkey[0]}\"")
        cur.execute(f"INSERT INTO {t_contact} (mailbox, addr, dom, kind, kind_source, "
                    "first_seen, last_seen, in_n, out_n, in_junk, in_trash) "
                    + DERIVE_SQL[0])
        # out-only rows carry no sender sighting: their dom is the address's own
        # registrable domain (features.registrable_domain is the one shared definition,
        # and the column must never stay NULL)
        cur.execute(f"SELECT mailbox, addr FROM {t_contact} WHERE dom IS NULL")
        nulls = [(registrable_domain(addr.rsplit("@", 1)[-1] if "@" in addr else ""),
                  mailbox, addr) for mailbox, addr in cur.fetchall()]
        if nulls:
            cur.executemany(f"UPDATE {t_contact} SET dom = %s "
                            "WHERE mailbox = %s AND addr = %s", nulls)
        cur.execute(f"SELECT count(*) FROM {t_contact} WHERE dom IS NULL")
        stuck_null = int(cur.fetchone()[0])
        if stuck_null:                        # unparseable address (no '@/domain'): honest
            cur.execute(f"UPDATE {t_contact} SET dom = '' WHERE dom IS NULL")
            print(f"warning: {stuck_null} contact rows got an empty dom (unparseable "
                  "address)", flush=True)
        if legacy_key:                          # rows are in: mailbox is NOT NULL everywhere now
            cur.execute(f"ALTER TABLE {t_contact} ALTER COLUMN mailbox SET NOT NULL")
            cur.execute(f"ALTER TABLE {t_contact} ADD CONSTRAINT "
                        f"{writer.schema}_contact_pkey PRIMARY KEY (mailbox, addr)")
            cur.execute(f"CREATE INDEX IF NOT EXISTS contact_addr ON {t_contact}(addr)")
        for statement in DERIVE_SQL[1:]:
            cur.execute(statement.replace("TRUNCATE dom", f"TRUNCATE {t_dom}")
                               .replace("INSERT INTO dom ", f"INSERT INTO {t_dom} "))
        writer.db.commit()
    except Exception:
        writer.db.rollback()
        raise
    finally:
        cur.close()
    return snapshot(writer)


def relation_report(writer: BaselineWriter) -> None:
    """The acceptance numbers that make the relation real: out_n>0 and two-way per mailbox,
    plus the top 10 contacts by out_n."""
    cur = writer.db.cursor()
    t_contact = writer._t("contact")
    cur.execute(f"SELECT mailbox, count(*) FILTER (WHERE out_n > 0), "
                f"count(*) FILTER (WHERE in_n > 0 AND out_n > 0) "
                f"FROM {t_contact} GROUP BY 1 ORDER BY 1")
    print("contacts with outbound observations (including drafts; not replies):")
    for mailbox, out_more, two_way in cur.fetchall():
        print(f"  {mailbox}: out_n>0={out_more} two-way={two_way}")
    cur.execute(f"SELECT mailbox, addr, in_n, out_n FROM {t_contact} "
                "WHERE out_n > 0 ORDER BY out_n DESC, mailbox, addr LIMIT 10")
    print("top 10 by out_n:")
    for mailbox, addr, in_n, out_n in cur.fetchall():
        print(f"  {mailbox} {addr}: out_n={out_n} in_n={in_n}")
    cur.close()


def leak_report(writer: BaselineWriter, t_contact: str) -> None:
    """The leak the old (addr)-only schema hid: per mailbox, which of its addresses are
    known ONLY there and which also exist in another mailbox's container."""
    cur = writer.db.cursor()
    cur.execute(f"SELECT mailbox, count(*) FILTER (WHERE others = 0), "
                f"count(*) FILTER (WHERE others > 0) FROM ("
                f"  SELECT mailbox, count(*) OVER (PARTITION BY addr) - 1 AS others"
                f"  FROM (SELECT DISTINCT mailbox, addr FROM {t_contact}) d) y "
                "GROUP BY mailbox ORDER BY 1")
    for mailbox, solo, shared in cur.fetchall():
        print(f"  {mailbox}: known-ONLY-here={solo} also-known-elsewhere={shared}")
    cur.execute(f"SELECT count(*) FROM (SELECT addr FROM {t_contact} GROUP BY addr "
                "HAVING count(DISTINCT mailbox) = 1)")
    solo_total = int(cur.fetchone()[0])
    cur.execute(f"SELECT count(*) FROM (SELECT addr FROM {t_contact} GROUP BY addr "
                "HAVING count(DISTINCT mailbox) > 1)")
    print(f"addresses known to exactly ONE mailbox: {solo_total}; "
          f"to 2+ mailboxes: {int(cur.fetchone()[0])}")
    cur.close()


def snapshot(writer: BaselineWriter) -> dict:
    """Table shape after (or before) a rebuild, for the before/after prints."""
    cur = writer.db.cursor()
    out = {}
    cur.execute(f"SELECT count(*) FROM {writer._t('msg')}")
    out["msg"] = int(cur.fetchone()[0])
    cur.execute(f"SELECT count(*) FROM {writer._t('msg_copy')}")
    out["msg_copy"] = int(cur.fetchone()[0])
    cur.execute(f"SELECT count(*) FROM {writer._t('contact')}")
    out["contact"] = int(cur.fetchone()[0])
    cur.execute(f"SELECT count(*) FROM {writer._t('msg_recip')}")
    out["msg_recip"] = int(cur.fetchone()[0])
    cur.execute(f"SELECT count(*) FROM {writer._t('dom')}")
    out["dom"] = int(cur.fetchone()[0])
    cur.close()
    return out


def print_report(writer: BaselineWriter, before: dict, after: dict) -> None:
    cur = writer.db.cursor()
    t_contact = writer._t("contact")
    cur.execute(f"SELECT mailbox, count(*) FROM {t_contact} GROUP BY 1 ORDER BY 1")
    per_mailbox = cur.fetchall()
    cur.close()
    total = sum(n for _m, n in per_mailbox)
    carried = (before["msg"] == after["msg"] and before["msg_copy"] == after["msg_copy"]
               and before["msg_recip"] == after["msg_recip"])
    print("after: msg=%(msg)s msg_copy=%(msg_copy)s contact=%(contact)s dom=%(dom)s" % after)
    print(f"msg/msg_copy/msg_recip untouched: {'yes' if carried else 'NO'} "
          f"({before['msg']}/{before['msg_copy']}/{before['msg_recip']} carried over exactly)")
    print(f"contact now: {total} rows across {len(per_mailbox)} mailboxes "
          f"(was {before['contact']} before the rebuild)")
    for mailbox, n in per_mailbox:
        print(f"  {mailbox}: {n}")
    print("per-mailbox leak (the old schema's silent floor):")
    leak_report(writer, t_contact)
    relation_report(writer)
    cur = writer.db.cursor()
    cur.execute("SELECT mailbox, folder_class, count(*) FROM msg_copy GROUP BY 1, 2 "
                "ORDER BY 1, 2")
    print("copies per folder_class:")
    for mailbox, cls, n in cur.fetchall():
        print(f"  {mailbox} {cls}: {n}")
    # behavioural-only addresses: known via junk and/or trash, no relation evidence at all
    cur.execute(f"SELECT mailbox, count(*) FROM {t_contact} WHERE in_n = 0 AND out_n = 0 "
                "AND (in_junk > 0 OR in_trash > 0) GROUP BY 1 ORDER BY 1")
    only_policy = cur.fetchall()
    cur.close()
    print("addresses known ONLY via junk/trash (behavioural evidence, not relations):")
    for mailbox, n in only_policy:
        print(f"  {mailbox}: {n}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="recompute contact and dom from the stored "
                                             "msg + msg_copy + msg_recip rows (no IMAP, no "
                                             "re-fetch)")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN",
                    help="env var holding the DSN (never the DSN itself as an argument)")
    ap.add_argument("--schema", default="dokimasia", help="only used by tests")
    ap.add_argument("--archive-table", default=None,
                    help="create <this> table as a snapshot of the legacy global rows "
                         "before the rekey (first B2 run on the live database)")
    args = ap.parse_args(argv)
    if args.archive_table and not re.match(r"^[a-z_][a-z0-9_]*$", args.archive_table):
        print(f"error: --archive-table {args.archive_table!r} is not a plain identifier",
              file=sys.stderr)
        return 2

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
        cur = writer.db.cursor()
        cur.execute(f"SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    f"WHERE conrelid = '{args.schema}.contact'::regclass AND contype = 'p'")
        pkey = cur.fetchone()
        legacy = bool(pkey) and pkey[1] != "PRIMARY KEY (mailbox, addr)"
        cur.execute(f"SELECT count(*) FROM {writer._t('msg_copy')} "
                    "WHERE folder_class IS NULL")
        unbackfilled = int(cur.fetchone()[0])
        cur.execute(f"SELECT count(*) FROM {writer._t('msg_recip')}")
        recip_rows = int(cur.fetchone()[0])
        cur.execute(f"SELECT count(*) FROM {writer._t('msg_copy')} "
                    "WHERE folder_class IN ('sent','draft')")
        outbound_copies = int(cur.fetchone()[0])
        cur.close()
        before = snapshot(writer)
        before["legacy"] = legacy
        print("before: msg=%(msg)s msg_copy=%(msg_copy)s msg_recip=%(msg_recip)s "
              "contact=%(contact)s dom=%(dom)s" % before)
        if legacy and args.archive_table:
            cur = writer.db.cursor()
            cur.execute(f"CREATE TABLE IF NOT EXISTS {args.archive_table} AS "
                        f"SELECT *, now() AS ported_at FROM {writer._t('contact')}")
            cur.execute(f"CREATE INDEX IF NOT EXISTS contact_addr "
                        f"ON {args.archive_table}(addr)")
            writer.db.commit()
            cur.close()
            print(f"legacy global rows archived into {args.archive_table}")
        elif legacy and not args.archive_table:
            print("warning: table is still legacy (addr)-keyed; without --archive-table the "
                  "rebuild replaces the legacy counters with their per-mailbox re-derivation "
                  "(out_n evidence in the legacy rows is not attributable and would be lost)")
        if unbackfilled:
            print(f"error: {unbackfilled} copies have no folder_class yet — unexpected after "
                  "schema application; refusing to derive from an unmapped copy",
                  file=sys.stderr)
            return 2
        if outbound_copies and not recip_rows:
            print("warning: msg_recip is empty while "
                  f"{outbound_copies} sent/draft copies exist — every out_n will derive to 0; "
                  "run scripts/baseline_harvest.py --backfill-recipients "
                  "--mailbox all first", flush=True)
        after = rebuild_derived(writer)
        print_report(writer, before, after)
    finally:
        writer.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
