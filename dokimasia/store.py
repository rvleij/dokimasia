"""PostgreSQL + pgvector ledger: UID bookkeeping, verdicts, bills, alert outbox + baseline tables.

The single supported production ledger backend for Dokimasia. Read methods return
dict-like `RealDictRow` objects. The schema lives in `schema.sql` next to this module
and is applied idempotently on every open — the search_path of the connection decides
where the objects land, so tests may point a Store at a private schema.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import statistics
import time
from contextlib import nullcontext

import psycopg2
import psycopg2.errors
import psycopg2.extensions
import psycopg2.extras

from .features import subject_key

SCHEMA_FILE = pathlib.Path(__file__).with_name("schema.sql")
SQL_DIR = SCHEMA_FILE.parent.parent / "deploy/sql"
ORDERED_MIGRATION_MIN = 1
_MIGRATION_FILE_RE = re.compile(r"^(\d{3})-[a-z0-9][a-z0-9-]*\.sql\Z")
BASELINE_MIGRATION = SQL_DIR / "001-baseline.sql"


from .scoped_ledger import ScopedLedger, SCOPED_SCHEMA

_CREATE_INDEX_RE = re.compile(
    r"^\s*(CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+ON\s+[^;]+;)\s*$",
    re.MULTILINE | re.IGNORECASE,
)


def _pg_guard_indexes(sql: str) -> str:
    """Wrap CREATE [UNIQUE] INDEX IF NOT EXISTS in a current_schema() to_regclass() guard.

    PostgreSQL acquires ShareLock on the target table *before* checking IF NOT
    EXISTS, which conflicts with concurrent ROW EXCLUSIVE writers (e.g. sibling
    daemons or ops jobs during a simultaneous fleet deploy). Scoping the lookup
    to current_schema() ensures fallback schemas on search_path (e.g. public)
    never mask missing indexes in a newly provisioned schema.
    """
    return _CREATE_INDEX_RE.sub(
        lambda m: (
            f"DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), '{m.group(2)}')) IS NULL "
            f"THEN {m.group(1)} END IF; END $$;"
        ),
        sql,
    )


PG_SCOPED_SCHEMA = _pg_guard_indexes(SCOPED_SCHEMA)

# Shared by runtime schema.sql writers, separate from decision/card advisory keys.
_SCHEMA_LOCK = (1296516164, 1)
# A reader does not take the advisory lock and may already hold a relation
# needed by the DDL. Yield before the default PG deadlock check (1s).
_SCHEMA_DDL_LOCK_TIMEOUT = "500ms"
_SCHEMA_RETRY_DELAYS = (0.05, 0.15, 0.35, 0.75, 1.50, 2.50, 3.00, 3.00)


def run_schema_startup(db, apply):
    """Retry the entire atomic startup batch under the session's writer lock."""
    with db.cursor() as cur:
        try:
            cur.execute("SELECT pg_advisory_lock(%s, %s)", _SCHEMA_LOCK)
            if not db.autocommit:
                db.commit()  # Do not carry the lock statement's transaction into DDL.
        except BaseException:
            db.close()
            raise
        try:
            for delay in (*_SCHEMA_RETRY_DELAYS, None):
                try:
                    with db:
                        # Per lock acquisition, including within multi-statement SQL.
                        # LOCAL keeps it out of normal reads/writes after commit or rollback.
                        cur.execute("SET LOCAL lock_timeout = %s", (_SCHEMA_DDL_LOCK_TIMEOUT,))
                        apply(cur)
                    return
                except (psycopg2.errors.LockNotAvailable, psycopg2.errors.DeadlockDetected,
                        psycopg2.errors.SerializationFailure):
                    if delay is None:
                        raise
                    time.sleep(delay)
        finally:
            try:
                cur.execute("SELECT pg_advisory_unlock(%s, %s)", _SCHEMA_LOCK)
                if not db.autocommit:
                    db.commit()  # Leave the connection idle, as after the old DDL commit.
            except BaseException:
                db.close()
                raise


def discover_migrations(sql_dir: pathlib.Path = SQL_DIR, *, min_version: int = ORDERED_MIGRATION_MIN) -> list[dict]:
    """Return ordered regular SQL migrations (>= min_version) with SHA-256 digests."""
    root = pathlib.Path(sql_dir)
    if not root.is_dir():
        raise RuntimeError(f"migration directory missing: {root}")
    found: dict[int, dict] = {}
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        match = _MIGRATION_FILE_RE.fullmatch(entry.name)
        if not match:
            continue
        version = int(match.group(1))
        if version < min_version:
            continue
        if entry.is_symlink() or not entry.is_file():
            raise RuntimeError(f"non-regular migration file: {entry.name}")
        if version in found:
            raise RuntimeError(f"duplicate migration version {version:03d}: {found[version]['name']} and {entry.name}")
        raw = entry.read_bytes()
        found[version] = {
            "version": version,
            "name": entry.name,
            "path": entry,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return [found[v] for v in sorted(found)]


_REVIEW_V4_PHASE_SQL = """
WITH markers AS (
  SELECT to_regclass('dokimasia.profile_manual_gate') IS NOT NULL AS gate,
         EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                 WHERE conrelid=to_regclass('dokimasia.profile_action_outbox')
                   AND conname='profile_action_variant_check' AND convalidated) AS variant
)
SELECT CASE WHEN gate AND variant THEN 'post-017'
            WHEN NOT gate AND NOT variant THEN 'pre-017'
            ELSE 'unknown' END AS phase FROM markers
"""


def _read_phase(cur) -> str:
    cur.execute(_REVIEW_V4_PHASE_SQL)
    row = cur.fetchone()
    structural = (row["phase"] if isinstance(row, dict) else row[0]) if row else "unknown"
    cur.execute("SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL AS has_ledger")
    lrow = cur.fetchone()
    has_ledger = bool((lrow.get("has_ledger") if isinstance(lrow, dict) else lrow[0]) if lrow else False)
    if not has_ledger:
        return structural
    cur.execute("SELECT COALESCE(MAX(version), 0) AS max_v FROM dokimasia.schema_migration")
    vrow = cur.fetchone()
    max_v = int((vrow["max_v"] if isinstance(vrow, dict) else vrow[0]) if vrow else 0)
    if max_v >= 1 and structural == "post-017":
        return "post-017"
    if max_v == 0 and structural == "pre-017":
        return "pre-017"
    return "unknown"


def _probe_bootstrap_migrations(cur, by_version: dict[int, dict]) -> set[int]:
    """Prove whether an empty-ledger database is clean for baseline or already migrated."""
    if 1 in by_version:
        cur.execute(
            "SELECT (to_regclass('dokimasia.mail') IS NOT NULL "
            "OR to_regclass('dokimasia.decision') IS NOT NULL) AS has_tables"
        )
        row = cur.fetchone()
        has_tables = bool((row["has_tables"] if isinstance(row, dict) else row[0]) if row else False)
        if not has_tables:
            return set()
        raise RuntimeError(
            "cannot bootstrap 001-baseline.sql on a non-empty schema without a schema_migration ledger; "
            "run `python -m dokimasia.migrate --adopt-v1-baseline --commit <sha>` if upgrading a pre-v1.0.0 database"
        )
    cur.execute(_REVIEW_V4_PHASE_SQL)
    row = cur.fetchone()
    phase = (row["phase"] if isinstance(row, dict) else row[0]) if row else "unknown"
    if phase == "pre-017":
        return set()
    if phase != "post-017":
        name = by_version[17]["name"] if 17 in by_version else "017-profile-manual-actions.sql"
        raise RuntimeError(f"cannot prove bootstrap state for {name} (phase={phase})")
    proven = {17}
    if 18 in by_version:
        cur.execute("SELECT to_regclass('dokimasia.profile_manual_gate_current')")
        vrow = cur.fetchone()
        oid = (next(iter(vrow.values())) if isinstance(vrow, dict) else vrow[0]) if vrow else None
        if oid is None:
            raise RuntimeError(f"cannot prove bootstrap state for {by_version[18]['name']} (view missing)")
        cur.execute("SELECT pg_get_viewdef('dokimasia.profile_manual_gate_current'::regclass, true)")
        drow = cur.fetchone()
        viewdef = str((next(iter(drow.values())) if isinstance(drow, dict) else drow[0]) or "")
        has_terminal = all(tok in viewdef for tok in ("'skipped'", "'recorded'", "skip_reason", "< 3"))
        if has_terminal:
            proven.add(18)
    return proven


def verify_migrations(cur, *, sql_dir: pathlib.Path = SQL_DIR, min_version: int = ORDERED_MIGRATION_MIN) -> list[dict]:
    """Read-only comparison of baked SQL migrations (>= min_version) against schema_migration."""
    migrations = discover_migrations(sql_dir, min_version=min_version)
    by_version = {m["version"]: m for m in migrations}
    cur.execute(
        "SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL AS has_ledger, "
        "to_regclass('dokimasia.monitor_migration_ledger') IS NOT NULL AS has_view"
    )
    row = cur.fetchone()
    if isinstance(row, dict):
        has_ledger = bool(row.get("has_ledger"))
        has_view = bool(row.get("has_view"))
    elif row:
        has_ledger = bool(row[0])
        has_view = bool(row[1])
    else:
        has_ledger = False
        has_view = False
    if not has_ledger:
        return [
            {"reason": f"pending_migration:{m['version']}", "version": m["version"], "name": m["name"]}
            for m in migrations
        ]
    source_rel = "dokimasia.monitor_migration_ledger" if has_view else "dokimasia.schema_migration"
    cur.execute(f"SELECT version, name, sha256 FROM {source_rel} ORDER BY version")
    applied = {}
    for rec in cur.fetchall():
        if isinstance(rec, dict):
            ver, name, digest = int(rec["version"]), rec["name"], rec["sha256"]
        else:
            ver, name, digest = int(rec[0]), rec[1], rec[2]
        applied[ver] = (name, digest)
    if 1 in by_version and 1 not in applied and any(v >= 17 for v in applied):
        return [{
            "reason": "pre_v1_migration_ledger",
            "version": max(applied),
            "name": applied[max(applied)][0],
            "detail": "run `python -m dokimasia.migrate --adopt-v1-baseline --commit <sha>` to adopt v1.0.0 baseline",
        }]
    failures: list[dict] = []
    for ver, (name, digest) in sorted(applied.items()):
        if ver not in by_version:
            failures.append({
                "reason": f"pending_migration:{ver}",
                "version": ver,
                "name": name,
                "detail": "db_ahead_of_image",
            })
        elif by_version[ver]["sha256"] != digest:
            failures.append({
                "reason": f"migration_hash_mismatch:{ver}",
                "version": ver,
                "name": name,
            })
    for m in migrations:
        if m["version"] not in applied:
            failures.append({
                "reason": f"pending_migration:{m['version']}",
                "version": m["version"],
                "name": m["name"],
            })
    return failures


def migrate_schema(db, *, commit: str, sql_dir: pathlib.Path = SQL_DIR,
                   min_version: int = ORDERED_MIGRATION_MIN) -> dict:
    """Apply ordered owner migrations (>= min_version) under _SCHEMA_LOCK and record ledger rows."""
    if not commit or not isinstance(commit, str):
        raise ValueError("migrate_schema requires a non-empty commit string")
    migrations = discover_migrations(sql_dir, min_version=min_version)
    by_version = {m["version"]: m for m in migrations}
    outcome: dict = {}

    def apply(cur):
        cur.execute("SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL AS has_ledger")
        row = cur.fetchone()
        has_ledger = bool((row["has_ledger"] if isinstance(row, dict) else row[0]) if row else False)
        applied_rows: dict[int, tuple[str, str]] = {}
        if has_ledger:
            cur.execute("SELECT version, name, sha256 FROM dokimasia.schema_migration ORDER BY version")
            for rec in cur.fetchall():
                if isinstance(rec, dict):
                    applied_rows[int(rec["version"])] = (rec["name"], rec["sha256"])
                else:
                    applied_rows[int(rec[0])] = (rec[1], rec[2])
            if 1 in by_version and 1 not in applied_rows and any(v >= 17 for v in applied_rows):
                raise RuntimeError(
                    "pre_v1_migration_ledger: database tracks pre-v1.0.0 migrations (>= 17); "
                    "run `python -m dokimasia.migrate --adopt-v1-baseline --commit <sha>` once to adopt 001-baseline.sql"
                )
            for ver, (name, digest) in sorted(applied_rows.items()):
                if ver not in by_version:
                    raise RuntimeError(f"pending_migration:{ver} (database ahead of image: {name})")
                if by_version[ver]["sha256"] != digest:
                    raise RuntimeError(f"migration_hash_mismatch:{ver} ({name})")
        proven: set[int] = set()
        if not applied_rows:
            proven = _probe_bootstrap_migrations(cur, by_version)
            pending = [m for m in migrations if m["version"] not in proven]
        else:
            max_applied = max(applied_rows)
            missing_older = [m for m in migrations if m["version"] < max_applied and m["version"] not in applied_rows]
            if missing_older:
                names = ", ".join(m["name"] for m in missing_older)
                raise RuntimeError(f"unrecorded earlier migration(s): {names}")
            pending = [m for m in migrations if m["version"] > max_applied]
        if any(m["version"] == 17 for m in pending) and 1 not in by_version:
            cur.execute("SELECT to_regclass('dokimasia.profile_behavior_shadow') IS NOT NULL")
            brow = cur.fetchone()
            has_015 = bool((next(iter(brow.values())) if isinstance(brow, dict) else brow[0]) if brow else False)
            if not has_015:
                raise RuntimeError("manual action migration requires SQL 015")
        for m in pending:
            cur.execute(m["path"].read_text(encoding="utf-8"))
        for ver in sorted(proven):
            m = by_version[ver]
            cur.execute(
                "INSERT INTO dokimasia.schema_migration(version, name, sha256, commit) "
                "VALUES (%s, %s, %s, 'bootstrap') ON CONFLICT (version) DO NOTHING",
                (m["version"], m["name"], m["sha256"]),
            )
        for m in pending:
            cur.execute(
                "INSERT INTO dokimasia.schema_migration(version, name, sha256, commit) "
                "VALUES (%s, %s, %s, %s)",
                (m["version"], m["name"], m["sha256"], commit),
            )
        phase = _read_phase(cur)
        cur.execute("SELECT COALESCE(MAX(version), 0) FROM dokimasia.schema_migration")
        mrow = cur.fetchone()
        max_ver = int((next(iter(mrow.values())) if isinstance(mrow, dict) else mrow[0]) if mrow else 0)
        outcome.clear()
        outcome.update(
            bootstrapped=sorted(proven),
            applied=[m["version"] for m in pending],
            current_version=max_ver,
            phase=phase,
        )

    run_schema_startup(db, apply)
    return outcome


def install_review_v4(db, *, commit: str = "install_review_v4"):
    """Owner-operated schema cutover; applies ordered migrations under _SCHEMA_LOCK."""
    return migrate_schema(db, commit=commit)


class Store(ScopedLedger):
    def __init__(self, dsn: str):
        self.dsn = dsn
        self.db: psycopg2.extensions.connection = psycopg2.connect(dsn)
        # SQLite ran with isolation_level=None: every statement committed on its own, and the
        # daemon + digest cron relied on that. Keep the visible behaviour identical.
        self.db.autocommit = True
        # Which mailbox this store writes alerts for. The pg ledger is ONE database for all
        # configured mailboxes, so an alert without its mailbox is scoped explicitly by main.py.
        self.mailbox: str = ""
        try:
            self.apply_schema()
            self._migrate_cache_generation()
        except BaseException:
            self.db.close()
            raise

    # --- plumbing ---------------------------------------------------------
    def _exec(self, sql: str, params: tuple | list = ()):
        cur = self.db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(sql, params or None)
        return cur

    def _one(self, sql: str, params: tuple | list = ()):
        cur = self._exec(sql, params)
        row = cur.fetchone()
        cur.close()
        return row

    def apply_schema(self) -> None:
        """Serialize both idempotent startup DDL batches on the Store's session.

        Non-owner runtime roles (e.g. `dokimasia_worker`, `dokimasia_ops`) have no
        CREATE privilege on the schema; verify that core tables already exist
        (provisioned by `dokimasia.migrate`) and skip DDL cleanly.
        """
        with self.db.cursor() as cur:
            cur.execute("SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')")
            can_create = bool(cur.fetchone()[0])
            if not can_create:
                missing = []
                for tbl in ("mail", "alerts", "meta", "correspondents", "card_action", "schema_migration"):
                    cur.execute(
                        "SELECT to_regclass(quote_ident(current_schema()) || '.' || quote_ident(%s)) IS NOT NULL",
                        (tbl,),
                    )
                    if not cur.fetchone()[0]:
                        missing.append(tbl)
                if missing:
                    raise RuntimeError(
                        f"schema not migrated (missing tables: {', '.join(missing)}); "
                        "run `python -m dokimasia.migrate` as owner first"
                    )
                return

        schema = SCHEMA_FILE.read_text(encoding="utf-8")

        def apply(cur):
            cur.execute(schema)
            cur.execute(PG_SCOPED_SCHEMA)

        run_schema_startup(self.db, apply)

    def review_feedback_get(self, sender, profile, message_id):
        from .review_feedback import LATEST_RULE, LATEST_RULE_V4, V4_LEARNED_CHOICES, rule_params, valid_profile
        if not message_id or not valid_profile(profile):
            return None
        v4 = self._one("SELECT to_regclass('profile_manual_portal') IS NOT NULL AS installed")['installed']
        rule = self._one(LATEST_RULE_V4 if v4 else LATEST_RULE, rule_params(self._scope(), sender, profile, v4=v4))
        if rule:
            rule['choice'] = V4_LEARNED_CHOICES[rule['answer_contract'], rule['choice']]
        return rule

    def manual_return_status(self, uidvalidity, uid, digest, mid):
        if not self._one("SELECT to_regclass('profile_manual_gate') IS NOT NULL AS installed")['installed']:
            return None
        row = self._one('''SELECT CASE WHEN EXISTS (SELECT FROM profile_action_outbox a
                WHERE a.mailbox=%s AND a.effective_action='restore_inbox' AND a.manual_digest=%s
                  AND a.proof->'copy_verified'='true'::jsonb AND a.proof->>'destination'='INBOX'
                  AND (a.proof->>'dest_validity',a.proof->>'dest_uid')=(%s,%s)) THEN 'verified'
            WHEN EXISTS (SELECT FROM profile_action_outbox a WHERE a.mailbox=%s AND a.effective_action='restore_inbox'
                AND a.status IN ('applying','copy_verified','uncertain') AND a.manual_mid=%s) THEN 'uncertain' END AS result''',
            (self._scope(), digest, str(uidvalidity), str(uid), self._scope(), mid))
        return row['result']

    def add_decision_alert(self, kind, text, *, uid, addr, mid, source_folder, sender_name='',
                           in_transaction=False, suppress_push=False):
        from .decisions import publish_mail_alert
        mailbox = self._scope()
        # psycopg2 connection context opens a transaction even with autocommit on.
        with (nullcontext() if in_transaction else self.db), self.db.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            validity = self.uidvalidity(mailbox)
            return publish_mail_alert(cur, mailbox=mailbox, validity=validity,
                                      uid=uid, addr=addr, mid=mid, kind=kind, text=text,
                                      source_folder=source_folder, sender_name=sender_name,
                                      suppress_push=bool(suppress_push))

    def _has_alerts_suppress_push(self) -> bool:
        row = self._one(
            "SELECT EXISTS (SELECT 1 FROM pg_attribute "
            "WHERE attrelid = to_regclass('alerts') "
            "AND attname = 'suppress_push' AND NOT attisdropped) AS ok"
        )
        return bool(row and row.get("ok"))

    def add_alert(self, kind, text, mailbox='', *, suppress_push: bool = False):
        target = mailbox or self._scope()
        if suppress_push and self._has_alerts_suppress_push():
            self._write(
                'INSERT INTO alerts(created_at,kind,text,mailbox,suppress_push) VALUES(?,?,?,?,?)',
                (time.time(), kind, text, target, True),
            )
            return
        self._write(
            'INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(?,?,?,?)',
            (time.time(), kind, text, target),
        )

    def pending_alerts(self, limit=15, after=0.0, mailbox='', *, omit_decisions=False):
        omit = (" AND NOT decision_candidate AND NOT EXISTS "
                "(SELECT 1 FROM decision WHERE decision.alert_id=alerts.id)" if omit_decisions else "")
        supp = " AND COALESCE((to_jsonb(alerts)->>'suppress_push')::boolean, false) IS NOT TRUE"
        return self._rows(
            "SELECT * FROM alerts WHERE printed_at IS NULL AND created_at>? AND mailbox=? "
            + omit + supp + " ORDER BY id LIMIT ?",
            (after, mailbox or self._scope(), limit),
        )

    def lock_feedback_incident(self, mailbox, case):
        """Legacy file ingestion may not race or overwrite a research question."""
        from .decisions import available, managed_research
        with self.db.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM escalations WHERE mailbox=%s AND id=%s AND status='queued' FOR UPDATE",
                        (mailbox, case))
            row = cur.fetchone()
            if row and available(cur) and managed_research(cur, mailbox, case):
                return None
            return row

    def _migrate_cache_generation(self) -> None:
        """Drop the correspondent cache once, because it was filled under a broken count.

        `count_from` used to count the mail under judgement as prior history (fixed 2026-11-14),
        so `heard_from` is 1 for every genuine first contact in the cache — and a 30-day TTL would
        keep that wrong value alive for a month. Same semantics as the SQLite store: wiped once,
        never again (the third open must not re-wipe, that would re-run an IMAP search at every
        restart).
        """
        row = self._one("SELECT v FROM meta WHERE k=%s", ("cache_generation",))
        if (row["v"] if row else "") == "2":
            return
        can_del = self._one(
            "SELECT to_regclass('dokimasia.correspondents') IS NOT NULL "
            "AND has_table_privilege('dokimasia.correspondents', 'DELETE') AS ok"
        )
        if can_del and can_del.get("ok"):
            self._exec("DELETE FROM correspondents")
        self._exec("INSERT INTO meta(k,v) VALUES(%s,%s) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   ("cache_generation", "2"))

    # --- uid bookkeeping -------------------------------------------------
    def uidvalidity(self, mailbox: str) -> int | None:
        row = self._one("SELECT v FROM meta WHERE k=%s", (f"uidvalidity:{mailbox}",))
        return int(row["v"]) if row else None

    def set_uidvalidity(self, mailbox: str, value: int, *, preserve_history: bool = False) -> None:
        old = self.uidvalidity(mailbox)
        self._exec("INSERT INTO meta(k,v) VALUES(%s,%s) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (f"uidvalidity:{mailbox}", str(value)))
        if old is not None and old != value:
            # Dovecot recreated the mailbox: reset the UID cursor. When preserve_history is True
            # (unified outbox mode), keep historical mail rows keyed by old uidvalidity for
            # delivery deduplication and audit trail.
            if not preserve_history:
                self._exec("DELETE FROM mail WHERE mailbox=%s", (mailbox,))
            self._exec("DELETE FROM meta WHERE k=%s", (f"last_uid:{mailbox}",))

    def last_uid(self, mailbox: str) -> int:
        row = self._one("SELECT v FROM meta WHERE k=%s", (f"last_uid:{mailbox}",))
        return int(row["v"]) if row else 0

    def set_last_uid(self, mailbox: str, uid: int) -> None:
        if uid <= self.last_uid(mailbox):
            return
        self._exec("INSERT INTO meta(k,v) VALUES(%s,%s) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (f"last_uid:{mailbox}", str(uid)))




    def mark_seen(self, mailbox: str, uid: int, message_id: str | None, *, status: str,
                  from_addr: str = "", from_domain: str = "", subject: str = "",
                  verdict: str = "", confidence: float = 0.0, category: str = "",
                  reasons: str = "", model: str = "", tokens_in: int = 0,
                  tokens_out: int = 0, latency_ms: int = 0, error: str = "") -> None:
        self._exec(
            "INSERT INTO mail(mailbox,uidvalidity,uid,message_id,first_seen,from_addr,from_domain,"
            "subject,verdict,confidence,category,reasons,model,tokens_in,tokens_out,latency_ms,"
            "status,error) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT(mailbox,uidvalidity,uid) DO UPDATE SET message_id=EXCLUDED.message_id, "
            "first_seen=EXCLUDED.first_seen, from_addr=EXCLUDED.from_addr, "
            "from_domain=EXCLUDED.from_domain, subject=EXCLUDED.subject, verdict=EXCLUDED.verdict, "
            "confidence=EXCLUDED.confidence, category=EXCLUDED.category, reasons=EXCLUDED.reasons, "
            "model=EXCLUDED.model, tokens_in=EXCLUDED.tokens_in, tokens_out=EXCLUDED.tokens_out, "
            "latency_ms=EXCLUDED.latency_ms, status=EXCLUDED.status, error=EXCLUDED.error",
            (mailbox, self.uidvalidity(mailbox), uid, message_id, time.time(), from_addr,
             from_domain, subject, verdict, confidence, category, reasons, model, tokens_in,
             tokens_out, latency_ms, status, error))

    # --- bills -----------------------------------------------------------



    # --- correspondents --------------------------------------------------


    # --- alert outbox ----------------------------------------------------






    # --- daily digest (F4: the digest lane reads it through the switch, both stores) --


    # --- answer cards (F3, ported to Postgres for the F4 pg lane) -----------------



    # --- tier 3 queue ----------------------------------------------------
    def add_escalation(self, *, mailbox: str, uidvalidity: int | None, uid: int,
                       message_id: str, from_addr: str, from_domain: str, subject: str,
                       category: str, model_verdict: str, confidence: float,
                       model_reasons: str, campaign: str, campaign_label: str,
                       trigger_reasons: str) -> int:
        cur = self._exec(
            "INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,from_addr,"
            "from_domain,subject,category,model_verdict,confidence,model_reasons,campaign,"
            "campaign_label,trigger_reasons,status) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'queued') RETURNING id",
            (time.time(), mailbox, uidvalidity, uid, message_id, from_addr, from_domain,
             subject[:200], category, model_verdict, confidence, model_reasons, campaign,
             campaign_label, trigger_reasons))
        return int(cur.fetchone()["id"])





    def close(self) -> None:
        self.db.close()
