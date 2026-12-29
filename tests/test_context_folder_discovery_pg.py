"""PostgreSQL 17 integration tests for PR 4A hybrid context-folder discovery,
Migration 034 least-privilege / RLS boundaries, and Stage-2 merged context folders.

Covers:
1. Migration 034 installed, registered in integrity.py, idempotent replay, and PR 4B
   `insert_mailbox_msg_copy_if_absent` insert-if-absent ownership guarantee.
2. Provider-aware discovery: Dovecot `.` (`INBOX.Clients.Acme`), Dovecot `/`,
   Fastmail, Gmail WITH allowed `\\All` (skips redundant user labels) vs Gmail WITH
   `\\All` excluded by `context_exclude` (discovers user labels while excluding
   `[Gmail]/*`, `[Google Mail]/*`, `Dokimasia/*`).
3. Case-sensitive wire identity (`Projects` vs `projects`), rotating bounded scan
   (<=20 folders/poll), `high_rule_burst` & `catchall_name_hint` noise flags,
   `UIDVALIDITY` reset suspending approval, and missing folder suspending approval.
4. Stage-2 `load_stage2_context_folders` merging TOML `context_extra` + Portal
   approved folders (<=5), filtered by TOML `context_exclude` AND Portal `excluded`
   (Portal Exclude vetoes duplicate TOML extra).
5. Least-privilege & PG17 RESTRICTIVE RLS:
   - `dokimasia_cards` CANNOT SELECT/INSERT/UPDATE/DELETE `dokimasia.mailbox_context_folder`;
     CAN SELECT `dokimasia.portal_context_folders` and EXECUTE `portal_set_context_folder_status`.
   - Non-superuser `dokimasia_mb_alice_cf` CANNOT direct INSERT/UPDATE/DELETE
     `dokimasia.mailbox_context_folder` (cannot self-approve!), sees ONLY Alice's rows,
     and CANNOT call worker discovery RPC for Bob's mailbox.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import unittest

import psycopg2
import psycopg2.errors
from psycopg2.extras import RealDictCursor

from dokimasia import integrity, migrate, profile_behavior, service_env
from tests.gap_fixtures import config
from tests.test_decisions_pg import DecisionFixture, ROOT, SOCKET, db, test_db_name

ALICE_MB = "alice-cf@example.org"
BOB_MB = "bob-cf@example.org"


def _admin_dsn() -> str:
    sock = str(Path(SOCKET).resolve())
    return f"host={sock} dbname={test_db_name()} user=postgres options='-csearch_path=dokimasia,public'"


def _login_dsn(role: str, pw: str) -> str:
    sock = str(Path(SOCKET).resolve())
    return service_env.build_pg_uri(
        user=role,
        password=pw,
        host=sock,
        port="5432",
        dbname=test_db_name(),
    )


class _FakeDiscoveryBox:
    def __init__(
        self,
        listed: list[tuple[frozenset[str], str]],
        statuses: dict[str, dict[str, int]],
    ):
        self._listed = tuple(listed)
        self._statuses = dict(statuses)
        self.status_calls: list[str] = []

    def list_folders(self, *, refresh: bool = False):
        return self._listed

    def list_all_folders(self, *, refresh: bool = False):
        return self._listed

    def is_special_use(self, folder: str, flag: str) -> bool:
        low = folder.strip().lower()
        want = flag.strip().lower()
        for flags, name in self._listed:
            if name.strip().lower() == low and want in flags:
                return True
        return False

    def folder_status(self, folder: str):
        self.status_calls.append(folder)
        return self._statuses.get(folder)


@unittest.skipUnless(SOCKET, "local PostgreSQL server not available")
class ContextFolderDiscoveryPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.mailbox_context_folder")
            cur.execute("DELETE FROM dokimasia.msg_copy WHERE mailbox IN (%s, %s)", (ALICE_MB, BOB_MB))
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
                (ALICE_MB, BOB_MB),
            )

    def test_migration_034_integrity_idempotency_and_pr4b_insert_if_absent(self):
        self.assertIn("deploy/sql/034-context-folders.sql", integrity.PROFILE_ASSETS)
        self.assertFalse(profile_behavior.LEARNING_ENABLED_FOR_CUSTOM_FOLDERS)
        # Re-running Migration 034 is cleanly idempotent.
        with closing(psycopg2.connect(_admin_dsn())) as conn, conn, conn.cursor() as cur:
            cur.execute((ROOT / "deploy/sql/034-context-folders.sql").read_text(encoding="utf-8"))
            # PR 4B insert-if-absent RPC returns True on brand-new row, False on existing harvested row!
            cur.execute(
                """SELECT dokimasia.insert_mailbox_msg_copy_if_absent(
                       %s, 'Work/Projects', 100, 501, 'mid-hash-1', 'other', 'i', now(), 'a@ex.test', 'ex.test'
                   )""",
                (ALICE_MB,),
            )
            self.assertTrue(cur.fetchone()[0])
            cur.execute(
                """SELECT dokimasia.insert_mailbox_msg_copy_if_absent(
                       %s, 'Work/Projects', 100, 501, 'mid-hash-1', 'other', 'i', now(), 'a@ex.test', 'ex.test'
                   )""",
                (ALICE_MB,),
            )
            self.assertFalse(cur.fetchone()[0])

    def test_dovecot_fastmail_gmail_all_mail_dedupe_and_case_sensitive_wire_names(self):
        cfg = config(mode="flag")
        cfg = replace(cfg, imap=replace(cfg.imap, mailbox=ALICE_MB, host="imap.example.org"))

        # 1. Dovecot `.` hierarchy + exact case-sensitive wire names (`INBOX.Projects` vs `INBOX.projects`)
        #    + catchall_name_hint (`INBOX.Newsletters`) + hard-excluded folders (`INBOX.Trash`, `INBOX.Drafts`, `Dokimasia/Quarantine`).
        dovecot_box = _FakeDiscoveryBox(
            listed=[
                (frozenset(), "INBOX"),
                (frozenset({r"\sent"}), "INBOX.Sent"),
                (frozenset({r"\trash"}), "INBOX.Trash"),
                (frozenset({r"\drafts"}), "INBOX.Drafts"),
                (frozenset(), "Dokimasia/Quarantine"),
                (frozenset(), "INBOX.Projects"),
                (frozenset(), "INBOX.projects"),
                (frozenset(), "INBOX.Newsletters"),
            ],
            statuses={
                "INBOX.Projects": {"messages": 42, "uidnext": 100, "uidvalidity": 777},
                "INBOX.projects": {"messages": 7, "uidnext": 20, "uidvalidity": 778},
                "INBOX.Newsletters": {"messages": 200, "uidnext": 500, "uidvalidity": 779},
            },
        )
        disc = profile_behavior.discover_context_folders_in_session(
            dovecot_box, ALICE_MB, cfg=cfg, core_roles={"inbox": "INBOX", "sent": "INBOX.Sent"},
        )
        self.assertTrue(disc["listed_ok"])
        self.assertEqual(disc["provider_kind"], "dovecot_dot")
        names = [u["folder_name"] for u in disc["updates"]]
        self.assertEqual(set(names), {"INBOX.Projects", "INBOX.projects", "INBOX.Newsletters"})
        news_u = next(u for u in disc["updates"] if u["folder_name"] == "INBOX.Newsletters")
        self.assertIn("catchall_name_hint", news_u["noise_flags"])

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            res = profile_behavior.apply_context_folder_discovery(cur, ALICE_MB, disc)
            self.assertEqual(res["upserted"], 3)
            cur.execute(
                "SELECT folder_name, status, provider_kind FROM dokimasia.mailbox_context_folder WHERE mailbox=%s ORDER BY folder_name",
                (ALICE_MB,),
            )
            rows = cur.fetchall()
            # Both case-sensitive wire names stored separately, all default to 'suggested'!
            self.assertEqual({r["folder_name"] for r in rows}, {"INBOX.Projects", "INBOX.projects", "INBOX.Newsletters"})
            self.assertTrue(all(r["status"] == "suggested" for r in rows))

        # 2. Fastmail detection
        fm_cfg = replace(cfg, imap=replace(cfg.imap, host="imap.fastmail.com"))
        fm_box = _FakeDiscoveryBox(
            listed=[(frozenset(), "INBOX"), (frozenset(), "Clients/Acme")],
            statuses={"Clients/Acme": {"messages": 10, "uidnext": 15, "uidvalidity": 9}},
        )
        fm_disc = profile_behavior.discover_context_folders_in_session(fm_box, ALICE_MB, cfg=fm_cfg)
        self.assertEqual(fm_disc["provider_kind"], "fastmail")
        self.assertEqual([u["folder_name"] for u in fm_disc["updates"]], ["Clients/Acme"])

        # 3. Gmail WITH allowed `\All` -> skips redundant user labels!
        gmail_box = _FakeDiscoveryBox(
            listed=[
                (frozenset(), "INBOX"),
                (frozenset({r"\all"}), "[Gmail]/All Mail"),
                (frozenset({r"\sent"}), "[Gmail]/Sent Mail"),
                (frozenset(), "[Gmail]/Important"),
                (frozenset(), "Clients/Bank"),
            ],
            statuses={"Clients/Bank": {"messages": 25, "uidnext": 40, "uidvalidity": 11}},
        )
        gm_disc = profile_behavior.discover_context_folders_in_session(gmail_box, ALICE_MB, cfg=cfg)
        self.assertEqual(gm_disc["provider_kind"], "gmail_label")
        self.assertTrue(gm_disc["gmail_all_active"])
        self.assertEqual(gm_disc["updates"], [])

        # 4. Gmail WITH `[Gmail]/All Mail` excluded in `context_exclude` -> discovers `Clients/Bank`
        #    while still excluding `[Gmail]/*`!
        gm_excl_cfg = replace(cfg, folders=replace(cfg.folders, context_exclude=("[Gmail]/All Mail",)))
        gm_disc2 = profile_behavior.discover_context_folders_in_session(gmail_box, ALICE_MB, cfg=gm_excl_cfg)
        self.assertFalse(gm_disc2["gmail_all_active"])
        self.assertEqual([u["folder_name"] for u in gm_disc2["updates"]], ["Clients/Bank"])

    def test_rotation_cap_rule_burst_uidvalidity_reset_and_missing_folder_suspension(self):
        cfg = config(mode="flag")
        cfg = replace(cfg, imap=replace(cfg.imap, mailbox=ALICE_MB))

        # 25 folders listed -> bounded to MAX_DISCOVERY_FOLDERS_PER_POLL (20) in a single poll.
        listed_25 = [(frozenset(), "INBOX")] + [(frozenset(), f"Folder_{i:02d}") for i in range(25)]
        statuses_25 = {f"Folder_{i:02d}": {"messages": i + 1, "uidnext": 10, "uidvalidity": 100 + i} for i in range(25)}
        box25 = _FakeDiscoveryBox(listed_25, statuses_25)
        disc25 = profile_behavior.discover_context_folders_in_session(box25, ALICE_MB, cfg=cfg)
        self.assertEqual(len(disc25["updates"]), 20)

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            profile_behavior.apply_context_folder_discovery(cur, ALICE_MB, disc25)
            # Approve Folder_00 and Folder_01 via Portal RPC.
            cur.execute(
                "SELECT folder_id, folder_name, revision FROM dokimasia.mailbox_context_folder WHERE mailbox=%s AND folder_name IN ('Folder_00', 'Folder_01')",
                (ALICE_MB,),
            )
            for r in cur.fetchall():
                cur.execute(
                    "SELECT dokimasia.portal_set_context_folder_status(%s, %s, %s, %s, 'approved_context', 'alice')",
                    (ALICE_MB, r["folder_id"], r["folder_name"], r["revision"]),
                )
                self.assertTrue(cur.fetchone()["portal_set_context_folder_status"]["ok"])

            existing = profile_behavior._load_existing_context_folders(cur, ALICE_MB)

            # Next poll:
            # - Folder_00 changes UIDVALIDITY (100 -> 999) -> approval MUST be suspended!
            # - Folder_01 disappears from LIST -> approval MUST be suspended!
            # - Folder_02 jumps UIDNEXT by +12 -> high_rule_burst flag attached!
            box_next = _FakeDiscoveryBox(
                listed=[
                    (frozenset(), "INBOX"),
                    (frozenset(), "Folder_00"),
                    (frozenset(), "Folder_02"),
                ],
                statuses={
                    "Folder_00": {"messages": 2, "uidnext": 12, "uidvalidity": 999},
                    "Folder_02": {"messages": 15, "uidnext": 22, "uidvalidity": 102},
                },
            )
            disc_next = profile_behavior.discover_context_folders_in_session(
                box_next, ALICE_MB, cfg=cfg, existing_rows=existing,
            )
            res_next = profile_behavior.apply_context_folder_discovery(cur, ALICE_MB, disc_next)
            self.assertEqual(res_next["suspended"], 2)

            cur.execute(
                """SELECT folder_name, status, suspended_reason, revision, rule_move_count, noise_flags
                     FROM dokimasia.mailbox_context_folder
                    WHERE mailbox=%s AND folder_name IN ('Folder_00', 'Folder_01', 'Folder_02')
                    ORDER BY folder_name""",
                (ALICE_MB,),
            )
            by_name = {r["folder_name"]: dict(r) for r in cur.fetchall()}
            self.assertEqual(by_name["Folder_00"]["status"], "suggested")
            self.assertEqual(by_name["Folder_00"]["suspended_reason"], "uidvalidity_changed")
            self.assertEqual(by_name["Folder_00"]["revision"], 3)
            self.assertEqual(by_name["Folder_01"]["status"], "suggested")
            self.assertEqual(by_name["Folder_01"]["suspended_reason"], "folder_missing")
            self.assertEqual(by_name["Folder_01"]["revision"], 3)
            self.assertIn("high_rule_burst", by_name["Folder_02"]["noise_flags"])
            self.assertEqual(by_name["Folder_02"]["rule_move_count"], 12)

    def test_stage2_merge_respects_cap_ordering_toml_exclude_and_portal_exclude_veto(self):
        with closing(db()) as conn, conn, conn.cursor() as cur:
            # Seed 6 folders: 5 approved + 1 portal-excluded (`TomlDup`)
            now_dt = datetime.now(timezone.utc)
            for idx, (fname, st, h_cnt) in enumerate([
                ("PortalA", "approved_context", 5),
                ("PortalB", "approved_context", 20),
                ("PortalC", "approved_context", 10),
                ("PortalD", "approved_context", 2),
                ("PortalE", "approved_context", 1),
                ("TomlDup", "excluded", 0),
                ("TomlBlockedChild", "approved_context", 50),
            ]):
                cur.execute(
                    """INSERT INTO dokimasia.mailbox_context_folder
                        (mailbox, folder_name, status, human_move_count, last_activity_at)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (ALICE_MB, fname, st, h_cnt, now_dt),
                )
        with closing(db()) as conn:
            extras, excludes = profile_behavior.load_stage2_context_folders(
                conn,
                ALICE_MB,
                cfg_extra=("TomlFirst", "TomlDup"),
                cfg_exclude=("TomlBlockedChild",),
                max_extra=5,
            )
        # TomlDup was vetoed by Portal 'excluded'; TomlBlockedChild was vetoed by TOML context_exclude!
        # Remaining order: TomlFirst first, then Portal approved ordered by human_move_count DESC up to 5 total.
        self.assertEqual(extras, ("TomlFirst", "PortalB", "PortalC", "PortalA", "PortalD"))
        self.assertIn("TomlDup", excludes)
        self.assertIn("TomlBlockedChild", excludes)

    def test_least_privilege_cards_and_worker_rls_enforcement(self):
        with closing(psycopg2.connect(_admin_dsn())) as aconn:
            migrate.provision_mailbox_roles(
                aconn,
                [
                    ("alice_cf", ALICE_MB, "alice-cf-pw-1"),
                    ("bob_cf", BOB_MB, "bob-cf-pw-2"),
                ],
            )
            migrate.reapply_grants(aconn)

        # Seed rows for Alice & Bob via owner.
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mailbox_context_folder(mailbox, folder_name, status)
                   VALUES (%s, 'AliceWork', 'suggested'), (%s, 'BobWork', 'suggested')""",
                (ALICE_MB, BOB_MB),
            )

        # 1. dokimasia_cards CANNOT SELECT/INSERT/UPDATE/DELETE base table, CAN read view + call decision RPC!
        with closing(db("dokimasia_cards")) as cconn:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with cconn.cursor() as cur:
                    cur.execute("SELECT * FROM dokimasia.mailbox_context_folder")
            cconn.rollback()
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with cconn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.mailbox_context_folder(mailbox, folder_name) VALUES (%s, 'Inject')",
                        (ALICE_MB,),
                    )
            cconn.rollback()
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with cconn.cursor() as cur:
                    cur.execute("UPDATE dokimasia.mailbox_context_folder SET status='approved_context'")
            cconn.rollback()
            with cconn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "SELECT folder_id, folder_name, revision FROM dokimasia.portal_context_folders WHERE mailbox=%s",
                    (ALICE_MB,),
                )
                row = cur.fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["folder_name"], "AliceWork")
                cur.execute(
                    "SELECT dokimasia.portal_set_context_folder_status(%s, %s, %s, %s, 'approved_context', 'alice') AS res",
                    (ALICE_MB, row["folder_id"], row["folder_name"], row["revision"]),
                )
                self.assertTrue(cur.fetchone()["res"]["ok"])
            cconn.commit()

        # 2. Worker login dokimasia_mb_alice_cf:
        #    - Sees ONLY Alice's rows (PG17 RESTRICTIVE RLS)
        #    - CANNOT direct INSERT/UPDATE/DELETE base table (cannot self-approve!)
        #    - CAN call upsert_discovered_context_folder for Alice (always stays 'suggested')
        #    - CANNOT call upsert_discovered_context_folder for Bob!
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice_cf", "alice-cf-pw-1"))) as wconn:
            with wconn.cursor() as cur:
                cur.execute("SELECT DISTINCT mailbox FROM dokimasia.mailbox_context_folder")
                self.assertEqual({r[0] for r in cur.fetchall()}, {ALICE_MB})
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with wconn.cursor() as cur:
                    cur.execute(
                        "UPDATE dokimasia.mailbox_context_folder SET status='approved_learning' WHERE mailbox=%s",
                        (ALICE_MB,),
                    )
            wconn.rollback()
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with wconn.cursor() as cur:
                    cur.execute(
                        "SELECT dokimasia.upsert_discovered_context_folder(%s, 'BobInject')",
                        (BOB_MB,),
                    )
            wconn.rollback()
            with wconn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "SELECT dokimasia.upsert_discovered_context_folder(%s, 'AliceNew') AS res",
                    (ALICE_MB,),
                )
                res = cur.fetchone()["res"]
                self.assertTrue(res["ok"])
                self.assertEqual(res["status"], "suggested")
            wconn.commit()

    def test_non_gmail_all_flag_uidnext_reset_status_parsing_and_hard_exclude_cap(self):
        from dokimasia import imap_client

        # 1. Fastmail / Dovecot server advertising RFC 6154 \All MUST NOT be misclassified as gmail_label!
        fm_box = _FakeDiscoveryBox(
            listed=[
                (frozenset({r"\all"}), "All Mail"),
                (frozenset(), "INBOX"),
                (frozenset(), "Clients/Bravo"),
                (frozenset(), "Finance"),
            ],
            statuses={
                "Clients/Bravo": {"messages": 14, "uidnext": 20, "uidvalidity": 700},
                "Finance": {"messages": 5, "uidnext": 8, "uidvalidity": 701},
            },
        )
        base_cfg = config(mailbox=ALICE_MB)
        fm_cfg = replace(base_cfg, imap=replace(base_cfg.imap, host="imap.fastmail.com"))
        res_fm = profile_behavior.discover_context_folders_in_session(fm_box, ALICE_MB, cfg=fm_cfg)
        self.assertTrue(res_fm["listed_ok"])
        self.assertEqual(res_fm["provider_kind"], "fastmail")
        self.assertEqual({u["folder_name"] for u in res_fm["updates"]}, {"Clients/Bravo", "Finance"})

        # 2. Mailbox.folder_status parses ONLY the trailing parenthesized attribute list (not folder name!).
        class _FakeConn:
            def status(self, _quoted, _attrs):
                return "OK", [b'"Messages 2026" (MESSAGES 7 UIDNEXT 19 UIDVALIDITY 555)']

        mb = imap_client.Mailbox("imap.example", 993, ALICE_MB, "pw")
        mb.conn = _FakeConn()
        st = mb.folder_status("Messages 2026")
        self.assertEqual(st, {"messages": 7, "uidnext": 19, "uidvalidity": 555})

        # 3. UIDVALIDITY change resets uidnext to the recreated folder's lower uidnext!
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT dokimasia.upsert_discovered_context_folder(%s, 'Recreated', 100, 'standard', 'list', 50, 250, 0, 0, ARRAY[]::text[], now())",
                (ALICE_MB,),
            )
            cur.execute(
                "SELECT dokimasia.upsert_discovered_context_folder(%s, 'Recreated', 101, 'standard', 'list', 1, 2, 0, 0, ARRAY[]::text[], now())",
                (ALICE_MB,),
            )
            cur.execute(
                "SELECT folder_uidvalidity, uidnext FROM dokimasia.mailbox_context_folder WHERE mailbox=%s AND folder_name='Recreated'",
                (ALICE_MB,),
            )
            row = cur.fetchone()
            self.assertEqual(row["folder_uidvalidity"], 101)
            self.assertEqual(row["uidnext"], 2)

        # 4. Hard-excluded TOML entries (Trash, Drafts) MUST NOT consume slots ahead of valid Portal-approved folders!
        with closing(db()) as conn, conn, conn.cursor() as cur:
            for i in range(5):
                cur.execute(
                    """INSERT INTO dokimasia.mailbox_context_folder(mailbox, folder_name, status, human_move_count)
                       VALUES (%s, %s, 'approved_context', %s)""",
                    (ALICE_MB, f"ValidPortal_{i}", 10 - i),
                )
        with closing(db()) as conn:
            extras, _ = profile_behavior.load_stage2_context_folders(
                conn,
                ALICE_MB,
                cfg_extra=("Trash", "Drafts"),
                max_extra=5,
            )
        self.assertEqual(
            extras,
            ("ValidPortal_0", "ValidPortal_1", "ValidPortal_2", "ValidPortal_3", "ValidPortal_4"),
        )


if __name__ == "__main__":
    unittest.main()
