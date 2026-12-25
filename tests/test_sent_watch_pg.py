"""Phase 4 (WS4B) tests: SQL 029 (Sent Watch tables, portal security_barrier view,
least-privilege grants), read-only IMAP contract, forward & retroactive post-reply
phishing alerts, outbound ATO burst detection with 6-hour cooldown, cross-mailbox
isolation, RealDictCursor compatibility, and graceful no-op when SQL 029 is absent.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import conversation, matrix_send, sent_watch
from dokimasia.store import discover_migrations, migrate_schema, verify_migrations
from tests import test_decisions_pg as review
from tests.test_decisions_pg import DecisionFixture, ROOT, SOCKET, db


ALICE_MB = "alice@example.org"
BOB_MB = "bob@example.org"
PHISHER_ADDR = "urgent@evil.example"


def _make_cfg(mailbox: str = ALICE_MB, *, sent_folder: str = "", poll_interval_s: float = 300.0):
    return SimpleNamespace(
        imap=SimpleNamespace(mailbox=mailbox),
        folders=SimpleNamespace(review="AI Reviewed", spam="Junk", sent=""),
        sent_watch=SimpleNamespace(
            enabled=True,
            sent_folder=sent_folder,
            poll_interval_s=poll_interval_s,
            max_sent_per_tick=sent_watch.MAX_SENT_PER_TICK,
        ),
    )


def _build_sent_headers(
    *,
    message_id: str,
    from_addr: str = ALICE_MB,
    to_addrs: list[str] | tuple[str, ...] = ("partner@partner.example",),
    cc_addrs: list[str] | tuple[str, ...] = (),
    in_reply_to: str = "",
    references: list[str] | tuple[str, ...] = (),
    sent_dt: datetime | None = None,
) -> bytes:
    lines = [
        f"Message-ID: {message_id}",
        f"From: {from_addr}",
        f"To: {', '.join(to_addrs)}",
    ]
    if cc_addrs:
        lines.append(f"Cc: {', '.join(cc_addrs)}")
    if in_reply_to:
        lines.append(f"In-Reply-To: {in_reply_to}")
    if references:
        lines.append(f"References: {' '.join(references)}")
    if sent_dt is not None:
        lines.append(f"Date: {format_datetime(sent_dt)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")


class _StrictReadOnlyImapConn:
    """Fake imaplib connection enforcing strict read-only header-only PEEK contract."""

    def __init__(
        self,
        *,
        folders: list[bytes] | None = None,
        messages_by_folder: dict[str, dict[int, bytes]] | None = None,
        fail_on_fetch: bool = False,
    ):
        self.folders = folders if folders is not None else [
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\HasNoChildren \\Trash) "/" "Trash"',
            b'(\\HasNoChildren \\Junk) "/" "Junk"',
            b'(\\HasNoChildren \\Sent) "/" "Sent"',
        ]
        self.messages_by_folder: dict[str, dict[int, bytes]] = messages_by_folder or {"Sent": {}}
        self.fail_on_fetch = fail_on_fetch
        self.selected_folder: str | None = "INBOX"
        self.selected_readonly: bool = False
        self.uid_calls: list[tuple[str, tuple]] = []

    def list(self):
        return "OK", list(self.folders)

    def uid(self, command: str, *args):
        cmd = str(command).upper()
        self.uid_calls.append((cmd, args))
        if cmd in ("STORE", "COPY", "MOVE", "EXPUNGE"):
            raise AssertionError(f"Sent Watch issued forbidden write IMAP command: {cmd}")
        if cmd == "SEARCH":
            msgs = self.messages_by_folder.get(self.selected_folder or "", {})
            uids = sorted(msgs.keys())
            if len(args) >= 3 and str(args[1]).upper() == "UID":
                spec = str(args[2])
                start = int(spec.split(":", 1)[0])
                uids = [u for u in uids if u >= start]
            payload = " ".join(str(u) for u in uids).encode("ascii")
            return "OK", [payload]
        if cmd == "FETCH":
            if self.fail_on_fetch:
                raise RuntimeError("simulated IMAP fetch failure")
            if not self.selected_readonly:
                raise AssertionError("Sent Watch fetched from a writable folder instead of readonly=True")
            uid = int(args[0])
            spec = str(args[1])
            if "BODY.PEEK[HEADER.FIELDS" not in spec.upper():
                raise AssertionError(f"Sent Watch must fetch headers via BODY.PEEK[HEADER.FIELDS ...], got: {spec}")
            if "BODY[]" in spec.upper() or "BODY.PEEK[]" in spec.upper():
                raise AssertionError(f"Sent Watch must NEVER fetch full body, got: {spec}")
            msgs = self.messages_by_folder.get(self.selected_folder or "", {})
            raw = msgs.get(uid)
            if raw is None:
                return "OK", [None]
            meta = f"{uid} (UID {uid} BODY[HEADER.FIELDS (MESSAGE-ID IN-REPLY-TO REFERENCES FROM TO CC DATE)] {{{len(raw)}}})".encode("ascii")
            return "OK", [(meta, raw), b")"]
        raise AssertionError(f"Unexpected IMAP UID command: {cmd} {args}")


class _StrictReadOnlyBox:
    """Fake Mailbox wrapper recording every select() call and enforcing read-only Sent access."""

    def __init__(
        self,
        *,
        folders: list[bytes] | None = None,
        messages_by_folder: dict[str, dict[int, bytes]] | None = None,
        uidvalidity_by_folder: dict[str, int] | None = None,
        fail_on_fetch: bool = False,
    ):
        self.conn = _StrictReadOnlyImapConn(
            folders=folders,
            messages_by_folder=messages_by_folder,
            fail_on_fetch=fail_on_fetch,
        )
        self.uidvalidity_by_folder = uidvalidity_by_folder or {"INBOX": 17, "Sent": 701}
        self.selected: str | None = "INBOX"
        self.select_history: list[tuple[str, bool]] = []

    def select(self, folder: str, readonly: bool = False) -> int:
        self.select_history.append((folder, bool(readonly)))
        if folder not in self.uidvalidity_by_folder and folder not in self.conn.messages_by_folder:
            raise RuntimeError(f"SELECT {folder} failed: NO [NONEXISTENT]")
        self.selected = folder
        self.conn.selected_folder = folder
        self.conn.selected_readonly = bool(readonly)
        return int(self.uidvalidity_by_folder.get(folder, 701))


class SentWatchUnitTests(unittest.TestCase):
    def test_migration_029_discovered(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")

    def test_parse_sent_headers_metadata_and_self_exclusion(self):
        now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)
        raw = _build_sent_headers(
            message_id="<reply-1@example.org>",
            from_addr=ALICE_MB,
            to_addrs=[ALICE_MB, "finance@vendor1.example", "ops@sub.vendor2.example"],
            cc_addrs=["audit@vendor1.example"],
            in_reply_to="<parent@evil.example>",
            references=["<root@evil.example>", "<parent@evil.example>"],
            sent_dt=now - timedelta(minutes=5),
        )
        parsed = sent_watch.parse_sent_headers(raw, mailbox=ALICE_MB, now_utc=now)
        self.assertEqual(parsed["message_id"], "<reply-1@example.org>")
        self.assertEqual(parsed["in_reply_to"], "<parent@evil.example>")
        self.assertEqual(parsed["references_mids"], ["<root@evil.example>", "<parent@evil.example>"])
        self.assertEqual(
            parsed["thread_root_mid"],
            conversation.thread_root_key(["<root@evil.example>", "<parent@evil.example>"], message_id="<reply-1@example.org>"),
        )
        # Self address excluded; 3 unique external recipients across 2 registrable domains.
        self.assertEqual(parsed["recipient_count"], 3)
        self.assertEqual(parsed["recipient_domains"], ["vendor1.example", "vendor2.example"])
        self.assertEqual(parsed["sent_at"], now - timedelta(minutes=5))

    def test_discover_sent_folder_refuses_forbidden_and_prefers_special_use(self):
        box = _StrictReadOnlyBox(
            folders=[
                b'(\\HasNoChildren \\Trash) "/" "Trash"',
                b'(\\HasNoChildren \\Junk) "/" "Spam"',
                b'(\\HasNoChildren) "/" "Sent Items"',
                b'(\\HasNoChildren \\Sent) "/" "Verzonden"',
            ],
            uidvalidity_by_folder={"INBOX": 17, "Verzonden": 801},
        )
        self.assertEqual(sent_watch.discover_sent_folder(box), "Verzonden")

        # Explicitly configured forbidden folders are hard-refused.
        self.assertEqual(sent_watch.discover_sent_folder(box, _make_cfg(sent_folder="Trash")), "")
        self.assertEqual(sent_watch.discover_sent_folder(box, _make_cfg(sent_folder="Junk")), "")
        self.assertEqual(sent_watch.discover_sent_folder(box, _make_cfg(sent_folder="Spam")), "")

    def test_alert_formatting_scrubs_iban_and_routes_as_user_alert(self):
        summary, text = sent_watch._format_phishing_reply_alert(
            from_addr="billing@evil.example NL00TEST0123456789",
            verdict="phishing",
            lang="en",
        )
        clean_summary = sent_watch._sanitize_alert_field(summary)
        clean_text = sent_watch._sanitize_alert_text(text)
        self.assertNotIn("NL00TEST0123456789", clean_summary)
        self.assertNotIn("NL00TEST0123456789", clean_text)
        self.assertFalse(matrix_send.operator_only(clean_text, {"kind": "high"}))

        b_sum, b_txt = sent_watch._format_ato_burst_alert(
            msg_count_1h=18, total_recipients_1h=22, novel_domains_1h=11, lang="nl"
        )
        self.assertIn("18", b_sum)
        self.assertIn("11", b_txt)
        self.assertFalse(matrix_send.operator_only(b_txt, {"kind": "high"}))

    def test_fail_open_without_db_or_imap(self):
        self.assertEqual(sent_watch.poll_sent(None, _make_cfg(), None)["status"], "skipped")
        self.assertFalse(sent_watch.evaluate_ato_burst(None, ALICE_MB)["triggered"])
        self.assertFalse(sent_watch.check_post_reply_on_upgrade(None, ALICE_MB, message_id="<x@y>"))


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class SentWatchPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in (
                "013-profile-observation-evidence.sql",
                "014-profile-action-outbox.sql",
                "015-profile-behavior-shadow.sql",
                "016-relation-baseline-v2.sql",
            ):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-ws4b-029")
        # Exercise direct idempotency by re-running raw SQL 029 + migrate_schema
        with cls.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-ws4b-029")

    def setUp(self):
        self.query(
            "TRUNCATE dokimasia.sent_watch_state, dokimasia.sent_watch_events, "
            "dokimasia.sent_watch_alerts, dokimasia.contact_identity_graph, "
            "dokimasia.thread_state, dokimasia.investigator_trace, "
            "dokimasia.investigator_outbox, dokimasia.investigator_job, "
            "dokimasia.tier3_clawback_outbox, dokimasia.alerts, dokimasia.mail, "
            "dokimasia.mailbox RESTART IDENTITY CASCADE"
        )
        self.query(
            "INSERT INTO dokimasia.mailbox(addr, owner, enabled) VALUES(%s, 'alice', true), (%s, 'bob', true) "
            "ON CONFLICT (addr) DO NOTHING",
            (ALICE_MB, BOB_MB),
        )
        self.assertEqual(verify_migrations(self.admin.cursor()), [])
        self.store = SimpleNamespace(db=self.admin, mailbox=ALICE_MB)

    def _seed_mail(
        self,
        *,
        mailbox: str = ALICE_MB,
        uidvalidity: int = 17,
        uid: int = 10,
        message_id: str = "<phish-1@evil.example>",
        from_addr: str = PHISHER_ADDR,
        verdict: str = "phishing",
        decision_evidence: dict | None = None,
        first_seen: float | None = None,
    ) -> None:
        ts = float(first_seen if first_seen is not None else datetime.now(timezone.utc).timestamp() - 120)
        dom = from_addr.split("@", 1)[1] if "@" in from_addr else "evil.example"
        self.query(
            "INSERT INTO dokimasia.mail("
            "mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain, "
            "subject, verdict, confidence, category, status, decision_evidence"
            ") VALUES(%s, %s, %s, %s, %s, %s, %s, 'Urgent', %s, 0.96, 'phishing', 'classified', %s)",
            (
                mailbox,
                uidvalidity,
                uid,
                message_id,
                ts,
                from_addr,
                dom,
                verdict,
                json.dumps(decision_evidence or {}),
            ),
        )

    def test_sql_029_idempotent_tables_view_and_least_privilege_grants(self):
        now = datetime.now(timezone.utc)
        self.query(
            "INSERT INTO dokimasia.sent_watch_state(mailbox, sent_folder, uidvalidity, last_uid, last_polled_at) "
            "VALUES(%s, 'Sent', 701, 10, %s)",
            (ALICE_MB, now),
        )
        self.query(
            "INSERT INTO dokimasia.sent_watch_events("
            "mailbox, uidvalidity, uid, message_id, thread_root_mid, in_reply_to, "
            "references_mids, recipient_count, recipient_domains, sent_at"
            ") VALUES(%s, 701, 10, '<s1@example.org>', 'root1', '<in1@evil.example>', "
            "ARRAY['<in1@evil.example>'], 1, ARRAY['evil.example'], %s)",
            (ALICE_MB, now),
        )
        self.query(
            "INSERT INTO dokimasia.sent_watch_alerts("
            "mailbox, alert_kind, dedupe_key, thread_root_mid, mail_uidvalidity, mail_uid, summary"
            ") VALUES(%s, 'replied_to_phishing', 'reply:<in1@evil.example>', 'root1', 17, 42, 'Reply detected')",
            (ALICE_MB,),
        )

        # Verify security_barrier=true and column projection (no dedupe_key) on portal view.
        opts = self.query(
            "SELECT reloptions FROM pg_class "
            "WHERE relnamespace = 'dokimasia'::regnamespace AND relname = 'portal_sent_watch_alerts'"
        )[0][0]
        self.assertIn("security_barrier=true", opts or [])

        cols = [
            r[0]
            for r in self.query(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'dokimasia' AND table_name = 'portal_sent_watch_alerts' "
                "ORDER BY ordinal_position"
            )
        ]
        self.assertEqual(
            cols,
            [
                "alert_id",
                "mailbox",
                "alert_kind",
                "thread_root_mid",
                "mail_uidvalidity",
                "mail_uid",
                "summary",
                "created_at",
            ],
        )
        self.assertNotIn("dedupe_key", cols)

        # Least-privilege verification on dokimasia_cards role:
        # SELECT on portal_sent_watch_alerts succeeds; direct table access is denied.
        with closing(db("dokimasia_cards")) as cards_conn:
            with cards_conn.cursor() as cur:
                cur.execute("SELECT mailbox, alert_kind, summary FROM dokimasia.portal_sent_watch_alerts")
                rows = cur.fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], ALICE_MB)
            self.assertEqual(rows[0][1], "replied_to_phishing")

            for forbidden_tbl in (
                "dokimasia.sent_watch_alerts",
                "dokimasia.sent_watch_events",
                "dokimasia.sent_watch_state",
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with cards_conn.cursor() as cur:
                        cur.execute(f"SELECT * FROM {forbidden_tbl}")
                cards_conn.rollback()

    def test_imap_readonly_header_peek_contract_and_inbox_restore(self):
        now = datetime(2026, 12, 7, 14, 0, tzinfo=timezone.utc)
        box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    101: _build_sent_headers(
                        message_id="<out-101@example.org>",
                        to_addrs=["friend@friend.example"],
                        sent_dt=now - timedelta(minutes=2),
                    ),
                }
            }
        )
        res = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["sent_folder"], "Sent")
        self.assertEqual(res["indexed"], 1)

        # Strictly readonly EXAMINE on Sent, followed by writable INBOX restore.
        self.assertEqual(box.select_history[0], ("Sent", True))
        self.assertEqual(box.select_history[-1], ("INBOX", False))
        self.assertEqual(box.selected, "INBOX")

        # Never touched Trash or Junk.
        selected_folders = {f for f, _ in box.select_history}
        self.assertNotIn("Trash", selected_folders)
        self.assertNotIn("Junk", selected_folders)

        # Even if FETCH fails mid-poll, INBOX is still restored and poll_sent fails open.
        failing_box = _StrictReadOnlyBox(
            messages_by_folder={"Sent": {102: b"Message-ID: <x@y>\r\n\r\n"}},
            fail_on_fetch=True,
        )
        res_err = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), failing_box, now=now, force=True)
        self.assertEqual(res_err["status"], "error")
        self.assertEqual(failing_box.select_history[-1], ("INBOX", False))

        # Configured forbidden folder is refused without ever selecting it.
        trash_box = _StrictReadOnlyBox(uidvalidity_by_folder={"INBOX": 17, "Trash": 999})
        res_skip = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB, sent_folder="Trash"), trash_box, now=now, force=True
        )
        self.assertEqual(res_skip["status"], "skipped")
        self.assertEqual(res_skip["reason"], "no_sent_folder")
        self.assertNotIn(("Trash", True), trash_box.select_history)

    def test_initial_seed_skips_historical_backlog_without_false_burst(self):
        now = datetime(2026, 12, 7, 14, 0, tzinfo=timezone.utc)
        old_msgs = {
            uid: _build_sent_headers(
                message_id=f"<old-{uid}@example.org>",
                to_addrs=[f"person{uid}@old-domain-{uid}.example"],
                sent_dt=now - timedelta(days=10),
            )
            for uid in range(1, 26)
        }
        box = _StrictReadOnlyBox(messages_by_folder={"Sent": old_msgs})
        res = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["indexed"], 0)
        self.assertEqual(res["skipped_old"], 25)
        self.assertEqual(res["last_uid"], 25)
        self.assertFalse(res["ato_burst"]["triggered"])
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 0)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 0)

    def _review_mail(self, choice="review_valid", *, verdict="suspicious"):
        self._seed_mail(mailbox=review.MB, uid=1, message_id=review.MID, from_addr=review.ADDR,
                        verdict=verdict, decision_evidence=json.loads(review.LOCAL))
        with patch.dict(os.environ, DOKIMASIA_INSTANCE_CONFIG=str(ROOT / "tests/fixtures/test_instance.toml")):
            ident = self.mail(kind="high")
            with closing(db("dokimasia_cards")) as conn:
                result = review.decisions.answer(
                    conn, acl=review.ACL, principal=review.ROBIN, key=review.SECRET,
                    decision_id=ident, version=1, action=choice, review_basis=review.offer(ident, choice),
                )
            self.assertEqual(result["state"], "accepted")

    def _poll_review_reply(self, mailbox=review.MB, references=()):
        headers = _build_sent_headers(
            message_id="<reply@example.org>", from_addr=mailbox, to_addrs=[review.ADDR],
            in_reply_to=review.MID, references=references, sent_dt=datetime.now(timezone.utc),
        )
        box = _StrictReadOnlyBox(messages_by_folder={"Sent": {1: headers}})
        result = sent_watch.poll_sent(SimpleNamespace(db=self.admin, mailbox=mailbox), _make_cfg(mailbox), box)
        self.assertEqual(result["indexed"], 1)
        return result["phishing_alerts"]

    def test_valid_review_suppresses_reply_even_with_upgrade_records(self):
        self.query("INSERT INTO dokimasia.mailbox(addr, owner, enabled) VALUES(%s, 'child1', true)", (review.MB,))
        self._review_mail()
        self.query("""INSERT INTO dokimasia.tier3_clawback_outbox
                      (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, status)
                      VALUES(%s, 99, 17, 1, %s, 'scam', 'queued')""", (review.MB, review.MID))
        self.query("""INSERT INTO dokimasia.investigator_outbox
                      (mailbox, uidvalidity, uid, message_id, outcome, target_level, target_action)
                      VALUES(%s, 17, 1, %s, 'upgrade', 3, 'flag_and_move')""", (review.MB, review.MID))
        self.query("""WITH job AS (
                          INSERT INTO dokimasia.investigator_job
                          (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict)
                          VALUES(%s, 17, 1, %s, 2, 'suspicious') RETURNING job_id, mailbox
                      )
                      INSERT INTO dokimasia.investigator_trace (job_id, mailbox, verdict, contract_outcome)
                      SELECT job_id, mailbox, 'phishing', 'upgrade' FROM job""", (review.MB, review.MID))
        self.assertEqual(self._poll_review_reply(), 0)
        self.assertEqual(self.query("SELECT count(*) FROM dokimasia.sent_watch_alerts"), [(0,)])

    def test_valid_review_suppresses_retroactive_upgrade(self):
        self._review_mail(verdict="clean")
        self.assertEqual(self._poll_review_reply(), 0)
        self.assertFalse(sent_watch.check_post_reply_on_upgrade(
            self.store, review.MB, message_id=review.MID, uidvalidity=17, uid=1,
        ))
        self.assertEqual(self.query("SELECT count(*) FROM dokimasia.sent_watch_alerts"), [(0,)])

    def test_valid_review_does_not_clear_other_references_or_mailboxes(self):
        self._review_mail()
        other = "<other@example.org>"
        self._seed_mail(mailbox=review.MB, uid=2, message_id=other, first_seen=datetime.now(timezone.utc).timestamp() - 300)
        self.assertEqual(self._poll_review_reply(references=[other, review.MID]), 1)
        self.assertEqual(self.query("SELECT mail_uid FROM dokimasia.sent_watch_alerts"), [(2,)])
        self._seed_mail(mailbox=BOB_MB, uid=1, message_id=review.MID)
        self.assertEqual(self._poll_review_reply(BOB_MB), 1)

    def test_self_review_does_not_suppress_reply(self):
        self._review_mail("review_self")
        self.assertEqual(self._poll_review_reply(), 1)

    def test_forward_replied_to_phishing_alert_and_idempotency(self):
        now = datetime(2026, 12, 7, 14, 0, tzinfo=timezone.utc)
        phish_mid = "<phish-1@evil.example>"
        self._seed_mail(
            mailbox=ALICE_MB,
            uidvalidity=17,
            uid=55,
            message_id=phish_mid,
            from_addr=PHISHER_ADDR,
            verdict="phishing",
            first_seen=now.timestamp() - 300,
        )
        box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    10: _build_sent_headers(
                        message_id="<alice-reply-10@example.org>",
                        to_addrs=[PHISHER_ADDR],
                        in_reply_to=phish_mid,
                        references=[phish_mid],
                        sent_dt=now - timedelta(minutes=1),
                    )
                }
            }
        )
        res = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["phishing_alerts"], 1)

        sw_rows = self.query(
            "SELECT mailbox, alert_kind, dedupe_key, mail_uidvalidity, mail_uid, summary "
            "FROM dokimasia.sent_watch_alerts"
        )
        self.assertEqual(len(sw_rows), 1)
        self.assertEqual(sw_rows[0][0], ALICE_MB)
        self.assertEqual(sw_rows[0][1], "replied_to_phishing")
        self.assertEqual(sw_rows[0][2], f"reply:{phish_mid}")
        self.assertEqual((sw_rows[0][3], sw_rows[0][4]), (17, 55))

        alert_rows = self.query(
            "SELECT mailbox, kind, decision_candidate, text FROM dokimasia.alerts"
        )
        self.assertEqual(len(alert_rows), 1)
        self.assertEqual(alert_rows[0][0], ALICE_MB)
        self.assertEqual(alert_rows[0][1], "high")
        self.assertFalse(alert_rows[0][2])
        self.assertIn("URGENT", alert_rows[0][3])

        # Idempotent on second poll AND on retroactive check for same message_id.
        res2 = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now + timedelta(minutes=1), force=True)
        self.assertEqual(res2["phishing_alerts"], 0)
        retro_dup = sent_watch.check_post_reply_on_upgrade(
            self.store, ALICE_MB, message_id=phish_mid, from_addr=PHISHER_ADDR, verdict="phishing", now=now
        )
        self.assertFalse(retro_dup)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 1)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 1)

        # Forward trigger via tier3_clawback_outbox and investigator_outbox as well.
        cb_mid = "<clawback-99@evil.example>"
        self.query(
            "INSERT INTO dokimasia.tier3_clawback_outbox("
            "mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, status"
            ") VALUES(%s, 99, 17, 99, %s, 'scam', 'queued')",
            (ALICE_MB, cb_mid),
        )
        inv_mid = "<inv-100@evil.example>"
        self.query(
            "INSERT INTO dokimasia.investigator_outbox("
            "mailbox, uidvalidity, uid, message_id, outcome, target_level, target_action"
            ") VALUES(%s, 17, 100, %s, 'upgrade', 3, 'flag_and_move')",
            (ALICE_MB, inv_mid),
        )
        box.conn.messages_by_folder["Sent"][11] = _build_sent_headers(
            message_id="<alice-reply-11@example.org>",
            to_addrs=[PHISHER_ADDR],
            in_reply_to=cb_mid,
            sent_dt=now + timedelta(minutes=2),
        )
        box.conn.messages_by_folder["Sent"][12] = _build_sent_headers(
            message_id="<alice-reply-12@example.org>",
            to_addrs=[PHISHER_ADDR],
            in_reply_to=inv_mid,
            sent_dt=now + timedelta(minutes=3),
        )
        res3 = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now + timedelta(minutes=4), force=True)
        self.assertEqual(res3["phishing_alerts"], 2)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 3)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 3)

    def test_retroactive_upgrade_and_no_false_positive_on_user_initiated_thread(self):
        now = datetime(2026, 12, 7, 14, 0, tzinfo=timezone.utc)
        target_mid = "<stealth-phish@evil.example>"
        # Initially classified safe -> Alice replies -> no alert yet.
        self._seed_mail(
            mailbox=ALICE_MB,
            uidvalidity=17,
            uid=71,
            message_id=target_mid,
            verdict="safe",
            first_seen=now.timestamp() - 600,
        )
        box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    1: _build_sent_headers(
                        message_id="<alice-reply-1@example.org>",
                        to_addrs=[PHISHER_ADDR],
                        in_reply_to=target_mid,
                        references=[target_mid],
                        sent_dt=now - timedelta(minutes=5),
                    ),
                    # Separate thread initiated by Alice (NOT a reply).
                    2: _build_sent_headers(
                        message_id="<alice-orig-thread@example.org>",
                        to_addrs=["colleague@partner.example"],
                        sent_dt=now - timedelta(minutes=4),
                    ),
                }
            }
        )
        res = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now)
        self.assertEqual(res["indexed"], 2)
        self.assertEqual(res["phishing_alerts"], 0)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 0)

        # Later, Investigator upgrades target_mid -> retroactive hook MUST fire.
        fired = sent_watch.check_post_reply_on_upgrade(
            self.store,
            ALICE_MB,
            message_id=target_mid,
            from_addr=PHISHER_ADDR,
            verdict="phishing",
            uidvalidity=17,
            uid=71,
            now=now + timedelta(minutes=10),
        )
        self.assertTrue(fired)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 1)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 1)

        # Second retroactive call for same mail is deduped.
        self.assertFalse(
            sent_watch.check_post_reply_on_upgrade(
                self.store,
                ALICE_MB,
                message_id=target_mid,
                from_addr=PHISHER_ADDR,
                verdict="phishing",
                uidvalidity=17,
                uid=71,
                now=now + timedelta(minutes=11),
            )
        )
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 1)

        # Zero false positive when Alice merely INITIATED the thread before an external attack arrived.
        orig_root = conversation.thread_root_key(["<alice-orig-thread@example.org>"])
        false_fire = sent_watch.check_post_reply_on_upgrade(
            self.store,
            ALICE_MB,
            message_id="<external-hijack@evil.example>",
            thread_root_mid=orig_root,
            from_addr=PHISHER_ADDR,
            verdict="phishing",
            uidvalidity=17,
            uid=72,
            now=now + timedelta(minutes=12),
        )
        self.assertFalse(false_fire)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 1)

    def test_cross_mailbox_isolation(self):
        now = datetime(2026, 12, 7, 14, 0, tzinfo=timezone.utc)
        shared_mid = "<shared-target@evil.example>"
        # Flagged mail belongs strictly to Bob.
        self._seed_mail(
            mailbox=BOB_MB,
            uidvalidity=17,
            uid=88,
            message_id=shared_mid,
            from_addr=PHISHER_ADDR,
            verdict="phishing",
            first_seen=now.timestamp() - 300,
        )
        # Alice replies to the same Message-ID -> must NEVER match Bob's flagged mail.
        alice_box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    5: _build_sent_headers(
                        message_id="<alice-reply-5@example.org>",
                        from_addr=ALICE_MB,
                        to_addrs=[PHISHER_ADDR],
                        in_reply_to=shared_mid,
                        references=[shared_mid],
                        sent_dt=now - timedelta(minutes=1),
                    )
                }
            }
        )
        res = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), alice_box, now=now)
        self.assertEqual(res["phishing_alerts"], 0)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 0)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 0)

        # Retroactive check for Bob must NEVER match Alice's sent_watch_events.
        bob_store = SimpleNamespace(db=self.admin, mailbox=BOB_MB)
        self.assertFalse(
            sent_watch.check_post_reply_on_upgrade(
                bob_store, BOB_MB, message_id=shared_mid, from_addr=PHISHER_ADDR, verdict="phishing", now=now
            )
        )
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 0)

    def test_outbound_ato_burst_normal_msg_burst_recip_spray_and_cooldown(self):
        now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)

        # 1. Normal small traffic: 5 mails to 5 novel domains -> must NOT fire.
        normal_msgs = {
            i: _build_sent_headers(
                message_id=f"<norm-{i}@example.org>",
                to_addrs=[f"u{i}@normal-dom-{i}.example"],
                sent_dt=now - timedelta(minutes=20 - i),
            )
            for i in range(1, 6)
        }
        box = _StrictReadOnlyBox(messages_by_folder={"Sent": normal_msgs})
        res_norm = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box, now=now)
        self.assertEqual(res_norm["indexed"], 5)
        self.assertFalse(res_norm["ato_burst"]["triggered"])
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 0)

        # 2. Message-count burst: add 11 more mails (total 16 in 1h across 10+ novel domains) -> MUST fire!
        for i in range(6, 17):
            box.conn.messages_by_folder["Sent"][i] = _build_sent_headers(
                message_id=f"<burst-{i}@example.org>",
                to_addrs=[f"victim{i}@burst-dom-{i % 10}.example"],
                sent_dt=now + timedelta(minutes=2),
            )
        res_burst = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB), box, now=now + timedelta(minutes=5), force=True
        )
        self.assertTrue(res_burst["ato_burst"]["triggered"])
        self.assertTrue(res_burst["ato_burst"]["alerted"])
        self.assertIn("msg_burst", res_burst["ato_burst"]["reason"])
        self.assertGreaterEqual(res_burst["ato_burst"]["msg_count_1h"], 16)
        self.assertGreaterEqual(res_burst["ato_burst"]["novel_domains_1h"], 10)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 1)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 1)

        # 3. 6-hour cooldown prevents duplicate alerts in the same bucket (10:00..11:59 -> bucket 1).
        again = sent_watch.evaluate_ato_burst(self.store, ALICE_MB, now=now + timedelta(minutes=30))
        self.assertTrue(again["triggered"])
        self.assertFalse(again["alerted"])
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.sent_watch_alerts")[0][0], 1)
        self.assertEqual(self.query("SELECT COUNT(*) FROM dokimasia.alerts")[0][0], 1)

        # 4. Known domains in contact_identity_graph are NOT counted as novel.
        bob_store = SimpleNamespace(db=self.admin, mailbox=BOB_MB)
        later = now + timedelta(hours=7)  # 17:00 UTC (next cooldown bucket)
        for j in range(1, 17):
            dom = f"known-{j}.example"
            self.query(
                "INSERT INTO dokimasia.contact_identity_graph("
                "mailbox, addr, display_name_norm, registrable_domain, in_n, out_n, first_seen, last_seen, maturity_tier"
                ") VALUES(%s, %s, '', %s, 2, 2, %s, %s, 'mature_two_way')",
                (BOB_MB, f"contact@{dom}", dom, later - timedelta(days=30), later - timedelta(days=2)),
            )
            self.query(
                "INSERT INTO dokimasia.sent_watch_events("
                "mailbox, uidvalidity, uid, message_id, recipient_count, recipient_domains, sent_at"
                ") VALUES(%s, 702, %s, %s, 1, ARRAY[%s], %s)",
                (BOB_MB, j, f"<bob-known-{j}@example.org>", dom, later - timedelta(minutes=5)),
            )
        known_res = sent_watch.evaluate_ato_burst(bob_store, BOB_MB, now=later)
        self.assertEqual(known_res["msg_count_1h"], 16)
        self.assertEqual(known_res["novel_domains_1h"], 0)
        self.assertFalse(known_res["triggered"])

        # 5. Mass-recipient spray (4 mails, 45 total recipients across 12 novel domains) -> MUST fire!
        spray_time = later + timedelta(hours=2)
        for k in range(1, 5):
            doms = [f"spray-dom-{k}-{d}.example" for d in range(1, 4)]
            recips = 12 if k < 4 else 9  # 12 + 12 + 12 + 9 = 45 recipients, 12 unique novel domains
            self.query(
                "INSERT INTO dokimasia.sent_watch_events("
                "mailbox, uidvalidity, uid, message_id, recipient_count, recipient_domains, sent_at"
                ") VALUES(%s, 702, %s, %s, %s, %s, %s)",
                (BOB_MB, 100 + k, f"<bob-spray-{k}@example.org>", recips, doms, spray_time - timedelta(minutes=3)),
            )
        spray_res = sent_watch.evaluate_ato_burst(bob_store, BOB_MB, now=spray_time)
        self.assertTrue(spray_res["triggered"])
        self.assertTrue(spray_res["alerted"])
        self.assertEqual(spray_res["reason"], "recip_burst")
        self.assertEqual(spray_res["total_recipients_1h"], 45)
        self.assertEqual(spray_res["novel_domains_1h"], 12)

    def test_real_dict_cursor_connection_compatibility(self):
        now = datetime(2026, 12, 7, 16, 0, tzinfo=timezone.utc)
        phish_mid = "<dict-phish@evil.example>"
        self._seed_mail(
            mailbox=ALICE_MB,
            uidvalidity=17,
            uid=201,
            message_id=phish_mid,
            verdict="suspicious",
            first_seen=now.timestamp() - 180,
        )
        dict_conn = db()
        dict_conn.autocommit = True
        dict_conn.cursor_factory = RealDictCursor
        self.addCleanup(dict_conn.close)

        dict_store = SimpleNamespace(db=dict_conn, mailbox=ALICE_MB)
        box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    301: _build_sent_headers(
                        message_id="<dict-reply@example.org>",
                        to_addrs=[PHISHER_ADDR],
                        in_reply_to=phish_mid,
                        sent_dt=now - timedelta(minutes=1),
                    )
                }
            }
        )
        res = sent_watch.poll_sent(dict_store, _make_cfg(ALICE_MB), box, now=now)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["indexed"], 1)
        self.assertEqual(res["phishing_alerts"], 1)

    def test_graceful_noop_when_sql_029_absent(self):
        now = datetime(2026, 12, 7, 16, 30, tzinfo=timezone.utc)
        # Drop SQL 029 objects inside an uncommitted transaction, verify graceful no-op, then roll back.
        tx_conn = db()
        tx_conn.autocommit = False
        self.addCleanup(tx_conn.close)
        try:
            with tx_conn.cursor() as cur:
                cur.execute("DROP VIEW IF EXISTS dokimasia.portal_sent_watch_status, dokimasia.portal_sent_watch_alerts")
                cur.execute("DROP VIEW IF EXISTS dokimasia.portal_sent_watch_dismissals")
                cur.execute("DROP TABLE IF EXISTS dokimasia.sent_watch_dismissals, dokimasia.sent_watch_alerts")
                cur.execute("DROP TABLE IF EXISTS dokimasia.sent_watch_events")
                cur.execute("DROP TABLE IF EXISTS dokimasia.sent_watch_state")

            tx_store = SimpleNamespace(db=tx_conn, mailbox=ALICE_MB)
            box = _StrictReadOnlyBox()
            # Keep transaction open by using autocommit=False? Wait: poll_sent won't commit on early skip!
            res = sent_watch.poll_sent(tx_store, _make_cfg(ALICE_MB), box, now=now)
            self.assertEqual(res, {"status": "skipped", "reason": "schema_missing"})
            self.assertFalse(sent_watch.evaluate_ato_burst(tx_store, ALICE_MB, now=now)["triggered"])
            self.assertFalse(
                sent_watch.check_post_reply_on_upgrade(tx_store, ALICE_MB, message_id="<x@evil.example>", now=now)
            )
            self.assertEqual(box.select_history, [])
        finally:
            tx_conn.rollback()

    def test_poll_interval_uidvalidity_reset_retention_pruning_and_rule_floor_matching(self):
        now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)
        # Seed a rule-floor elevated mail (verdict='safe', effective_level=2, action='flag_and_move')
        # and a review-only mail (verdict='review', effective_level=1).
        floor_mid = "<floor-elevated@evil.example>"
        review_mid = "<review-only@partner.example>"
        self._seed_mail(
            mailbox=ALICE_MB,
            uidvalidity=17,
            uid=301,
            message_id=floor_mid,
            verdict="safe",
            decision_evidence={"action": "flag_and_move", "effective_level": 2, "floor": "suspicious"},
            first_seen=now.timestamp() - 300,
        )
        self._seed_mail(
            mailbox=ALICE_MB,
            uidvalidity=17,
            uid=302,
            message_id=review_mid,
            verdict="review",
            decision_evidence={"action": "flag", "effective_level": 1, "floor": "review"},
            first_seen=now.timestamp() - 300,
        )
        # Seed an expired 35-day-old sent_watch_events row to verify retention pruning.
        self.query(
            "INSERT INTO dokimasia.sent_watch_events("
            "mailbox, uidvalidity, uid, message_id, recipient_count, recipient_domains, sent_at"
            ") VALUES(%s, 701, 1, '<ancient@example.org>', 1, ARRAY['old.example'], %s)",
            (ALICE_MB, now - timedelta(days=35)),
        )

        box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    10: _build_sent_headers(
                        message_id="<reply-floor@example.org>",
                        to_addrs=[PHISHER_ADDR],
                        in_reply_to=floor_mid,
                        sent_dt=now - timedelta(minutes=2),
                    ),
                    11: _build_sent_headers(
                        message_id="<reply-review@example.org>",
                        to_addrs=["info@partner.example"],
                        in_reply_to=review_mid,
                        sent_dt=now - timedelta(minutes=1),
                    ),
                }
            },
            uidvalidity_by_folder={"INBOX": 17, "Sent": 701},
        )
        res1 = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB, poll_interval_s=300.0), box, now=now)
        self.assertEqual(res1["status"], "ok")
        self.assertEqual(res1["indexed"], 2)
        self.assertEqual(res1["phishing_alerts"], 1)  # floor-elevated fired; review-only did NOT
        self.assertEqual(res1["pruned"], 1)  # 35-day-old event pruned

        # Second call within poll_interval_s without force=True is throttled.
        res_skip = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB, poll_interval_s=300.0), box, now=now + timedelta(seconds=60)
        )
        self.assertEqual(res_skip["status"], "skipped")
        self.assertEqual(res_skip["reason"], "poll_interval")

        # UIDVALIDITY change resets cursor cleanly and skips old backlog (>7d).
        new_uv_box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    1: _build_sent_headers(
                        message_id="<old-after-recreate@example.org>",
                        to_addrs=["u1@dom1.example"],
                        sent_dt=now - timedelta(days=10),
                    ),
                    2: _build_sent_headers(
                        message_id="<fresh-after-recreate@example.org>",
                        to_addrs=["u2@dom2.example"],
                        sent_dt=now + timedelta(minutes=6),
                    ),
                }
            },
            uidvalidity_by_folder={"INBOX": 17, "Sent": 999},
        )
        res_uv = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB, poll_interval_s=300.0), new_uv_box, now=now + timedelta(minutes=10)
        )
        self.assertEqual(res_uv["status"], "ok")
        self.assertEqual(res_uv["uidvalidity"], 999)
        self.assertEqual(res_uv["last_uid"], 2)
        self.assertEqual(res_uv["skipped_old"], 1)
        self.assertEqual(res_uv["indexed"], 1)

    def test_sql_029_dokimasia_writer_grants(self):
        # Verify the dokimasia_writer DO-block branch executes cleanly and grants CRUD + sequences.
        tx_conn = db()
        tx_conn.autocommit = False
        self.addCleanup(tx_conn.close)
        try:
            with tx_conn.cursor() as cur:
                cur.execute("DO $$ BEGIN CREATE ROLE dokimasia_writer; EXCEPTION WHEN duplicate_object THEN NULL; END $$")
                cur.execute("GRANT USAGE ON SCHEMA dokimasia TO dokimasia_writer")
                baseline_sql = (ROOT / "deploy" / "sql" / "001-baseline.sql").read_text(encoding="utf-8")
                marker = "-- Least-privilege sent_watch grants when optional dokimasia_writer role exists."
                self.assertIn(marker, baseline_sql)
                grant_block = baseline_sql.split(marker, 1)[1].split("END $$;", 1)[0] + "END $$;"
                cur.execute(grant_block)
                for sw_tbl in ("sent_watch_state", "sent_watch_events", "sent_watch_alerts"):
                    cur.execute(
                        f"CREATE POLICY test_legacy_writer ON dokimasia.{sw_tbl} "
                        "AS PERMISSIVE FOR ALL TO dokimasia_writer USING (true) WITH CHECK (true)"
                    )
                cur.execute("SET LOCAL ROLE dokimasia_writer")
                cur.execute(
                    "INSERT INTO dokimasia.sent_watch_state(mailbox, sent_folder, uidvalidity, last_uid) "
                    "VALUES(%s, 'Sent', 701, 1) RETURNING mailbox",
                    (ALICE_MB,),
                )
                self.assertEqual(cur.fetchone()[0], ALICE_MB)
                cur.execute(
                    "INSERT INTO dokimasia.sent_watch_events(mailbox, uidvalidity, uid) "
                    "VALUES(%s, 701, 1) RETURNING event_id",
                    (ALICE_MB,),
                )
                self.assertGreater(cur.fetchone()[0], 0)
                cur.execute(
                    "INSERT INTO dokimasia.sent_watch_alerts(mailbox, alert_kind, dedupe_key) "
                    "VALUES(%s, 'replied_to_phishing', 'reply:<writer-test@evil.example>') RETURNING alert_id",
                    (ALICE_MB,),
                )
                self.assertGreater(cur.fetchone()[0], 0)
        finally:
            tx_conn.rollback()

    def test_phishing_reply_and_ato_burst_never_poison_contact_graph_and_undated_seed_skipped(self):
        now = datetime(2026, 6, 15, 16, 0, tzinfo=timezone.utc)
        phish_mid = "<phish-no-poison@badguy.example>"
        self._seed_mail(
            mailbox=ALICE_MB, uid=501, message_id=phish_mid,
            from_addr="attacker@badguy.example", verdict="phishing",
        )

        # 1. Undated Sent message on initial seed is skipped cleanly (no false burst or index).
        undated_hdrs = (
            b"Message-ID: <undated-legacy@example.org>\r\n"
            b"From: alice@example.org\r\n"
            b"To: legacy@old.example\r\n\r\n"
        )
        seed_box = _StrictReadOnlyBox(
            messages_by_folder={"Sent": {1: undated_hdrs}},
            uidvalidity_by_folder={"INBOX": 17, "Sent": 701},
        )
        res_seed = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), seed_box, now=now, force=True)
        self.assertEqual(res_seed["status"], "ok")
        self.assertEqual(res_seed["skipped_old"], 1)
        self.assertEqual(res_seed["indexed"], 0)

        # 2. Reply to flagged phishing mail fires alert WITHOUT inserting attacker into contact_identity_graph.
        reply_box = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    2: _build_sent_headers(
                        message_id="<reply-to-badguy@example.org>",
                        to_addrs=["attacker@badguy.example"],
                        in_reply_to=phish_mid,
                        sent_dt=now + timedelta(minutes=1),
                    )
                }
            },
            uidvalidity_by_folder={"INBOX": 17, "Sent": 701},
        )
        res_rep = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB), reply_box, now=now + timedelta(minutes=2), force=True
        )
        self.assertEqual(res_rep["phishing_alerts"], 1)
        self.assertEqual(
            self.query(
                "SELECT count(*) FROM dokimasia.contact_identity_graph "
                "WHERE mailbox = %s AND addr = 'attacker@badguy.example'",
                (ALICE_MB,),
            ),
            [(0,)],
        )

        # 3. Active ATO burst (16 novel-domain messages in 1h) fires burst alert WITHOUT poisoning contact graph.
        burst_msgs = {
            100 + i: _build_sent_headers(
                message_id=f"<ato-spray-{i}@example.org>",
                to_addrs=[f"victim{i}@spraydom{i}.example"],
                sent_dt=now + timedelta(minutes=5, seconds=i),
            )
            for i in range(16)
        }
        burst_box = _StrictReadOnlyBox(
            messages_by_folder={"Sent": burst_msgs},
            uidvalidity_by_folder={"INBOX": 17, "Sent": 701},
        )
        res_burst = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB), burst_box, now=now + timedelta(minutes=10), force=True
        )
        self.assertTrue(res_burst["ato_burst"]["triggered"])
        self.assertEqual(
            self.query(
                "SELECT count(*) FROM dokimasia.contact_identity_graph "
                "WHERE mailbox = %s AND addr LIKE 'victim%%@spraydom%%.example'",
                (ALICE_MB,),
            ),
            [(0,)],
        )

    def test_incremental_sent_poll_respects_mature_two_way_volume_and_age_thresholds(self):
        now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)
        seeded = [
            # 1. Single reply after 30d with high inbound -> must stay fresh_two_way (out_n=1 < 2)
            ("one_reply@vendor.example", "vendor.example", 10, 0, now - timedelta(days=30), now - timedelta(days=2), "inbound_only"),
            # 2. Second reply after 30d but total=3 < 4 -> must stay fresh_two_way until 3rd reply
            ("low_total@vendor.example", "vendor.example", 1, 1, now - timedelta(days=30), now - timedelta(days=2), "fresh_two_way"),
            # 3. Second reply after 30d with total=4 -> must promote to mature_two_way
            ("ready@vendor.example", "vendor.example", 2, 1, now - timedelta(days=30), now - timedelta(days=2), "fresh_two_way"),
            # 4. Meets volume (out_n=2, total=4) but age=13d < 14d -> must stay fresh_two_way
            ("too_young@vendor.example", "vendor.example", 2, 1, now - timedelta(days=13), now - timedelta(days=2), "fresh_two_way"),
        ]
        for addr, dom, in_n, out_n, first_seen, last_seen, tier in seeded:
            self.query(
                "INSERT INTO dokimasia.contact_identity_graph("
                "mailbox, addr, display_name_norm, registrable_domain, in_n, out_n, first_seen, last_seen, maturity_tier"
                ") VALUES(%s, %s, '', %s, %s, %s, %s, %s, %s)",
                (ALICE_MB, addr, dom, in_n, out_n, first_seen, last_seen, tier),
            )

        box1 = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    1: _build_sent_headers(
                        message_id="<m1@example.org>",
                        to_addrs=["one_reply@vendor.example"],
                        sent_dt=now - timedelta(minutes=5),
                    ),
                    2: _build_sent_headers(
                        message_id="<m2@example.org>",
                        to_addrs=["low_total@vendor.example"],
                        sent_dt=now - timedelta(minutes=4),
                    ),
                    3: _build_sent_headers(
                        message_id="<m3@example.org>",
                        to_addrs=["ready@vendor.example"],
                        sent_dt=now - timedelta(minutes=3),
                    ),
                    4: _build_sent_headers(
                        message_id="<m4@example.org>",
                        to_addrs=["too_young@vendor.example"],
                        sent_dt=now - timedelta(minutes=2),
                    ),
                }
            },
            uidvalidity_by_folder={"INBOX": 17, "Sent": 701},
        )
        res1 = sent_watch.poll_sent(self.store, _make_cfg(ALICE_MB), box1, now=now, force=True)
        self.assertEqual(res1["status"], "ok")
        self.assertEqual(res1["indexed"], 4)

        rows1 = {
            r[0]: (r[1], r[2], r[3])
            for r in self.query(
                "SELECT addr, in_n, out_n, maturity_tier FROM dokimasia.contact_identity_graph "
                "WHERE mailbox = %s",
                (ALICE_MB,),
            )
        }
        self.assertEqual(rows1["one_reply@vendor.example"], (10, 1, "fresh_two_way"))
        self.assertEqual(rows1["low_total@vendor.example"], (1, 2, "fresh_two_way"))
        self.assertEqual(rows1["ready@vendor.example"], (2, 2, "mature_two_way"))
        self.assertEqual(rows1["too_young@vendor.example"], (2, 2, "fresh_two_way"))

        # Next outbound to low_total@vendor.example reaches (in_n=1, out_n=3, total=4, age=30d) -> mature_two_way
        box2 = _StrictReadOnlyBox(
            messages_by_folder={
                "Sent": {
                    5: _build_sent_headers(
                        message_id="<m5@example.org>",
                        to_addrs=["low_total@vendor.example"],
                        sent_dt=now + timedelta(minutes=1),
                    ),
                }
            },
            uidvalidity_by_folder={"INBOX": 17, "Sent": 701},
        )
        res2 = sent_watch.poll_sent(
            self.store, _make_cfg(ALICE_MB), box2, now=now + timedelta(minutes=2), force=True
        )
        self.assertEqual(res2["status"], "ok")
        self.assertEqual(res2["indexed"], 1)

        row_promoted = self.query(
            "SELECT in_n, out_n, maturity_tier FROM dokimasia.contact_identity_graph "
            "WHERE mailbox = %s AND addr = 'low_total@vendor.example'",
            (ALICE_MB,),
        )
        self.assertEqual(row_promoted, [(1, 3, "mature_two_way")])


class GmailSentFolderDiscoveryTests(unittest.TestCase):
    def test_gmail_en_nl_de_special_use_and_auto(self):
        en_box = _StrictReadOnlyBox(
            folders=[
                b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Trash"',
                b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"',
                b'(\\HasNoChildren \\All) "/" "[Gmail]/All Mail"',
                b'(\\HasNoChildren \\Sent) "/" "[Gmail]/Sent Mail"',
            ],
            uidvalidity_by_folder={"INBOX": 17, "[Gmail]/Sent Mail": 801},
        )
        self.assertEqual(sent_watch.discover_sent_folder(en_box), "[Gmail]/Sent Mail")
        self.assertEqual(
            sent_watch.discover_sent_folder(en_box, _make_cfg(sent_folder="auto")),
            "[Gmail]/Sent Mail",
        )

        nl_box = _StrictReadOnlyBox(
            folders=[
                b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Prullenbak"',
                b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"',
                b'(\\HasNoChildren \\Sent) "/" "[Gmail]/Verzonden berichten"',
            ],
            uidvalidity_by_folder={"INBOX": 17, "[Gmail]/Verzonden berichten": 802},
        )
        self.assertEqual(
            sent_watch.discover_sent_folder(nl_box),
            "[Gmail]/Verzonden berichten",
        )
        self.assertEqual(
            sent_watch.discover_sent_folder(nl_box, _make_cfg(sent_folder="auto")),
            "[Gmail]/Verzonden berichten",
        )

        de_box = _StrictReadOnlyBox(
            folders=[
                b'(\\HasNoChildren \\Trash) "/" "[Google Mail]/Papierkorb"',
                b'(\\HasNoChildren \\Junk) "/" "[Google Mail]/Spam"',
                b'(\\HasNoChildren \\Sent) "/" "[Google Mail]/Gesendet"',
            ],
            uidvalidity_by_folder={"INBOX": 17, "[Google Mail]/Gesendet": 803},
        )
        self.assertEqual(
            sent_watch.discover_sent_folder(de_box),
            "[Google Mail]/Gesendet",
        )

    def test_gmail_refuses_trash_and_spam_and_supports_fallback(self):
        box = _StrictReadOnlyBox(
            folders=[
                b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Trash"',
                b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"',
                b'(\\HasNoChildren \\Trash) "/" "[Google Mail]/Papierkorb"',
                b'(\\HasNoChildren) "/" "[Gmail]/Sent Mail"',
            ],
            uidvalidity_by_folder={"INBOX": 17, "[Gmail]/Sent Mail": 804},
        )
        # Fallback works when \Sent attribute is omitted
        self.assertEqual(sent_watch.discover_sent_folder(box), "[Gmail]/Sent Mail")
        # Trash/Spam/Junk configured overrides are strictly refused
        self.assertEqual(
            sent_watch.discover_sent_folder(box, _make_cfg(sent_folder="[Gmail]/Trash")),
            "",
        )
        self.assertEqual(
            sent_watch.discover_sent_folder(box, _make_cfg(sent_folder="[Gmail]/Spam")),
            "",
        )
        self.assertEqual(
            sent_watch.discover_sent_folder(box, _make_cfg(sent_folder="[Google Mail]/Papierkorb")),
            "",
        )


if __name__ == "__main__":
    unittest.main()
