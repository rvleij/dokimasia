"""Real PostgreSQL & Portal HTTP integration tests for live-first INBOX catch-up (issue #76)."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.client import HTTPConnection
import importlib.util
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import psycopg2.errors
from psycopg2.extras import RealDictCursor

from dokimasia import (
    backfill,
    card_server,
    cards,
    catchup,
    decision_access,
    decision_notices as notices,
    decision_read,
    decisions,
    i18n,
    instance,
    integrity,
    matrix_send,
    portal_read,
    silence,
)
from dokimasia.card_server import CardHTTPServer
from dokimasia.store import Store, discover_migrations, migrate_schema, verify_migrations
from tests.test_decisions_pg import DecisionFixture, ROOT, SECRET, SOCKET, db


ALICE_MB = "alice@example.org"
BOB_MB = "bob@example.org"
PORTAL_ORIGIN = "https://portal.example.org"
AFTER = datetime(2020, 1, 1, tzinfo=timezone.utc)


def _load_deploy_watch():
    spec = importlib.util.spec_from_file_location(
        "dokimasia_deploy_watch_mod",
        ROOT / "scripts" / "dokimasia-deploy-watch.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _write_instance(tmp: Path, *, language: str = "en") -> Path:
    cfg = tmp / "instance.toml"
    cfg.write_text(
        f"""
[instance]
name = "Test Dokimasia"
timezone = "UTC"
language = "{language}"
public_url = "{PORTAL_ORIGIN}"

[mailboxes.alice]
address = "{ALICE_MB}"
config = "{tmp / 'alice.toml'}"
role = "operator"

[mailboxes.bob]
address = "{BOB_MB}"
config = "{tmp / 'bob.toml'}"
role = "member"

[portal]
enabled = true
auth_mode = "forward_auth"

[portal.forward_auth]
issuer = "https://id.example.org"
provider = "dokimasia-test-auth"
uid_header = "X-Test-Uid"
trusted_proxy_ips = ["127.0.0.1"]

[portal.principals.alice]
subject_env = "TEST_ALICE_SUB"
mailboxes = ["alice"]

[portal.principals.bob]
subject_env = "TEST_BOB_SUB"
mailboxes = ["bob"]

[notifications]
backend = "none"
""",
        encoding="utf-8",
    )
    return cfg


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class InboxCatchupPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        original = self.query
        self.query = lambda sql, params=(): original(
            sql.replace(
                "TRUNCATE decision_audit",
                "TRUNCATE inbox_catchup_state,decision_notice_member,decision_notice_batch,decision_audit",
            ),
            params,
        )
        super().setUp()

    def _http_req(self, port: int, method: str, path: str, uid: str, *, body=None, **headers):
        hdrs = {"X-Test-Uid": uid, **headers}
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
            conn.request(method, path, body, hdrs)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read().decode("utf-8")

    def test_migration_006_idempotent_and_cards_rbac(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertEqual(migs.get(6), "006-inbox-catchup.sql")
        self.assertIn("deploy/sql/006-inbox-catchup.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/006-inbox-catchup.sql", integrity.DAEMON)
        self.assertIn("deploy/sql/006-inbox-catchup.sql", integrity.PORTAL_ASSETS)

        migrate_schema(self.admin, commit="0" * 40)
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])

        with closing(db("dokimasia_cards")) as cards_conn:
            with cards_conn.cursor() as cur:
                cur.execute("SELECT * FROM dokimasia.portal_inbox_catchup")
                self.assertEqual(cur.fetchall(), [])
                cur.execute(
                    "SELECT dokimasia.portal_catchup_command(%s, 'probe', NULL, NULL, NULL, %s)",
                    (ALICE_MB, "op-sub"),
                )
                self.assertEqual(cur.fetchone()[0], "probed")
            cards_conn.commit()

            for stmt in (
                ("INSERT INTO dokimasia.inbox_catchup_state (mailbox) VALUES (%s)", ("evil@example.org",)),
                ("UPDATE dokimasia.inbox_catchup_state SET status = 'complete'", ()),
                ("DELETE FROM dokimasia.inbox_catchup_state", ()),
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with cards_conn.cursor() as cur:
                        cur.execute(*stmt)
                cards_conn.rollback()

    def test_portal_catchup_command_lifecycle_and_audit(self):
        with self.admin, self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.inbox_catchup_state
                       (mailbox, uidvalidity, anchor_uid, phase, status, target_scope,
                        cursor_uid, remaining_older_n, oldest_remaining_at, prompt_eligible)
                   VALUES (%s, 17, 500, 'older_prompt', 'awaiting_choice', 'initial_30d',
                           101, 400, now() - interval '90 days', true)""",
                (ALICE_MB,),
            )

        with closing(db("dokimasia_cards")) as cards_conn:
            res_start = portal_read.execute_catchup_command(
                cards_conn, mailbox=ALICE_MB, command="start",
                scope="next_500", batch_size=50, apply_actions=False, actor="sub-alice",
            )
            self.assertEqual(res_start, "started")

        with self.admin.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM dokimasia.inbox_catchup_state WHERE mailbox = %s", (ALICE_MB,))
            row = cur.fetchone()
            self.assertEqual(row["status"], "running")
            self.assertEqual(row["pending_command"], "start")
            self.assertEqual(row["pending_scope"], "next_500")
            self.assertEqual(row["pending_batch_size"], 50)
            self.assertFalse(row["pending_apply_actions"])

            # Simulate daemon having resolved pending start into active run (300 planned, 50 done, 100 older)
            cur.execute(
                """UPDATE dokimasia.inbox_catchup_state
                   SET pending_command = NULL, pending_scope = NULL, pending_batch_size = NULL,
                       pending_apply_actions = NULL, planned_n = 300, processed_run_n = 50,
                       remaining_older_n = 100
                   WHERE mailbox = %s""",
                (ALICE_MB,),
            )
        self.admin.commit()

        with closing(db("dokimasia_cards")) as cards_conn:
            self.assertEqual(
                portal_read.execute_catchup_command(cards_conn, mailbox=ALICE_MB, command="pause", actor="sub-alice"),
                "paused",
            )
            self.assertEqual(
                portal_read.execute_catchup_command(
                    cards_conn, mailbox=ALICE_MB, command="resume", batch_size=100, actor="sub-alice"
                ),
                "resumed",
            )
            self.assertEqual(
                portal_read.execute_catchup_command(cards_conn, mailbox=ALICE_MB, command="cancel", actor="sub-alice"),
                "cancelled",
            )

        with self.admin.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM dokimasia.inbox_catchup_state WHERE mailbox = %s", (ALICE_MB,))
            row = cur.fetchone()
            self.assertEqual(row["status"], "cancelled")
            self.assertEqual(row["batch_size"], 100)
            # Remaining rolls unfinished (300 - 50 = 250) back into 100 -> 350
            self.assertEqual(row["remaining_older_n"], 350)

        with closing(db("dokimasia_cards")) as cards_conn:
            self.assertEqual(
                portal_read.execute_catchup_command(cards_conn, mailbox=ALICE_MB, command="probe", actor="sub-alice"),
                "probed",
            )
            self.assertEqual(
                portal_read.execute_catchup_command(cards_conn, mailbox=ALICE_MB, command="probe", actor="sub-alice"),
                "already_running",
            )
            self.assertEqual(
                portal_read.execute_catchup_command(cards_conn, mailbox=ALICE_MB, command="cancel", actor="sub-alice"),
                "cancelled",
            )
            self.assertEqual(
                portal_read.execute_catchup_command(cards_conn, mailbox=ALICE_MB, command="dismiss", actor="sub-alice"),
                "dismissed",
            )

        with self.admin.cursor() as cur:
            cur.execute(
                """SELECT choice FROM dokimasia.decision_audit
                   WHERE mailbox = %s AND kind = 'mail' AND source_id = %s
                   ORDER BY id""",
                (ALICE_MB, f"inbox_catchup:{ALICE_MB}"),
            )
            choices = [r[0] for r in cur.fetchall()]
        self.assertIn("catchup_start", choices)
        self.assertIn("catchup_pause", choices)
        self.assertIn("catchup_resume", choices)
        self.assertIn("catchup_cancel", choices)
        self.assertIn("catchup_probe", choices)
        self.assertIn("catchup_dismiss", choices)

    def test_portal_http_catchup_operator_auth_csrf_and_acl(self):
        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_instance(Path(td), language="en")
            with patch.dict(
                os.environ,
                {
                    "DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                    "TEST_ALICE_SUB": "sub-alice",
                    "TEST_BOB_SUB": "sub-bob",
                },
            ), patch.object(card_server, "P0_ORIGIN", PORTAL_ORIGIN), patch.object(
                cards, "resolve_secret", return_value=SECRET
            ), i18n.use_language("en"):
                inst = instance.current_instance()
                acl = decision_access.DecisionAccess.from_instance(inst)
                provider = decision_access.identity_provider_from_instance(
                    inst, acl, secret_resolver=lambda: SECRET, secure=True,
                )
                srv = CardHTTPServer(
                    ("127.0.0.1", 0),
                    ensure_schema=False,
                    decision_access=acl,
                    identity_provider=provider,
                    decision_writes=True,
                    store_factory=lambda: db("dokimasia_cards"),
                )
                self.addCleanup(srv.server_close)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                self.addCleanup(t.join, 5)
                self.addCleanup(srv.shutdown)
                port = srv.server_address[1]

                # 1. Existing deployment with no catchup rows: quiet Overview, Probe button in Learning
                st_ov, _, html_ov = self._http_req(port, "GET", "/", "sub-alice")
                self.assertEqual(st_ov, 200)
                self.assertNotIn("inbox-catchup-heading", html_ov)

                st_lr, _, html_lr = self._http_req(port, "GET", "/?weergave=leren", "sub-alice")
                self.assertEqual(st_lr, 200)
                self.assertIn("Check for older INBOX mail", html_lr)
                self.assertIn('action="/catchup/alice"', html_lr)

                # Invalid melding rejected 404
                st_bad_ov, _, _ = self._http_req(port, "GET", "/?melding=invalid_x", "sub-alice")
                self.assertEqual(st_bad_ov, 404)
                st_bad_lr, _, _ = self._http_req(port, "GET", "/?weergave=leren&melding=invalid_x", "sub-alice")
                self.assertEqual(st_bad_lr, 404)

                # 2. Seed awaiting_choice for Alice and running for Bob
                with self.admin, self.admin.cursor() as cur:
                    cur.execute(
                        """INSERT INTO dokimasia.inbox_catchup_state
                               (mailbox, uidvalidity, anchor_uid, phase, status, target_scope,
                                cursor_uid, planned_n, processed_run_n, remaining_older_n,
                                oldest_remaining_at, prompt_eligible)
                           VALUES
                               (%s, 17, 600, 'older_prompt', 'awaiting_choice', 'initial_30d', 101, 0, 0, 250, now() - interval '60 days', true),
                               (%s, 19, 300, 'initial_30d', 'running', 'initial_30d', 250, 100, 20, 40, now() - interval '45 days', true)""",
                        (ALICE_MB, BOB_MB),
                    )

                # Non-operator Bob sees read-only progress badge on Overview, never forms
                st_bob, _, html_bob = self._http_req(port, "GET", "/", "sub-bob")
                self.assertEqual(st_bob, 200)
                self.assertIn("Background catch-up status is managed by operators.", html_bob)
                self.assertNotIn("/catchup/", html_bob)

                # Operator Alice sees prompt + CSRF token on Overview
                st_op, hdr_op, html_op = self._http_req(port, "GET", "/", "sub-alice")
                self.assertEqual(st_op, 200)
                self.assertIn("Historical INBOX catch-up", html_op)
                self.assertIn("Start AI catch-up", html_op)
                csrf_m = re.search(r'name="csrf" value="([^"]+)"', html_op)
                self.assertIsNotNone(csrf_m)
                csrf_tok = csrf_m.group(1)
                cookie = hdr_op["Set-Cookie"].split(";")[0]

                # Bob attempting POST even with stolen CSRF/Origin gets 403
                st_bob_post, _, _ = self._http_req(
                    port, "POST", "/catchup/bob", "sub-bob",
                    body=urlencode({"csrf": csrf_tok, "command": "pause"}),
                    Origin=PORTAL_ORIGIN,
                    Cookie=cookie,
                    **{"Content-Type": "application/x-www-form-urlencoded"},
                )
                self.assertEqual(st_bob_post, 403)

                # Alice attempting cross-mailbox POST /catchup/bob gets 403
                st_cross, _, _ = self._http_req(
                    port, "POST", "/catchup/bob", "sub-alice",
                    body=urlencode({"csrf": csrf_tok, "command": "pause"}),
                    Origin=PORTAL_ORIGIN,
                    Cookie=cookie,
                    **{"Content-Type": "application/x-www-form-urlencoded"},
                )
                self.assertEqual(st_cross, 403)

                # Bad Origin / CSRF / input checks
                st_bad_origin, _, _ = self._http_req(
                    port, "POST", "/catchup/alice", "sub-alice",
                    body=urlencode({"csrf": csrf_tok, "command": "start", "scope": "days_90"}),
                    Origin="https://evil.example",
                    Cookie=cookie,
                    **{"Content-Type": "application/x-www-form-urlencoded"},
                )
                self.assertEqual(st_bad_origin, 403)

                st_bad_csrf, _, _ = self._http_req(
                    port, "POST", "/catchup/alice", "sub-alice",
                    body=urlencode({"csrf": "wrong", "command": "start", "scope": "days_90"}),
                    Origin=PORTAL_ORIGIN,
                    Cookie=cookie,
                    **{"Content-Type": "application/x-www-form-urlencoded"},
                )
                self.assertEqual(st_bad_csrf, 403)

                st_bad_scope, _, _ = self._http_req(
                    port, "POST", "/catchup/alice", "sub-alice",
                    body=urlencode({"csrf": csrf_tok, "command": "start", "scope": "all_evil"}),
                    Origin=PORTAL_ORIGIN,
                    Cookie=cookie,
                    **{"Content-Type": "application/x-www-form-urlencoded"},
                )
                self.assertEqual(st_bad_scope, 400)

                # Valid Start command
                st_ok, hdr_ok, _ = self._http_req(
                    port, "POST", "/catchup/alice", "sub-alice",
                    body=urlencode({
                        "csrf": csrf_tok, "command": "start",
                        "scope": "days_90", "batch_size": "50", "return_to": "overview",
                    }),
                    Origin=PORTAL_ORIGIN,
                    Cookie=cookie,
                    **{"Content-Type": "application/x-www-form-urlencoded"},
                )
                self.assertEqual(st_ok, 303)
                self.assertEqual(hdr_ok["Location"], "/?melding=catchup_started")

                st_notice, _, html_notice = self._http_req(port, "GET", hdr_ok["Location"], "sub-alice")
                self.assertEqual(st_notice, 200)
                self.assertIn("Historical INBOX AI catch-up started.", html_notice)
                self.assertIn('name="command" value="pause"', html_notice)

    def test_suppress_push_isolation_end_to_end(self):
        deploy_watch = _load_deploy_watch()
        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}), patch.object(
                matrix_send, "room_for", side_effect=lambda k: f"!{k}:test"
            ):
                with self.admin, self.admin.cursor() as cur:
                    ev = '{"investigation":{"completed":true,"checks":["auth"]}}'
                    cur.execute(
                        """INSERT INTO dokimasia.mail
                               (mailbox, uidvalidity, uid, from_addr, message_id, first_seen, status, subject, verdict, decision_evidence)
                           VALUES
                               (%s, 17, 1, 's1@example.test', '<sup-1@ex>', 1, 'classified', 'Suppressed catch-up', 'suspicious', %s),
                               (%s, 17, 2, 's2@example.test', '<live-2@ex>', 2, 'classified', 'Live mail alert', 'suspicious', %s)
                           ON CONFLICT (mailbox, uidvalidity, uid) DO NOTHING""",
                        (ALICE_MB, ev, ALICE_MB, ev),
                    )

                with self.admin.cursor(cursor_factory=RealDictCursor) as cur:
                    sup_dec = decisions.publish_mail_alert(
                        cur, mailbox=ALICE_MB, validity=17, uid=1, addr="s1@example.test",
                        mid="<sup-1@ex>", kind="review", text="Suppressed decision alert",
                        sender_name="Sender One", suppress_push=True,
                    )
                    live_dec = decisions.publish_mail_alert(
                        cur, mailbox=ALICE_MB, validity=17, uid=2, addr="s2@example.test",
                        mid="<live-2@ex>", kind="review", text="Live decision alert",
                        sender_name="Sender Two", suppress_push=False,
                    )
                    # Also insert one standalone suppressed alert and one standalone live alert
                    cur.execute(
                        """INSERT INTO dokimasia.alerts(created_at, kind, text, mailbox, suppress_push)
                           VALUES (extract(epoch FROM clock_timestamp()), 'review', 'Standalone suppressed', %s, true)""",
                        (ALICE_MB,),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.alerts(created_at, kind, text, mailbox, suppress_push)
                           VALUES (extract(epoch FROM clock_timestamp()), 'review', 'Standalone live', %s, false)
                           RETURNING id""",
                        (ALICE_MB,),
                    )
                    live_sa_id = cur.fetchone()["id"]
                    # Set past notice_due_at on both decisions to test quiet-hours night suppression
                    cur.execute(
                        "UPDATE dokimasia.decision SET notice_due_at = now() - interval '1 hour' "
                        "WHERE id IN (%s, %s) RETURNING notice_due_at",
                        (sup_dec, live_dec),
                    )
                    due_ts = cur.fetchone()["notice_due_at"]
                self.admin.commit()

                # 1. Both decisions ARE visible in Portal Overview
                with closing(db("dokimasia_cards")) as cards_conn:
                    pending, _, _, _ = decision_read.inbox(cards_conn, ["alice"])
                pending_ids = {r["id"] for r in pending}
                self.assertIn(sup_dec, pending_ids)
                self.assertIn(live_dec, pending_ids)

                # 2. decision_notices skips suppressed decisions & alerts, delivers live ones
                mail_batch = notices._prepare(self.admin, "alice", "mail", AFTER)
                self.assertIsNotNone(mail_batch)
                with self.admin.cursor() as cur:
                    cur.execute(
                        "SELECT decision_id FROM dokimasia.decision_notice_member WHERE batch_id = %s",
                        (mail_batch,),
                    )
                    prep_ids = {r[0] for r in cur.fetchall()}
                self.assertNotIn(sup_dec, prep_ids)
                self.assertIn(live_dec, prep_ids)
                self.assertIsNone(notices._prepare(self.admin, "alice", "night", AFTER, slot=due_ts))

                # 3. _prepare_service skips standalone suppressed alert
                svc_batch = notices._prepare_service(self.admin, "alice", 0.0)
                self.assertIsNotNone(svc_batch)
                with self.admin.cursor() as cur:
                    cur.execute(
                        "SELECT source_alert FROM dokimasia.decision_notice_batch WHERE id = %s",
                        (svc_batch,),
                    )
                    self.assertEqual(cur.fetchone()[0], live_sa_id)

                # 4. deploy-watch read_alerts omits suppressed rows
                with self.admin.cursor(cursor_factory=RealDictCursor) as cur:
                    dw_alerts = deploy_watch.read_alerts(cur, 0, ())
                dw_texts = {r["text"] for r in dw_alerts}
                self.assertNotIn("Suppressed decision alert", dw_texts)
                self.assertNotIn("Standalone suppressed", dw_texts)
                self.assertIn("Live decision alert", dw_texts)

                # 5. Silence check ignores suppressed unprinted alerts
                with self.admin.cursor() as cur:
                    cur.execute(
                        "SELECT id, mailbox, created_at, printed_at, "
                        "COALESCE((to_jsonb(alerts)->>'suppress_push')::boolean, false) AS suppress_push "
                        "FROM dokimasia.alerts WHERE suppress_push IS TRUE ORDER BY id"
                    )
                    sup_rows = [
                        dict(zip(("id", "mailbox", "created_at", "printed_at", "suppress_push"), row))
                        for row in cur.fetchall()
                    ]
                self.assertTrue(len(sup_rows) >= 2)
                now_ts = time.time() + 9999
                samples = {ALICE_MB: {"cursor": 2, "mail_stamp": [1, 2]}}
                _, silence_failures = silence.evaluate(samples, sup_rows, {"samples": samples, "mailboxes": {}}, now=now_ts)
                self.assertEqual(silence_failures, [])

    def test_backfill_180d_sent_contacts_pg(self):
        with self.admin, self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.contact_identity_graph
                       (mailbox, addr, display_name_norm, registrable_domain, in_n, out_n, maturity_tier)
                   VALUES (%s, 'partner@vendor.example', 'alice inbound', 'vendor.example', 2, 0, 'inbound_only')
                   ON CONFLICT (mailbox, addr) DO UPDATE SET
                       display_name_norm = EXCLUDED.display_name_norm, in_n = 2, out_n = 0""",
                (ALICE_MB,),
            )

        class _StoreWrap:
            def __init__(self, conn):
                self.db = conn

        now = datetime.now(timezone.utc)
        cutoff_90d = now - timedelta(days=90)
        sent_120d = now - timedelta(days=120)
        m = EmailMessage()
        m["From"] = f"Alice <{ALICE_MB}>"
        m["To"] = "partner@vendor.example"
        m["Cc"] = "new120@vendor.example"
        m["Subject"] = "Q1 contract"
        m["Message-ID"] = "<sent-pg-120d@example.org>"
        m["Date"] = sent_120d.strftime("%a, %d %b %Y %H:%M:%S +0000")
        m.set_content("Sending Q1 update.")

        res = backfill.process_backfill_message(
            _StoreWrap(self.admin), bytes(m), mailbox=ALICE_MB, folder="Sent", is_sent=True,
            msg_date=None, thread_cutoff=cutoff_90d,
        )
        self.assertEqual(res["status"], "processed")
        self.assertEqual(res["reason"], "outbound_contact_only")
        self.assertTrue(res["updated_contacts"])
        self.assertFalse(res["updated_thread"])

        with self.admin.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """SELECT addr, display_name_norm, in_n, out_n, first_seen
                   FROM dokimasia.contact_identity_graph
                   WHERE mailbox = %s AND addr IN ('partner@vendor.example', 'new120@vendor.example')
                   ORDER BY addr""",
                (ALICE_MB,),
            )
            rows = {r["addr"]: r for r in cur.fetchall()}
            self.assertEqual(rows["partner@vendor.example"]["display_name_norm"], "alice inbound")
            self.assertEqual(rows["partner@vendor.example"]["out_n"], 1)
            self.assertEqual(rows["new120@vendor.example"]["out_n"], 1)
            self.assertEqual(rows["new120@vendor.example"]["display_name_norm"], "")
            self.assertLess((rows["new120@vendor.example"]["first_seen"] - sent_120d).total_seconds(), 5)
            cur.execute("SELECT count(*) AS n FROM dokimasia.thread_state WHERE mailbox = %s", (ALICE_MB,))
            self.assertEqual(cur.fetchone()["n"], 0)


if __name__ == "__main__":
    unittest.main()
