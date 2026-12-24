"""Real PostgreSQL & Portal HTTP integration tests for v2026.12.16 Unified Mode."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import types
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from psycopg2.extras import RealDictCursor

from dokimasia import (
    card_server,
    cards,
    config,
    decision_access,
    decision_notices as notices,
    decisions,
    deployed,
    i18n,
    instance,
    investigator_worker,
    main as main_mod,
    portal_read,
    profile_actions,
    profile_behavior,
    review_feedback,
)
from dokimasia.card_server import CardHTTPServer
from dokimasia.store import Store, verify_migrations
from tests.test_decisions_pg import DecisionFixture, SECRET, SOCKET, db


ALICE_MB = "alice@example.org"
BOB_MB = "bob@example.org"
PORTAL_ORIGIN = "https://portal.example.org"
AFTER = datetime(2020, 1, 1, tzinfo=timezone.utc)


def _write_instance(tmp: Path) -> Path:
    cfg = tmp / "instance.toml"
    cfg.write_text(
        f"""
[instance]
name = "Test Unified Dokimasia"
timezone = "UTC"
language = "en"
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
mailboxes = ["alice", "bob"]

[portal.principals.bob]
subject_env = "TEST_BOB_SUB"
mailboxes = ["bob"]

[notifications]
backend = "none"
""",
        encoding="utf-8",
    )
    (tmp / "alice.toml").write_text('[actions]\nmode = "flag_only"\n', encoding="utf-8")
    (tmp / "bob.toml").write_text('[actions]\nmode = "move"\n', encoding="utf-8")
    return cfg


def _fake_cfg(mailbox: str, *, mode: str = "move"):
    return types.SimpleNamespace(
        imap=types.SimpleNamespace(mailbox=mailbox),
        actions=config.ActionsCfg(mode=mode, flag_review=True, mark_checked=True),
        folders=types.SimpleNamespace(review="AI Quarantine", spam="auto", archive="Archive"),
        trusted_senders=frozenset(),
    )


def _maps_snapshot(inbox_uids, junk_uids=(), archive_uids=(), *, uv: int = 1, at: datetime):
    ts = at.isoformat()
    return {
        "inbox": ["INBOX", uv, profile_behavior.pack_uids(sorted(inbox_uids)), ts, ts],
        "junk": ["Junk", uv, profile_behavior.pack_uids(sorted(junk_uids)), ts, ts, {"deleted": []}],
        "archive": ["Archive", uv, profile_behavior.pack_uids(sorted(archive_uids)), ts, ts, {"deleted": []}],
    }


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class UnifiedModePgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        with closing(db()) as conn:
            self.dsn = conn.dsn
        with closing(db("dokimasia_cards")) as conn:
            self.cards_dsn = conn.dsn
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
                        (ALICE_MB, BOB_MB))
            cur.execute(
                "TRUNCATE profile_action_event, profile_action_receipt, profile_action_outbox, "
                "profile_decision_source, profile_action_policy, profile_manual_gate, "
                "profile_behavior_event, profile_behavior_poll, profile_behavior_pilot, "
                "decision_notice_member, decision_notice_batch, decision_review_result, "
                "decision_audit, decision, alerts, card_action, mail, msg_copy, msg, contact "
                "RESTART IDENTITY CASCADE"
            )
            cur.execute("DELETE FROM meta WHERE k LIKE 'uidvalidity:%' OR k LIKE 'last_uid:%'")

    def _seed_mail(self, cur, *, mailbox: str, uv: int, uid: int, mid: str,
                   from_addr: str = "sender@example.test", from_domain: str = "example.test",
                   verdict: str = "review", evidence: dict | None = None):
        ev = evidence if evidence is not None else {
            "version": 1,
            "floor": "review",
            "effective_level": 1,
            "hard": False,
            "hard_hits": [],
            "signal_codes": ["mime_divergence"],
            "investigation_evidence": {"auth": {"dmarc": "pass", "dkim": "pass", "dkim_aligned": True}},
            "review_profile": {
                "version": 1,
                "pattern_key": "k:" + sha256(f"{from_addr}:{uid}".encode()).hexdigest()[:16],
                "subject_kind": "invoice",
                "shape": "v1:a0:l1:r0",
                "links": ["example.test"],
                "reply_domain": "",
                "auth": ["pass", "pass", "pass"],
                "isolated": True,
            },
        }
        cur.execute(
            """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, reasons, status, decision_evidence)
               VALUES (%s, %s, %s, %s, extract(epoch FROM now()), %s, %s,
                       'Test subject', %s, 0.8, 'notification', 'test reason', 'classified', %s)""",
            (mailbox, uv, uid, mid, from_addr, from_domain, verdict, json.dumps(ev)),
        )

    def test_migration_016_cutover_and_stage1_move_without_grant(self):
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            self.assertEqual(verify_migrations(cur), [])
            self.assertEqual(deployed.read_rollback_phase(cur), "post-017")
            # Zero profile_scope rows: mailbox still uses unified outbox with default 'active'
            alice_cfg = _fake_cfg(ALICE_MB, mode="move")
            bob_cfg = _fake_cfg(BOB_MB, mode="move")
            self.assertFalse(profile_actions.is_paused(cur, ALICE_MB))
            self.assertEqual(profile_actions.effective_mode(cur, alice_cfg), "move")

            # Legacy Pilot mailbox with policy='flag_only' cuts over cleanly to TOML 'move'
            profile_actions.set_phase(cur, ALICE_MB, "flag_only", "legacy:pilot", "pilot_rollout")
            self.assertFalse(profile_actions.is_paused(cur, ALICE_MB))
            self.assertEqual(profile_actions.effective_mode(cur, alice_cfg), "move")

            # Paused mailbox ('card_only') stays paused regardless of TOML mode
            profile_actions.set_phase(cur, BOB_MB, "card_only", "user:bob", "manual_pause")
            self.assertTrue(profile_actions.is_paused(cur, BOB_MB))
            self.assertEqual(profile_actions.effective_mode(cur, bob_cfg), "card_only")

            # Stage-1 Level-3 phishing queues 'move' WITHOUT a 14-day grant!
            mid = "<l3-phish@example.test>"
            self._seed_mail(cur, mailbox=ALICE_MB, uv=10, uid=1, mid=mid, verdict="phishing")
            snap = sha256(b"raw-l3").hexdigest()
            dec_id = profile_actions.intake(
                cur, mailbox=ALICE_MB, uv=10, uid=1, ident=None, snapshot=snap,
                dossier={"version": 1, "level": 3, "hard": True, "high_confidence_hard": True,
                         "payment_change": False, "shape": False, "delta": False,
                         "covered_hard": False, "protected": False, "sender_unique": True},
                action="flag_and_move", colour="red", weak=False, delta=False,
                want_card=True, may_flag=True, may_move=True,
            )
            self.assertIsNotNone(dec_id)
            cur.execute(
                "SELECT effective_action, grant_id, status FROM profile_action_outbox WHERE decision_id=%s",
                (dec_id,),
            )
            outbox = cur.fetchone()
            self.assertEqual(outbox["effective_action"], "move")
            self.assertIsNone(outbox["grant_id"])
            self.assertEqual(outbox["status"], "pending")

    def test_silent_card_excluded_from_decision_notices(self):
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = _write_instance(Path(tmp))
            with patch.dict(os.environ, {
                "DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                "TEST_ALICE_SUB": "alice-sub",
                "TEST_BOB_SUB": "bob-sub",
            }):
                with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                    self._seed_mail(cur, mailbox=ALICE_MB, uv=10, uid=2, mid="<silent-1@example.test>")
                    dec_id = profile_actions.intake(
                        cur, mailbox=ALICE_MB, uv=10, uid=2, ident=None,
                        snapshot=sha256(b"silent").hexdigest(),
                        dossier={"version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                                 "payment_change": False, "shape": True, "delta": False,
                                 "covered_hard": False, "protected": False, "sender_unique": True},
                        action="flag_only", colour="yellow", weak=True, delta=False,
                        want_card=True, may_flag=False, may_move=False,
                    )
                    self.assertIsNotNone(dec_id)
                    cur.execute("SELECT alert_id FROM decision WHERE id=%s", (dec_id,))
                    self.assertIsNone(cur.fetchone()["alert_id"])
                with closing(db()) as conn:
                    # Silent card (alert_id IS NULL) must NOT enter notice batches or backlog.
                    self.assertIsNone(notices._prepare(conn, "alice", "mail", AFTER))
                    with conn.cursor() as cur:
                        cur.execute("SELECT count(*) FROM decision_notice_batch")
                        self.assertEqual(cur.fetchone()[0], 0)

    def test_universal_review_feedback_manual_spam_and_undo_without_profile_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = _write_instance(Path(tmp))
            with patch.dict(os.environ, {
                "DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                "TEST_ALICE_SUB": "alice-sub",
                "TEST_BOB_SUB": "bob-sub",
            }):
                inst = instance.current_instance()
                acl = decision_access.DecisionAccess.from_instance(inst)
                principal = decision_access.Principal("https://id.example.org", "dokimasia-test-auth", "bob-sub")
                with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                    mid = "<spam-card@example.test>"
                    self._seed_mail(cur, mailbox=BOB_MB, uv=10, uid=3, mid=mid)
                    snap = sha256(b"spam-raw").hexdigest()
                    dec_id = profile_actions.intake(
                        cur, mailbox=BOB_MB, uv=10, uid=3, ident=None, snapshot=snap,
                        dossier={"version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                                 "payment_change": False, "shape": False, "delta": False,
                                 "covered_hard": False, "protected": False, "sender_unique": True},
                        action="flag_only", colour="yellow", weak=False, delta=False,
                        want_card=True, may_flag=True, may_move=False,
                    )
                    self.assertIsNotNone(dec_id)
                    # Verify review_context offers live review_feedback + manual review_spam (cohort 0)
                    cur.execute("SELECT * FROM decision WHERE id=%s", (dec_id,))
                    d = dict(cur.fetchone())
                    cur.execute("SELECT * FROM mail WHERE mailbox=%s AND uidvalidity=10 AND uid=3", (BOB_MB,))
                    mail_row = dict(cur.fetchone())
                    ctx = decisions.review_context(cur, d, mail_row)
                    self.assertTrue(ctx["review_ready"])
                    self.assertIn("review_spam", ctx["choices"])
                    self.assertIn("review_valid", ctx["choices"])
                    self.assertEqual(ctx["manual_source"]["cohort"], 0)
                    self.assertNotIn("profile_answer_context", ctx)
                    actor = decisions.actor_for(principal, SECRET)
                    basis_tok = review_feedback.basis(SECRET, ctx, "review_spam", actor=actor)

                with closing(db()) as conn:
                    res = decisions.answer(
                        conn, acl=acl, principal=principal, key=SECRET,
                        decision_id=dec_id, version=1, action="review_spam", review_basis=basis_tok,
                    )
                    self.assertEqual(res["state"], "accepted")

                with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(
                        "SELECT action_id, effective_action, manual_cohort, status FROM profile_action_outbox "
                        "WHERE decision_id=%s AND effective_action='spam_to_junk'",
                        (dec_id,),
                    )
                    spam_act = cur.fetchone()
                    self.assertIsNotNone(spam_act)
                    self.assertEqual(spam_act["manual_cohort"], 0)
                    # Simulate successful move receipt -> Undo (restore_inbox) must appear for cohort 0!
                    cur.execute("UPDATE profile_action_outbox SET status='succeeded' WHERE action_id=%s",
                                (spam_act["action_id"],))
                    cur.execute(
                        """INSERT INTO profile_action_receipt(action_id, status, reason, proof)
                           VALUES (%s, 'succeeded', 'manual_move_verified', %s)""",
                        (spam_act["action_id"], json.dumps({"destination": "Junk", "dest_validity": 20, "dest_uid": 5})),
                    )
                    cur.execute("SELECT * FROM decision WHERE id=%s", (dec_id,))
                    d2 = dict(cur.fetchone())
                    d2["choices"] = {}
                    decisions.manual_receipts(cur, d2)
                    self.assertIn("restore_inbox", d2["choices"])

    def test_uidvalidity_change_supersedes_outbox_and_trips_circuit_breaker(self):
        store = Store(self.dsn)
        store.mailbox = ALICE_MB
        try:
            store.set_uidvalidity(ALICE_MB, 10)
            store.set_last_uid(ALICE_MB, 5)
            with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                self._seed_mail(cur, mailbox=ALICE_MB, uv=10, uid=5, mid="<old-uv@example.test>")
                dec_id = profile_actions.intake(
                    cur, mailbox=ALICE_MB, uv=10, uid=5, ident=None,
                    snapshot=sha256(b"old-uv").hexdigest(),
                    dossier={"version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                             "payment_change": False, "shape": False, "delta": False,
                             "covered_hard": False, "protected": False, "sender_unique": True},
                    action="flag_only", colour="yellow", weak=False, delta=False,
                    want_card=True, may_flag=True, may_move=False,
                )
                self.assertIsNotNone(dec_id)

            cfg = _fake_cfg(ALICE_MB, mode="move")
            # Must NOT crash-loop; supersedes pending outbox, pauses writes, preserves history!
            main_mod._set_inbox_generation(cfg, store, 20)
            self.assertEqual(store.uidvalidity(ALICE_MB), 20)
            self.assertEqual(store.last_uid(ALICE_MB), 0)

            with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT status FROM profile_action_outbox WHERE decision_id=%s", (dec_id,))
                self.assertEqual(cur.fetchone()["status"], "no_effect")
                cur.execute("SELECT mode, reason FROM profile_action_policy WHERE mailbox=%s ORDER BY policy_id DESC LIMIT 1",
                            (ALICE_MB,))
                pol = cur.fetchone()
                self.assertEqual((pol["mode"], pol["reason"]), ("card_only", "uidvalidity_changed"))
                # Historical mail row from uv=10 is preserved!
                cur.execute("SELECT count(*) AS n FROM mail WHERE mailbox=%s AND uidvalidity=10 AND uid=5", (ALICE_MB,))
                self.assertEqual(cur.fetchone()["n"], 1)
        finally:
            store.close()

    def test_default_on_folder_move_monitor_and_anti_poisoning_baseline_learning(self):
        # Default-on with zero profile_scope / profile_behavior_pilot rows!
        self.assertTrue(profile_behavior._enrolled(self.dsn, ALICE_MB, monitor_folder_moves=True))
        self.assertFalse(profile_behavior._enrolled(self.dsn, ALICE_MB, monitor_folder_moves=False))

        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=5)
        t2 = t1 + timedelta(minutes=5)
        t3 = t2 + timedelta(minutes=5)
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            # 1) spammer@bad.test -> moved to Junk (must increment contact.in_junk)
            self._seed_mail(cur, mailbox=ALICE_MB, uv=1, uid=10, mid="<spam-move@bad.test>",
                            from_addr="spammer@bad.test", from_domain="bad.test", verdict="safe")
            # 2) good@legit.test (safe, dmarc=pass, hard=False) -> moved to Archive (must increment contact.in_n)
            self._seed_mail(cur, mailbox=ALICE_MB, uv=1, uid=11, mid="<good-arch@legit.test>",
                            from_addr="good@legit.test", from_domain="legit.test", verdict="safe")
            # 3) spoof@evil.test (dmarc=fail, hard=True) -> moved to Archive (anti-poisoning: MUST NOT increment in_n!)
            self._seed_mail(cur, mailbox=ALICE_MB, uv=1, uid=12, mid="<spoof-arch@evil.test>",
                            from_addr="spoof@evil.test", from_domain="evil.test", verdict="phishing",
                            evidence={
                                "version": 1, "hard": True, "hard_hits": ["dmarc_fail"],
                                "signal_codes": ["dmarc_fail"],
                                "investigation_evidence": {"auth": {"dmarc": "fail", "dkim": "fail", "dkim_aligned": False}},
                            })

            # Poll 1 (anchor): all 3 in INBOX
            m0 = _maps_snapshot([10, 11, 12], [], [], uv=1, at=t0)
            s0 = profile_behavior.apply_round(cur, ALICE_MB, None, t0, t0 + timedelta(seconds=1), m0, {}, unified_default=True)
            self.assertEqual(s0, "anchor")
            cur.execute("SELECT max(poll_id) AS id FROM profile_behavior_poll WHERE mailbox=%s", (ALICE_MB,))
            p0 = cur.fetchone()["id"]

            # Poll 2 (complete): still all 3 in INBOX
            m1 = _maps_snapshot([10, 11, 12], [], [], uv=1, at=t1)
            s1 = profile_behavior.apply_round(cur, ALICE_MB, p0, t1, t1 + timedelta(seconds=1), m1, {}, unified_default=True)
            self.assertEqual(s1, "complete")
            cur.execute("SELECT max(poll_id) AS id FROM profile_behavior_poll WHERE mailbox=%s", (ALICE_MB,))
            p1 = cur.fetchone()["id"]

            # Poll 3 (complete): UID 10 moved to Junk (UID 100); UID 11 & 12 moved to Archive (UIDs 200, 201)
            m2 = _maps_snapshot([], [100], [200, 201], uv=1, at=t2)
            s2 = profile_behavior.apply_round(cur, ALICE_MB, p1, t2, t2 + timedelta(seconds=1), m2, {}, unified_default=True)
            self.assertEqual(s2, "complete")
            cur.execute("SELECT max(poll_id) AS id FROM profile_behavior_poll WHERE mailbox=%s", (ALICE_MB,))
            p2 = cur.fetchone()["id"]

            # Poll 4 (confirm): still in Junk / Archive -> commits confirmed events + baseline learning!
            # Also seed an unobserved Archive arrival (never in INBOX) and a forged Message-ID with mismatched From!
            self._seed_mail(cur, mailbox=ALICE_MB, uv=1, uid=13, mid="<unobserved-arch@legit.test>",
                            from_addr="sieve@legit.test", from_domain="legit.test", verdict="safe")
            m3_base = _maps_snapshot([], [100], [200, 201], uv=1, at=t3)
            target_mids = {
                ("Junk", 1, 100): ("<spam-move@bad.test>", "spammer@bad.test"),
                ("Archive", 1, 200): ("<good-arch@legit.test>", "good@legit.test"),
                ("Archive", 1, 201): ("<spoof-arch@evil.test>", "spoof@evil.test"),
            }
            s3 = profile_behavior.apply_round(
                cur, ALICE_MB, p2, t3, t3 + timedelta(seconds=1), m3_base, {},
                target_mids=target_mids, unified_default=True,
            )
            self.assertEqual(s3, "complete")
            cur.execute("SELECT max(poll_id) AS id FROM profile_behavior_poll WHERE mailbox=%s", (ALICE_MB,))
            p3 = cur.fetchone()["id"]

            cur.execute(
                "SELECT message_id, kind, baseline_applied FROM profile_behavior_event "
                "WHERE mailbox=%s ORDER BY message_id",
                (ALICE_MB,),
            )
            ev_map = {r["message_id"]: (r["kind"], r["baseline_applied"]) for r in cur.fetchall()}
            self.assertEqual(ev_map["<spam-move@bad.test>"], ("junk_transition", True))
            self.assertEqual(ev_map["<good-arch@legit.test>"], ("archive_kept", True))
            self.assertEqual(ev_map["<spoof-arch@evil.test>"], ("archive_kept", False))

            # Verify contact counters!
            cur.execute("SELECT addr, in_n, in_junk FROM dokimasia.contact WHERE mailbox=%s", (ALICE_MB,))
            contacts = {r["addr"]: (r["in_n"], r["in_junk"]) for r in cur.fetchall()}
            self.assertEqual(contacts["spammer@bad.test"], (0, 1))
            self.assertEqual(contacts["good@legit.test"], (1, 0))
            self.assertNotIn("spoof@evil.test", contacts)

            # Poll 5 & 6:
            # - Re-move the SAME spam message to Junk with a new UID (105): must NOT raise UniqueViolation!
            # - Forged Message-ID (<good-arch@legit.test>) with mismatched From (attacker@evil.test) in Junk: rejected!
            # - Unobserved Archive arrival (UID 202, never seen in INBOX): must NOT credit contact.in_n!
            t4 = t3 + timedelta(minutes=5)
            t5 = t4 + timedelta(minutes=5)
            m4 = _maps_snapshot([], [100, 105, 106], [200, 201, 202], uv=1, at=t4)
            s4 = profile_behavior.apply_round(cur, ALICE_MB, p3, t4, t4 + timedelta(seconds=1), m4, {}, unified_default=True)
            self.assertEqual(s4, "complete")
            cur.execute("SELECT max(poll_id) AS id FROM profile_behavior_poll WHERE mailbox=%s", (ALICE_MB,))
            p4 = cur.fetchone()["id"]

            m5 = _maps_snapshot([], [100, 105, 106], [200, 201, 202], uv=1, at=t5)
            s5 = profile_behavior.apply_round(
                cur, ALICE_MB, p4, t5, t5 + timedelta(seconds=1), m5, {},
                target_mids={
                    ("Junk", 1, 105): ("<spam-move@bad.test>", "spammer@bad.test"),
                    ("Junk", 1, 106): ("<good-arch@legit.test>", "attacker@evil.test"),
                    ("Archive", 1, 202): ("<unobserved-arch@legit.test>", "sieve@legit.test"),
                },
                unified_default=True,
            )
            self.assertEqual(s5, "complete")
            cur.execute("SELECT addr, in_n, in_junk FROM dokimasia.contact WHERE mailbox=%s", (ALICE_MB,))
            contacts_after = {r["addr"]: (r["in_n"], r["in_junk"]) for r in cur.fetchall()}
            self.assertEqual(contacts_after["good@legit.test"], (1, 0))
            self.assertNotIn("sieve@legit.test", contacts_after)

            # Verify PUBLIC has NO privilege on set_mailbox_write_pause or mailbox_action_status!
            cur.execute(
                "SELECT has_function_privilege('public', "
                "'dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint, integer, text)', 'EXECUTE') AS fn_pub, "
                "has_table_privilege('public', 'dokimasia.mailbox_action_status', 'SELECT') AS vw_pub"
            )
            privs = cur.fetchone()
            self.assertFalse(privs["fn_pub"])
            self.assertFalse(privs["vw_pub"])

    def test_portal_owner_pause_resume_and_uncertain_acknowledgement(self):
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = _write_instance(Path(tmp))
            with (
                patch.dict(os.environ, {
                    "DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                    "TEST_ALICE_SUB": "alice-sub",
                    "TEST_BOB_SUB": "bob-sub",
                }),
                patch.object(cards, "resolve_secret", return_value=SECRET),
                patch.object(card_server, "P0_ORIGIN", PORTAL_ORIGIN),
                i18n.use_language("en"),
            ):
                inst = instance.current_instance()
                acl = decision_access.DecisionAccess.from_instance(inst)
                provider = decision_access.identity_provider_from_instance(
                    inst, acl, secret_resolver=lambda: SECRET, secure=True,
                )
                srv = CardHTTPServer(
                    ("127.0.0.1", 0),
                    dsn=self.cards_dsn,
                    ensure_schema=False,
                    decision_access=acl,
                    identity_provider=provider,
                    decision_writes=True,
                )
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    def req(method, path, *, uid_hdr="bob-sub", body=None, headers=None):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        hdrs = {"X-Test-Uid": uid_hdr}
                        if headers:
                            hdrs.update(headers)
                        conn.request(method, path, body=body, headers=hdrs)
                        resp = conn.getresponse()
                        data = resp.read().decode("utf-8", "replace")
                        res_hdrs = dict(resp.getheaders())
                        conn.close()
                        return resp.status, res_hdrs, data

                    # 1. Bob (mailbox owner, non-operator) opens Overview -> receives CSRF cookie & Pause button
                    st, hdrs, html_body = req("GET", "/")
                    self.assertEqual(st, 200)
                    self.assertIn("/mailbox/bob/write-policy", html_body)
                    m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html_body)
                    self.assertIsNotNone(m_csrf)
                    csrf = m_csrf.group(1)
                    cookie = hdrs["Set-Cookie"].split(";")[0]

                    # 2. Cross-origin / missing Origin rejected (403)
                    st_no_org, _, _ = req(
                        "POST", "/mailbox/bob/write-policy",
                        body=urlencode({"csrf": csrf, "command": "pause"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
                    )
                    self.assertEqual(st_no_org, 403)

                    # 3. Bob CANNOT pause Alice's mailbox (403)
                    st_acl, _, _ = req(
                        "POST", "/mailbox/alice/write-policy",
                        body=urlencode({"csrf": csrf, "command": "pause"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_acl, 403)

                    # 4. Bob pauses his own mailbox -> 303 + paused banner shown
                    st_p, hdrs_p, _ = req(
                        "POST", "/mailbox/bob/write-policy",
                        body=urlencode({"csrf": csrf, "command": "pause"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_p, 303)
                    self.assertIn("melding=write_policy_paused", hdrs_p.get("Location", ""))

                    st_g, _, html_paused = req("GET", hdrs_p["Location"], headers={"Cookie": cookie})
                    self.assertEqual(st_g, 200)
                    self.assertIn("Automatic IMAP writes paused", html_paused)

                    # 5. Seed an uncertain receipt on Bob -> plain resume blocked, ack_resume succeeds!
                    with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        self._seed_mail(cur, mailbox=BOB_MB, uv=1, uid=99, mid="<u99@example.test>", verdict="review")
                        dec_u = profile_actions.intake(
                            cur, mailbox=BOB_MB, uv=1, uid=99, ident=None,
                            snapshot=sha256(b"u99").hexdigest(),
                            dossier={"version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                                     "payment_change": False, "shape": False, "delta": False,
                                     "covered_hard": False, "protected": False, "sender_unique": True},
                            action="flag_only", colour="yellow", weak=False, delta=False,
                            want_card=True, may_flag=True, may_move=False,
                        )
                        cur.execute(
                            """INSERT INTO profile_action_outbox
                                   (mailbox, decision_id, source_key, version, ordinary_action,
                                    effective_action, colour, status, reason)
                               SELECT mailbox, id, profile_source_key, 'profile_action_v1',
                                      'flag_only', 'flag', 'yellow', 'uncertain', 'ack_unknown'
                               FROM decision WHERE id=%s RETURNING action_id""",
                            (dec_u,),
                        )
                        aid = cur.fetchone()["action_id"]
                        cur.execute(
                            """INSERT INTO profile_action_receipt(action_id, status, reason, proof)
                               VALUES (%s, 'uncertain', 'ack_unknown', '{}'::jsonb)""",
                            (aid,),
                        )

                    st_blk, hdrs_blk, _ = req(
                        "POST", "/mailbox/bob/write-policy",
                        body=urlencode({"csrf": csrf, "command": "resume"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_blk, 303)
                    self.assertIn("/mailbox/bob/recovery", hdrs_blk.get("Location", ""))
                    self.assertIn("melding=write_policy_blocked_uncertain", hdrs_blk.get("Location", ""))

                    # Legacy inline ack_resume shortcut on /write-policy is rejected (400)
                    st_blind, _, _ = req(
                        "POST", "/mailbox/bob/write-policy",
                        body=urlencode({"csrf": csrf, "command": "ack_resume"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_blind, 400)

                    # Rendered overview links to /mailbox/bob/recovery instead of inline expected_action_ids shortcut
                    st_ov_u, _, html_ov_u = req("GET", "/", headers={"Cookie": cookie})
                    self.assertEqual(st_ov_u, 200)
                    self.assertIn('/mailbox/bob/recovery', html_ov_u)
                    self.assertNotIn('name="expected_action_ids"', html_ov_u)

                    st_rec, _, html_rec = req("GET", "/mailbox/bob/recovery", headers={"Cookie": cookie})
                    self.assertEqual(st_rec, 200)
                    self.assertIn(f"#{aid}", html_rec)
                    tok = re.search(r'name="review_token"\s+value="([^"]+)"', html_rec).group(1)

                    st_ack, hdrs_ack, _ = req(
                        "POST", "/mailbox/bob/recovery",
                        body=urlencode({"csrf": csrf, "review_token": tok, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_ack, 303)
                    self.assertIn("melding=write_policy_resumed", hdrs_ack.get("Location", ""))

                    with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        rows = portal_read._mailbox_action_status_rows(cur, [BOB_MB])
                        self.assertEqual(len(rows), 1)
                        self.assertFalse(rows[0]["paused"])
                        self.assertEqual(rows[0]["uncertain_count"], 0)
                        self.assertEqual(rows[0]["effective_mode"], "move")

                    # 6. Verify Overview, Mailbox Learning (leren), and Operator Status (status) show effective-mode badges
                    st_ov, _, html_ov = req("GET", "/", headers={"Cookie": cookie})
                    self.assertEqual(st_ov, 200)
                    self.assertIn("Quarantine Move", html_ov)

                    st_lr, _, html_lr = req("GET", "/?weergave=leren", headers={"Cookie": cookie})
                    self.assertEqual(st_lr, 200)
                    self.assertIn("Quarantine Move", html_lr)
                    self.assertIn('name="return_to" value="leren"', html_lr)

                    st_pl, hdrs_pl, _ = req(
                        "POST", "/mailbox/bob/write-policy",
                        body=urlencode({"csrf": csrf, "command": "pause", "return_to": "leren"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_pl, 303)
                    self.assertIn("weergave=leren", hdrs_pl.get("Location", ""))
                    self.assertIn("melding=write_policy_paused", hdrs_pl.get("Location", ""))

                    # Operator Alice opens Status Dashboard -> sees Flagging (Alice) and Writes paused (Bob)
                    st_st, _, html_st = req("GET", "/?weergave=status", uid_hdr="alice-sub")
                    self.assertEqual(st_st, 200)
                    self.assertIn("Write Mode", html_st)
                    self.assertIn("Flagging", html_st)
                    self.assertIn("Writes paused", html_st)
                finally:
                    srv.shutdown()
                    srv.server_close()

    def test_stage2_upgrade_routes_through_profile_action_outbox_after_stage1_flag(self):
        from tests.test_unified_outbox_imap import RAW_DIGEST, RAW_MSG, _FakeBox

        box = _FakeBox(has_condstore=True, has_uidplus=True, supports_custom_keywords=True, uid=10, uv=100)
        cfg = _fake_cfg(ALICE_MB, mode="move")
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            self._seed_mail(
                cur, mailbox=ALICE_MB, uv=100, uid=10, mid="<test-unified-1@example.test>",
                from_addr="sender@example.test", from_domain="example.test", verdict="review",
            )
            dec_id = profile_actions.intake(
                cur, mailbox=ALICE_MB, uv=100, uid=10, ident=None, snapshot=RAW_DIGEST,
                dossier={"version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                         "payment_change": False, "shape": False, "delta": False,
                         "covered_hard": False, "protected": False, "sender_unique": True},
                action="flag_only", colour="yellow", weak=False, delta=False,
                want_card=True, may_flag=True, may_move=False,
            )
            self.assertIsNotNone(dec_id)

        # 1. Stage-1 flag executes via unified outbox -> succeeded (yellow + Dokimasia-Review)
        profile_actions.drain(self.dsn, cfg, box)
        self.assertIn("Dokimasia-Review", box.folders["INBOX"][10][1])

        # 2. Stage-2 Investigator upgrades the SAME delivery to Level-3 phishing (move_review, red)
        store = Store(self.dsn)
        self.addCleanup(store.close)
        store.mailbox = ALICE_MB
        store.set_uidvalidity(ALICE_MB, 100)
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_job
                       (mailbox, uidvalidity, uid, message_id, status, gate_reasons,
                        phase1_level, phase1_verdict, phase1_confidence, hold_alert, payload)
                   VALUES (%s, 100, 10, '<test-unified-1@example.test>', 'completed', ARRAY['phase1_review'],
                           1, 'review', 0.65, false, %s)
                   RETURNING job_id""",
                (
                    ALICE_MB,
                    json.dumps({
                        "raw_sha256": RAW_DIGEST,
                        "facts": {
                            "from_addr": "sender@example.test",
                            "message_id": "<test-unified-1@example.test>",
                            "subject": "Test",
                        },
                        "signals": {"hard": True, "signal_codes": ["openphish_host"]},
                        "payment": {"changed": True},
                    }),
                ),
            )
            job_id = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                       (job_id, mailbox, uidvalidity, uid, message_id, outcome, target_level,
                        target_action, target_colour, summary, status)
                   VALUES (%s, %s, 100, 10, '<test-unified-1@example.test>', 'upgrade', 3,
                           'move_review', 'red', 'Confirmed phishing upgrade', 'queued')""",
                (job_id, ALICE_MB),
            )

        drained = investigator_worker.drain_outbox(store, cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "outbox_queued")

        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT o.action_id, o.effective_action, o.reason, o.status, r.reason AS receipt_reason "
                "FROM profile_action_outbox o LEFT JOIN profile_action_receipt r USING(action_id) "
                "WHERE o.decision_id=%s ORDER BY o.action_id",
                (dec_id,),
            )
            outbox_rows = [
                (r["effective_action"], r["reason"], r["status"], r["receipt_reason"])
                for r in cur.fetchall()
            ]
            self.assertEqual(
                outbox_rows,
                [
                    ("flag", "ordinary", "succeeded", "flag_verified"),
                    ("move", "stage2_quarantine", "succeeded", "moved_verified"),
                ],
                msg=f"box.calls={box.calls}",
            )
            cur.execute("SELECT source_folder FROM decision WHERE id=%s", (dec_id,))
            self.assertEqual(cur.fetchone()["source_folder"], "INBOX")
            cur.execute("SELECT folder FROM profile_manual_bound WHERE id=%s", (dec_id,))
            self.assertEqual(cur.fetchone()["folder"], "AI Quarantine")
            # profile_decision_portal must return exactly 1 row (the latest action) after Stage-2 upgrade.
            cur.execute("SELECT action_status, action_reason FROM profile_decision_portal WHERE id=%s", (dec_id,))
            portal_rows = cur.fetchall()
            self.assertEqual(len(portal_rows), 1)
            self.assertEqual(
                (portal_rows[0]["action_status"], portal_rows[0]["action_reason"]),
                ("succeeded", "moved_verified"),
            )

        # Message was moved out of INBOX into AI Quarantine via profile_action_outbox row #2!
        self.assertNotIn(10, box.folders["INBOX"])
        self.assertEqual(len(box.folders["AI Quarantine"]), 1)
        self.assertEqual(next(iter(box.folders["AI Quarantine"].values()))[0], RAW_MSG)

        # 3. Standalone human \Flagged (no Dokimasia keyword / no receipt) MUST NOT be moved by Stage-2 upgrade!
        box_human = _FakeBox(
            has_condstore=True, has_uidplus=True, supports_custom_keywords=True,
            initial_flags={r"\Flagged"}, uid=20, uv=100,
        )
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            self._seed_mail(
                cur, mailbox=BOB_MB, uv=100, uid=20, mid="<test-unified-1@example.test>",
                from_addr="sender@example.test", from_domain="example.test", verdict="phishing",
            )
            res_h = profile_actions.enqueue_stage2_action(
                cur, mailbox=BOB_MB, uv=100, uid=20, snapshot=RAW_DIGEST,
                dossier={"version": 1, "level": 3, "hard": True, "high_confidence_hard": True,
                         "payment_change": False, "shape": False, "delta": False,
                         "protected": False, "sender_unique": True},
                action="move_review", colour="red", may_flag=True, may_move=True,
                kind="high", text="Phishing", emit_alert=True,
            )
            self.assertIsNotNone(res_h["action_id"])
        profile_actions.drain(self.dsn, _fake_cfg(BOB_MB, mode="move"), box_human)
        self.assertIn(20, box_human.folders["INBOX"])
        self.assertEqual(box_human.folders["AI Quarantine"], {})


if __name__ == "__main__":
    unittest.main()
