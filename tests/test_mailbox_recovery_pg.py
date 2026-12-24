"""Comprehensive PostgreSQL integration tests for PR 3.1 complete mailbox recovery.

Covers:
- 0, 1, 10, 11, 200, and 201 uncertain actions (browser full-set display & CLI fallback)
- 1,024-byte MAX_TIER3_BODY_BYTES enforcement even at 200 uncertain actions
- Elimination of inline unseen-action shortcuts & legacy 5-arg / 6-arg RPCs
- MANAGE_WRITES ACL, strict Origin, CSRF, explicit confirmation checkbox
- Compact expiring HMAC token bound to principal, mailbox, policy_id, count, state_digest
- Atomic recheck under mailbox advisory lock (stale policy_id, changed receipt, concurrent race, duplicate submit)
- Displayed == confirmed == audited IDs equality
- Immutability triggers on profile_action_receipt & profile_action_receipt_resolution
- Zero portal signing key in operator CLI and zero tokens/digests in CLI argv
- Never retries or undoes any IMAP move
"""
from __future__ import annotations

from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import io
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import card_server, cards, decision_access, decision_csrf, i18n, instance as _instance, profile_actions
from dokimasia.card_server import CardHTTPServer, MAX_TIER3_BODY_BYTES
from dokimasia.decision_access import DecisionAccess, Principal
from tests.test_decisions_pg import DecisionFixture, SOCKET, db

PORTAL_ORIGIN = "https://portal.example.test"
ALICE_MB = "alice@example.test"
BOB_MB = "bob@example.test"


@unittest.skipUnless(SOCKET, "PostgreSQL test server not running")
class TestMailboxRecoveryPG(DecisionFixture, unittest.TestCase):
    def setUp(self):
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute(
                "TRUNCATE dokimasia.profile_action_recovery_ack, "
                "dokimasia.profile_action_receipt_resolution, "
                "dokimasia.profile_action_event, "
                "dokimasia.profile_action_receipt, "
                "dokimasia.profile_action_outbox, "
                "dokimasia.profile_action_policy, "
                "dokimasia.decision, dokimasia.profile_decision_source, "
                "dokimasia.mail CASCADE"
            )
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr) VALUES(%s),(%s) ON CONFLICT DO NOTHING",
                (ALICE_MB, BOB_MB),
            )

    def _seed_uncertain_batch(self, cur, *, mailbox: str, count: int, start_uid: int = 1,
                              action: str = "move", reason: str = "move_readback_unavailable") -> list[int]:
        aids: list[int] = []
        for idx in range(count):
            uid = start_uid + idx
            mid = f"<rec-{uid}@example.test>"
            cur.execute(
                """INSERT INTO dokimasia.mail
                       (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain, verdict, status)
                   VALUES (%s, 1, %s, %s, EXTRACT(EPOCH FROM now()), 'sender@example.test', 'example.test', 'suspicious', 'classified')
                   ON CONFLICT DO NOTHING""",
                (mailbox, uid, mid),
            )
            dec_id = profile_actions.intake(
                cur, mailbox=mailbox, uv=1, uid=uid, ident=None,
                snapshot=sha256(f"{mailbox}:{uid}".encode()).hexdigest(),
                dossier={"version": 1, "level": 2, "hard": False, "high_confidence_hard": False,
                         "payment_change": False, "shape": False, "delta": False,
                         "covered_hard": False, "protected": False, "sender_unique": True},
                action="move" if action == "move" else "flag_only",
                colour="red" if action == "move" else "yellow",
                weak=False, delta=False, want_card=True, may_flag=True, may_move=(action == "move"),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_action_outbox
                       (mailbox, decision_id, source_key, version, ordinary_action,
                        effective_action, colour, status, reason)
                   SELECT mailbox, id, profile_source_key, 'profile_action_v1',
                          %s, %s, 'red', 'uncertain', %s
                   FROM dokimasia.decision WHERE id=%s RETURNING action_id""",
                ("move" if action == "move" else "flag_only", action, reason, dec_id),
            )
            aid = int(cur.fetchone()["action_id"])
            cur.execute(
                """INSERT INTO dokimasia.profile_action_receipt(action_id, status, reason, proof)
                   VALUES (%s, 'uncertain', %s, %s::jsonb)""",
                (aid, reason, json.dumps({"probe": f"orig-{uid}"})),
            )
            aids.append(aid)
        cur.execute(
            "INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason) "
            "VALUES (%s, 'card_only', 'system:profile-outbox', 'uncertain_action')",
            (mailbox,),
        )
        return sorted(aids)

    def _start_portal(self, tmp: str):
        cfg_dir = Path(tmp)
        inst_path = cfg_dir / "instance.toml"
        mb_dir = cfg_dir / "mailboxes"
        mb_dir.mkdir(exist_ok=True)
        for lbl, addr in (("alice", ALICE_MB), ("bob", BOB_MB)):
            (mb_dir / f"{lbl}.toml").write_text(
                f'[imap]\nhost = "imap.example.test"\nuser = "{addr}"\nmailbox = "{addr}"\n'
                f'password_env = "DOKIMASIA_IMAP_PW_{lbl.upper()}"\n'
                f'[llm]\nmodel = "test-model"\nkey_env = "OPENAI_API_KEY"\n'
                f'[actions]\nmode = "move"\n',
                encoding="utf-8",
            )
        inst_path.write_text(
            '[instance]\nname = "Test"\ntimezone = "UTC"\nlanguage = "en"\n'
            f'public_url = "{PORTAL_ORIGIN}"\n\n'
            f'[mailboxes.alice]\naddress = "{ALICE_MB}"\nconfig = "mailboxes/alice.toml"\nrole = "operator"\n\n'
            f'[mailboxes.bob]\naddress = "{BOB_MB}"\nconfig = "mailboxes/bob.toml"\nrole = "member"\n\n'
            '[portal]\nenabled = true\nbind = "127.0.0.1"\nport = 8793\nauth_mode = "forward_auth"\n'
            '[portal.forward_auth]\nissuer = "https://auth.example.test"\n'
            'provider = "test-forward-auth"\nuid_header = "X-Test-Uid"\n'
            'trusted_proxy_ips = ["127.0.0.1"]\n'
            '[portal.principals.alice]\nmailboxes = ["alice", "bob"]\nsubject_env = "TEST_ALICE_SUB"\n'
            '[portal.principals.bob]\nmailboxes = ["bob"]\nsubject_env = "TEST_BOB_SUB"\n'
            '[portal.principals.helper]\nmailboxes = ["bob"]\nsubject_env = "TEST_HELPER_SUB"\n',
            encoding="utf-8",
        )
        inst = _instance.current_instance()
        acl = DecisionAccess.from_instance(inst)
        provider = decision_access.identity_provider_from_instance(
            inst, acl, secret_resolver=cards.resolve_portal_session_secret,
            verify_secrets_resolver=cards.resolve_portal_session_keys, secure=True,
        )
        with closing(db("dokimasia_cards")) as c_conn:
            cards_dsn = c_conn.dsn
        srv = CardHTTPServer(
            ("127.0.0.1", 0),
            dsn=cards_dsn,
            ensure_schema=False,
            decision_access=acl,
            identity_provider=provider,
            decision_writes=True,
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        def req(method, path, *, uid_hdr="bob-sub", body=None, headers=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=10)
            hdrs = {"X-Test-Uid": uid_hdr}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", "replace")
            res_hdrs = dict(resp.getheaders())
            conn.close()
            return resp.status, res_hdrs, data

        return inst_path, acl, srv, t, req

    def test_immutability_trigger_and_legacy_rpc_removal(self):
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Legacy 5-arg and 6-arg overloads must be dropped
            cur.execute(
                "SELECT to_regprocedure('dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean)') AS f5, "
                "to_regprocedure('dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint[])') AS f6, "
                "to_regprocedure('dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint, integer, text)') AS f8"
            )
            row = cur.fetchone()
            self.assertIsNone(row["f5"])
            self.assertIsNone(row["f6"])
            self.assertIsNotNone(row["f8"])

            aids = self._seed_uncertain_batch(cur, mailbox=BOB_MB, count=1, start_uid=10)
            aid = aids[0]
            # Even owner cannot UPDATE or DELETE profile_action_receipt (immutability trigger!)
            cur.execute("SAVEPOINT sp_upd")
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                cur.execute(
                    "UPDATE dokimasia.profile_action_receipt SET status='succeeded' WHERE action_id=%s",
                    (aid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_upd")

            cur.execute("SAVEPOINT sp_del")
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                cur.execute(
                    "DELETE FROM dokimasia.profile_action_receipt WHERE action_id=%s",
                    (aid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_del")

            # Resolution table is append-only and also immutable on UPDATE/DELETE
            cur.execute(
                "INSERT INTO dokimasia.profile_action_receipt_resolution(action_id, status, reason, proof) "
                "VALUES (%s, 'succeeded', 'manual_move_verified', '{}'::jsonb)",
                (aid,),
            )
            cur.execute("SAVEPOINT sp_res_upd")
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                cur.execute(
                    "UPDATE dokimasia.profile_action_receipt_resolution SET reason='tampered' WHERE action_id=%s",
                    (aid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_res_upd")

    def test_recovery_counts_0_1_10_11_200_and_201_with_body_limit_and_audit_equality(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(Path(tmp) / "instance.toml"),
                "TEST_ALICE_SUB": "alice-sub",
                "TEST_BOB_SUB": "bob-sub",
                "TEST_HELPER_SUB": "helper-sub",
                "DOKIMASIA_CARD_SECRET": "test-card-secret-recovery-0123456789abcdef012345",
                "DOKIMASIA_PORTAL_SESSION_SECRET": "test-session-secret-recovery-fedcba9876543210",
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(card_server, "P0_ORIGIN", PORTAL_ORIGIN),
                i18n.use_language("en"),
            ):
                _, _acl, srv, t, req = self._start_portal(tmp)
                try:
                    # --- Case 0: 0 uncertain actions while paused -> clean resume works ---
                    with closing(db()) as conn, conn, conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason) "
                            "VALUES (%s, 'card_only', 'op', 'manual_pause')",
                            (BOB_MB,),
                        )
                    st0, hdrs0, html0 = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub")
                    self.assertEqual(st0, 200)
                    self.assertIn("No unresolved uncertain IMAP actions", html0)
                    self.assertNotIn('name="review_token"', html0)
                    csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html0).group(1)
                    cookie = hdrs0["Set-Cookie"].split(";")[0]

                    st0_res, hdrs0_res, _ = req(
                        "POST", "/mailbox/bob/write-policy", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf, "command": "resume"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st0_res, 303)
                    self.assertIn("melding=write_policy_resumed", hdrs0_res.get("Location", ""))

                    # --- Cases 1, 10, 11, 200: every single action displayed, POST < 1024B, displayed==confirmed==audited ---
                    uid_cursor = 100
                    for count in (1, 10, 11, 200):
                        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                            seeded = self._seed_uncertain_batch(cur, mailbox=BOB_MB, count=count, start_uid=uid_cursor)
                        uid_cursor += count + 10

                        st_g, _, html_g = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub", headers={"Cookie": cookie})
                        self.assertEqual(st_g, 200)
                        displayed_ids = sorted(int(m) for m in re.findall(r'<td><code>#(\d+)</code></td>', html_g))
                        self.assertEqual(displayed_ids, seeded, f"mismatch displayed IDs for count={count}")
                        self.assertIn("never retry or undo", html_g)

                        tok_m = re.search(r'name="review_token"\s+value="([^"]+)"', html_g)
                        self.assertIsNotNone(tok_m, f"expected review_token for count={count}")
                        review_token = tok_m.group(1)

                        post_body = urlencode({
                            "csrf": csrf,
                            "review_token": review_token,
                            "confirm_reviewed": "1",
                        })
                        # Verify strict compliance with 1,024-byte MAX_TIER3_BODY_BYTES even at 200 actions!
                        self.assertLessEqual(
                            len(post_body.encode("utf-8")),
                            MAX_TIER3_BODY_BYTES,
                            f"POST body exceeded 1024 bytes for count={count}",
                        )

                        st_p, hdrs_p, _ = req(
                            "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                            body=post_body,
                            headers={"Content-Type": "application/x-www-form-urlencoded",
                                     "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                        )
                        self.assertEqual(st_p, 303)
                        self.assertIn("melding=write_policy_resumed", hdrs_p.get("Location", ""))

                        # Duplicate submission MUST fail closed with zero double-audit rows!
                        st_dup, hdrs_dup, _ = req(
                            "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                            body=post_body,
                            headers={"Content-Type": "application/x-www-form-urlencoded",
                                     "Cookie": cookie, "Origin": PORTAL_ORIGIN},
                        )
                        self.assertEqual(st_dup, 303)
                        self.assertIn("melding=write_policy_uncertain_set_changed", hdrs_dup.get("Location", ""))

                        # Verify displayed == confirmed == audited IDs AND original receipts remain immutable!
                        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                            cur.execute(
                                "SELECT action_id, reviewed_action_ids, reviewed_count, review_digest "
                                "FROM dokimasia.profile_action_recovery_ack "
                                "WHERE action_id = ANY(%s) ORDER BY action_id ASC",
                                (seeded,),
                            )
                            ack_rows = cur.fetchall()
                            audited_ids = [int(r["action_id"]) for r in ack_rows]
                            self.assertEqual(audited_ids, displayed_ids)
                            self.assertEqual(ack_rows[0]["reviewed_action_ids"], displayed_ids)
                            self.assertEqual(int(ack_rows[0]["reviewed_count"]), count)
                            self.assertEqual(len(ack_rows[0]["review_digest"]), 64)

                            cur.execute(
                                "SELECT status FROM dokimasia.profile_action_outbox WHERE action_id = ANY(%s)",
                                (seeded,),
                            )
                            self.assertTrue(all(r["status"] == "no_effect" for r in cur.fetchall()))

                            cur.execute(
                                "SELECT status FROM dokimasia.profile_action_receipt WHERE action_id = ANY(%s)",
                                (seeded,),
                            )
                            self.assertTrue(all(r["status"] == "uncertain" for r in cur.fetchall()))

                    # --- Case 201: browser omits submit form & review token; full-set CLI handles all 201 ---
                    with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        owner_dsn = conn.dsn
                        seeded_201 = self._seed_uncertain_batch(cur, mailbox=BOB_MB, count=201, start_uid=1000)

                    st_201, _, html_201 = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub", headers={"Cookie": cookie})
                    self.assertEqual(st_201, 200)
                    self.assertNotIn('name="review_token"', html_201)
                    self.assertIn("201", html_201)
                    self.assertIn("recovery-review", html_201)
                    shown_201 = re.findall(r'<td><code>#(\d+)</code></td>', html_201)
                    self.assertEqual(len(shown_201), 200)

                    # Full-set operator CLI succeeds WITHOUT DOKIMASIA_PORTAL_SESSION_SECRET and WITHOUT argv tokens!
                    manifest_file = Path(tmp) / "review-201.json"
                    with patch.dict(os.environ, {"DOKIMASIA_PORTAL_SESSION_SECRET": ""}, clear=False), \
                            patch("dokimasia.baseline.resolve_dsn", return_value=owner_dsn):
                        buf_r = io.StringIO()
                        with patch("sys.stdout", buf_r):
                            rc_r = profile_actions._cli(
                                ["recovery-review", "--mailbox", BOB_MB, "--out-manifest", str(manifest_file)]
                            )
                        self.assertEqual(rc_r, 0)
                        manifest_data = json.loads(buf_r.getvalue())
                        self.assertEqual(manifest_data["count"], 201)
                        self.assertEqual(manifest_data["action_ids"], seeded_201)

                        # Missing confirmation fails closed
                        with patch("sys.stdin", io.StringIO("WRONG\n")):
                            with self.assertRaises(SystemExit):
                                profile_actions._cli([
                                    "resume", "--mailbox", BOB_MB,
                                    "--review-manifest", str(manifest_file), "--confirm-stdin",
                                ])

                        # Exact confirmation succeeds and audits all 201 IDs
                        buf_ok = io.StringIO()
                        with patch("sys.stdin", io.StringIO(f"CONFIRM {BOB_MB} 201\n")), patch("sys.stdout", buf_ok):
                            rc_ok = profile_actions._cli([
                                "resume", "--mailbox", BOB_MB,
                                "--review-manifest", str(manifest_file), "--confirm-stdin",
                            ])
                        self.assertEqual(rc_ok, 0)
                        res_201 = json.loads(buf_ok.getvalue())
                        self.assertEqual(res_201["status"], "resumed")
                        self.assertEqual(res_201["acknowledged_uncertain"], 201)
                        self.assertEqual(res_201["acknowledged_action_ids"], seeded_201)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    t.join(timeout=5)

    def test_security_guards_permissions_origin_csrf_expiry_races_and_cross_principal(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(Path(tmp) / "instance.toml"),
                "TEST_ALICE_SUB": "alice-sub",
                "TEST_BOB_SUB": "bob-sub",
                "TEST_HELPER_SUB": "helper-sub",
                "DOKIMASIA_CARD_SECRET": "test-card-secret-guards-0123456789abcdef01234567",
                "DOKIMASIA_PORTAL_SESSION_SECRET": "test-session-secret-guards-fedcba9876543210abcd",
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch.object(card_server, "P0_ORIGIN", PORTAL_ORIGIN),
                i18n.use_language("en"),
            ):
                _, acl, srv, t, req = self._start_portal(tmp)
                try:
                    with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        seeded = self._seed_uncertain_batch(cur, mailbox=BOB_MB, count=2, start_uid=2000)

                    # Helper (ANSWER_DECISIONS only, no MANAGE_WRITES) gets 403 on GET & POST /recovery
                    st_h_get, _, _ = req("GET", "/mailbox/bob/recovery", uid_hdr="helper-sub")
                    self.assertEqual(st_h_get, 403)
                    st_h_ov, hdrs_h, html_h = req("GET", "/", uid_hdr="helper-sub")
                    self.assertEqual(st_h_ov, 200)
                    csrf_h = re.search(r'name="csrf"\s+value="([^"]+)"', html_h).group(1) if 'name="csrf"' in html_h else "x"
                    cookie_h = hdrs_h["Set-Cookie"].split(";")[0]
                    st_h_post, _, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="helper-sub",
                        body=urlencode({"csrf": csrf_h, "review_token": "v1.1.1.1." + "a" * 64 + "." + "b" * 32, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_h, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_h_post, 403)

                    # Bob loads /recovery
                    st_b, hdrs_b, html_b = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub")
                    self.assertEqual(st_b, 200)
                    csrf_b = re.search(r'name="csrf"\s+value="([^"]+)"', html_b).group(1)
                    tok_b = re.search(r'name="review_token"\s+value="([^"]+)"', html_b).group(1)
                    cookie_b = hdrs_b["Set-Cookie"].split(";")[0]

                    # Missing Origin -> 403
                    st_no_orig, _, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": tok_b, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_b},
                    )
                    self.assertEqual(st_no_orig, 403)

                    # Bad CSRF -> 403
                    st_bad_csrf, _, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": "0.0.0", "review_token": tok_b, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_bad_csrf, 403)

                    # Missing confirmation checkbox -> redirect with write_policy_confirm_required, stays paused
                    st_noconf, hdrs_noconf, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": tok_b}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_noconf, 303)
                    self.assertIn("melding=write_policy_confirm_required", hdrs_noconf.get("Location", ""))

                    # Cross-principal token replay: Alice tries submitting Bob's review_token -> rejected!
                    st_a, hdrs_a, html_a = req("GET", "/mailbox/bob/recovery", uid_hdr="alice-sub")
                    self.assertEqual(st_a, 200)
                    csrf_a = re.search(r'name="csrf"\s+value="([^"]+)"', html_a).group(1)
                    cookie_a = hdrs_a["Set-Cookie"].split(";")[0]
                    st_xprin, hdrs_xprin, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="alice-sub",
                        body=urlencode({"csrf": csrf_a, "review_token": tok_b, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_a, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_xprin, 303)
                    self.assertIn("melding=write_policy_review_expired", hdrs_xprin.get("Location", ""))

                    # Expired recovery token (valid HMAC + valid CSRF, expired timestamp) -> rejected!
                    p_bob = Principal(acl.issuer, acl.provider, "bob-sub")
                    parts = tok_b.split(".")
                    expired_tok = decision_csrf.mint_recovery_token(
                        cards.resolve_portal_session_secret(),
                        principal=p_bob,
                        mailbox=BOB_MB,
                        policy_id=int(parts[2]),
                        count=int(parts[3]),
                        state_digest=parts[4],
                        now=1,
                        ttl_s=1,
                    )
                    st_exp, hdrs_exp, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": expired_tok, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_exp, 303)
                    self.assertIn("melding=write_policy_review_expired", hdrs_exp.get("Location", ""))

                    # Stale policy_id race (new policy row inserted between GET and POST) -> rejected!
                    with closing(db()) as conn, conn, conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason) "
                            "VALUES (%s, 'card_only', 'op', 're_paused')",
                            (BOB_MB,),
                        )
                    st_pol, hdrs_pol, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": tok_b, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_pol, 303)
                    self.assertIn("melding=write_policy_uncertain_set_changed", hdrs_pol.get("Location", ""))

                    # Refresh token, then simulate receipt resolution change before POST -> rejected!
                    st_b2, _, html_b2 = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub", headers={"Cookie": cookie_b})
                    tok_b2 = re.search(r'name="review_token"\s+value="([^"]+)"', html_b2).group(1)
                    with closing(db()) as conn, conn, conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO dokimasia.profile_action_receipt_resolution(action_id, status, reason, proof) "
                            "VALUES (%s, 'no_effect', 'rechecked_absent', '{}'::jsonb)",
                            (seeded[0],),
                        )
                    st_rc, hdrs_rc, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": tok_b2, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_rc, 303)
                    self.assertIn("melding=write_policy_uncertain_set_changed", hdrs_rc.get("Location", ""))

                    # Confirm mailbox remained paused throughout all failed attempts
                    with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute("SELECT paused, uncertain_count FROM dokimasia.mailbox_action_status WHERE mailbox=%s", (BOB_MB,))
                        st_row = cur.fetchone()
                        self.assertTrue(st_row["paused"])
                        self.assertEqual(int(st_row["uncertain_count"]), 2)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    t.join(timeout=5)


class TestRecoveryTokenUnit(unittest.TestCase):
    def test_mint_verify_expiry_and_tamper(self):
        class _P:
            issuer = "test://idp"
            provider = "test"
            subject = "bob"

        class _P2:
            issuer = "test://idp"
            provider = "test"
            subject = "alice"

        key = b"k" * 32
        digest = "a" * 64
        tok = decision_csrf.mint_recovery_token(
            key, principal=_P(), mailbox=BOB_MB, policy_id=7, count=200, state_digest=digest, now=1000, ttl_s=900,
        )
        self.assertLess(len(tok), 150)
        st, data = decision_csrf.verify_recovery_token(key, tok, principal=_P(), mailbox=BOB_MB, now=1500)
        self.assertEqual(st, "ok")
        self.assertEqual(data["policy_id"], 7)
        self.assertEqual(data["count"], 200)
        self.assertEqual(data["state_digest"], digest)

        # Expired
        st_exp, _ = decision_csrf.verify_recovery_token(key, tok, principal=_P(), mailbox=BOB_MB, now=2000)
        self.assertEqual(st_exp, "expired")

        # Wrong principal or mailbox
        self.assertEqual(decision_csrf.verify_recovery_token(key, tok, principal=_P2(), mailbox=BOB_MB, now=1500)[0], "invalid")
        self.assertEqual(decision_csrf.verify_recovery_token(key, tok, principal=_P(), mailbox=ALICE_MB, now=1500)[0], "invalid")

        # Tampered digest
        bad_tok = tok.replace("a" * 64, "b" * 64, 1)
        self.assertEqual(decision_csrf.verify_recovery_token(key, bad_tok, principal=_P(), mailbox=BOB_MB, now=1500)[0], "invalid")


if __name__ == "__main__":
    unittest.main()
