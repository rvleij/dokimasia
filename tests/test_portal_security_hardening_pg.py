"""Tests for PR 1.3 portal security hardening:

- Portal session/CSRF secret separation (DOKIMASIA_PORTAL_SESSION_SECRET) & _PREV rotation
- Strict CSP (style-src 'self', zero 'unsafe-inline') + /portal.css & /card.css
- Write-resume ACL separation (Permission.MANAGE_WRITES vs ANSWER_DECISIONS)
- Exact-set uncertain action recovery & immutable profile_action_receipt preservation
- Strict Origin enforcement on IBAN receipt and payment anchor endpoints
"""
from __future__ import annotations

from contextlib import closing
from email.message import Message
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

from dokimasia import (
    card_server,
    cards,
    decision_access,
    decision_csrf,
    decision_pages,
    i18n,
    instance,
    portal_read,
    profile_actions,
    service_env,
)
from dokimasia.card_server import CardHTTPServer
from dokimasia.decision_access import DecisionAccess, Permission, Principal, SessionAuthProvider, hash_password
from tests.test_decisions_pg import DecisionFixture, SOCKET, db

ALICE_MB = "alice@example.test"
BOB_MB = "bob@example.test"
PORTAL_ORIGIN = "https://portal.example.test"
CARD_SECRET_V1 = b"card-secret-v1-0123456789abcdef01"
CARD_SECRET_V2 = b"card-secret-v2-fedcba9876543210fe"
PORTAL_SECRET_V1 = b"portal-sess-v1-abcdef0123456789ab"
PORTAL_SECRET_V2 = b"portal-sess-v2-998877665544332211"


def _write_multi_reviewer_instance(tmp: Path, *, helper_manage_writes: bool = False) -> Path:
    mb_dir = tmp / "mailboxes"
    mb_dir.mkdir(exist_ok=True)
    for lbl, addr in (("alice", ALICE_MB), ("bob", BOB_MB)):
        (mb_dir / f"{lbl}.toml").write_text(
            f'[imap]\nhost = "imap.example.test"\nuser = "{addr}"\nmailbox = "{addr}"\n'
            f'password_env = "DOKIMASIA_IMAP_PW_{lbl.upper()}"\n'
            f'[llm]\nmodel = "test-model"\nkey_env = "OPENAI_API_KEY"\n'
            f'[actions]\nmode = "move"\n',
            encoding="utf-8",
        )
    mw_line = 'manage_writes = ["bob"]\n' if helper_manage_writes else ""
    inst_path = tmp / "instance.toml"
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
        f'[portal.principals.helper]\nmailboxes = ["bob"]\nsubject_env = "TEST_HELPER_SUB"\n{mw_line}',
        encoding="utf-8",
    )
    return inst_path


class PortalSecretAndCspUnitTests(unittest.TestCase):
    def test_portal_session_secret_isolated_from_card_secret_and_supports_rotation(self):
        env_v1 = {
            "DOKIMASIA_CARD_SECRET": CARD_SECRET_V1.decode(),
            "DOKIMASIA_PORTAL_SESSION_SECRET": PORTAL_SECRET_V1.decode(),
        }
        with patch.dict(os.environ, env_v1, clear=False):
            os.environ.pop("DOKIMASIA_CARD_SECRET_PREV", None)
            os.environ.pop("DOKIMASIA_PORTAL_SESSION_SECRET_PREV", None)

            # Card tokens use CARD_SECRET, not PORTAL_SESSION_SECRET
            card_tok = cards.mint("trust", mailbox=ALICE_MB, addr="a@b.test", mid="<m1@b.test>")
            self.assertTrue(cards.verify(card_tok)["ok"])
            self.assertFalse(cards.verify(card_tok, secret=PORTAL_SECRET_V1)["ok"])

            # Portal session cookies & CSRF use PORTAL_SESSION_SECRET, rejecting CARD_SECRET forgery
            pw_hash = hash_password("correct-horse-battery")
            provider = SessionAuthProvider(
                login_hash_envs={"alice": "TEST_PW"},
                secret_resolver=cards.resolve_portal_session_secret,
                verify_secrets_resolver=cards.resolve_portal_session_keys,
                hash_lookup=lambda _: pw_hash,
                secure=False,
            )
            sess_tok = provider.issue_session("alice")
            hdrs = Message()
            hdrs["Cookie"] = f"dokimasia-session={sess_tok}"
            self.assertIsNotNone(provider.authenticate(None, ("127.0.0.1", 1234), hdrs))

            # Forged cookie signed with DOKIMASIA_CARD_SECRET is rejected!
            forger = SessionAuthProvider(
                login_hash_envs={"alice": "TEST_PW"},
                secret_resolver=cards.resolve_secret,
                hash_lookup=lambda _: pw_hash,
                secure=False,
            )
            forged_tok = forger.issue_session("alice")
            forged_hdrs = Message()
            forged_hdrs["Cookie"] = f"dokimasia-session={forged_tok}"
            self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 1234), forged_hdrs))

            # CSRF issued with PORTAL_SESSION_SECRET rejects CARD_SECRET forgery
            principal = Principal("https://session.local", "dokimasia-basic-session", "alice")
            csrf_tok = decision_csrf.issue(cards.resolve_portal_session_secret(), principal)
            csrf_hdrs = Message()
            csrf_hdrs["Cookie"] = f"dokimasia-csrf={csrf_tok}"
            self.assertTrue(
                decision_csrf.valid(cards.resolve_portal_session_keys(), principal, csrf_hdrs, csrf_tok, secure=False)
            )
            forged_csrf = decision_csrf.issue(cards.resolve_secret(), principal)
            forged_csrf_hdrs = Message()
            forged_csrf_hdrs["Cookie"] = f"dokimasia-csrf={forged_csrf}"
            self.assertFalse(
                decision_csrf.valid(
                    cards.resolve_portal_session_keys(), principal, forged_csrf_hdrs, forged_csrf, secure=False
                )
            )

        # Rotate both keys: V1 moves to _PREV, V2 becomes primary -> existing sessions, CSRF, & cards stay valid!
        env_v2 = {
            "DOKIMASIA_CARD_SECRET": CARD_SECRET_V2.decode(),
            "DOKIMASIA_CARD_SECRET_PREV": CARD_SECRET_V1.decode(),
            "DOKIMASIA_PORTAL_SESSION_SECRET": PORTAL_SECRET_V2.decode(),
            "DOKIMASIA_PORTAL_SESSION_SECRET_PREV": PORTAL_SECRET_V1.decode(),
        }
        with patch.dict(os.environ, env_v2, clear=False):
            self.assertTrue(cards.verify(card_tok)["ok"])
            self.assertIsNotNone(provider.authenticate(None, ("127.0.0.1", 1234), hdrs))
            self.assertTrue(
                decision_csrf.valid(cards.resolve_portal_session_keys(), principal, csrf_hdrs, csrf_tok, secure=False)
            )
            # Newly minted tokens use V2
            new_card = cards.mint("trust", mailbox=ALICE_MB, addr="a@b.test", mid="<m2@b.test>")
            self.assertTrue(cards.verify(new_card, secret=CARD_SECRET_V2)["ok"])
            self.assertFalse(cards.verify(new_card, secret=CARD_SECRET_V1)["ok"])

    def test_service_env_prohibits_portal_session_secret_on_worker_containers(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp)
            _write_multi_reviewer_instance(cfg_dir)
            service_env.prepare(cfg_dir)
            base_rendered = {
                "services": {
                    "dokimasia": {
                        "environment": {
                            "DOKIMASIA_IMAP_PW_ALICE": "pw",
                            "DOKIMASIA_IMAP_PW_BOB": "pw",
                            "OPENAI_API_KEY": "k",
                            "DOKIMASIA_CARD_SECRET": "card",
                            "DOKIMASIA_PORTAL_SESSION_SECRET": "leaked!",
                        }
                    },
                    "portal": {
                        "environment": {
                            "DOKIMASIA_CARD_SECRET": "card",
                            "DOKIMASIA_PORTAL_SESSION_SECRET": "portal",
                            "DOKIMASIA_CARDS_PGPASSWORD": "pw",
                            "TEST_ALICE_SUB": "a",
                            "TEST_BOB_SUB": "b",
                            "TEST_HELPER_SUB": "h",
                        }
                    },
                }
            }
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg_dir, base_rendered)

            del base_rendered["services"]["dokimasia"]["environment"]["DOKIMASIA_PORTAL_SESSION_SECRET"]
            service_env.validate_rendered(cfg_dir, base_rendered)

    def test_strict_csp_and_external_stylesheets_have_no_inline_styles(self):
        csp = dict(card_server.SECURITY_HEADERS)["Content-Security-Policy"]
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)

        srv = CardHTTPServer(("127.0.0.1", 0), ensure_schema=False)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            for path, expected_snippet in (
                ("/portal.css", "progress.bar-meter"),
                ("/card.css", "color-scheme:light dark"),
            ):
                conn = HTTPConnection("127.0.0.1", port, timeout=4)
                conn.request("GET", path)
                res = conn.getresponse()
                body = res.read().decode("utf-8")
                hdrs = {k.lower(): v for k, v in res.getheaders()}
                conn.close()
                self.assertEqual(res.status, 200)
                self.assertEqual(hdrs.get("content-type"), "text/css; charset=utf-8")
                self.assertEqual(hdrs.get("cache-control"), "public, max-age=86400")
                self.assertIn(expected_snippet, body)

                # Query string rejected
                conn2 = HTTPConnection("127.0.0.1", port, timeout=4)
                conn2.request("GET", path + "?v=1")
                res2 = conn2.getresponse()
                res2.read()
                conn2.close()
                self.assertEqual(res2.status, 404)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

        # Rendered pages link external CSS and emit zero <style> tags or style= attributes
        portal_doc = decision_pages.page("Overview", "<p>Body</p>", wide=True)
        self.assertIn('<link rel="stylesheet" href="/portal.css">', portal_doc)
        self.assertNotIn("<style", portal_doc.lower())
        self.assertNotIn("style=", portal_doc)
        login_doc = card_server.CardHandler._login_page(object(), "tok")
        self.assertIn('<link rel="stylesheet" href="/card.css">', login_doc)
        self.assertNotIn("<style", login_doc.lower())
        self.assertNotIn("style=", login_doc)

    def test_manage_writes_config_validation(self):
        with self.assertRaises(ValueError):
            instance.PortalPrincipalCfg(name="helper", mailboxes=("bob",), manage_writes=("alice",))


@unittest.skipUnless(SOCKET, "PostgreSQL test server not running")
class PortalWriteRecoveryAndAclPgTests(DecisionFixture, unittest.TestCase):
    def _seed_uncertain(self, cur, *, mailbox: str, uid: int, reason: str = "ack_unknown") -> int:
        mid = f"<unc-{uid}@example.test>"
        cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING", (mailbox,))
        cur.execute(
            """INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                                          subject, status, verdict, confidence, category)
               VALUES(%s, 1, %s, %s, EXTRACT(EPOCH FROM now()), 'sender@example.test', 'example.test', 'Test', 'classified',
                      'review', 0.8, 'test')
               ON CONFLICT DO NOTHING""",
            (mailbox, uid, mid),
        )
        dec_id = profile_actions.intake(
            cur, mailbox=mailbox, uv=1, uid=uid, ident=None,
            snapshot=sha256(f"unc-{uid}".encode()).hexdigest(),
            dossier={"version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                     "payment_change": False, "shape": False, "delta": False,
                     "covered_hard": False, "protected": False, "sender_unique": True},
            action="flag_only", colour="yellow", weak=False, delta=False,
            want_card=True, may_flag=True, may_move=False,
        )
        cur.execute(
            """INSERT INTO dokimasia.profile_action_outbox
                   (mailbox, decision_id, source_key, version, ordinary_action,
                    effective_action, colour, status, reason)
               SELECT mailbox, id, profile_source_key, 'profile_action_v1',
                      'flag_only', 'flag', 'yellow', 'uncertain', %s
               FROM dokimasia.decision WHERE id=%s RETURNING action_id""",
            (reason, dec_id),
        )
        aid = int(cur.fetchone()["action_id"])
        cur.execute(
            """INSERT INTO dokimasia.profile_action_receipt(action_id, status, reason, proof)
               VALUES (%s, 'uncertain', %s, '{"probe":"orig"}'::jsonb)""",
            (aid, reason),
        )
        return aid

    def test_two_reviewer_acl_exact_set_recovery_immutable_receipts_and_cli_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = _write_multi_reviewer_instance(Path(tmp), helper_manage_writes=False)
            with (
                patch.dict(os.environ, {
                    "DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                    "TEST_ALICE_SUB": "alice-sub",
                    "TEST_BOB_SUB": "bob-sub",
                    "TEST_HELPER_SUB": "helper-sub",
                    "DOKIMASIA_CARD_SECRET": CARD_SECRET_V1.decode(),
                    "DOKIMASIA_PORTAL_SESSION_SECRET": PORTAL_SECRET_V1.decode(),
                }),
                patch.object(card_server, "P0_ORIGIN", PORTAL_ORIGIN),
                i18n.use_language("en"),
            ):
                inst = instance.current_instance()
                acl = DecisionAccess.from_instance(inst)
                provider = decision_access.identity_provider_from_instance(
                    inst, acl, secret_resolver=cards.resolve_portal_session_secret,
                    verify_secrets_resolver=cards.resolve_portal_session_keys, secure=True,
                )

                # Verify ACL scopes directly
                p_alice = Principal(acl.issuer, acl.provider, "alice-sub")
                p_bob = Principal(acl.issuer, acl.provider, "bob-sub")
                p_helper = Principal(acl.issuer, acl.provider, "helper-sub")
                self.assertEqual(acl.mailboxes(p_helper, Permission.ANSWER_DECISIONS), frozenset({"bob"}))
                self.assertEqual(acl.mailboxes(p_helper, Permission.MANAGE_WRITES), frozenset())
                self.assertEqual(acl.mailboxes(p_bob, Permission.MANAGE_WRITES), frozenset({"bob"}))
                self.assertEqual(acl.mailboxes(p_alice, Permission.MANAGE_WRITES), frozenset({"alice", "bob"}))

                # Seed mailboxes + one uncertain receipt on Bob
                with closing(db()) as conn, conn, conn.cursor() as cur:
                    cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES(%s),(%s) ON CONFLICT DO NOTHING",
                                (ALICE_MB, BOB_MB))
                from psycopg2.extras import RealDictCursor
                with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # Verify PUBLIC has zero privileges on 017/023 objects
                    cur.execute(
                        "SELECT has_table_privilege('public', 'dokimasia.profile_action_recovery_ack', 'SELECT') AS t, "
                        "has_table_privilege('public', 'dokimasia.portal_uncertain_actions', 'SELECT') AS v, "
                        "has_function_privilege('public', 'dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint, integer, text)', 'EXECUTE') AS f"
                    )
                    privs = cur.fetchone()
                    self.assertFalse(privs["t"])
                    self.assertFalse(privs["v"])
                    self.assertFalse(privs["f"])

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
                try:
                    def req(method, path, *, uid_hdr, body=None, headers=None):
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

                    # 1. Helper opens Overview while Bob is active -> sees Pause button & gets CSRF
                    st_h0, hdrs_h0, html_h0 = req("GET", "/", uid_hdr="helper-sub")
                    self.assertEqual(st_h0, 200)
                    self.assertIn('value="pause"', html_h0)
                    csrf_h = re.search(r'name="csrf"\s+value="([^"]+)"', html_h0).group(1)
                    cookie_h = hdrs_h0["Set-Cookie"].split(";")[0]

                    # Helper CAN pause Bob's mailbox (fail-safe)
                    st_hp, hdrs_hp, _ = req(
                        "POST", "/mailbox/bob/write-policy", uid_hdr="helper-sub",
                        body=urlencode({"csrf": csrf_h, "command": "pause"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_h, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_hp, 303)
                    self.assertIn("melding=write_policy_paused", hdrs_hp.get("Location", ""))

                    # Seed uncertain action a1 and confirm blind ack_uncertain=true without digest is refused
                    with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        a1 = self._seed_uncertain(cur, mailbox=BOB_MB, uid=101, reason="copy_uncertain")
                        cur.execute(
                            "SELECT dokimasia.set_mailbox_write_pause(%s, false, 'op', 'blind', true, NULL, NULL, NULL) AS r",
                            (BOB_MB,),
                        )
                        self.assertEqual(cur.fetchone()["r"]["status"], "uncertain_set_changed")

                    # Helper opens Overview while Bob is paused + has uncertain #a1 -> sees #a1, NO recovery link/form!
                    st_h, _, html_h = req("GET", "/", uid_hdr="helper-sub", headers={"Cookie": cookie_h})
                    self.assertEqual(st_h, 200)
                    self.assertIn(f"#{a1}", html_h)
                    self.assertNotIn('/mailbox/bob/recovery', html_h)
                    self.assertNotIn('value="resume"', html_h)

                    # Helper CANNOT open /mailbox/bob/recovery or resume Bob (403)
                    st_hrec, _, _ = req("GET", "/mailbox/bob/recovery", uid_hdr="helper-sub", headers={"Cookie": cookie_h})
                    self.assertEqual(st_hrec, 403)
                    st_deny, _, _ = req(
                        "POST", "/mailbox/bob/write-policy", uid_hdr="helper-sub",
                        body=urlencode({"csrf": csrf_h, "command": "resume"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_h, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_deny, 403)

                    # Bob opens /mailbox/bob/recovery -> sees #a1 and gets signed review_token
                    st_b, hdrs_b, html_b = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub")
                    self.assertEqual(st_b, 200)
                    self.assertIn(f"#{a1}", html_b)
                    csrf_b = re.search(r'name="csrf"\s+value="([^"]+)"', html_b).group(1)
                    tok1 = re.search(r'name="review_token"\s+value="([^"]+)"', html_b).group(1)
                    cookie_b = hdrs_b["Set-Cookie"].split(";")[0]

                    # Before Bob submits, a second uncertain action a2 arrives -> stale token for [a1] is rejected!
                    with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        a2 = self._seed_uncertain(cur, mailbox=BOB_MB, uid=102, reason="expunge_uncertain")

                    st_stale, hdrs_stale, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": tok1, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_stale, 303)
                    self.assertIn("melding=write_policy_uncertain_set_changed", hdrs_stale.get("Location", ""))

                    # Bob refreshes /recovery, sees both a1 and a2, submits fresh signed token -> succeeds!
                    st_b2, _, html_b2 = req("GET", "/mailbox/bob/recovery", uid_hdr="bob-sub", headers={"Cookie": cookie_b})
                    self.assertEqual(st_b2, 200)
                    self.assertIn(f"#{a1}", html_b2)
                    self.assertIn(f"#{a2}", html_b2)
                    tok2 = re.search(r'name="review_token"\s+value="([^"]+)"', html_b2).group(1)

                    st_ok, hdrs_ok, _ = req(
                        "POST", "/mailbox/bob/recovery", uid_hdr="bob-sub",
                        body=urlencode({"csrf": csrf_b, "review_token": tok2, "confirm_reviewed": "1"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_ok, 303)
                    self.assertIn("melding=write_policy_resumed", hdrs_ok.get("Location", ""))

                    # Original profile_action_receipt evidence MUST remain immutable ('uncertain'),
                    # while profile_action_recovery_ack records the append-only acknowledgement!
                    with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute(
                            "SELECT action_id, status, reason, proof FROM dokimasia.profile_action_receipt "
                            "WHERE action_id IN (%s, %s) ORDER BY action_id",
                            (a1, a2),
                        )
                        recs = cur.fetchall()
                        self.assertEqual([r["status"] for r in recs], ["uncertain", "uncertain"])
                        self.assertEqual([r["reason"] for r in recs], ["copy_uncertain", "expunge_uncertain"])
                        self.assertEqual(recs[0]["proof"], {"probe": "orig"})

                        cur.execute(
                            "SELECT action_id, original_receipt_status, original_receipt_reason, reviewed_action_ids "
                            "FROM dokimasia.profile_action_recovery_ack WHERE mailbox=%s ORDER BY action_id",
                            (BOB_MB,),
                        )
                        acks = cur.fetchall()
                        self.assertEqual([r["action_id"] for r in acks], [a1, a2])
                        self.assertEqual(acks[0]["original_receipt_status"], "uncertain")
                        self.assertEqual(acks[0]["reviewed_action_ids"], [a1, a2])

                    # Strict Origin check on POST /payment-anchors/manage
                    with closing(db()) as conn, conn, conn.cursor() as cur:
                        cur.execute(
                            """INSERT INTO dokimasia.payment_anchors
                                   (mailbox, from_addr, iban, verified_by, source_message_id, verified_at)
                               VALUES (%s, 'vendor@example.test', 'NL91ABNA0417164300', 'human:test',
                                       '<inv-1@example.test>', EXTRACT(EPOCH FROM now()))
                               ON CONFLICT DO NOTHING""",
                            (BOB_MB,),
                        )
                    anchor_body = urlencode({
                        "csrf": csrf_b,
                        "mailbox": BOB_MB,
                        "from_addr": "vendor@example.test",
                        "iban": "NL91ABNA0417164300",
                        "action": "revoke",
                    })
                    st_miss_orig, _, _ = req(
                        "POST", "/payment-anchors/manage", uid_hdr="bob-sub",
                        body=anchor_body,
                        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_b},
                    )
                    self.assertEqual(st_miss_orig, 403)
                    st_null_orig, _, _ = req(
                        "POST", "/payment-anchors/manage", uid_hdr="bob-sub",
                        body=anchor_body,
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": "null"},
                    )
                    self.assertEqual(st_null_orig, 403)
                    st_good_orig, _, _ = req(
                        "POST", "/payment-anchors/manage", uid_hdr="bob-sub",
                        body=anchor_body,
                        headers={"Content-Type": "application/x-www-form-urlencoded",
                                 "Cookie": cookie_b, "Origin": PORTAL_ORIGIN},
                    )
                    self.assertEqual(st_good_orig, 303)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    t.join(timeout=5)

                # CLI parity test: seed a3, test CLI status + recovery-review + zero-argv manifest resume
                with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                    owner_dsn = conn.dsn
                    a3 = self._seed_uncertain(cur, mailbox=BOB_MB, uid=103, reason="cli_uncertain")
                manifest_path = Path(tmp) / "cli-review.json"
                with patch("dokimasia.baseline.resolve_dsn", return_value=owner_dsn):
                    buf = io.StringIO()
                    with patch("sys.stdout", buf):
                        rc_st = profile_actions._cli(["status", "--mailbox", BOB_MB])
                    self.assertEqual(rc_st, 0)
                    st_data = json.loads(buf.getvalue())
                    self.assertEqual(st_data[0]["uncertain_action_ids"], [a3])
                    self.assertEqual([u["action_id"] for u in st_data[0]["uncertain_actions"]], [a3])

                    # Legacy --ack-uncertain / --action-ids CLI shortcut is closed
                    with self.assertRaises(SystemExit):
                        profile_actions._cli(["resume", "--mailbox", BOB_MB, "--ack-uncertain", "--action-ids", str(a3)])

                    # Generate 0600 manifest via recovery-review
                    buf_rev = io.StringIO()
                    with patch("sys.stdout", buf_rev):
                        rc_rev = profile_actions._cli(
                            ["recovery-review", "--mailbox", BOB_MB, "--out-manifest", str(manifest_path)]
                        )
                    self.assertEqual(rc_rev, 0)
                    self.assertEqual(manifest_path.stat().st_mode & 0o777, 0o600)

                    # Confirm via stdin without passing any token/digest in argv
                    buf3 = io.StringIO()
                    with patch("sys.stdin", io.StringIO(f"CONFIRM {BOB_MB} 1\n")), patch("sys.stdout", buf3):
                        rc_ok = profile_actions._cli(
                            ["resume", "--mailbox", BOB_MB, "--review-manifest", str(manifest_path), "--confirm-stdin"]
                        )
                    self.assertEqual(rc_ok, 0)
                    self.assertEqual(json.loads(buf3.getvalue())["status"], "resumed")


if __name__ == "__main__":
    unittest.main()
