"""PostgreSQL 17 + HTTP Portal tests for PR 4A `/leren` Context folders panel:
- Localized NL/EN/DE i18n parity & rendering
- HTML escaping of wire folder names (XSS protection)
- CSRF-protected POST `/context-folders/<id>/action` (`approve_context`, `exclude`, `reset_suggested`)
- Optimistic-concurrency revision conflict (HTTP 409)
- Cross-mailbox rejection (HTTP 404) & missing/invalid CSRF rejection (HTTP 403)
- Strict PR 4A block on `action=approve_learning` (HTTP 400; zero custom-folder learning in 4A)
"""
from __future__ import annotations

from contextlib import closing
from http.client import HTTPConnection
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
    decisions,
    i18n,
    instance,
    portal_pages,
    portal_read,
)
from dokimasia.i18n import de as i18n_de, en as i18n_en, nl as i18n_nl
from tests.test_decisions_pg import DecisionFixture, SECRET, SOCKET, db
from tests.test_phase3_portal_pg import ALICE_MB, BOB_MB, PORTAL_ORIGIN, _write_synthetic_instance


@unittest.skipUnless(SOCKET, "local PostgreSQL server not available")
class PortalContextFoldersPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        self.query("DELETE FROM dokimasia.mailbox_context_folder")
        self.query(
            "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
            (ALICE_MB, BOB_MB),
        )
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.cfg_path = _write_synthetic_instance(Path(self._tmp.name), language="en")
        self.env_patch = self.enterContext(
            patch.dict(
                os.environ,
                {
                    "DOKIMASIA_INSTANCE_CONFIG": str(self.cfg_path),
                    "TEST_ALICE_SUB": "sub-alice-1",
                    "TEST_BOB_SUB": "sub-bob-2",
                },
            )
        )
        self.inst = instance.current_instance()
        self.acl = decision_access.DecisionAccess.from_instance(self.inst)
        self.provider = decision_access.identity_provider_from_instance(
            self.inst, self.acl, secret_resolver=lambda: SECRET, secure=True,
        )
        self.secret_patch = self.enterContext(patch.object(cards, "resolve_secret", return_value=SECRET))

    def _start_server(self, *, decision_writes: bool = True):
        server = card_server.CardHTTPServer(
            ("127.0.0.1", 0),
            ensure_schema=False,
            decision_access=self.acl,
            decision_writes=decision_writes,
            identity_provider=self.provider,
            store_factory=lambda: db("dokimasia_cards"),
        )
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def _http(self, server, path: str, *, uid: str | None = "sub-alice-1", method: str = "GET",
              body: str | None = None, **headers):
        if uid is not None:
            headers["X-Test-Uid"] = uid
        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as http:
            http.request(method, path, body, headers)
            res = http.getresponse()
            return res.status, dict(res.getheaders()), res.read().decode("utf-8")

    def _seed_folder(
        self,
        *,
        mailbox: str,
        folder_name: str,
        status: str = "suggested",
        provider_kind: str = "dovecot_dot",
        noise_flags: list[str] | None = None,
        suspended_reason: str = "",
    ) -> tuple[int, int]:
        rows = self.query(
            """INSERT INTO dokimasia.mailbox_context_folder
                (mailbox, folder_name, folder_uidvalidity, status, provider_kind,
                 message_count, human_move_count, rule_move_count, noise_flags, suspended_reason)
               VALUES (%s, %s, 42, %s, %s, 18, 4, 2, %s, %s)
               RETURNING folder_id, revision""",
            (mailbox, folder_name, status, provider_kind, list(noise_flags or ()), suspended_reason),
        )
        return int(rows[0][0]), int(rows[0][1])

    def test_i18n_en_nl_de_parity_and_localized_rendering(self):
        self.assertEqual(set(i18n_en.STRINGS.keys()), set(i18n_nl.STRINGS.keys()))
        self.assertEqual(set(i18n_en.STRINGS.keys()), set(i18n_de.STRINGS.keys()))

        self._seed_folder(
            mailbox=ALICE_MB,
            folder_name="INBOX.<script>alert(1)</script>",
            noise_flags=["high_rule_burst", "catchall_name_hint"],
            suspended_reason="uidvalidity_changed",
        )
        with closing(db("dokimasia_cards")) as conn:
            data = portal_read.learning_overview(conn, ["alice"])
        self.assertEqual(len(data["context_folders"]), 1)

        for lang, expected_heading in (
            ("en", "Context folders"),
            ("nl", "Contextmappen"),
            ("de", "Kontextordner"),
        ):
            with i18n.use_language(lang):
                rendered = portal_pages.learning(
                    data, ["alice"], "",
                    writable_mailboxes=[ALICE_MB],
                    csrf_token="csrf-tok-test",
                )
                expected_learning_note = i18n.t("portal.learning.context_folders.learning_note")
            self.assertIn(expected_heading, rendered)
            # Wire folder name is strictly HTML-escaped (no raw <script> injection!).
            self.assertNotIn("<script>alert(1)</script>", rendered)
            self.assertIn("INBOX.&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
            # PR 4B renders fast-move consent explanation + both Approve (Context only) & Approve (Context + Learning)!
            self.assertIn(expected_learning_note, rendered)
            self.assertIn('value="approve_context"', rendered)
            self.assertIn('value="approve_learning"', rendered)
            self.assertIn('value="exclude"', rendered)

    def test_http_context_folder_actions_csrf_conflict_cross_mailbox_and_learning_consent(self):
        alice_fid, alice_rev = self._seed_folder(mailbox=ALICE_MB, folder_name="Clients/Acme")
        bob_fid, bob_rev = self._seed_folder(mailbox=BOB_MB, folder_name="Clients/Secret")

        server = self._start_server()
        # 1. GET /?weergave=leren renders Alice's folder (not Bob's) and provides CSRF cookie + form token.
        st, hdrs, html_body = self._http(server, "/?weergave=leren", uid="sub-alice-1")
        self.assertEqual(st, 200)
        self.assertIn("Clients/Acme", html_body)
        self.assertNotIn("Clients/Secret", html_body)
        self.assertIn('value="approve_learning"', html_body)
        self.assertIn("Context + Learning consent", html_body)
        m_csrf = re.search(
            rf'action="/context-folders/{alice_fid}/action".*?name="csrf" value="([^"]+)"',
            html_body,
            re.DOTALL,
        )
        self.assertIsNotNone(m_csrf, "missing CSRF token in context folder form")
        csrf_tok = m_csrf.group(1)
        set_cookie = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
        cookie_hdr = set_cookie.split(";", 1)[0]

        def post_action(fid, payload, *, uid="sub-alice-1", cookie=cookie_hdr):
            encoded = urlencode(payload)
            extra = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": PORTAL_ORIGIN,
            }
            if cookie:
                extra["Cookie"] = cookie
            return self._http(
                server, f"/context-folders/{fid}/action",
                uid=uid, method="POST", body=encoded, **extra,
            )

        # 2. Unknown action is strictly rejected with HTTP 400!
        st_bad, _, _ = post_action(
            alice_fid,
            {
                "csrf": csrf_tok,
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": str(alice_rev),
                "action": "delete_everything",
            },
        )
        self.assertEqual(st_bad, 400)
        with self.assertRaises(ValueError):
            with closing(db("dokimasia_cards")) as conn:
                decisions.set_context_folder_status(
                    conn,
                    acl=self.acl,
                    principal=decision_access.Principal(
                        "https://id.example.org", "dokimasia-test-auth", "sub-alice-1"
                    ),
                    key=SECRET,
                    folder_id=alice_fid,
                    mailbox=ALICE_MB,
                    folder_name="Clients/Acme",
                    expected_revision=alice_rev,
                    action="delete_everything",
                )

        # 3. Missing/bad CSRF rejected with HTTP 403!
        st_csrf, _, _ = post_action(
            alice_fid,
            {
                "csrf": "bad-token",
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": str(alice_rev),
                "action": "approve_context",
            },
        )
        self.assertEqual(st_csrf, 403)

        # 4. Cross-mailbox POST by Alice targeting Bob's folder rejected with HTTP 404!
        st_cross, _, _ = post_action(
            bob_fid,
            {
                "csrf": csrf_tok,
                "mailbox": BOB_MB,
                "folder_name": "Clients/Secret",
                "revision": str(bob_rev),
                "action": "approve_learning",
            },
        )
        self.assertEqual(st_cross, 404)

        # 5. Valid Approve (Context only) -> 303 redirect, status=approved_context, revision=2!
        st_ok, h_ok, _ = post_action(
            alice_fid,
            {
                "csrf": csrf_tok,
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": str(alice_rev),
                "action": "approve_context",
            },
        )
        self.assertEqual(st_ok, 303)
        self.assertIn("/?weergave=leren#context-folders", h_ok.get("Location", ""))
        row = self.query(
            "SELECT status, revision, decided_by FROM dokimasia.mailbox_context_folder WHERE folder_id=%s",
            (alice_fid,),
        )[0]
        self.assertEqual(row[0], "approved_context")
        self.assertEqual(row[1], 2)
        self.assertTrue(row[2])

        # 6. Stale revision (1 instead of 2) -> HTTP 409 Conflict!
        st_conf, _, _ = post_action(
            alice_fid,
            {
                "csrf": csrf_tok,
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": str(alice_rev),
                "action": "exclude",
            },
        )
        self.assertEqual(st_conf, 409)

        # 7. Valid Exclude (rev=2 -> rev=3), then Reset (rev=3 -> rev=4)!
        st_ex, _, _ = post_action(
            alice_fid,
            {
                "csrf": csrf_tok,
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": "2",
                "action": "exclude",
            },
        )
        self.assertEqual(st_ex, 303)
        self.assertEqual(
            self.query("SELECT status, revision FROM dokimasia.mailbox_context_folder WHERE folder_id=%s", (alice_fid,))[0],
            ("excluded", 3),
        )
        st_rst, _, _ = post_action(
            alice_fid,
            {
                "csrf": csrf_tok,
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": "3",
                "action": "reset_suggested",
            },
        )
        self.assertEqual(st_rst, 303)
        self.assertEqual(
            self.query("SELECT status, revision, decided_by FROM dokimasia.mailbox_context_folder WHERE folder_id=%s", (alice_fid,))[0],
            ("suggested", 4, ""),
        )

        # 8. Valid Approve (Context + Learning) (rev=4 -> rev=5) renders approved_learning badge!
        st_lrn, h_lrn, _ = post_action(
            alice_fid,
            {
                "csrf": csrf_tok,
                "mailbox": ALICE_MB,
                "folder_name": "Clients/Acme",
                "revision": "4",
                "action": "approve_learning",
            },
        )
        self.assertEqual(st_lrn, 303)
        self.assertIn("/?weergave=leren#context-folders", h_lrn.get("Location", ""))
        self.assertEqual(
            self.query("SELECT status, revision FROM dokimasia.mailbox_context_folder WHERE folder_id=%s", (alice_fid,))[0],
            ("approved_learning", 5),
        )
        st_get2, _, html_after = self._http(server, "/?weergave=leren", uid="sub-alice-1")
        self.assertEqual(st_get2, 200)
        self.assertIn("Approved (Context + Learning)", html_after)


if __name__ == "__main__":
    unittest.main()
