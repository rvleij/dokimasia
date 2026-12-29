"""Phase 1B end-to-end wiring tests: generic multi-domain InstanceConfig across modules."""
from __future__ import annotations

from datetime import datetime, timezone
from email.message import Message
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

from dokimasia import (
    baseline,
    brand_domains,
    card_server,
    cards,
    classify,
    config,
    decision_access,
    decision_notices,
    decision_pages,
    decision_read,
    decisions,
    healthcheck,
    instance,
    lane_source,
    matrix_send,
    ops,
    portal_pages,
    portal_read,
    watchdog,
)


GENERIC_INSTANCE_TOML = """
[instance]
name = "Acme Dokimasia"
timezone = "America/New_York"
language = "en"
public_url = "https://guard.example.org"
state_dir = "{state_dir}"
dossier_dir = "{dossier_dir}"
env_file = "{env_file}"
secrets_file = "{secrets_file}"

[mailboxes.alice]
address = "alice@example.org"
alert_recipient = "alice"
role = "operator"
enable_relation_v2 = true
enable_profile_guard = true

[mailboxes.bob]
address = "bob@gmail.com"
alert_recipient = "bob"
portal_only = true

[mailboxes.kid]
address = "kid@example.org"
alert_recipient = "alice"

[portal]
enabled = true
bind = "127.0.0.1"
port = 8793
auth_mode = "forward_auth"

[portal.forward_auth]
issuer = "https://auth.example.org"
provider = "acme-proxy"
uid_header = "Remote-User"
trusted_proxy_ips = ["10.20.30.0/24"]

[portal.principals.alice]
subject_env = "ACME_ALICE_SUB"
mailboxes = ["alice", "kid"]

[portal.principals.bob]
subject_env = "ACME_BOB_SUB"
mailboxes = ["bob"]

[notifications]
backend = "matrix"
digest_recipients = ["alice"]
weekly_calibration_recipients = ["alice"]

[notifications.matrix]
homeserver = "https://chat.example.org"
user_env = "ACME_MATRIX_USER"
token_env = "ACME_MATRIX_TOKEN"

[notifications.matrix.recipients.alice]
mxid = "@alice:chat.example.org"
room_env = "ACME_ROOM_ALICE"
tier3_room_env = "ACME_TIER3_ROOM"

[notifications.matrix.recipients.bob]
mxid = "@bob:chat.example.org"
room_env = "ACME_ROOM_BOB"

[brands]
packs = ["global"]
custom_file = "{custom_brands}"
"""


class GenericInstanceWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.state_dir = root / "state"
        self.dossier_dir = root / "dossiers"
        self.state_dir.mkdir()
        self.dossier_dir.mkdir()
        self.env_file = root / ".env"
        self.secrets_file = root / "secrets.env"
        self.custom_brands = root / "custom-brands.toml"
        self.env_file.write_text(
            "ACME_IMAP_PW=secret-imap\nACME_LLM_KEY=secret-llm\n", encoding="utf-8"
        )
        self.secrets_file.write_text(
            "DOKIMASIA_CARD_SECRET=secret-hmac-key\n"
            "ACME_MATRIX_USER=@bot:chat.example.org\n"
            "ACME_MATRIX_TOKEN=tok-123\n"
            "ACME_ROOM_ALICE=!alice-room:chat.example.org\n"
            "ACME_ROOM_BOB=!bob-room:chat.example.org\n",
            encoding="utf-8",
        )
        self.custom_brands.write_text(
            '[brands]\n"Acme Corp" = ["acme.example"]\n', encoding="utf-8"
        )
        self.inst_path = root / "instance.toml"
        self.inst_path.write_text(
            GENERIC_INSTANCE_TOML.format(
                state_dir=self.state_dir,
                dossier_dir=self.dossier_dir,
                env_file=self.env_file,
                secrets_file=self.secrets_file,
                custom_brands=self.custom_brands,
            ),
            encoding="utf-8",
        )
        self.env_patch = patch.dict(
            os.environ,
            {
                instance.INSTANCE_CONFIG_ENV: str(self.inst_path),
                "ACME_ALICE_SUB": "sub-alice-001",
                "ACME_BOB_SUB": "sub-bob-002",
                "ACME_TIER3_ROOM": "!tier3-room:chat.example.org",
            },
            clear=False,
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_lane_source_and_privacy_boundaries_on_generic_instance(self):
        self.assertEqual(lane_source.active_routes(), {"alice": "alice", "bob": "bob", "kid": "alice"})
        self.assertEqual(lane_source.state_dir(), self.state_dir)
        self.assertEqual(lane_source.mailbox_route("kid", deliver_to="alice"), ("kid@example.org", "alice"))
        self.assertEqual(lane_source.mailbox_route("bob@gmail.com"), ("bob@gmail.com", "bob"))
        with self.assertRaisesRegex(ValueError, "privacy boundary"):
            lane_source.mailbox_route("kid", deliver_to="bob")
        with self.assertRaisesRegex(ValueError, "unknown mailbox route"):
            lane_source.mailbox_route("robin")

    def test_decision_access_and_card_server_proxy_cidr_and_header(self):
        acl = card_server._configured_decision_access()
        self.assertEqual(acl.issuer, "https://auth.example.org")
        self.assertEqual(acl.provider, "acme-proxy")

        proxy = card_server._pinned_proxy_identity(acl)
        headers = Message()
        headers["Remote-User"] = "sub-alice-001"
        # Untrusted IP (including old hardcoded 198.51.100.24) is denied.
        self.assertIsNone(proxy.principal(("198.51.100.24", 44321), headers))
        # Configured CIDR peer succeeds.
        principal = proxy.principal(("10.20.30.42", 44321), headers)
        self.assertIsNotNone(principal)
        self.assertEqual(
            acl.mailboxes(principal, decision_access.Permission.ANSWER_DECISIONS),
            frozenset({"alice", "kid"}),
        )
        self.assertFalse(acl.allows(principal, decision_access.Permission.ANSWER_DECISIONS, "bob"))
        self.assertFalse(acl.allows(principal, decision_access.Permission.MANAGE_LISTS, "alice"))
        self.assertEqual(card_server._active_p0_origin(), "https://guard.example.org")
        self.assertEqual(card_server._dossier_root(), self.dossier_dir)

    def test_decisions_portal_and_pages_use_generic_mailboxes_and_timezone(self):
        self.assertEqual(
            decisions.configured_mailboxes(),
            frozenset({"alice@example.org", "bob@gmail.com", "kid@example.org"}),
        )
        self.assertEqual(portal_read._scope(["alice", "bob"]), ["alice@example.org", "bob@gmail.com"])
        self.assertEqual(decision_pages.label("bob@gmail.com"), "Bob")
        self.assertEqual(decision_pages.label("kid@example.org"), "Kid")
        rendered_time = decision_pages.stamp(datetime(2026, 6, 15, 16, 0, tzinfo=timezone.utc))
        self.assertIn("12:00 EDT", rendered_time)
        self.assertEqual(decision_read._active_tz_name(), "America/New_York")

        html = portal_pages.mail_stream(
            {
                "available": True,
                "counts": {"safe": 1},
                "has_more": False,
                "rows": [{
                    "mailbox": "bob@gmail.com",
                    "uidvalidity": 1,
                    "uid": 9,
                    "first_seen": 1_700_000_000,
                    "from_addr": "news@vendor.example",
                    "from_domain": "vendor.example",
                    "subject": "Hello",
                    "verdict": "safe",
                    "category": "other",
                    "measured": {},
                }],
            },
            labels=["bob"],
            selected="bob",
        )
        self.assertIn("mailbox=bob", html)
        self.assertNotIn("example.com", html)

    def test_config_classify_cards_and_baseline_respect_generic_instance(self):
        self.assertTrue(baseline.relation_pilot("alice@example.org"))
        self.assertFalse(baseline.relation_pilot("robin@example.com"))
        self.assertEqual(classify.api_key_from_env("ACME_LLM_KEY"), "secret-llm")
        self.assertEqual(cards.resolve_secret(), b"secret-hmac-key")

        mb_toml = pathlib.Path(self.tmp.name) / "alice.toml"
        mb_toml.write_text(
            '[imap]\nhost = "imap.example.org"\nmailbox = "alice@example.org"\npassword_env = "ACME_IMAP_PW"\n',
            encoding="utf-8",
        )
        cfg = config.load_config(mb_toml)
        self.assertEqual(cfg.imap.host, "imap.example.org")
        self.assertEqual(cfg.imap.authserv_id, "imap.example.org")
        self.assertEqual(cfg.imap.password, "secret-imap")

        block = cards.block_for(
            {"text": "👤 Sender <s@sender.example>\nTest"},
            mailbox="alice@example.org",
            mid="<m1@sender.example>",
        )
        self.assertIn("https://guard.example.org/review/", block)
        self.assertNotIn("example.com", block)

    def test_matrix_notices_ops_watchdog_tier3_and_healthcheck_on_generic_instance(self):
        self.assertEqual(matrix_send.homeserver(), "https://chat.example.org")
        self.assertEqual(matrix_send.credentials(), ("@bot:chat.example.org", "tok-123"))
        self.assertEqual(matrix_send.room_for("alice"), "!alice-room:chat.example.org")
        self.assertEqual(matrix_send.room_for("bob"), "!bob-room:chat.example.org")
        # Operator-only messages reroute to configured operator 'alice', not hardcoded 'robin'.
        self.assertEqual(matrix_send.delivery_target("bob", "[dokimasia health] FAIL"), "alice")
        with self.assertRaises(matrix_send.MatrixRoutingError):
            matrix_send.delivery_target("bob", "[dokimasia health] FAIL", explicit=True)

        self.assertEqual(decision_notices._scope("alice"), ["alice@example.org", "kid@example.org"])
        self.assertEqual(decision_notices._scope("bob"), ["bob@gmail.com"])
        self.assertEqual(
            decision_notices.standalone_target({"mailbox": "kid@example.org", "text": "alert"}),
            "alice",
        )
        rendered = decision_notices.render(
            "mail",
            [{"mailbox": "bob@gmail.com", "notice_sender": "Bank", "subject": "Invoice"}],
            1,
            explanation=False,
        )
        self.assertIn("Dokimasia — Bob:", rendered)
        self.assertIn("Open: https://guard.example.org/", rendered)
        self.assertNotIn("example.com", rendered)

        self.assertEqual(ops._digest_recipient(), "alice")
        self.assertEqual(ops._portal_link(), "https://guard.example.org/")
        self.assertEqual(ops.jobs()["digest"]["command"][-2:], ["--user", "alice"])

        self.assertEqual(watchdog._active_users(), ("alice", "bob", "kid"))
        self.assertEqual(watchdog._operator_recipient(), "alice")
        self.assertEqual(watchdog._address_for("bob"), "bob@gmail.com")
        state = {"version": 1, "sequence": 0, "observations": {}, "mailboxes": {}, "outbox": []}
        rows = {
            "alice": {"ok": True, "reasons": []},
            "bob": {"ok": False, "reasons": ["poll_stale"]},
            "kid": {"ok": True, "reasons": []},
        }
        watchdog.transitions(state, rows, now=1_700_000_000.0)
        self.assertEqual(len(state["outbox"]), 1)
        self.assertIn("bob@gmail.com", state["outbox"][0]["text"])
        self.assertNotIn("example.com", state["outbox"][0]["text"])

        with patch.dict(os.environ, {"DOKIMASIA_ALICE_KEY": "imap-key"}, clear=False):
            login, env_var, key = healthcheck._imap_credentials()
        self.assertEqual((login, env_var, key), ("alice@example.org", "DOKIMASIA_ALICE_KEY", "imap-key"))

    def test_brand_packs_load_global_nl_and_custom_toml(self):
        global_only = brand_domains.load_brand_packs(("global",))
        self.assertIn("Microsoft", global_only)
        self.assertNotIn("Belastingdienst", global_only)
        self.assertNotIn("Kendrion", global_only)

        nl_and_custom = brand_domains.load_brand_packs(("global", "nl"), custom_file=self.custom_brands)
        self.assertIn("Belastingdienst", nl_and_custom)
        self.assertEqual(nl_and_custom["Acme Corp"], ("acme.example",))
        self.assertNotIn("Kendrion", nl_and_custom)

        de_packs = brand_domains.load_brand_packs(("global", "de"))
        self.assertIn("Deutsche Bank", de_packs)
        self.assertIn("Lufthansa", de_packs)
        self.assertIn("Rundfunkbeitrag", de_packs)
        self.assertIn("DKB", de_packs)
        self.assertIn("Zalando", de_packs)
        self.assertIn("dhlpaket.de", de_packs["DHL"])
        self.assertIn("dpd.de", de_packs["DPD"])
        self.assertIn("ing.com", de_packs["ING"])
        self.assertIn("ing.nl", de_packs["ING"])
        self.assertIn("about-you.de", de_packs["ABOUT YOU"])
        self.assertIn("zalando-lounge.de", de_packs["Zalando"])
        self.assertIn("lidl-reisen.de", de_packs["Lidl"])
        self.assertIn("telekom-hilft.de", de_packs["Telekom"])
        self.assertIn("payback.com", de_packs["PAYBACK"])
        self.assertNotIn("Sparkasse", de_packs)
        self.assertNotIn("Volksbank", de_packs)
        self.assertNotIn("Finanzamt", de_packs)
        from dokimasia import features as _feat, signals as _sig
        de_only_flat = set(brand_domains.flatten(brand_domains.load_brand_packs(("de",))))
        self.assertFalse(
            de_only_flat & (_feat.FREEMAIL | _feat.SHARED_MAILBOX_DOMAINS | _feat.SHARED_SENDER_DOMAINS)
        )
        de_flat = set(brand_domains.flatten(de_packs))
        self.assertFalse(de_flat & (_feat.FREEMAIL | _feat.SHARED_MAILBOX_DOMAINS))
        for safe_dom in tuple(
            sorted(_feat.FREEMAIL | _feat.SHARED_MAILBOX_DOMAINS | _feat.SHARED_SENDER_DOMAINS)
        ) + (
            "ing.com", "ing.nl", "edeka.com", "klar.de", "check.de",
            "state.de", "staat.de", "strafe.de",
            "t-online.de", "online.de", "bayer.com", "cinestar.de", "hermes.com",
            "bahn-bkk.de", "s-bahn-rhein-main.de", "hahn.de", "zahn.de",
            "ideal.nl", "ideal.de", "ideal.com", "alster.de", "meister.de",
            "tester.de", "events.de", "galaxy.de", "thomas.de", "scalable.com",
            "about-you.de", "zalando-lounge.de", "lidl-reisen.de",
            "telekom-hilft.de", "payback.com",
            "web.de", "gmx.de", "example.de", "zahnarzt-muenchen.de",
        ):
            self.assertIsNone(_sig.lookalike(safe_dom, tuple(de_only_flat)), safe_dom)
        for safe_dom in (
            "ing.com", "ing.nl", "edeka.com", "klar.de", "check.de",
            "state.de", "staat.de",
            "t-online.de", "online.de", "bayer.com", "cinestar.de", "hermes.com",
            "bahn-bkk.de", "s-bahn-rhein-main.de", "hahn.de", "zahn.de",
            "ideal.nl", "ideal.de", "ideal.com", "alster.de", "meister.de",
            "tester.de", "events.de", "galaxy.de", "thomas.de", "scalable.com",
            "about-you.de", "zalando-lounge.de", "lidl-reisen.de",
            "telekom-hilft.de", "payback.com",
            "web.de", "gmx.de", "example.de", "zahnarzt-muenchen.de",
        ):
            self.assertIsNone(_sig.lookalike(safe_dom, tuple(de_flat)), safe_dom)
        # Global v2 adds Stripe (stripe.com); strafe.de stays clean in de-only and dist2-only in global+de.
        self.assertEqual(_sig.lookalike_detail("strafe.de", tuple(de_flat)), ("stripe.com", "dist2"))
        self.assertEqual(brand_domains.claimed("Team 1-1", de_packs), ())

        with self.assertRaises(ValueError):
            brand_domains.load_brand_packs("global")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            brand_domains.load_brand_packs(("../global",))

    def test_card_server_portal_handlers_and_dsn_on_generic_instance(self):
        from datetime import date
        from email.message import Message as HeaderMap
        import io
        from unittest.mock import MagicMock

        # resolve_cards_dsn reads from instance.secrets_file
        with open(self.secrets_file, "a", encoding="utf-8") as fh:
            fh.write("DOKIMASIA_CARDS_PGPASSWORD=cardpw\nPGDATABASE=acmedb\n")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DOKIMASIA_CARDS_DSN", None)
            os.environ.pop("DOKIMASIA_CARDS_PGPASSWORD", None)
            os.environ.pop("DOKIMASIA_CARDS_PGDATABASE", None)
            dsn = card_server.resolve_cards_dsn()
        self.assertIsNotNone(dsn)
        self.assertIn("cardpw", dsn)
        self.assertIn("/acmedb", dsn)

        acl = card_server._configured_decision_access()

        def make_handler(peer_ip: str, headers: HeaderMap, body: bytes = b""):
            h = card_server.CardHandler.__new__(card_server.CardHandler)
            h.client_address = (peer_ip, 44321)
            h.headers = headers
            h.rfile = io.BytesIO(body)
            h.connection = MagicMock()
            h.connection.gettimeout.return_value = 5.0
            srv = MagicMock(spec=card_server.CardHTTPServer)
            srv.decision_access = acl
            srv.decision_writes = True
            srv.store_factory = MagicMock(return_value=MagicMock())
            h.server = srv
            responses = []

            def capture(code, html_body, *, headers=(), confirm_script=False):
                responses.append((code, html_body, headers))

            h._respond = capture
            return h, responses

        # Legacy hardcoded IP + X-Authentik-Uid is rejected (401) on both GET and POST
        legacy_hdr = HeaderMap()
        legacy_hdr["X-Authentik-Uid"] = "sub-alice-001"
        h_get_bad, resp_get_bad = make_handler("198.51.100.24", legacy_hdr)
        h_get_bad._portal_get("")
        self.assertEqual(resp_get_bad[0][0], 401)

        h_post_bad, resp_post_bad = make_handler("198.51.100.24", legacy_hdr)
        h_post_bad._portal_answer(1)
        self.assertEqual(resp_post_bad[0][0], 401)

        # Configured CIDR + Remote-User succeeds on _portal_get
        good_hdr = HeaderMap()
        good_hdr["Remote-User"] = "sub-alice-001"
        h_get_ok, resp_get_ok = make_handler("10.20.30.42", good_hdr)
        fake_stats = {
            "now": datetime(2026, 6, 15, 16, 0, tzinfo=timezone.utc),
            "week": 0,
            "days": None,
            "activity": {},
        }
        with patch.object(decision_read, "inbox", return_value=([], [], [], fake_stats)):
            h_get_ok._portal_get("")
        self.assertEqual(resp_get_ok[0][0], 200)

        # Legacy Origin https://dokimasia.example.com is rejected (403) on _portal_answer
        bad_origin_hdr = HeaderMap()
        bad_origin_hdr["Remote-User"] = "sub-alice-001"
        bad_origin_hdr["Origin"] = card_server.P0_ORIGIN
        h_post_origin_bad, resp_origin_bad = make_handler("10.20.30.42", bad_origin_hdr)
        h_post_origin_bad._portal_answer(1)
        self.assertEqual(resp_origin_bad[0][0], 403)
        self.assertIn("origin", resp_origin_bad[0][1])

        # Configured Origin https://guard.example.org passes origin check (reaches form check -> 400)
        good_origin_hdr = HeaderMap()
        good_origin_hdr["Remote-User"] = "sub-alice-001"
        good_origin_hdr["Origin"] = "https://guard.example.org"
        h_post_origin_ok, resp_origin_ok = make_handler("10.20.30.42", good_origin_hdr)
        h_post_origin_ok._portal_answer(1)
        self.assertEqual(resp_origin_ok[0][0], 400)

        # _flag_stats computes start using America/New_York, not Europe/Amsterdam
        executed = []

        class FakeCursor:
            def execute(self, sql, params=None):
                executed.append((sql, params))
                if "to_regclass" in sql:
                    self._one = {"installed": "flag_dashboard"}
                else:
                    self._all = []

            def fetchone(self):
                return self._one

            def fetchall(self):
                return self._all

        today = date(2026, 6, 15)
        decision_read._flag_stats(FakeCursor(), ["alice@example.org"], today)
        between_calls = [params for sql, params in executed if "BETWEEN" in sql]
        self.assertEqual(len(between_calls), 1)
        tz_param, _scope, start_ts = between_calls[0]
        self.assertEqual(tz_param, "America/New_York")
        expected_start = datetime(2026, 6, 2, 0, 0, tzinfo=instance.current_instance().tzinfo).timestamp()
        self.assertEqual(start_ts, expected_start)

    def test_matrix_send_and_notices_and_ops_enforce_generic_recipients(self):
        # Legacy room key 'robin' is rejected even if its legacy env var is present
        with patch.dict(os.environ, {"DOKIMASIA_MATRIX_ROOM_ROBIN": "!legacy:chat.example.org"}, clear=False):
            with self.assertRaises(matrix_send.MatrixConfigError):
                matrix_send.room_for("robin")

        # send / send_to enforce configured operator 'alice' (not 'robin')
        with patch.object(matrix_send, "_request", return_value=(200, {"event_id": "$ev1"})) as req:
            ev = matrix_send.send_to("alice", "[dokimasia ops] healthy")
        self.assertEqual(ev, "$ev1")
        self.assertTrue(req.called)

        with self.assertRaises(matrix_send.MatrixRoutingError):
            matrix_send.send_to("bob", "[dokimasia ops] healthy")
        with self.assertRaises(matrix_send.MatrixRoutingError):
            matrix_send.send("!bob-room:chat.example.org", "[dokimasia ops] healthy")

        # require_private_dm verifies configured MXID @alice:chat.example.org
        with patch.object(
            matrix_send,
            "_request",
            return_value=(200, {"joined": {"@bot:chat.example.org": {}, "@alice:chat.example.org": {}}}),
        ):
            matrix_send.require_private_dm("alice", "!alice-room:chat.example.org")
        with patch.object(
            matrix_send,
            "_request",
            return_value=(200, {"joined": {"@bot:chat.example.org": {}, "@intruder:chat.example.org": {}}}),
        ):
            with self.assertRaises(matrix_send.MatrixRoutingError):
                matrix_send.require_private_dm("alice", "!alice-room:chat.example.org")

        # decision_notices._room, main CLI choices, and ops.jobs() use configured recipients
        self.assertEqual(decision_notices._room("alice"), "!alice-room:chat.example.org")
        self.assertEqual(decision_notices._room("bob"), "!bob-room:chat.example.org")
        with self.assertRaises(matrix_send.MatrixRoutingError):
            decision_notices._room("robin")

        scheduled = ops.jobs()
        self.assertIn("decision-notices-alice", scheduled)
        self.assertIn("decision-notices-bob", scheduled)
        self.assertNotIn("decision-notices-robin", scheduled)
        self.assertNotIn("decision-notices-partner", scheduled)

        with self.assertRaises(SystemExit) as cm:
            decision_notices.main(["--recipient", "robin"])
        self.assertEqual(cm.exception.code, 2)

    def test_lane_source_defaults_use_instance_env_file_and_state_dir(self):
        with open(self.env_file, "a", encoding="utf-8") as fh:
            fh.write("DOKIMASIA_LEDGER=pg\n")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DOKIMASIA_LEDGER", None)
            os.environ.pop("DOKIMASIA_ALERTS_AFTER", None)
            os.environ.pop("DOKIMASIA_STATE_DIR", None)
            self.assertEqual(lane_source.ledger_mode(), "pg")
            ts = lane_source.alerts_after(now=1_700_000_500.0)
            self.assertEqual(ts, 1_700_000_500.0)
            self.assertTrue((self.state_dir / "alerts-watermark").is_file())
            with self.assertRaises(ValueError):
                lane_source.open_ledger("alice", mode="sqlite")
            fake_pg = unittest.mock.MagicMock()
            with patch.object(lane_source, "resolve_dsn", return_value="postgresql://u:p@h/db"), \
                    patch("dokimasia.store.Store", return_value=fake_pg) as pg_cls:
                store = lane_source.open_ledger("alice")
            pg_cls.assert_called_once_with("postgresql://u:p@h/db")
            self.assertEqual(store.mailbox, "alice@example.org")

    def test_zero_operators_and_empty_public_url_fail_closed_without_legacy_fallback(self):
        no_op_toml = pathlib.Path(self.tmp.name) / "no_op.toml"
        no_op_toml.write_text(
            f"""
[instance]
name = "NoOp"
timezone = "UTC"
public_url = ""
state_dir = "{self.state_dir}"
dossier_dir = "{self.dossier_dir}"
env_file = "{self.env_file}"
secrets_file = "{self.secrets_file}"

[mailboxes.robin]
address = "robin@example.net"
alert_recipient = "robin"
role = "member"

[portal]
enabled = true
auth_mode = "forward_auth"

[portal.forward_auth]
issuer = "https://auth.example.net"
provider = "proxy"
uid_header = "Remote-User"
trusted_proxy_ips = ["10.0.0.1"]

[portal.principals.robin]
subject_env = "NOOP_ROBIN_SUB"
mailboxes = ["robin"]

[notifications]
backend = "matrix"

[notifications.matrix]
homeserver = "https://chat.example.net"
user_env = "ACME_MATRIX_USER"
token_env = "ACME_MATRIX_TOKEN"

[notifications.matrix.recipients.robin]
mxid = "@robin:chat.example.net"
room_env = "ACME_ROOM_ALICE"
""",
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {instance.INSTANCE_CONFIG_ENV: str(no_op_toml), "NOOP_ROBIN_SUB": "sub-r"},
            clear=False,
        ):
            # Empty public_url never falls back to example.com
            self.assertEqual(card_server._active_p0_origin(), "")
            self.assertEqual(decision_notices._link(), "")
            self.assertEqual(ops._portal_link(), "")
            self.assertEqual(
                cards.block_for({"text": "👤 S <s@x.example>"}, mailbox="robin@example.net", mid="<1>"),
                "",
            )
            # Zero operators refuses brand operator access even for a member named 'robin'
            acl = card_server._configured_decision_access()
            h = card_server.CardHandler.__new__(card_server.CardHandler)
            h.client_address = ("10.0.0.1", 12345)
            hdr = Message()
            hdr["Remote-User"] = "sub-r"
            h.headers = hdr
            srv = unittest.mock.MagicMock(spec=card_server.CardHTTPServer)
            srv.decision_access = acl
            h.server = srv
            codes = []
            h._respond = lambda code, body, **kw: codes.append(code)
            self.assertFalse(h._brand_operator(post=False))
            self.assertEqual(codes, [403])

            # Zero operators refuses operator-only Matrix routing
            with self.assertRaises(matrix_send.MatrixRoutingError):
                matrix_send.delivery_target("robin", "[dokimasia ops] down")

            # Unknown DOKIMASIA_USER under explicit instance never appends @example.com
            with patch.dict(os.environ, {"DOKIMASIA_USER": "charlie"}, clear=False):
                os.environ.pop("DOKIMASIA_IMAP_USER", None)
                login, _var, _key = healthcheck._imap_credentials()
            self.assertEqual(login, "charlie")
            self.assertNotIn("example.com", login)
            self.assertEqual(healthcheck._default_dry_container(), "dokimasia-robin")

        # PinnedProxyIdentity validates issuer/provider and freezes trusted_proxy_ips
        with self.assertRaises(ValueError):
            decision_access.PinnedProxyIdentity(issuer="", provider="p")
        pinned = decision_access.PinnedProxyIdentity(
            issuer="https://auth.example.org",
            provider="acme",
            trusted_proxy_ips=["10.0.0.1"],  # type: ignore[arg-type]
        )
        self.assertIsInstance(pinned.trusted_proxy_ips, tuple)


if __name__ == "__main__":
    unittest.main()
