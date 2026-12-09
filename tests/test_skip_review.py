"""Mail from our own infrastructure skips the model and stays in the INBOX.

Robin, 2026-11-03: Uptime Kuma monitoring mail is legitimate mail from ourselves, addressed to a
human. Sending it through the classifier is wasted tokens and the only route by which it can end
up in `AI Reviewed`.

Every test here is a GUARD: the bypass must never widen into "any mail with a familiar From".
"""
import email.policy
import os
import pathlib
import tempfile
import unittest
from email.message import EmailMessage
from unittest import mock

from dokimasia import features as F
from dokimasia import policy
from dokimasia.config import (ActionsCfg, BillsCfg, BrandsCfg, Config, DeliveryCfg, FoldersCfg,
                              ImapCfg, LimitsCfg, LlmCfg, load_config)
from dokimasia.main import process_uid
from dokimasia.signals import rule_signals
from tests._fake_store import Store

AUTHSERV = "mail.example.com"
AUTHENTIC = "mail.example.com; auth=pass smtp.auth=ops@example.com smtp.mailfrom=ops@example.com"
FORGED = ("mail.example.com; spf=fail smtp.mailfrom=evil.example; dmarc=fail "
          "header.from=example.com")
OWN = ("ops@example.com",)


def build(from_hdr: str, auth: str | None = None, *, subject: str = "[Redis] [✅ Up] PONG") -> bytes:
    m = EmailMessage()
    m["From"] = from_hdr
    m["To"] = "robin@example.com"
    m["Subject"] = subject
    m["Message-ID"] = "<mg-skip-test@example.com>"
    if auth:
        m["Authentication-Results"] = auth
    m.set_content("Redis is up.\n")
    return m.as_bytes(policy=email.policy.default)


def cfg(**over) -> Config:
    """A Config whose only interesting field is skip_review; every other knob is the default."""
    values = dict(
        imap=ImapCfg(host="mail.example.com", port=993, mailbox="robin@example.com", password="x"),
        folders=FoldersCfg(), delivery=DeliveryCfg(), llm=LlmCfg(), limits=LimitsCfg(),
        actions=ActionsCfg(mode="move"), bills=BillsCfg(), brands=BrandsCfg(),
        skip_review=OWN)
    values.update(over)
    return Config(**values)  # type: ignore[arg-type]


class AuthProvenanceTest(unittest.TestCase):
    def test_an_authenticated_submission_names_the_submitter(self):
        auth = F.auth_summary(F.parse_message(build("Example Monitoring <ops@example.com>", AUTHENTIC)),
                              AUTHSERV)
        self.assertEqual(auth["submitted_as"], "ops@example.com")

    def test_a_forged_from_header_carries_no_submitter(self):
        auth = F.auth_summary(F.parse_message(build("Example Monitoring <ops@example.com>", FORGED)),
                              AUTHSERV)
        self.assertEqual(auth["submitted_as"], "")

    def test_another_hosts_authentication_results_are_not_believed(self):
        """A sender can put its own Authentication-Results in the mail; only our edge's counts."""
        raw = build("Example Monitoring <ops@example.com>",
                    "evil.example; auth=pass smtp.auth=ops@example.com")
        self.assertEqual(F.auth_summary(F.parse_message(raw), AUTHSERV)["submitted_as"], "")

    def test_stacked_forged_lower_authentication_results_cannot_bypass_review(self):
        """An attacker-injected lower header matching our authserv must never override our top stamp."""
        m = EmailMessage()
        m["From"] = "Example Monitoring <ops@example.com>"
        m["To"] = "robin@example.com"
        m["Subject"] = "[Redis] fake"
        m["Message-ID"] = "<mg-stacked-spoof@example.com>"
        m.add_header("Authentication-Results", FORGED)
        m.add_header("Authentication-Results", AUTHENTIC)
        m.set_content("Fake alert.\n")
        auth = F.auth_summary(F.parse_message(m.as_bytes(policy=email.policy.default)), AUTHSERV, "example.com")
        self.assertEqual(auth["submitted_as"], "")
        self.assertEqual(policy.bypass_reason(OWN, "ops@example.com", auth), "")


class BypassDecisionTest(unittest.TestCase):
    def test_a_listed_address_submitted_by_us_is_skipped(self):
        auth = {"stamped": True, "submitted_as": "ops@example.com"}
        self.assertTrue(policy.bypass_reason(OWN, "ops@example.com", auth))

    def test_the_same_address_without_authentication_is_not_skipped(self):
        self.assertEqual(policy.bypass_reason(OWN, "ops@example.com", {"submitted_as": ""}), "")

    def test_an_unlisted_address_is_never_skipped_even_when_authenticated(self):
        auth = {"stamped": True, "submitted_as": "someone@example.com"}
        self.assertEqual(policy.bypass_reason(OWN, "someone@example.com", auth), "")

    def test_a_forged_claim_on_our_own_address_raises_a_hard_signal(self):
        sig = rule_signals(F.parse_message(build("Example Monitoring <ops@example.com>", FORGED)),
                           authserv=AUTHSERV, own_senders=OWN, history_hits=3, sent_to=3)
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertTrue(any("eigen adres" in h for h in sig["hard_hits"]))

    def test_a_genuine_monitoring_mail_raises_nothing_about_our_own_address(self):
        sig = rule_signals(F.parse_message(build("Example Monitoring <ops@example.com>", AUTHENTIC)),
                           authserv=AUTHSERV, own_senders=OWN, history_hits=3, sent_to=3)
        self.assertFalse(any("eigen adres" in h for h in sig["hits"]))


class ProcessUidTest(unittest.TestCase):
    """The end-to-end proof: no model call, no flag, no move, and a ledger row that says so."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.store = Store(str(self.tmp / "t.db"))
        self.store.set_uidvalidity("robin@example.com", 1)
        self.box = mock.MagicMock()
        self.box.current_flags.return_value = []
        self.box.count_sent_to.return_value = 0
        self.box.count_from.return_value = 0

    def tearDown(self):
        self.store.close()

    def run_uid(self, raw: bytes, *, dry_run: bool = False):
        self.box.fetch_raw.return_value = raw
        return process_uid(cfg(), self.store, self.box, 1, dry_run=dry_run)

    def test_genuine_monitoring_mail_never_reaches_the_model(self):
        with mock.patch("dokimasia.main.classify.call",
                        side_effect=AssertionError("the model must not be called")) as call:
            action = self.run_uid(build("Example Monitoring <ops@example.com>", AUTHENTIC))
        self.assertFalse(call.called)
        self.assertEqual(action, "none")
        self.assertFalse(self.box.add_flag.called)
        self.assertFalse(self.box.copy_to.called)

    def test_the_ledger_records_a_skip_and_not_a_verdict(self):
        self.run_uid(build("Example Monitoring <ops@example.com>", AUTHENTIC))
        row = self.store.db.execute(
            "SELECT status, verdict, category, from_addr FROM mail WHERE uid=1").fetchone()
        self.assertEqual(row["status"], "skipped")
        self.assertEqual(row["verdict"], "skipped")
        self.assertEqual(row["category"], "monitoring")
        self.assertEqual(row["from_addr"], "ops@example.com")

    def test_a_skipped_mail_stays_out_of_the_digest(self):
        """The digest counts status='classified' only; monitoring mail must not inflate it."""
        self.run_uid(build("Example Monitoring <ops@example.com>", AUTHENTIC))
        n = self.store.db.execute("SELECT count(*) FROM mail WHERE status='classified'").fetchone()[0]
        self.assertEqual(n, 0)

    def test_a_dry_run_writes_nothing(self):
        self.run_uid(build("Example Monitoring <ops@example.com>", AUTHENTIC), dry_run=True)
        n = self.store.db.execute("SELECT count(*) FROM mail").fetchone()[0]
        self.assertEqual(n, 0)

    def test_a_forged_from_header_is_still_reviewed_by_the_model(self):
        # Hermetic: `api_key_from_env` must not depend on the host's /etc/dokimasia/.env, or this test
        # passes on the developer machine and fails in the container (found 2026-11-14: the
        # ClassifierError from the missing key is a RuntimeError, so assertRaises passed and only
        # `call.called` caught it).
        self.box.fetch_raw.return_value = build("Example Monitoring <ops@example.com>", FORGED)
        with mock.patch.dict(os.environ, {"OLLAMA_API_KEY": "test-key"}), \
                mock.patch("dokimasia.main.classify.call",
                           side_effect=RuntimeError("model called")) as call:
            with self.assertRaises(RuntimeError):
                process_uid(cfg(), self.store, self.box, 1, dry_run=True)
        self.assertTrue(call.called)


class ConfigTest(unittest.TestCase):
    def test_the_list_is_read_from_the_toml(self):
        d = pathlib.Path(tempfile.mkdtemp())
        p = d / "robin.toml"
        p.write_text('[imap]\nmailbox = "robin@example.com"\npassword_env = "MG_TEST_PW"\n'
                     '\n[skip_review]\naddresses = ["ops@example.com"]\n')
        with mock.patch.dict("os.environ", {"MG_TEST_PW": "x"}, clear=False):
            cfg_ = load_config(p)
        self.assertEqual(cfg_.skip_review, ("ops@example.com",))

    def test_an_absent_block_means_no_bypass_at_all(self):
        d = pathlib.Path(tempfile.mkdtemp())
        p = d / "robin.toml"
        p.write_text('[imap]\nmailbox = "robin@example.com"\npassword_env = "MG_TEST_PW"\n')
        with mock.patch.dict("os.environ", {"MG_TEST_PW": "x"}, clear=False):
            cfg_ = load_config(p)
        self.assertEqual(cfg_.skip_review, ())


if __name__ == "__main__":
    unittest.main()
