"""Fase 5 tests: language-independent signal_codes, bilingual i18n (en/nl),
split public tactic packs, and non-Mailcow IMAP compatibility (Fastmail/Dovecot + Gmail).
"""
from __future__ import annotations

import contextlib
import datetime as dt
import io
import email
import email.policy
import json
import os
import re
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from dokimasia import (
    actions,
    card_server,
    classify,
    config as cfg_mod,
    decision_notices,
    decision_pages,
    i18n,
    imap_client,
    instance,
    ops,
    policy,
    portal_pages,
    portal_read,
    signals,
)
import seed_tactic_memory
import weekly_calibration_report as wcr


def _write_instance(tmp: Path, *, language: str = "en", rspamd_headers: bool | str = "auto",
                    brands_packs: list[str] | None = None, public_url: str = "https://mg.example.test/") -> Path:
    packs = brands_packs if brands_packs is not None else ["global"]
    rspamd_toml = f'"{rspamd_headers}"' if isinstance(rspamd_headers, str) else ("true" if rspamd_headers else "false")
    path = tmp / "instance.toml"
    path.write_text(
        f"""
[instance]
name = "Test MG"
timezone = "UTC"
language = "{language}"
public_url = "{public_url}"

[mailboxes.primary]
address = "alice@example.com"
config = "{tmp / 'primary.toml'}"
role = "operator"

[portal]
enabled = true
auth_mode = "basic_session"

[portal.principals.admin]
login = "admin"
password_hash_env = "TEST_PW_HASH"
mailboxes = ["primary"]

[notifications]
backend = "none"

[features]
rspamd_headers = {rspamd_toml}

[brands]
packs = {json.dumps(packs)}
""",
        encoding="utf-8",
    )
    return path


class SignalCodesTests(unittest.TestCase):
    def test_rule_signals_emits_canonical_signal_codes(self):
        raw = (
            b"From: PayPal Security <alert@paypa1-verify.example>\r\n"
            b"To: alice@example.com\r\n"
            b"Reply-To: hacker@gmail.com\r\n"
            b"Subject: Urgent account verification\r\n"
            b"Authentication-Results: mx.google.com; spf=fail; dkim=none; dmarc=fail\r\n"
            b"Message-ID: <sig-test-1@example.test>\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"\r\n"
            b'<p>Click <a href="https://bit.ly/verify-now">https://paypal.com/login</a> to confirm.</p>\r\n'
        )
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        sig = signals.rule_signals(
            msg,
            authserv="mx.google.com",
            history_hits=0,
            sent_to=0,
            use_rspamd=False,
        )
        codes = set(sig.get("signal_codes") or ())
        self.assertIn("dmarc_fail", codes)
        self.assertIn("freemail_reply_to", codes)
        self.assertIn("shortened_link", codes)
        self.assertIn("link_text_mismatch", codes)
        self.assertNotIn("rspamd_threshold", codes)

    def test_extract_signal_tags_prefers_signal_codes_without_dutch_text(self):
        evidence = {
            "signal_codes": ["brand_mismatch", "rdap_young", "nieuwe_vorm", "qr_link", "off_channel"],
            "hits": ["English-only text with zero Dutch substrings"],
            "raises": [],
        }
        tags = signals.extract_signal_tags(evidence)
        self.assertEqual(tags, {"brand_mismatch", "rdap_young", "nieuwe_vorm", "qr_link", "off_channel"})
        # portal_read and weekly_calibration_report share the exact same extractor
        self.assertEqual(portal_read._extract_signal_tags(evidence), tags)
        self.assertEqual(wcr._extract_signal_tags(evidence), tags)

    def test_extract_signal_tags_legacy_nl_fallback_when_signal_codes_absent(self):
        legacy_evidence = {
            "hits": ["eerste keer deze vorm van deze afzender", "wegwerp-e-maildomein (mailinator.com)"],
            "raises": [{"reasons": ["domein pas 4 dagen geleden geregistreerd (RDAP)"]}],
        }
        tags = signals.extract_signal_tags(legacy_evidence)
        self.assertIn("nieuwe_vorm", tags)
        self.assertIn("disposable_email", tags)
        self.assertIn("rdap_young", tags)


class BilingualI18nTests(unittest.TestCase):
    def test_legacy_defaults_to_nl_and_explicit_instance_defaults_to_en(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(instance.INSTANCE_CONFIG_ENV, None)
            self.assertEqual(i18n.active_language(), "en")

        with tempfile.TemporaryDirectory() as td:
            for lang_code, heading in (("en", "Overview"), ("nl", "Overzicht"), ("de", "Übersicht")):
                p = _write_instance(Path(td), language=lang_code)
                with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(p)}):
                    self.assertEqual(i18n.active_language(), lang_code)
                    rendered = decision_pages.page(heading, "<p>ok</p>")
                    self.assertIn(heading, rendered)
                    self.assertIn(f'<html lang="{lang_code}">', rendered)

    def test_classify_prompts_and_second_opinion_en_and_nl(self):
        self.assertEqual(classify.system_prompt("nl"), classify.SYSTEM)
        self.assertEqual(classify.system_prompt("en"), classify.SYSTEM_EN)
        self.assertIn("email security classifier", classify.SYSTEM_EN)
        self.assertEqual(classify.second_opinion_system_prompt("nl"), classify.SECOND_OPINION_SYSTEM)
        self.assertEqual(classify.second_opinion_system_prompt("en"), classify.SECOND_OPINION_SYSTEM_EN)

        # English second opinion verdicts normalize to canonical internal labels
        parsed = classify.parse_second_opinion(
            json.dumps({"verdict": "legitimate", "confidence": 0.92, "summary": "Normal invoice.", "reasoning": ["Known vendor"]}),
            lang="en",
        )
        self.assertEqual(parsed["verdict"], "legitiem")
        self.assertEqual(parsed["summary"], "Normal invoice.")

        parsed_susp = classify.parse_second_opinion(
            json.dumps({"verdict": "suspicious", "confidence": 0.88, "summary": "", "reasoning": []}),
            lang="en",
        )
        self.assertEqual(parsed_susp["verdict"], "verdacht")
        self.assertIn("human review", parsed_susp["summary"].lower())

        # Optional Rspamd line when rspamd_headers is disabled
        line_en = classify.rspamd_line({}, 8.0, lang="en", use_rspamd=False)
        self.assertIn("not configured", line_en)
        line_nl = classify.rspamd_line({}, 8.0, lang="nl", use_rspamd=False)
        self.assertIn("niet geconfigureerd", line_nl)

    def test_portal_pages_and_card_server_render_english_when_configured(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write_instance(Path(td), language="en")
            with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(p)}):
                stream_html = portal_pages.mail_stream(
                    {"available": True, "counts": {"safe": 5, "review": 1}, "rows": [], "has_more": False},
                    ["primary"], "",
                )
                self.assertIn('<html lang="en">', stream_html)
                self.assertIn("Mail Stream", stream_html)
                self.assertIn("Processed (7 days)", stream_html)
                self.assertIn("No processed mails found for this filter.", stream_html)

                stats_html = portal_pages.statistics(
                    {
                        "verdicts_7d": {"total": 6, "by_verdict": {"safe": 5, "review": 1}},
                        "verdicts_30d": {"total": 20},
                        "decisions_7d": {"total": 2, "scam": 1, "valid": 1, "self": 0},
                        "memory": {"personal": 3, "public": 15},
                        "rdap": {"young": 1},
                        "clawbacks_30d": {"applied": 0},
                        "behavior": [],
                        "signals_30d": {"brand_mismatch": {"total": 2, "scam": 2, "valid": 0}},
                        "feeds": [],
                    },
                    ["primary"], "",
                )
                self.assertIn("Statistics", stats_html)
                self.assertIn("Verdict breakdown (last 7 days)", stats_html)
                self.assertIn("Brand mismatch", stats_html)

                handler = card_server.CardHandler.__new__(card_server.CardHandler)
                login_html = handler._login_page("tok123")
                self.assertIn('<html lang="en">', login_html)
                self.assertIn("Sign in to Dokimasia", login_html)
                close_html = handler._page("Invalid")
                self.assertIn("You can close this window.", close_html)

    def test_decision_notices_and_weekly_and_digest_en_and_nl_ops_guards(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write_instance(Path(td), language="en", public_url="https://mg.example.test/")
            with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(p)}):
                msg = decision_notices.render(
                    "mail",
                    [{"mailbox": "alice@example.com", "notice_sender": "Acme Corp", "subject": "Invoice check",
                      "bill_warning_code": "iban_changed"}],
                    2,
                    explanation=False,
                )
                self.assertIn("new mail decision", msg)
                self.assertIn("From: Acme Corp — Subject: Invoice check — and 1 more", msg)
                self.assertIn("Bank account changed — check portal.", msg)

                report = {
                    "week": "2026-W49",
                    "verdicts_7d": {"total": 12, "by_verdict": {"safe": 10, "review": 2}},
                    "decisions_7d": {"total": 2, "confirmed_scam": 1, "false_positive": 1},
                    "clawbacks_7d": {"applied": 0, "skipped": 0},
                    "memory": {"personal_cards": 4, "public_cards": 15},
                    "feeds": {"disposable_email": {"row_count": 3000}},
                    "signals_30d": {"brand_mismatch": {"total": 3, "confirmed_scam": 2, "false_positive": 1}},
                    "behavior_readiness": {"alice@example.com": {"bound_transitions": 5, "target": 20}},
                }
                summary_en = wcr.format_matrix_summary(report)
                self.assertTrue(summary_en.startswith("📊 **Dokimasia Weekly Summary — week 2026-W49**"))
                self.assertTrue(wcr.is_privacy_safe_summary(summary_en))
                self.assertFalse(wcr.is_privacy_safe_summary(summary_en + "\nleak@example.com"))
                self.assertFalse(wcr.is_privacy_safe_summary(summary_en + "\n$500"))

                # ops.finish_digest & finish_weekly_calibration accept English privacy-safe payloads
                sent = []
                fake_notifier = mock.Mock()
                fake_notifier.send.side_effect = lambda r, txt, txn_key: (sent.append((r, txt, txn_key)) or "ev-1")
                with mock.patch.object(ops, "STATE", Path(td)), \
                        mock.patch("dokimasia.notify.get_notifier", return_value=fake_notifier):
                    digest_en = "📬 **Dokimasia — 7 mails in 24 hours**\nreview: 1 · safe: 6\nBills: 1\nOpen: https://mg.example.test/"
                    ops.finish_digest(digest_en, 1765000000.0)
                    ops.finish_weekly_calibration(summary_en, 1765000000.0)
                    self.assertEqual(len(sent), 2)
                    # Reject unsafe digest containing email address
                    (Path(td) / "digest-outbox.json").unlink()
                    with self.assertRaises(ValueError):
                        ops.finish_digest("📬 **Dokimasia — 1 mails in 24 hours**\nFrom: bad@evil.test\nOpen: https://mg.example.test/", 1765000000.0)


    def test_french_summary_preserves_untranslated_keys(self):
        self.assertEqual(ops.summary_verdict_label("future_verdict", "fr"), "future_verdict")
        report = {"mailbox_profiles_v2": {"archetype_counts": {"future_archetype": 2}}}
        with mock.patch.object(wcr, "_VALID_ARCHETYPES", {"future_archetype"}):
            self.assertIn("future_archetype 2", wcr.format_matrix_summary(report, lang="fr"))

    def test_french_digest_and_weekly_round_trip_through_privacy_guards(self):
        digest_main = runpy.run_path(str(ROOT / "scripts/dokimasia-digest.py"))["main"]
        store = mock.Mock()
        store.digest_mails.return_value = [{"verdict": "phishing"}, {"verdict": "unknown"}]
        store.digest_bills.return_value = [object()]
        notifier = mock.Mock()
        notifier.send.return_value = "test-event"
        report = {
            "week": "2026-W49",
            "verdicts_7d": {"total": 2, "by_verdict": {"phishing": 1, "overig": 1}},
            "signals_30d": {"url_userinfo": {"total": 1}},
        }
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            config_path = _write_instance(state, language="fr")
            with (mock.patch.dict(os.environ, {
                      instance.INSTANCE_CONFIG_ENV: str(config_path),
                      "DOKIMASIA_ALERTS_AFTER": "1765000000",
                  }),
                  mock.patch.dict(digest_main.__globals__, {
                      "open_ledger": mock.Mock(return_value=store),
                      "_pending_iban_receipts": mock.Mock(return_value=1),
                  }),
                  mock.patch.object(ops, "STATE", state),
                  mock.patch("dokimasia.notify.get_notifier", return_value=notifier)):
                with contextlib.redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(digest_main(["--user", "robin"]), 0)
                digest = stdout.getvalue().strip()
                summary = wcr.format_matrix_summary(report)
                self.assertIn("2 messages en 24 heures", digest)
                self.assertIn("Hameçonnage : 1", digest)
                self.assertIn("Hameçonnage 1", summary)
                self.assertIn("arobase", summary)
                self.assertIn("Ouvrir", digest)
                self.assertTrue(wcr.is_privacy_safe_summary(summary))
                ops.finish_digest(digest, 1765000000.0)
                ops.finish_weekly_calibration(summary, 1765000000.0)
                self.assertEqual(notifier.send.call_count, 2)

                (state / "digest-outbox.json").unlink()
                (state / "weekly-calibration-outbox.json").unlink()
                self.assertFalse(wcr.is_privacy_safe_summary(summary.replace("Hameçonnage 1", "test@example.test")))
                with self.assertRaisesRegex(ValueError, "privacy-safe"):
                    ops.finish_digest(digest.replace("Hameçonnage : 1", "test@example.test"), 1765000000.0)
                with self.assertRaisesRegex(ValueError, "privacy-safe"):
                    ops.finish_weekly_calibration(summary.replace("Hameçonnage 1", "test@example.test"), 1765000000.0)
                self.assertEqual(notifier.send.call_count, 2)


class PublicTacticPacksTests(unittest.TestCase):
    def test_tactic_packs_are_valid_and_pii_free(self):
        email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        iban_re = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
        url_re = re.compile(r"https?://", re.I)

        en_items, _ = seed_tactic_memory.load_public_tactics(packs=["global-en"])
        nl_items, _ = seed_tactic_memory.load_public_tactics(packs=["nl"])
        both_items, _ = seed_tactic_memory.load_public_tactics(packs=["global-en", "nl"])

        self.assertGreaterEqual(len(en_items), 12)
        self.assertGreaterEqual(len(nl_items), 20)
        self.assertEqual(len(both_items), len(en_items) + len(nl_items))
        self.assertTrue(all(item["lang"] == "en" for item in en_items))
        self.assertTrue(all(item["lang"] == "nl" for item in nl_items))

        fr_items, _ = seed_tactic_memory.load_public_tactics(packs=["fr"])
        self.assertGreaterEqual(len(fr_items), 5)
        self.assertTrue(all(item["lang"] == "fr" for item in fr_items))

        for item in both_items + fr_items:
            blob = json.dumps(item, ensure_ascii=False)
            self.assertIsNone(email_re.search(blob), f"email found in {item['tactic_key']}")
            self.assertIsNone(iban_re.search(blob), f"IBAN found in {item['tactic_key']}")
            self.assertIsNone(url_re.search(blob), f"URL found in {item['tactic_key']}")

        with self.assertRaises(ValueError):
            seed_tactic_memory.load_public_tactics(packs=["nonexistent-pack"])

    def test_default_tactic_packs_follows_instance_language(self):
        with tempfile.TemporaryDirectory() as td:
            p_en = _write_instance(Path(td), language="en", brands_packs=["global"])
            with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(p_en)}):
                self.assertEqual(seed_tactic_memory.default_tactic_packs(), ("global-en",))

            p_nl = _write_instance(Path(td), language="nl", brands_packs=["global", "nl"])
            with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(p_nl)}):
                self.assertEqual(seed_tactic_memory.default_tactic_packs(), ("global-en", "nl"))

            p_fr = _write_instance(Path(td), language="fr", brands_packs=["global", "fr"])
            with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(p_fr)}):
                self.assertEqual(seed_tactic_memory.default_tactic_packs(), ("global-en", "fr"))


class _MockImapConn:
    """Minimal mock imaplib connection simulating Dovecot/Fastmail vs Gmail PERMANENTFLAGS."""

    def __init__(self, *, permanent_flags: list[bytes], reject_keywords: bool = False):
        self.permanent_flags = permanent_flags
        self.reject_keywords = reject_keywords
        self.untagged_responses: dict[str, list[bytes]] = {}
        self.flags: dict[int, set[str]] = {101: set()}
        self.folders: dict[str, dict[int, bytes]] = {"INBOX": {101: b"Message-ID: <m101@example.test>\r\n\r\nhi"}}
        self.selected = "INBOX"
        self.store_calls: list[tuple[str, str, str]] = []
        self.expunged = False

    def create(self, folder):
        name = folder.strip('"')
        self.folders.setdefault(name, {})
        return "OK", [b"created"]

    def select(self, folder, readonly=False):
        name = folder.strip('"')
        self.selected = name
        self.untagged_responses = {
            "UIDVALIDITY": [b"42"],
            "PERMANENTFLAGS": list(self.permanent_flags),
        }
        return "OK", [b"1"]

    def uid(self, cmd, *args):
        cmd_u = cmd.upper()
        if cmd_u == "FETCH":
            uid = int(args[0])
            fl = " ".join(sorted(self.flags.get(uid, set())))
            return "OK", [f"{uid} (FLAGS ({fl}))".encode()]
        if cmd_u == "STORE":
            uid = int(args[0])
            op, flag_str = args[1], args[2]
            flag = flag_str.strip("()")
            self.store_calls.append((op, flag, self.selected))
            if self.reject_keywords and flag.startswith("$"):
                return "NO", [b"Invalid flag"]
            s = self.flags.setdefault(uid, set())
            if op.startswith("+"):
                s.add(flag)
            elif op.startswith("-"):
                s.discard(flag)
            return "OK", [b"stored"]
        if cmd_u == "COPY":
            uid = int(args[0])
            dest = args[1].strip('"')
            self.folders.setdefault(dest, {})[uid] = self.folders[self.selected][uid]
            return "OK", [b"copied"]
        if cmd_u == "SEARCH":
            # Support HEADER Message-ID and DELETED checks for copy_to + safe_expunge
            if "DELETED" in args:
                deleted = [str(u).encode() for u, fl in self.flags.items() if r"\Deleted" in fl]
                return "OK", [b" ".join(deleted)]
            if len(args) >= 4 and args[1] == "HEADER" and args[2] == "Message-ID":
                needle = args[3].strip('"').encode()
                hits = [str(u).encode() for u, raw in self.folders.get(self.selected, {}).items() if needle in raw]
                return "OK", [b" ".join(hits)]
            return "OK", [b""]
        raise AssertionError(f"unexpected uid cmd: {cmd} {args}")

    def expunge(self):
        self.expunged = True
        return "OK", [b"1"]


class GenericImapProviderTests(unittest.TestCase):
    def _make_cfg(self, mode: str = "move"):
        return cfg_mod.Config(
            imap=cfg_mod.ImapCfg(host="imap.example.com", port=993, mailbox="alice@example.com", password="pw", authserv_id="mx.google.com"),
            folders=cfg_mod.FoldersCfg(review="AI Reviewed", spam="[Gmail]/Spam"),
            delivery=cfg_mod.DeliveryCfg(),
            llm=cfg_mod.LlmCfg(),
            limits=cfg_mod.LimitsCfg(),
            actions=cfg_mod.ActionsCfg(mode=mode, flag_review=True),
            bills=cfg_mod.BillsCfg(),
            brands=cfg_mod.BrandsCfg(),
        )

    def test_fastmail_dovecot_uses_color_bits_and_preserves_invariants(self):
        box = imap_client.Mailbox("imap.fastmail.com", 993, "alice@fastmail.com", "pw")
        conn = _MockImapConn(permanent_flags=[rb"(\Answered \Flagged \Deleted \Seen \Draft \*)"])
        box.conn = conn
        box.select("INBOX")
        self.assertTrue(box.supports_custom_keywords)

        # Level 2 without high-confidence hard signal flags in place in INBOX
        dec_l2 = policy.Decision(action="flag_only", colour="orange", level=2, kind="high", reasons=("lookalike",))
        done_l2 = actions.apply_decision(cfg=self._make_cfg("move"), uid=101, message_id="<m101@example.test>", decision=dec_l2, box=box)
        self.assertTrue(done_l2["flagged"])
        self.assertFalse(done_l2["moved"])
        self.assertIn("$MailFlagBit0", conn.flags[101])
        self.assertIn("Dokimasia-Suspicious", conn.flags[101])
        self.assertIn(r"\Flagged", conn.flags[101])
        self.assertNotIn(r"\Seen", conn.flags[101])

        # Level 3 phishing quarantines out of INBOX and applies Dokimasia-Phishing
        conn.flags[101] = set()
        dec_l3 = policy.Decision(action="flag_and_move", colour="red", level=3, kind="high", reasons=("phishing",))
        done_l3 = actions.apply_decision(cfg=self._make_cfg("move"), uid=101, message_id="<m101@example.test>", decision=dec_l3, box=box)
        self.assertTrue(done_l3["flagged"])
        self.assertTrue(done_l3["copied"])
        self.assertTrue(done_l3["moved"])
        self.assertIn("Dokimasia-Phishing", conn.flags[101])
        self.assertIn(r"\Flagged", conn.flags[101])
        self.assertNotIn(r"\Seen", conn.flags[101])

    def test_gmail_app_password_skips_custom_keywords_and_applies_flagged_only(self):
        box = imap_client.Mailbox("imap.gmail.com", 993, "alice@gmail.com", "pw")
        conn = _MockImapConn(permanent_flags=[rb"(\Answered \Flagged \Draft \Deleted \Seen)"], reject_keywords=True)
        box.conn = conn
        box.select("INBOX")
        self.assertFalse(box.supports_custom_keywords)

        dec = policy.Decision(action="flag_and_move", colour="red", level=3, kind="high", reasons=("phishing",))
        done = actions.apply_decision(cfg=self._make_cfg("move"), uid=101, message_id="<m101@example.test>", decision=dec, box=box)

        self.assertTrue(done["flagged"])
        self.assertTrue(done["copied"])
        self.assertTrue(done["moved"])
        # No $MailFlagBit* or $Dokimasia* STORE commands were ever sent to Gmail
        self.assertFalse(any(flag.startswith("$") for _, flag, _ in conn.store_calls))
        self.assertIn(r"\Flagged", conn.flags[101])
        self.assertNotIn(r"\Seen", conn.flags[101])

    def test_human_flagged_mail_is_never_overwritten_on_any_provider(self):
        box = imap_client.Mailbox("imap.gmail.com", 993, "alice@gmail.com", "pw")
        conn = _MockImapConn(permanent_flags=[rb"(\Answered \Flagged \Draft \Deleted \Seen)"])
        conn.flags[101] = {r"\Flagged"}
        box.conn = conn
        box.select("INBOX")
        self.assertFalse(actions.set_flag_colour(box, 101, "orange"))
        self.assertEqual(conn.store_calls, [])

    def test_unexpected_keyword_exception_still_applies_flagged(self):
        box = imap_client.Mailbox("imap.weird.example", 993, "alice@example.com", "pw")
        conn = _MockImapConn(permanent_flags=[rb"(\Answered \Flagged \*)"])
        box.conn = conn
        box.select("INBOX")

        orig_add = box.add_flag
        def flaky_add(uid, flag):
            if flag.startswith("$MailFlagBit"):
                raise RuntimeError("server rejected keyword")
            return orig_add(uid, flag)

        with mock.patch.object(box, "add_flag", side_effect=flaky_add):
            ok = actions.set_flag_colour(box, 101, "orange")
        self.assertTrue(ok)
        self.assertIn(r"\Flagged", conn.flags[101])
        self.assertNotIn(r"\Seen", conn.flags[101])


class TrilingualI18nAndSwitcherTests(unittest.TestCase):
    def test_en_nl_de_catalog_full_key_parity(self):
        from dokimasia.i18n import de as de_cat, en as en_cat, nl as nl_cat
        en_keys = set(en_cat.STRINGS)
        nl_keys = set(nl_cat.STRINGS)
        de_keys = set(de_cat.STRINGS)
        self.assertEqual(en_keys, nl_keys)
        self.assertEqual(en_keys, de_keys)
        for nested in ("VERDICT_META", "SIGNAL_LABELS", "REVIEW_CHOICES", "NOTICE_TITLES", "MATURITY_META", "EXPLAIN_ASKS", "EXPLAIN_EXTRA_ASKS", "ALERT_COLOURS"):
            self.assertEqual(set(en_cat.STRINGS[nested]), set(nl_cat.STRINGS[nested]), nested)
            self.assertEqual(set(en_cat.STRINGS[nested]), set(de_cat.STRINGS[nested]), nested)

    def test_german_classify_and_investigator_prompts(self):
        from dokimasia import investigator
        self.assertIn("German", classify.system_prompt("de"))
        self.assertIn("German", classify.second_opinion_system_prompt("de"))
        parsed_legit = classify.parse_second_opinion(
            json.dumps({"verdict": "legitim", "confidence": 0.9, "summary": "Normale Rechnung.", "reasoning": []}),
            lang="de",
        )
        self.assertEqual(parsed_legit["verdict"], "legitiem")
        parsed_susp = classify.parse_second_opinion(
            json.dumps({"verdict": "verdächtig", "confidence": 0.85, "summary": "", "reasoning": []}),
            lang="de",
        )
        self.assertEqual(parsed_susp["verdict"], "verdacht")
        self.assertIn("Prüfung", parsed_susp["summary"])
        with i18n.use_language("de"):
            self.assertIn("German", investigator.build_investigator_system_prompt("nonce-de"))
        with i18n.use_language("en"):
            self.assertIn("English", investigator.build_investigator_system_prompt("nonce-en"))
        with i18n.use_language("nl"):
            self.assertIn("Dutch", investigator.build_investigator_system_prompt("nonce-nl"))

    def test_french_model_text_with_canonical_verdicts(self):
        from dokimasia import investigator

        with i18n.use_language("fr"):
            self.assertIn("natural French", classify.system_prompt())
            self.assertIn("natural French", classify.second_opinion_system_prompt())
            self.assertIn("reasoning` in concise French", investigator.build_investigator_system_prompt("nonce-fr"))
            parsed = classify.parse_second_opinion(json.dumps({
                "verdict": "legitimate", "confidence": 0.9, "summary": "Facture habituelle.",
                "reasoning": ["Le fournisseur est connu."],
            }))
            self.assertEqual(parsed["verdict"], "legitiem")
            self.assertEqual(parsed["summary"], "Facture habituelle.")
            self.assertEqual(parsed["reasoning"], ["Le fournisseur est connu."])
            unknown = classify.parse_second_opinion('{"verdict":"inconnu","confidence":1}')
            self.assertEqual((unknown["verdict"], unknown["confidence"]), ("onbeslist", 0.0))
            self.assertIn("Certitude insuffisante", unknown["summary"])
        failure = investigator._fail_closed_result("wall_clock_timeout", lang="fr")
        self.assertIn("L’investigation", failure["summary"])
        self.assertEqual(failure["error"], "wall_clock_timeout")

    def test_portal_language_switcher_sets_cookie_and_blocks_open_redirect(self):
        import http.client
        import threading

        srv = card_server.build_server(0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Valid language + same-origin Referer redirects back to path and sets mg_lang cookie
            c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            c.request("GET", "/language?lang=de", headers={"Referer": f"http://127.0.0.1:{srv.server_port}/decisions/7"})
            resp = c.getresponse()
            resp.read()
            self.assertEqual(resp.status, 303)
            self.assertEqual(resp.getheader("Location"), "/decisions/7")
            cookie = resp.getheader("Set-Cookie") or ""
            self.assertIn("mg_lang=de", cookie)
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=Lax", cookie)
            c.close()

            # Cross-origin and sneaky Referers must NOT cause an open redirect or self-loop
            for bad_referer in (
                "https://evil.example/phish",
                r"/\evil.example",
                f"http://127.0.0.1:{srv.server_port}/\\evil.example",
                "//evil.example/phish",
                "javascript://127.0.0.1/alert(1)",
                f"http://127.0.0.1:{srv.server_port}/language?lang=en",
            ):
                with self.subTest(referer=bad_referer):
                    c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
                    c.request("GET", "/language?lang=nl", headers={"Referer": bad_referer})
                    resp = c.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 303)
                    self.assertEqual(resp.getheader("Location"), "/")
                    self.assertIn("mg_lang=nl", resp.getheader("Set-Cookie") or "")
                    c.close()

            # Cookie controls rendered language on subsequent requests
            c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            c.request("GET", "/unknown-test-page", headers={"Cookie": "mg_lang=de"})
            resp = c.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 404)
            self.assertIn('<html lang="de">', body)
            self.assertIn("Sie können dieses Fenster schließen.", body)
            c.close()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join()

    def test_respond_rejects_crlf_in_headers(self):
        handler = object.__new__(card_server.CardHandler)
        called = []
        handler.send_response = lambda code: called.append(('status', code))
        handler.send_header = lambda name, value: called.append(('header', name, value))
        handler.end_headers = lambda: called.append(('end',))
        handler._head_only = True
        for bad_headers in (
            (('Location', '/ok\r\nSet-Cookie: evil=1'),),
            (('Location', '/ok\nX-Injected: 1'),),
            (('X-Bad\rName', 'value'),),
        ):
            with self.subTest(headers=bad_headers):
                called.clear()
                with self.assertRaises(ValueError):
                    handler._respond(303, '', headers=bad_headers)
                self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
