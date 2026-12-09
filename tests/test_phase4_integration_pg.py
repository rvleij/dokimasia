"""Phase 4 (WS4D) End-to-End Integration Tests: Deep Offline Sandbox, Outbound Sent Watch,
Declarative Community Detection Packs, Replay Benchmark, Config & Attestation Closure.
"""
from __future__ import annotations

from datetime import datetime, timezone
from email.message import EmailMessage
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dokimasia import (
    attachment_channel,
    attachment_text,
    attachment_worker,
    clawback,
    config,
    detection_packs,
    features,
    i18n,
    instance,
    integrity,
    investigator_worker,
    sent_watch,
    signals,
)
from dokimasia.store import Store

from tests.test_decisions_pg import DecisionFixture, MB, SOCKET


ROOT = pathlib.Path(__file__).resolve().parents[1]


def _make_email(
    *,
    sender: str = "Sender <billing@partner.example>",
    subject: str = "Invoice attached",
    body: str = "Please see attached file.",
    auth: str = "dmarc=pass; spf=pass; dkim=pass",
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "alice@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = "<phase4-test@partner.example>"
    msg["Authentication-Results"] = f"mail.example.org; {auth}"
    msg.set_content(body)
    return msg


class Phase4ConfigAndAttestationTests(unittest.TestCase):
    def test_instance_and_mailbox_config_parse_phase4_fields_and_reject_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            inst_path = pathlib.Path(td) / "instance.toml"
            inst_path.write_text(
                """
[instance]
name = "phase4-test"
timezone = "Europe/Amsterdam"
language = "en"

[mailboxes.primary]
address = "alice@example.org"
role = "operator"

[features]
sent_watch = true
deep_attachment_sandbox = false

[detection_packs]
saas_packs = ["saas_abuse_global"]
tactic_packs = ["tactics_community"]
""".strip(),
                encoding="utf-8",
            )
            inst = instance.load_instance(inst_path)
            self.assertTrue(inst.features.sent_watch)
            self.assertFalse(inst.features.deep_attachment_sandbox)
            self.assertEqual(inst.detection_packs.saas_packs, ("saas_abuse_global",))
            self.assertEqual(inst.detection_packs.tactic_packs, ("tactics_community",))

            # Mailbox TOML parsing + inline secret rejection
            mb_path = pathlib.Path(td) / "mailbox.toml"
            mb_path.write_text(
                """
[imap]
host = "imap.example.org"
user = "alice@example.org"
mailbox = "alice@example.org"
password_env = "TEST_IMAP_PASS"
db_path = "/tmp/test-phase4.db"

[llm]
base_url = "https://llm.example.org/v1"
model = "fast-model"
key_env = "TEST_LLM_KEY"

[detection_packs]
saas_packs = ["saas_abuse_global"]
tactic_packs = ["tactics_community"]
""".strip(),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"TEST_IMAP_PASS": "x", "TEST_LLM_KEY": "y"}, clear=False):
                cfg = config.load_config(mb_path)
            self.assertEqual(cfg.detection_packs.saas_packs, ("saas_abuse_global",))
            self.assertEqual(cfg.detection_packs.tactic_packs, ("tactics_community",))

            from dokimasia import main as main_mod
            with self.assertNoLogs(main_mod.log, level="WARNING"):
                extra_saas, tactic_rules = main_mod._load_runtime_detection_packs(cfg)
            self.assertGreaterEqual(len(extra_saas), 47)
            self.assertGreaterEqual(len(tactic_rules), 10)

            bad_path = pathlib.Path(td) / "bad.toml"
            bad_path.write_text(
                mb_path.read_text(encoding="utf-8") + '\napi_key = "inline-secret"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"TEST_IMAP_PASS": "x", "TEST_LLM_KEY": "y"}, clear=False):
                with self.assertRaises(ValueError):
                    config.load_config(bad_path)

    def test_signals_deep_sandbox_hard_floor_vs_same_domain_benign_and_tactic_packs(self):
        # 1. Weaponized SVG active content raises HARD floor (suspicious)
        msg_svg = _make_email(sender="Alerts <alerts@cold.example>", subject="Secure preview")
        sig_hard = signals.rule_signals(
            msg_svg,
            authserv="mail.example.org",
            attachment_findings={
                "link_hosts": ["evil-phish.example"],
                "pdf_uri_hosts": [],
                "svg_link_hosts": ["evil-phish.example"],
                "ics_link_hosts": [],
                "office_link_hosts": [],
                "active_content": [{"kind": "svg", "reasons": ["svg_script", "svg_event_handler"]}],
            },
        )
        self.assertTrue(sig_hard["hard"])
        self.assertEqual(sig_hard["floor"], "suspicious")
        self.assertIn("weaponized_attachment_active_content", sig_hard["signal_codes"])
        self.assertIn("svg_external_link", sig_hard["signal_codes"])

        # 2. Same-domain PDF URI stays safe (no false positive)
        msg_same = _make_email(sender="Billing <billing@partner.example>", subject="Monthly receipt")
        sig_same = signals.rule_signals(
            msg_same,
            authserv="mail.example.org",
            history_hits=20,
            sent_to=5,
            relation={"kind": "leverancier", "in_n": 20, "out_n": 5},
            identity_ctx={"maturity_tier": "mature_two_way"},
            attachment_findings={
                "link_hosts": ["portal.partner.example"],
                "pdf_uri_hosts": ["portal.partner.example"],
                "svg_link_hosts": [],
                "ics_link_hosts": [],
                "office_link_hosts": [],
                "active_content": [],
            },
        )
        self.assertFalse(sig_same["hard"])
        self.assertEqual(sig_same["floor"], "safe")
        self.assertEqual(sig_same.get("attachment_link_hosts_first_party"), ["portal.partner.example"])

        # 3. Custom SaaS domain + community tactic pack firing soft review
        msg_tactic = _make_email(
            sender="Director <director99@gmail.com>",
            subject="Quick favor",
            body="I am in a meeting and cannot take calls. Message me on WhatsApp for an urgent gift card purchase: https://custom-lure.example/form",
        )
        rules = detection_packs.load_tactic_packs()
        sig_tac = signals.rule_signals(
            msg_tactic,
            authserv="mail.example.org",
            history_hits=0,
            sent_to=0,
            extra_saas_domains=("custom-lure.example",),
            tactic_rules=rules,
        )
        self.assertFalse(sig_tac["hard"])
        self.assertEqual(sig_tac["floor"], "review")
        self.assertIn("abused_saas_novelty", sig_tac["signal_codes"])
        self.assertIn("community_tactic_match", sig_tac["signal_codes"])
        self.assertIn("custom-lure.example", sig_tac.get("abused_saas_hosts") or [])

        # 4. Structured evidence tag extraction
        tags = signals.extract_signal_tags({
            "attachment_active_content": [{"kind": "docx", "reasons": ["office_remote_template"]}],
            "attachment_link_hosts": ["evil.example"],
            "community_tactic_hits": [{"id": "off_channel_whatsapp_favor", "category": "scam"}],
        })
        self.assertIn("weaponized_attachment_active_content", tags)
        self.assertIn("attachment_external_link", tags)
        self.assertIn("community_tactic_match", tags)

    def test_attachment_channel_allows_svg_ics_and_validates_bounds(self):
        self.assertIn("svg", attachment_channel.ALLOWED_KINDS)
        self.assertIn("ics", attachment_channel.ALLOWED_KINDS)
        self.assertEqual(attachment_channel.extract_external("exe", b"abc"), {"status": "limit"})

    def test_i18n_parity_includes_sent_watch_keys(self):
        en_keys = set(i18n.catalog("en").keys())
        nl_keys = set(i18n.catalog("nl").keys())
        self.assertEqual(en_keys, nl_keys)
        for key in (
            "sent_watch.unknown_sender",
            "sent_watch.replied_to_phishing.summary",
            "sent_watch.replied_to_phishing.alert",
            "sent_watch.outbound_ato_burst.summary",
            "sent_watch.outbound_ato_burst.alert",
        ):
            self.assertIn(key, en_keys)

    def test_integrity_closure_covers_all_phase4_modules_and_packs(self):
        for comp_name, spec in integrity.COMPONENTS.items():
            closed = integrity.runtime_closure(ROOT, spec["entrypoints"])
            declared = set(spec["files"])
            missing = sorted(closed - declared)
            self.assertEqual(missing, [], f"component {comp_name} missing from integrity.py: {missing}")

        self.assertIn("dokimasia/sent_watch.py", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("dokimasia/detection_packs.py", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("dokimasia/packs/saas_abuse_global.json", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("dokimasia/packs/tactics_community.json", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("scripts/validate_detection_packs.py", integrity.NONRUNTIME)
        self.assertTrue(features.ABUSED_SAAS_DOMAINS >= detection_packs.load_saas_domains())

    def test_replay_benchmark_and_pack_validator_clis_pass_offline(self):
        val = subprocess.run(
            [sys.executable, str(ROOT / "scripts/validate_detection_packs.py")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(val.returncode, 0, val.stdout + val.stderr)
        val_json = json.loads(val.stdout)
        self.assertTrue(val_json["ok"])

        bench = subprocess.run(
            [sys.executable, str(ROOT / "scripts/replay_gap_suite.py"), "--benchmark"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(bench.returncode, 0, bench.stdout + bench.stderr)
        bench_json = json.loads(bench.stdout)
        self.assertGreaterEqual(bench_json["attack_count"], 14)
        self.assertGreaterEqual(bench_json["benign_count"], 6)
        self.assertEqual(bench_json["attack_recall"], 1.0)
        self.assertEqual(bench_json["benign_hard_fp"], 0)
        self.assertEqual(bench_json["benign_passed"], bench_json["benign_count"])


class _FakeInboxBox:
    """Minimal IMAP box double for clawback/investigator_worker outbox drain tests."""

    def __init__(self, uid: int, mid: str, uidvalidity: int = 17):
        self.uid = uid
        self.mid = mid
        self.uidvalidity = uidvalidity
        self.flagged = False
        self.moved = False

    def select(self, folder: str, readonly: bool = False):
        return self.uidvalidity

    def peek_clawback_state(self, uid: int):
        return {"flags": {"\\Seen"}, "modseq": 100, "message_id": self.mid}

    def apply_clawback_flag(self, uid: int, *, tag: str, modseq=None):
        self.flagged = True
        return True

    def profile_flag(self, uid: int, modseq, flag_list):
        self.flagged = True
        return "accepted"

    def ensure_folder(self, folder: str):
        pass


@unittest.skipUnless(SOCKET, "no local postgres")
class Phase4IntegrationPgTests(DecisionFixture, unittest.TestCase):
    """Real disposable-PG integration tests for Phase 4 retroactive Sent Watch hooks."""

    def _apply_phase4_migrations(self):
        with self.admin.cursor() as cur:
            for name in (
                "021-wave2-family-rdap-clawback.sql",
                "026-conversation-profiles.sql",
                "027-investigator-and-backfill.sql",
                "028-web-verify-a2a-portal.sql",
                "029-sent-watch.sql",
            ):
                pass  # schema already installed by 001-baseline.sql

    def _minimal_cfg(self, mailbox: str, mode: str = "flag"):
        from tests.gap_fixtures import config as fixture_config
        return fixture_config(mailbox, mode=mode)

    def test_retroactive_investigator_upgrade_and_clawback_trigger_sent_watch_post_reply_alert(self):
        self._apply_phase4_migrations()
        self.query(
            "INSERT INTO dokimasia.mailbox(addr, owner, enabled) VALUES (%s, 'user', true) ON CONFLICT (addr) DO NOTHING",
            (MB,),
        )
        store = Store(self.admin.dsn)
        store.mailbox = MB
        try:
            # 1. Seed inbound mail + prior user Sent reply in sent_watch_events
            phish_mid = "<retro-phish-1@evil.example>"
            now_dt = datetime.now(timezone.utc)
            self.query(
                """INSERT INTO dokimasia.mail
                    (mailbox, uidvalidity, uid, message_id, from_addr, from_domain, subject, verdict, status, first_seen)
                VALUES (%s, 17, 501, %s, 'billing@evil.example', 'evil.example', 'Urgent invoice change', 'safe', 'classified', %s)""",
                (MB, phish_mid, now_dt.timestamp()),
            )
            self.query(
                """INSERT INTO dokimasia.sent_watch_events
                    (mailbox, uidvalidity, uid, message_id, thread_root_mid, in_reply_to,
                     references_mids, recipient_count, recipient_domains, sent_at)
                VALUES (%s, 99, 10, '<user-reply-1@example.org>', %s, %s, %s, 1, ARRAY['evil.example'], %s)""",
                (MB.lower(), phish_mid, phish_mid, [phish_mid], now_dt),
            )

            # 2. Enqueue an investigator upgrade outbox item (target_level=2) and drain it
            job_rows = self.query(
                """INSERT INTO dokimasia.investigator_job
                    (mailbox, uidvalidity, uid, message_id, phase1_verdict, phase1_level,
                     hold_alert, gate_reasons, payload, status)
                VALUES (%s, 17, 501, %s, 'safe', 0, false, ARRAY['pivot'], %s::jsonb, 'completed')
                RETURNING job_id""",
                (MB, phish_mid, json.dumps({
                    "facts": {"from_addr": "billing@evil.example", "display_name": "Evil Billing"},
                    "phase1_level": 0,
                })),
            )
            job_id = int(job_rows[0][0])
            self.query(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour,
                     summary, status)
                VALUES (%s, %s, 17, 501, %s, 'upgrade', 2, 'flag_only', 'orange',
                        'BEC pivot detected', 'queued')""",
                (job_id, MB, phish_mid),
            )
            cfg = self._minimal_cfg(MB, mode="dark")  # dark mode still applies evidence + post-reply alert
            drain_res = investigator_worker.drain_outbox(store, cfg, _FakeInboxBox(501, phish_mid))
            self.assertEqual(len(drain_res), 1)
            self.assertEqual(drain_res[0]["outcome"], "upgrade")

            # Verify urgent replied_to_phishing alert landed in sent_watch_alerts AND alerts
            sw_alerts = self.query(
                "SELECT alert_kind, summary FROM dokimasia.sent_watch_alerts WHERE mailbox = %s",
                (MB.lower(),),
            )
            self.assertEqual(len(sw_alerts), 1)
            self.assertEqual(sw_alerts[0][0], "replied_to_phishing")
            self.assertIn("billing@evil.example", sw_alerts[0][1])

            outbox_alerts = self.query(
                "SELECT kind, text FROM dokimasia.alerts WHERE mailbox = %s AND kind = 'high' AND decision_candidate = false AND text LIKE 'URGENT%%'",
                (MB,),
            )
            self.assertEqual(len(outbox_alerts), 1)
            self.assertIn("billing@evil.example", outbox_alerts[0][1])

            # 3. Now test clawback.drain retroactive post-reply trigger on a second message
            cb_mid = "<retro-clawback-2@scam.example>"
            self.query(
                """INSERT INTO dokimasia.mail
                    (mailbox, uidvalidity, uid, message_id, from_addr, from_domain, subject, verdict, status, first_seen)
                VALUES (%s, 17, 502, %s, 'ceo@scam.example', 'scam.example', 'Wire request', 'safe', 'classified', %s)""",
                (MB, cb_mid, now_dt.timestamp()),
            )
            self.query(
                """INSERT INTO dokimasia.sent_watch_events
                    (mailbox, uidvalidity, uid, message_id, thread_root_mid, in_reply_to,
                     references_mids, recipient_count, recipient_domains, sent_at)
                VALUES (%s, 99, 11, '<user-reply-2@example.org>', %s, %s, %s, 1, ARRAY['scam.example'], %s)""",
                (MB.lower(), cb_mid, cb_mid, [cb_mid], now_dt),
            )
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode, status)
                VALUES (%s, -777, 17, 502, %s, 'phishing', 'flag_only', 'queued')""",
                (MB, cb_mid),
            )
            cb_res = clawback.drain(store, self._minimal_cfg(MB, mode="flag"), _FakeInboxBox(502, cb_mid))
            self.assertEqual(len(cb_res), 1)
            self.assertEqual(cb_res[0]["status"], "applied")

            sw_alerts_2 = self.query(
                "SELECT alert_kind, dedupe_key, summary FROM dokimasia.sent_watch_alerts WHERE mailbox = %s ORDER BY alert_id",
                (MB.lower(),),
            )
            self.assertEqual(len(sw_alerts_2), 2)
            self.assertEqual(sw_alerts_2[1][0], "replied_to_phishing")
            self.assertIn("retro-clawback-2@scam.example", sw_alerts_2[1][1])
            self.assertIn("ceo@scam.example", sw_alerts_2[1][2])
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
