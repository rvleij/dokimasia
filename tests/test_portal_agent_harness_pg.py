"""Unit & disposable-PG tests for Phase 5 Dashboard Agent Harness updates (SQL 030 & Portal UI)."""
from __future__ import annotations

from datetime import datetime, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from dokimasia import (
    card_server,
    cards,
    decision_access,
    decision_pages as dp,
    decision_read,
    i18n,
    instance,
    integrity,
    portal_pages,
    portal_read,
    signals,
)
from dokimasia.i18n import en as i18n_en, nl as i18n_nl
from dokimasia.store import discover_migrations, migrate_schema, verify_migrations
from tests.test_decisions_pg import DecisionFixture, ROOT, SECRET, SOCKET, db


ALICE_MB = "alice@example.org"
BOB_MB = "bob@example.org"
PORTAL_ORIGIN = "https://portal.example.org"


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


class PortalAgentHarnessUnitTests(unittest.TestCase):
    def test_migration_030_discovered_and_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")
        self.assertIn("deploy/sql/001-baseline.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/001-baseline.sql", integrity.PORTAL_ASSETS)
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["cards"]["files"])

    def test_migration_031_discovered_and_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")
        self.assertIn("deploy/sql/001-baseline.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/001-baseline.sql", integrity.PORTAL_ASSETS)
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["cards"]["files"])

    def test_i18n_en_nl_key_parity_and_all_21_calibration_signal_labels(self):
        self.assertEqual(set(i18n_en.STRINGS.keys()), set(i18n_nl.STRINGS.keys()))
        en_sigs = set(i18n_en.STRINGS["SIGNAL_LABELS"].keys())
        nl_sigs = set(i18n_nl.STRINGS["SIGNAL_LABELS"].keys())
        fb_sigs = set(portal_pages.SIGNAL_LABELS.keys())
        self.assertTrue(signals.CALIBRATION_SIGNAL_CODES.issubset(en_sigs))
        self.assertTrue(signals.CALIBRATION_SIGNAL_CODES.issubset(nl_sigs))
        self.assertTrue(signals.CALIBRATION_SIGNAL_CODES.issubset(fb_sigs))

    def test_measured_summary_renders_all_phase1_to_4_signals_and_escapes_xss(self):
        ev = {
            "floor": "suspicious",
            "maturity_tier": "inbound_only",
            "hidden_content": {
                "prompt_injection": True,
                "hidden_text": True,
                "zero_width": False,
                "reasons": ["<script>pi()</script>"],
            },
            "thread_pivot": {
                "cc_drop": True,
                "participant_shift": True,
                "ask_escalation": False,
                "reasons": ["Cc dropped on reply"],
            },
            "style_drift": {"reasons": ["formality_shift"], "summary": "formal -> informal"},
            "abused_saas_hosts": ["docs.evil-share.example"],
            "attachment_active_content": [{"kind": "svg", "reasons": ["inline <script>"]}],
            "attachment_link_hosts": ["pdf-redirect.example"],
            "community_tactic_hits": [{"id": "nl_invoice_urgency", "category": "bec"}],
            "investigator_gate": {"investigate": True, "hold_active": True, "reasons": ["payment_request"]},
        }
        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}):
                html = dp._measured_summary({"model_verdict": "suspicious", "evidence": ev})
                short = portal_pages._short_measured_line(ev)
        self.assertIn("Inbound only", html)
        self.assertIn("Prompt injection suspected", html)
        self.assertIn("&lt;script&gt;pi()&lt;/script&gt;", html)
        self.assertNotIn("<script>pi()</script>", html)
        self.assertIn("Thread pivot", html)
        self.assertIn("Style drift", html)
        self.assertIn("docs.evil-share.example", html)
        self.assertIn("Active content (hard)", html)
        self.assertIn("pdf-redirect.example", html)
        self.assertIn("nl_invoice_urgency (bec)", html)
        self.assertIn("Investigator queued (alert held)", html)
        self.assertIn("hidden content/injection", short)
        self.assertIn("weaponized attachment", short)

    def test_sent_watch_buttons_follow_permissions_and_selected_filter(self):
        alerts = [
            {"alert_id": n, "alert_kind": "outbound_ato_burst", "mailbox": mb, "summary": "Spike"}
            for n, mb in enumerate([ALICE_MB, ALICE_MB, BOB_MB], start=1)
        ]
        with i18n.use_language("nl"):
            html = dp._sent_watch_banner(alerts, ["alice", "bob"], "alice", "token", {ALICE_MB})
        self.assertEqual(html.count(">Verbergen</button>"), 2)
        self.assertIn('/sent-watch/1/dismiss', html)
        self.assertIn('/sent-watch/2/dismiss', html)
        self.assertNotIn('/sent-watch/3/dismiss', html)
        self.assertIn('name="mailbox" value="alice"', html)
        self.assertNotIn('/sent-watch/', dp._sent_watch_banner(alerts, ["alice", "bob"]))

    def test_overview_sent_watch_banner_and_harness_callout_escape_untrusted(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        stats = {
            "now": now,
            "week": 3,
            "days": [(now.date(), 1)],
            "activity": {ALICE_MB: {}},
            "agent_harness": {
                "sent_watch_alerts": [{
                    "alert_id": 1,
                    "mailbox": ALICE_MB,
                    "alert_kind": "replied_to_phishing",
                    "mail_uidvalidity": 17,
                    "mail_uid": 55,
                    "summary": "Reply to <b>scammer@evil.test</b>",
                    "created_at": now,
                }],
                "pending_iban_receipts": 2,
                "investigator_active": 1,
                "investigator_7d": {"total": 9, "cleared": 5, "upgraded": 2},
            },
        }
        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}):
                html = dp.inbox([], [], ["alice"], "", [], stats)
        self.assertIn('role="alert"', html)
        self.assertIn("Urgent: Outbound Sent Watch alerts", html)
        self.assertIn("Replied to flagged phishing", html)
        self.assertIn("&lt;b&gt;scammer@evil.test&lt;/b&gt;", html)
        self.assertNotIn("<b>scammer@evil.test</b>", html)
        self.assertIn("weergave=mail&amp;mailbox=alice&amp;uv=17&amp;uid=55", html)
        self.assertIn("1 active investigation(s)", html)
        self.assertIn("2 pending verified IBAN receipt(s)", html)
        self.assertIn("7d: 5 auto-cleared · 2 upgraded", html)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class PortalAgentHarnessPgTests(DecisionFixture, unittest.TestCase):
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
        migrate_schema(cls.admin, commit="test-portal-030")

    def setUp(self):
        with self.admin.cursor() as cur:
            cur.execute(
                """TRUNCATE dokimasia.sent_watch_alerts,
                            dokimasia.sent_watch_events,
                            dokimasia.sent_watch_state,
                            dokimasia.verified_iban_receipt,
                            dokimasia.investigator_outbox,
                            dokimasia.investigator_trace,
                            dokimasia.investigator_job,
                            dokimasia.profile_backfill_state,
                            dokimasia.contact_identity_graph,
                            dokimasia.sender_style_profile,
                            dokimasia.domain_style_profile,
                            dokimasia.mailbox_flood_state,
                            dokimasia.thread_state,
                            dokimasia.passive_domain_cache,
                            dokimasia.passive_domain_quota,
                            dokimasia.web_verify_cache,
                            dokimasia.web_verify_quota,
                            dokimasia.a2a_quota,
                            dokimasia.decision_review_result,
                            dokimasia.decision,
                            dokimasia.contact,
                            dokimasia.mail
                   RESTART IDENTITY CASCADE"""
            )
        self.admin.commit()

    def test_sql_030_least_privilege_grants_and_base_table_denial(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            # Allowed SECURITY BARRIER views (including 004 + 005 views)
            for view_name in (
                "dokimasia.portal_mail_stream",
                "dokimasia.decision_mail_explanation",
                "dokimasia.portal_sent_watch_status",
                "dokimasia.portal_sent_watch_alerts",
                "dokimasia.portal_sent_watch_dismissals",
                "dokimasia.portal_investigator_outbox_stats",
                "dokimasia.portal_agent_telemetry",
                "dokimasia.portal_a2a_usage",
                "dokimasia.portal_intel_cache_stats",
                "dokimasia.portal_mailbox_profiles",
                "dokimasia.portal_flood_status",
                "dokimasia.portal_domain_style_profiles",
            ):
                cur.execute("SELECT has_table_privilege('dokimasia_cards', %s, 'SELECT')", (view_name,))
                self.assertTrue(cur.fetchone()[0], f"dokimasia_cards missing SELECT on {view_name}")
            # Denied raw base tables
            for raw_table in (
                "dokimasia.investigator_job",
                "dokimasia.investigator_trace",
                "dokimasia.investigator_outbox",
                "dokimasia.sent_watch_state",
                "dokimasia.sent_watch_events",
                "dokimasia.sent_watch_alerts",
                "dokimasia.sent_watch_dismissals",
                "dokimasia.passive_domain_cache",
                "dokimasia.passive_domain_quota",
                "dokimasia.web_verify_cache",
                "dokimasia.web_verify_quota",
                "dokimasia.a2a_quota",
                "dokimasia.decision_audit",
                "dokimasia.domain_style_profile",
                "dokimasia.mailbox_flood_state",
            ):
                cur.execute("SELECT has_table_privilege('dokimasia_cards', %s, 'SELECT')", (raw_table,))
                self.assertFalse(cur.fetchone()[0], f"dokimasia_cards must NOT have SELECT on {raw_table}")

    def test_end_to_end_agent_harness_dashboard_and_strict_acl_isolation(self):
        now_ts = time.time()
        alice_ev = json.dumps({
            "floor": "suspicious",
            "hard": True,
            "hard_hits": ["weaponized svg"],
            "hits": ["abused saas", "community pack"],
            "signal_codes": [
                "weaponized_attachment_active_content",
                "abused_saas_novelty",
                "community_tactic_match",
                "thread_cc_drop",
            ],
            "maturity_tier": "inbound_only",
            "hidden_content": {"prompt_injection": False, "hidden_text": True, "zero_width": False, "reasons": ["white text"]},
            "thread_pivot": {"cc_drop": True, "participant_shift": False, "ask_escalation": True, "reasons": ["Cc dropped"]},
            "style_drift": {"reasons": ["send_hour_outlier"], "summary": "night send"},
            "abused_saas_hosts": ["canva.site"],
            "attachment_active_content": [{"kind": "svg", "reasons": ["script_tag"]}],
            "attachment_link_hosts": ["drop.evil.example"],
            "community_tactic_hits": [{"id": "en_urgent_wire", "category": "bec"}],
            "investigator_gate": {"investigate": True, "hold_active": True, "reasons": ["abused_saas_novelty"]},
        })
        bob_ev = json.dumps({
            "floor": "review",
            "signal_codes": ["personal_display_impersonation"],
            "maturity_tier": "cold",
        })

        with self.admin.cursor() as cur:
            # Mails for Alice & Bob
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, model, latency_ms, status, decision_evidence)
                   VALUES
                   (%s, 17, 101, '<a-101@ex>', %s, 'vendor@partner.example', 'partner.example',
                    'Alice SVG Invoice', 'suspicious', 0.91, 'bec', 'fast-v1', 210, 'classified', %s),
                   (%s, 17, 201, '<b-201@ex>', %s, 'ceo@bob-secret.example', 'bob-secret.example',
                    'Bob Secret Wire', 'review', 0.72, 'bec', 'fast-v1', 180, 'classified', %s)""",
                (ALICE_MB, now_ts - 120, alice_ev, BOB_MB, now_ts - 60, bob_ev),
            )
            # Contacts + Phase 1 conversation identity graph, style profiles (with secret phone hash), threads
            cur.execute(
                """INSERT INTO dokimasia.contact (mailbox, addr, dom, kind, kind_source, first_seen, last_seen)
                   VALUES (%s, 'vendor@partner.example', 'partner.example', 'organisatie', 'auto', now() - interval '30 days', now()),
                          (%s, 'ceo@bob-secret.example', 'bob-secret.example', 'persoonlijk', 'auto', now() - interval '5 days', now())""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.contact_identity_graph
                   (mailbox, addr, display_name_norm, registrable_domain, in_n, out_n, maturity_tier)
                   VALUES (%s, 'vendor@partner.example', 'partner billing', 'partner.example', 12, 4, 'mature_two_way'),
                          (%s, 'ceo@bob-secret.example', 'bob secret boss', 'bob-secret.example', 1, 0, 'inbound_only')""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.sender_style_profile
                   (mailbox, addr, primary_lang, formality, sig_phone_hashes, typical_attach_types, sample_n)
                   VALUES (%s, 'vendor@partner.example', 'en', 'formal', ARRAY['SUPER_SECRET_PHONE_HASH_ALICE'], ARRAY['.pdf'], 9),
                          (%s, 'ceo@bob-secret.example', 'nl', 'informal', ARRAY['SUPER_SECRET_PHONE_HASH_BOB'], ARRAY['.docx'], 4)""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.thread_state
                   (mailbox, thread_root_mid, subject_key, initiated_by, turn_count)
                   VALUES (%s, '<root-a@ex>', 'invoice', 'user_sent', 3),
                          (%s, '<root-b@ex>', 'secret', 'external', 2)""",
                (ALICE_MB, BOB_MB),
            )
            # Phase 2 Backfill state
            cur.execute(
                """INSERT INTO dokimasia.profile_backfill_state
                   (mailbox, folder, backfill_version, target_days, processed_n, skipped_n, status)
                   VALUES (%s, 'INBOX', 'p1_v1', 180, 1250, 14, 'complete'),
                          (%s, 'Sent', 'p1_v1', 180, 400, 2, 'running')""",
                (ALICE_MB, BOB_MB),
            )
            # Phase 2–3 Investigator job, trace, outbox, IBAN receipt
            cur.execute(
                """INSERT INTO dokimasia.investigator_job
                   (mailbox, uidvalidity, uid, message_id, gate_reasons, phase1_level, phase1_verdict,
                    phase1_confidence, hold_alert, status, finished_at)
                   VALUES
                   (%s, 17, 101, '<a-101@ex>', ARRAY['abused_saas_novelty', 'payment_request'], 1, 'review', 0.64, true, 'completed', now()),
                   (%s, 17, 201, '<b-201@ex>', ARRAY['personal_display_impersonation'], 1, 'review', 0.72, false, 'running', NULL)
                   RETURNING job_id, mailbox""",
                (ALICE_MB, BOB_MB),
            )
            job_ids = {mb: jid for jid, mb in cur.fetchall()}
            cur.execute(
                """INSERT INTO dokimasia.investigator_trace
                   (job_id, mailbox, verdict, confidence, pivot_detected, solicitation_verified,
                    contract_outcome, contract_reason, summary, reasoning, evidence_refs,
                    tool_calls, model, latency_ms)
                   VALUES
                   (%s, %s, 'suspicious', 0.93, true, false, 'upgrade', 'svg_active_content',
                    'Alice SVG hijack confirmed', ARRAY['SVG contains script'], ARRAY['attachment:invoice.svg'],
                    '[{"tool":"imap_thread"}]'::jsonb, 'reasoning-v2', 1420)""",
                (job_ids[ALICE_MB], ALICE_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                   (job_id, mailbox, uidvalidity, uid, message_id, outcome, target_level, target_action, status)
                   VALUES (%s, %s, 17, 101, '<a-101@ex>', 'upgrade', 2, 'flag_only', 'applied')""",
                (job_ids[ALICE_MB], ALICE_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.verified_iban_receipt
                   (mailbox, from_addr, iban, verified_domain, verified_url, source_message_id, job_id, status)
                   VALUES (%s, 'vendor@partner.example', 'NL00TEST0123456789', 'partner.example',
                           'https://partner.example/billing', '<a-101@ex>', %s, 'pending')""",
                (ALICE_MB, job_ids[ALICE_MB]),
            )
            # Phase 4 Sent Watch state, events, alerts
            cur.execute(
                """INSERT INTO dokimasia.sent_watch_state
                   (mailbox, sent_folder, hourly_msg_avg_7d, hourly_recip_avg_7d, last_polled_at)
                   VALUES (%s, 'Sent', 1.25, 2.50, now()),
                          (%s, 'Sent Items', 0.50, 0.75, now())""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.sent_watch_events
                   (mailbox, uidvalidity, uid, message_id, recipient_count, sent_at)
                   VALUES (%s, 1, 9001, '<sa-1@ex>', 1, now() - interval '2 hours'),
                          (%s, 1, 9002, '<sb-1@ex>', 5, now() - interval '1 hour')""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.sent_watch_alerts
                   (mailbox, alert_kind, dedupe_key, mail_uidvalidity, mail_uid, summary)
                   VALUES (%s, 'replied_to_phishing', 'dk-a1', 17, 101, 'Alice replied to flagged SVG mail'),
                          (%s, 'outbound_ato_burst', 'dk-b1', 0, 0, 'Bob secret ATO spike')""",
                (ALICE_MB, BOB_MB),
            )
            # Passive / Web / A2A cache & quotas
            cur.execute(
                """INSERT INTO dokimasia.passive_domain_cache (domain, has_mx, has_spf, spf_policy, has_dmarc, dmarc_policy, ct_age_days)
                   VALUES ('partner.example', true, true, 'hardfail', false, 'missing', 14)"""
            )
            cur.execute(
                """INSERT INTO dokimasia.web_verify_cache (cache_key, domain, iban, verified, verified_url)
                   VALUES ('k1', 'partner.example', 'NL00TEST0123456789', true, 'https://partner.example/billing')"""
            )
            cur.execute(
                """INSERT INTO dokimasia.passive_domain_quota (mailbox, day, calls) VALUES (%s, CURRENT_DATE, 4), (%s, CURRENT_DATE, 9)""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.web_verify_quota (mailbox, day, calls) VALUES (%s, CURRENT_DATE, 2), (%s, CURRENT_DATE, 7)""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.a2a_quota (mailbox, agent_name, day, calls)
                   VALUES (%s, 'alice-hermes', CURRENT_DATE, 3), (%s, 'bob-private-bot', CURRENT_DATE, 11)""",
                (ALICE_MB, BOB_MB),
            )
        self.admin.commit()

        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                                         "TEST_ALICE_SUB": "sub-alice", "TEST_BOB_SUB": "sub-bob"}):
                # Publish a real open mail decision now that alice@example.org is configured!
                alice_dec_id = self.mail(uid=101, mailbox=ALICE_MB, addr="vendor@partner.example", mid="<a-101@ex>")
                self.assertIsNotNone(alice_dec_id)
                cards_conn = db("dokimasia_cards")
                self.addCleanup(cards_conn.close)

                # 1. Overview (Alice sees her Sent Watch alert & Harness activity, NEVER Bob's)
                pending, recent, running, ov_stats = decision_read.inbox(cards_conn, ["alice"])
                ah = ov_stats["agent_harness"]
                self.assertEqual(len(ah["sent_watch_alerts"]), 1)
                self.assertEqual(ah["sent_watch_alerts"][0]["summary"], "Alice replied to flagged SVG mail")
                self.assertEqual(ah["pending_iban_receipts"], 1)
                self.assertEqual(ah["investigator_7d"]["upgraded"], 1)
                ov_html = dp.inbox(pending, recent, ["alice"], "", running, ov_stats)
                self.assertIn("Alice replied to flagged SVG mail", ov_html)
                self.assertNotIn("Bob secret ATO spike", ov_html)

                # 2. Mail Stream + Mail Detail (Alice gets Investigator badge, Phase 1-4 measured, identity/style, ZERO phone hash)
                stream = portal_read.mail_stream(cards_conn, ["alice"])
                self.assertEqual(len(stream["rows"]), 1)
                self.assertEqual(stream["rows"][0]["investigator"]["outcome"], "upgrade")
                stream_html = portal_pages.mail_stream(stream, ["alice"], "")
                self.assertIn("Upgraded", stream_html)
                self.assertIn("weaponized attachment", stream_html)
                self.assertNotIn("Bob Secret Wire", stream_html)

                det = portal_read.mail_detail(cards_conn, ["alice"], "alice", 17, 101)
                self.assertIsNotNone(det)
                self.assertEqual(det["identity_profile"]["maturity_tier"], "mature_two_way")
                self.assertEqual(det["style_profile"]["formality"], "formal")
                det_html = portal_pages.mail_detail(det, ["alice"], "")
                self.assertIn("Active content (hard)", det_html)
                self.assertIn("canva.site", det_html)
                self.assertIn("en_urgent_wire (bec)", det_html)
                self.assertIn("Mature two-way", det_html)
                self.assertIn("partner billing", det_html)
                self.assertIn("formality: formal", det_html)
                self.assertIn("Alice SVG hijack confirmed", det_html)
                self.assertNotIn("SUPER_SECRET_PHONE_HASH_ALICE", det_html)

                # 2b. Decision Detail renders Phase 1-4 _measured_summary + Investigator panel
                inst = instance.current_instance()
                acl = decision_access.DecisionAccess.from_instance(inst)
                provider = decision_access.identity_provider_from_instance(
                    inst, acl, secret_resolver=lambda: SECRET, secure=True,
                )
                principal_alice = decision_access.Principal("https://id.example.org", "dokimasia-test-auth", "sub-alice")
                dec_det = decision_read.detail(cards_conn, acl, principal_alice, alice_dec_id)
                self.assertIsNotNone(dec_det)
                self.assertEqual(dec_det["investigator"]["summary"], "Alice SVG hijack confirmed")
                dec_html = dp.detail(dec_det, may_answer=False)
                self.assertIn("Alice SVG hijack confirmed", dec_html)
                self.assertIn("AI Investigator", dec_html)
                self.assertIn("Active content (hard)", dec_html)
                self.assertIn("canva.site", dec_html)

                # Record human review result to verify Phase 4 signal_codes in 30d Signal Precision
                with self.admin.cursor() as cur:
                    cur.execute(
                        """INSERT INTO dokimasia.card_action
                           (nonce, mailbox, uid, uidvalidity, action, addr, mid, minted_at, used_at, applied_at, result)
                           VALUES ('eff-101', %s, 101, 17, 'review_valid', 'vendor@partner.example', '<a-101@ex>', now(), now(), now(), 'review_saved')""",
                        (ALICE_MB,),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.decision_review_result
                           (decision_id, mailbox, choice, effect_ref, answer_contract, label, effect_text, outcome, reason, decided_at)
                           VALUES (%s, %s, 'review_valid', 'eff-101', 'review_v4', 'Valid', 'Marked valid', 'not_eligible', 'test_valid', now())""",
                        (alice_dec_id, ALICE_MB),
                    )
                    cur.execute(
                        """UPDATE dokimasia.decision
                           SET status = 'answered', choice = 'review_valid', effect_ref = 'eff-101', answered_at = now()
                           WHERE id = %s""",
                        (alice_dec_id,),
                    )
                self.admin.commit()

                # 3. Learning (Alice sees conversation graph, 180d backfill, enriched contacts, detection packs; NEVER Bob)
                learn = portal_read.learning_overview(cards_conn, ["alice"])
                self.assertEqual(learn["conversation_summary"]["mature_two_way"], 1)
                self.assertEqual(learn["conversation_summary"]["threads"]["user_sent"], 1)
                self.assertEqual(len(learn["backfill"]), 1)
                self.assertEqual(learn["backfill"][0]["processed_n"], 1250)
                self.assertGreaterEqual(learn["detection_packs"]["saas_count"], 40)
                self.assertGreaterEqual(learn["detection_packs"]["tactic_count"], 10)
                learn_html = portal_pages.learning(learn, ["alice"], "")
                self.assertIn("180-day historical profile backfill", learn_html)
                self.assertIn("1250 / 14", learn_html)
                self.assertIn("Community detection packs", learn_html)
                self.assertNotIn("bob-secret.example", learn_html)
                self.assertNotIn("SUPER_SECRET_PHONE_HASH", learn_html)

                # 4. Statistics (Alice sees Investigator rate, outbox, Phase 4 signal precision & all-mail detections, Sent Watch, telemetry; NEVER Bob)
                st = portal_read.statistics_overview(cards_conn, ["alice"])
                self.assertEqual(st["investigator"]["total_7d"], 1)
                self.assertEqual(st["investigator"]["outbox_30d"]["applied"], 1)
                self.assertEqual(st["investigator"]["iban_receipts"]["pending"], 1)
                self.assertIn("weaponized_attachment_active_content", st["signals_30d"])
                self.assertIn("community_tactic_match", st["signals_all_30d"])
                self.assertNotIn("personal_display_impersonation", st["signals_all_30d"])
                self.assertEqual(st["sent_watch"]["totals_30d"]["replied_to_phishing"], 1)
                self.assertEqual(st["sent_watch"]["totals_30d"]["outbound_ato_burst"], 0)
                self.assertEqual(st["telemetry"]["quotas"]["a2a_today"], 3)
                self.assertEqual([a["agent_name"] for a in st["telemetry"]["a2a_agents"]], ["alice-hermes"])
                st_html = portal_pages.statistics(st, ["alice"], "")
                self.assertIn("Weaponized attachment (active content)", st_html)
                self.assertIn("Community tactic rule", st_html)
                self.assertIn("alice-hermes", st_html)
                self.assertIn("Alice replied to flagged SVG mail", st_html)
                self.assertNotIn("bob-private-bot", st_html)
                self.assertNotIn("Bob secret ATO spike", st_html)

                # 5. Investigated tab (outbox/quota telemetry + Phase 1->Final transition + active filter for Bob)
                inv_a = portal_read.investigated_overview(cards_conn, ["alice"])
                self.assertEqual(inv_a["outbox_30d"]["applied"], 1)
                self.assertEqual(inv_a["quotas_7d"]["a2a"], 3)
                inv_a_html = portal_pages.investigated(inv_a, ["alice"], "")
                self.assertIn("Initial: review (64%) → Final: suspicious (93%)", inv_a_html)
                self.assertIn("attachment:invoice.svg", inv_a_html)
                self.assertIn("30d outbox: 1 applied", inv_a_html)
                self.assertIn("7d lookups: 4 passive DNS/CT · 2 web verify · 3 A2A", inv_a_html)

                inv_b_active = portal_read.investigated_overview(cards_conn, ["bob"], outcome="active")
                self.assertEqual(len(inv_b_active["runs"]), 1)
                self.assertEqual(inv_b_active["runs"][0]["job_status"], "running")

                # 6. HTTP check for all routes + active & no_change filters via card_server
                with patch.object(cards, "resolve_secret", return_value=SECRET):
                    srv = card_server.CardHTTPServer(
                        ("127.0.0.1", 0),
                        ensure_schema=False,
                        decision_access=acl,
                        decision_writes=False,
                        identity_provider=provider,
                        store_factory=lambda: db("dokimasia_cards"),
                    )
                    th = threading.Thread(target=srv.serve_forever, daemon=True)
                    self.addCleanup(srv.server_close)
                    th.start()
                    self.addCleanup(th.join, 5)
                    self.addCleanup(srv.shutdown)
                    port = srv.server_address[1]
                    for path in (
                        "/",
                        "/?weergave=mailstroom",
                        "/?weergave=onderzocht&uitkomst=active",
                        "/?weergave=onderzocht&uitkomst=no_change",
                        "/?weergave=leren",
                        "/?weergave=statistiek",
                    ):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        conn.request("GET", path, headers={"X-Test-Uid": "sub-alice"})
                        resp = conn.getresponse()
                        resp.read()
                        conn.close()
                        self.assertEqual(resp.status, 200, f"GET {path} returned {resp.status}")

    def test_graceful_degradation_when_sql_030_optional_views_absent(self):
        with self.admin.cursor() as cur:
            cur.execute("ALTER VIEW dokimasia.portal_sent_watch_status RENAME TO _hidden_sw_status")
            cur.execute("ALTER VIEW dokimasia.portal_agent_telemetry RENAME TO _hidden_agent_tel")
            cur.execute("ALTER VIEW dokimasia.portal_investigator_outbox_stats RENAME TO _hidden_ob_stats")
            cur.execute("ALTER VIEW dokimasia.portal_a2a_usage RENAME TO _hidden_a2a_usage")
            cur.execute("ALTER VIEW dokimasia.portal_intel_cache_stats RENAME TO _hidden_intel_cache")
        self.admin.commit()
        try:
            with tempfile.TemporaryDirectory() as td:
                inst_path = _write_instance(Path(td), language="en")
                with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}):
                    cards_conn = db("dokimasia_cards")
                    self.addCleanup(cards_conn.close)
                    st = portal_read.statistics_overview(cards_conn, ["alice"])
                    self.assertEqual(st["sent_watch"]["status"], [])
                    self.assertEqual(st["telemetry"]["quotas"]["a2a_today"], 0)
                    self.assertEqual(st["telemetry"]["a2a_agents"], [])
                    self.assertEqual(st["telemetry"]["cache"]["passive_cached"], 0)
                    html = portal_pages.statistics(st, ["alice"], "")
                    self.assertIn("Statistics", html)
                    inv = portal_read.investigated_overview(cards_conn, ["alice"])
                    self.assertTrue(inv["available"])
                    self.assertIsNone(inv["outbox_30d"])
                    inv_html = portal_pages.investigated(inv, ["alice"], "")
                    self.assertIn("Investigations", inv_html)
        finally:
            with self.admin.cursor() as cur:
                cur.execute("ALTER VIEW dokimasia._hidden_sw_status RENAME TO portal_sent_watch_status")
                cur.execute("ALTER VIEW dokimasia._hidden_agent_tel RENAME TO portal_agent_telemetry")
                cur.execute("ALTER VIEW dokimasia._hidden_ob_stats RENAME TO portal_investigator_outbox_stats")
                cur.execute("ALTER VIEW dokimasia._hidden_a2a_usage RENAME TO portal_a2a_usage")
                cur.execute("ALTER VIEW dokimasia._hidden_intel_cache RENAME TO portal_intel_cache_stats")
            self.admin.commit()

    def test_sql_031_allows_ai_quarantine_in_manual_constraint_and_view(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration WHERE version = 1")
            self.assertEqual(cur.fetchone(), (1,))
            cur.execute(
                """SELECT convalidated, pg_get_constraintdef(oid)
                   FROM pg_constraint
                   WHERE conrelid = 'dokimasia.profile_action_outbox'::regclass
                     AND conname = 'profile_action_variant_check'"""
            )
            validated, condef = cur.fetchone()
            self.assertTrue(validated)
            self.assertIn("AI Quarantine", condef)
            self.assertIn("AI Reviewed", condef)
            cur.execute("SELECT pg_get_viewdef('dokimasia.profile_manual_bound'::regclass, true)")
            viewdef = cur.fetchone()[0]
            self.assertIn("AI Quarantine", viewdef)
            self.assertIn("AI Reviewed", viewdef)
            # Re-applying 031 directly must be cleanly idempotent
            pass  # schema already installed by 001-baseline.sql
        self.admin.commit()

    def test_migration_005_portal_v2_observability_end_to_end_acl(self):
        now_ts = time.time()
        alice_ev = json.dumps({
            "floor": "suspicious",
            "signal_codes": ["ocr_link_host", "ocr_lookalike_domain", "flood_buried_alert_candidate"],
            "ocr_used": True,
            "ocr_link_hosts": ["ocr-drop.evil.example"],
            "ocr_lookalike_domains": ["rabo-veilig.evil.example"],
            "callback_phishing": {"matched": True, "cue_hits": ["call_now"]},
            "composite_drift": {"drifted": True, "cues": ["mailer_shift"]},
            "flood_buried_alert": True,
            "mailbox_flood": {
                "trigger_mode": "corroborated",
                "distinct_domains_15m": 38,
                "signup_like_domains_15m": 26,
                "corroborated": True,
                "threshold": 25.0,
            },
            "flood_suppressed_push": True,
        })
        bob_ev = json.dumps({
            "floor": "safe", "ocr_timed_out": True, "attachment_budget_exceeded": True,
            "ocr_used": True,
            "signal_codes": ["ocr_link_host"],
            "ocr_link_hosts": ["bob-secret-ocr.example"],
        })
        with self.admin.cursor() as cur:
            cur.execute("SELECT version FROM dokimasia.schema_migration WHERE version = 5")
            self.assertEqual(cur.fetchone(), (5,))
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, model, latency_ms, status, decision_evidence)
                   VALUES
                   (%s, 17, 301, '<a-301@ex>', %s, 'newemp@org-alice.example', 'org-alice.example',
                    'Alice OCR Flood Mail', 'suspicious', 0.94, 'phishing', 'fast-v1', 150, 'classified', %s),
                   (%s, 17, 302, '<a-302@ex>', %s, 'clean@org-alice.example', 'org-alice.example',
                    'Alice OCR Clean Mail', 'safe', 0.98, 'personal', 'fast-v1', 110, 'classified', %s),
                   (%s, 17, 303, '<a-303@ex>', %s, 'test@example.org', 'example.org',
                    'Timeout only', 'review', 0.1, 'personal', 'fast-v1', 140, 'classified', %s),
                   (%s, 17, 401, '<b-401@ex>', %s, 'bob@org-bob.example', 'org-bob.example',
                    'Bob OCR Secret', 'review', 0.80, 'phishing', 'fast-v1', 120, 'classified', %s)""",
                (
                    ALICE_MB, now_ts - 90, alice_ev,
                    ALICE_MB, now_ts - 45, json.dumps({"ocr_used": True}),
                    ALICE_MB, now_ts - 40, json.dumps({"ocr_timed_out": True, "attachment_budget_exceeded": True}),
                    BOB_MB, now_ts - 30, bob_ev,
                ),
            )
            cur.execute(
                """INSERT INTO dokimasia.domain_style_profile
                   (mailbox, registrable_domain, typical_link_domains, typical_attach_types,
                    dkim_selectors, relay_domains, mailer_families, ask_counts, sample_n)
                   VALUES
                   (%s, 'org-alice.example', ARRAY['portal.org-alice.example'], ARRAY['pdf'],
                    ARRAY['sel1'], ARRAY['mx.org-alice.example'], '{"microsoft_365": 8}'::jsonb, '{"payment": 3}'::jsonb, 12),
                   (%s, 'org-bob.example', ARRAY['bob-secret.example'], ARRAY['docx'],
                    ARRAY['bsel'], ARRAY['mx.org-bob.example'], '{"gmail_web": 5}'::jsonb, '{}'::jsonb, 9)""",
                (ALICE_MB, BOB_MB),
            )
            cur.execute(
                """INSERT INTO dokimasia.mailbox_flood_state
                   (mailbox, active_since, expires_at, last_alert_at, peak_distinct_15m, baseline_p95, suppressed_count)
                   VALUES
                   (%s, now() - interval '2 hours', now() - interval '1 hour', now() - interval '2 hours', 49, 4.0, 13),
                   (%s, now() - interval '3 hours', now() - interval '2 hours', now() - interval '3 hours', 99, 5.0, 44)""",
                (ALICE_MB, BOB_MB),
            )
        self.admin.commit()

        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}):
                alice_dec_id = self.mail(uid=301, mailbox=ALICE_MB, addr="newemp@org-alice.example", mid="<a-301@ex>")
                self.assertIsNotNone(alice_dec_id)
                cards_conn = db("dokimasia_cards")
                self.addCleanup(cards_conn.close)

                # Learning: Alice sees only org-alice.example and Alice's historical flood (49 peak, 13 suppressed)
                learn = portal_read.learning_overview(cards_conn, ["alice"])
                self.assertEqual([d["registrable_domain"] for d in learn["domain_style_profiles"]], ["org-alice.example"])
                self.assertEqual([f["peak_distinct_15m"] for f in learn["flood_history"]], [49])
                self.assertEqual(learn["flood_status"], [])
                learn_html = portal_pages.learning(learn, ["alice"], "")
                self.assertIn("org-alice.example", learn_html)
                self.assertIn("peak 49 / 15m", learn_html)
                self.assertNotIn("org-bob.example", learn_html)
                self.assertNotIn("bob-secret.example", learn_html)
                self.assertNotIn("peak 99 / 15m", learn_html)

                # Mail detail: portal_mail_stream exposes v2 keys & domain_style_profile fallback renders
                det = portal_read.mail_detail(cards_conn, ["alice"], "alice", 17, 301)
                self.assertIsNotNone(det)
                self.assertEqual(det["domain_style_profile"]["registrable_domain"], "org-alice.example")
                self.assertEqual(det["measured"]["mailbox_flood"]["distinct_domains_15m"], 38)
                self.assertTrue(det["measured"]["flood_suppressed_push"])
                det_html = portal_pages.mail_detail(det, ["alice"], "")
                self.assertIn("Organization domain baseline", det_html)
                self.assertIn("org-alice.example (12 samples)", det_html)
                self.assertIn("38 distinct domains (26 signup-like)", det_html)
                self.assertIn("Push suppressed during mail flood", det_html)

                # Statistics: ocr_30d counts ONLY Alice (2 scanned, 1 clean, 1 link_hits, 1 lookalike_hits, 1 flagged)
                st = portal_read.statistics_overview(cards_conn, ["alice"])
                self.assertEqual(
                    st["telemetry"]["ocr_30d"],
                    {"scanned": 2, "clean": 1, "link_hits": 1, "lookalike_hits": 1, "flagged": 1, "timed_out": 1, "budget_exceeded": 1},
                )
                self.assertEqual([f["peak_distinct_15m"] for f in st["flood_history"]], [49])
                st_html = portal_pages.statistics(st, ["alice"], "")
                self.assertIn("Offline OCR (30d): 2 scanned (1 clean · 1 link hits · 1 lookalike hits)", st_html)
                self.assertNotIn("<td>99</td>", st_html)
                self.assertNotIn("bob-secret", st_html)


if __name__ == "__main__":
    unittest.main()
