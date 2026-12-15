"""Offline & disposable-PG tests for Wave 3.3: weekly calibration scorecard & missed-scam exporter."""
from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_decisions_pg import DecisionFixture, SOCKET
from dokimasia.store import migrate_schema


def _load_script(name: str):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


wcr = _load_script("weekly_calibration_report.py")
ems = _load_script("export_missed_scam.py")


class WeeklyCalibrationUnitTests(unittest.TestCase):
    def test_extract_signal_tags_detects_all_wave_families(self):
        ev = {
            "hits": [
                "eerste keer deze vorm bij deze afzender",
                "claimt ING (echte domeinen: ing.nl), maar verzonden vanaf fake.org",
                "afzender gebruikt een bekend wegwerp-e-maildomein (mailinator.com)",
                "domein pas 5 dagen geleden geregistreerd",
                "bericht bevat een link naar bekend phishingdomein in OpenPhish (evil.pages.dev)",
                "off-channel verzoek om via WhatsApp verder te gaan",
            ],
            "hard": True,
            "hard_hits": ["lookalike domein"],
            "public_intel": {"disposable_domain": "mailinator.com", "openphish_hosts": ["evil.pages.dev"]},
            "tactic_matches": [
                {"public": False, "label": "scam", "similarity": 0.81},
                {"public": True, "tactic_key": "nl-digid-heractivatie", "similarity": 0.77},
            ],
            "infra_drift": {"kind": "language_shift"},
            "qr_hosts": ["scan.evil.org"],
        }
        tags = wcr._extract_signal_tags(ev)
        self.assertEqual(
            tags,
            {
                "nieuwe_vorm", "brand_mismatch", "disposable_email", "openphish_host",
                "rdap_young", "tactic_memory", "public_tactic_memory",
                "infra_tone_drift", "qr_link", "off_channel",
            },
        )

    def test_format_matrix_summary_is_plain_dutch_and_privacy_safe(self):
        report = {
            "week": "2026-W49",
            "verdicts_7d": {
                "total": 42,
                "by_verdict": {"safe": 38, "review": 2, "suspicious": 1, "phishing": 1},
            },
            "decisions_7d": {"total": 3, "confirmed_scam": 2, "false_positive": 1, "other": 0},
            "clawbacks_7d": {"applied": 1, "skipped": 0, "queued": 0},
            "memory": {"personal_cards": 64, "public_cards": 36},
            "feeds": {
                "disposable_email": {"row_count": 10455, "status": "ok"},
                "openphish_host": {"row_count": 270, "status": "ok"},
            },
            "signals_30d": {
                "brand_mismatch": {"total": 2, "confirmed_scam": 2, "false_positive": 0},
                "nieuwe_vorm": {"total": 4, "confirmed_scam": 0, "false_positive": 4},
            },
            "behavior_readiness": {
                "robin@example.com": {"bound_transitions": 5, "target": 20, "ready": False},
                "partner@example.com": {"bound_transitions": 2, "target": 20, "ready": False},
            },
        }
        text = wcr.format_matrix_summary(report)
        self.assertTrue(wcr.is_privacy_safe_summary(text), text)
        self.assertIn("Dokimasia Weekly Summary — week 2026-W49", text)
        self.assertIn("42 mails", text)
        self.assertIn("64 personal cards · 36 public patterns", text)
        self.assertIn("new format 0/4 scam (noisy)", text)
        self.assertIn("robin 5/20", text)
        self.assertNotIn("@", text)

        from dokimasia import i18n
        with i18n.use_language("nl"):
            text_nl = wcr.format_matrix_summary(report)
            self.assertTrue(wcr.is_privacy_safe_summary(text_nl), text_nl)
            self.assertIn("Dokimasia Weekoverzicht — week 2026-W49", text_nl)
            self.assertIn("64 eigen kaarten · 36 publieke patronen", text_nl)
            self.assertIn("nieuwe vorm 0/4 scam (ruis)", text_nl)

        # Reject leaked PII
        self.assertFalse(wcr.is_privacy_safe_summary(text + "\nrobin@example.com"))
        self.assertFalse(wcr.is_privacy_safe_summary(text.replace("42 mails", "NL91ABNA0417164300")))
        self.assertFalse(wcr.is_privacy_safe_summary(text.replace("42 mails", "€ 120,00")))
        self.assertFalse(wcr.is_privacy_safe_summary(text.replace("42 mails", "https://evil.org/x")))


class ExportMissedScamUnitTests(unittest.TestCase):
    def test_refuses_trash_folders_invariant_r1(self):
        for folder in ("Trash", "trash", "INBOX/Trash", "Deleted Items", "Prullenbak", "Bin"):
            self.assertTrue(ems.is_forbidden_folder(folder), folder)
            with self.assertRaisesRegex(ValueError, "forbidden folder"):
                ems.fetch_imap_readonly("robin@example.com", folder, 123)
        self.assertFalse(ems.is_forbidden_folder("INBOX"))
        self.assertFalse(ems.is_forbidden_folder("Junk"))
        self.assertFalse(ems.is_forbidden_folder("AI-Reviewed"))

    def test_redacts_eml_completely_and_deterministically(self):
        raw = (
            b"From: Fake Recruiter <scammer@gmail.com>\r\n"
            b"To: Robin <robin@example.com>\r\n"
            b"Subject: Executive opportunity for Robin\r\n"
            b"Received: from evil.internal by mx.example.com\r\n"
            b"Message-ID: <abc@gmail.com>\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n"
            b"Hi, please pay EUR 250 to NL91ABNA0417164300 or call +31 6 12345678.\r\n"
            b"Visit https://phish-portal.net/login?token=secret123 or write scammer@gmail.com.\r\n"
        )
        fix = ems.export_eml_bytes(raw, slug="Recruiter Scam 2026!", expected_min_verdict="suspicious",
                                   notes="Forwarded by robin@example.com")
        blob = str(fix)
        self.assertEqual(fix["slug"], "recruiter-scam-2026")
        self.assertTrue(fix["redacted"])
        self.assertNotIn("example.com", blob)
        self.assertNotIn("gmail.com", blob)
        self.assertNotIn("NL91ABNA0417164300", blob)
        self.assertNotIn("12345678", blob)
        self.assertNotIn("phish-portal.net", blob)
        self.assertNotIn("secret123", blob)
        self.assertNotIn("Received", fix["headers"])
        self.assertIn("NL00TEST0000000001", fix["body"])
        self.assertIn("+31600000000", fix["body"])
        self.assertIn(".example", fix["headers"]["From"])

    def test_cli_exports_eml_file_to_temp_dir(self):
        raw = b"From: a@b.nl\r\nTo: c@d.nl\r\nSubject: Test\r\n\r\nBody NL91ABNA0417164300\r\n"
        with tempfile.TemporaryDirectory() as tmp:
            eml = Path(tmp) / "sample.eml"
            eml.write_bytes(raw)
            out_dir = Path(tmp) / "out"
            rc = ems.main(["--eml", str(eml), "--slug", "test-case", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            exported = (out_dir / "test-case.json").read_text()
            self.assertNotIn("a@b.nl", exported)
            self.assertIn("NL00TEST0000000001", exported)

    def test_german_weekly_summary_privacy_safe(self):
        summary = (
            "📊 **Dokimasia Wochenbericht — Woche 2026-W49**\n"
            "7T: 12 E-Mails (10 safe · 2 review)\n"
            "Open: https://dokimasia.example.com/"
        )
        self.assertTrue(wcr.is_privacy_safe_summary(summary), summary)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class WeeklyCalibrationPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w3-3")

    def setUp(self):
        pass

    def test_build_report_aggregates_mail_feeds_and_memory_privacy_safely(self):
        now = dt.datetime(2026, 11, 30, 7, 15, tzinfo=dt.timezone.utc).timestamp()
        with self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, verdict, status)
                VALUES ('robin@example.com', 1, 10, %s, 'safe', 'classified'),
                       ('robin@example.com', 1, 11, %s, 'suspicious', 'classified')
                ON CONFLICT DO NOTHING""",
                (now - 3600, now - 1800),
            )
            cur.execute(
                """INSERT INTO dokimasia.public_feed_sync (feed, status, item_count, sha256, synced_at)
                VALUES ('disposable_email', 'ok', 10455, %s, now())
                ON CONFLICT (feed) DO UPDATE SET item_count = EXCLUDED.item_count, status = 'ok'""",
                ("a" * 64,),
            )
        self.admin.commit()

        rep = wcr.build_report(self.admin, now=now)
        self.assertEqual(rep["week"], "2026-W49")
        self.assertGreaterEqual(rep["verdicts_7d"]["total"], 2)
        self.assertEqual(rep["feeds"]["disposable_email"]["row_count"], 10455)
        summary = wcr.format_matrix_summary(rep)
        self.assertTrue(wcr.is_privacy_safe_summary(summary), summary)

    def test_relation_v2_unlabeled_telemetry_and_label_quota_aggregation_zero_pii(self):
        from dokimasia import i18n, taxonomy
        now_dt = dt.datetime(2026, 11, 30, 7, 15, tzinfo=dt.timezone.utc)
        now_ts = now_dt.timestamp()
        intents_before = taxonomy.INTENTS

        mb = "calib@example.com"
        with self.admin.cursor() as cur:
            cur.execute(
                "TRUNCATE dokimasia.relation_scope_v2, dokimasia.relation_run_v2, "
                "dokimasia.relation_msg_v2, dokimasia.relation_call_v2 CASCADE"
            )
            cur.execute(
                "INSERT INTO dokimasia.relation_scope_v2(mailbox, sent_folder, collect) VALUES (%s, 'Sent', true)",
                (mb,),
            )
            cur.execute(
                "INSERT INTO dokimasia.relation_run_v2(mailbox, folder, source, period, uidvalidity, "
                "floor_uid, ceiling_uid, scan_start, measure_start, ended_at, state, candidates, candidate_uids) "
                "VALUES (%s, 'INBOX', 'inbox', 1, 1, 0, 10, %s, %s, %s, 'complete', 5, ARRAY[1,2,3,4,5]) RETURNING id",
                (mb, now_dt, now_dt, now_dt),
            )
            run_id = cur.fetchone()[0]
            # 1 rule-labeled, 1 model-labeled, 2 undecided (with a synthetic non-allowlisted PII token
            # injected directly into JSONB to verify defense-in-depth ALLOW filtering), 1 abstained pending, 1 unusable
            rows = [
                (1, "m1", "fp1", '{"attach":true,"listed":false,"reply":false,"terms":["invoice"]}',
                 "labeled", "invoice", "invoice|a1l0|att|in", "rule:invoice-attach-global", 0, None),
                (2, "m2", "fp2", '{"attach":false,"listed":false,"reply":true,"terms":["message"]}',
                 "labeled", "personal", "personal|a0l0|txt|rp", "model:deepseek-v4-flash", 0, None),
                (3, "m3", "fp3", '{"attach":false,"listed":true,"reply":false,"terms":["update","secret_john@doe.test"]}',
                 "onbeslist", None, None, None, 3, None),
                (4, "m4", "fp4", '{"attach":false,"listed":true,"reply":false,"terms":["update"]}',
                 "onbeslist", None, None, None, 3, None),
                (5, "m5", "fp5", '{"attach":true,"listed":false,"reply":false,"terms":["contract"]}',
                 "pending", None, None, None, 1, None),
                (6, "m6", "fp6", '{"attach":false,"listed":false,"reply":false,"terms":[]}',
                 "onbruikbaar", None, None, None, 0, "onbruikbaar"),
            ]
            for uid, mid, fp, feat, st, intent, shape, prov, abst, fail in rows:
                cur.execute(
                    "INSERT INTO dokimasia.relation_msg_v2(mailbox, folder, uidvalidity, uid, run_id, mid, "
                    "observed_at, copy_at, peer, root, failure, fingerprint, features, label_state, "
                    "intent, shape, provenance, abstentions) "
                    "VALUES (%s, 'INBOX', 1, %s, %s, %s, %s, %s, 'sender@private.example', true, %s, %s, "
                    "%s::jsonb, %s, %s, %s, %s, %s)",
                    (mb, uid, run_id, mid, now_dt - dt.timedelta(days=2), now_dt - dt.timedelta(days=2),
                     fail, fp, feat, st, intent, shape, prov, abst),
                )
            cur.execute(
                "INSERT INTO dokimasia.relation_call_v2(lane, reserved_at, input_tokens, output_tokens, result) VALUES "
                "('label', %s, 500, 40, 'ok'),"
                "('label', %s, 500, 0, 'timeout'),"
                "('label', %s, 500, 0, 'failed'),"
                "('embed', %s, 100, 0, 'ok')",
                (now_dt - dt.timedelta(hours=1), now_dt - dt.timedelta(days=2),
                 now_dt - dt.timedelta(days=10), now_dt - dt.timedelta(hours=1)),
            )
        self.admin.commit()

        rep = wcr.build_report(self.admin, now=now_ts)
        rel2 = rep["relation_v2_labeling"]
        self.assertEqual(rel2["total_30d"], 6)
        self.assertEqual(rel2["by_state"]["labeled"], 2)
        self.assertEqual(rel2["by_state"]["onbeslist"], 2)
        self.assertEqual(rel2["by_state"]["pending"], 1)
        self.assertEqual(rel2["by_state"]["onbruikbaar"], 1)
        self.assertEqual(rel2["by_source"], {"rule": 1, "model": 1, "other": 0})
        self.assertEqual(rel2["unlabeled_total"], 3)

        # Defense-in-depth ALLOW filtering collapsed rows 3 & 4 and stripped secret_john@doe.test
        patterns = rel2["top_unlabeled_patterns"]
        self.assertEqual(patterns[0], {
            "attach": False, "listed": True, "reply": False, "terms": ["update"], "count": 2,
        })
        self.assertEqual(patterns[1], {
            "attach": True, "listed": False, "reply": False, "terms": ["contract"], "count": 1,
        })
        rel_blob = str(rel2)
        self.assertNotIn("secret_john", rel_blob)
        self.assertNotIn("@", rel_blob)
        self.assertNotIn("private.example", rel_blob)

        quota = rel2["label_quota"]
        self.assertEqual((quota["limit_per_hour"], quota["limit_per_day"]), (4, 48))
        self.assertEqual(quota["reserved_today"], 1)
        self.assertEqual(quota["window_7d"], {"reserved": 2, "ok": 1, "failed": 0, "timeout": 1, "in_flight": 0})
        self.assertEqual(quota["window_30d"], {"reserved": 3, "ok": 1, "failed": 1, "timeout": 1, "in_flight": 0})

        # Matrix summary renders cleanly and passes strict privacy validator in EN, NL, and DE
        for lang, marker in (
            ("en", "Message taxonomy (30d): 2 labeled (1 rule · 1 model) · 3 unlabeled · label quota 1/48/d"),
            ("nl", "Berichttaxonomie (30d): 2 gelabeld (1 regel · 1 model) · 3 ongelabeld · labelquotum 1/48/d"),
            ("de", "Nachrichtentaxonomie (30T): 2 klassifiziert (1 Regel · 1 Modell) · 3 offen · Kontingent 1/48/T"),
        ):
            with i18n.use_language(lang):
                summary = wcr.format_matrix_summary(rep, lang=lang)
                self.assertIn(marker, summary)
                self.assertTrue(wcr.is_privacy_safe_summary(summary), summary)
                self.assertNotIn("contract", summary)  # zero raw feature terms in Matrix line

        # Invariant: taxonomy.INTENTS is never mutated
        self.assertEqual(taxonomy.INTENTS, intents_before)

    def test_german_weekly_summary_passes_privacy_validator(self):
        summary = (
            "📊 **Dokimasia Wochenbericht — Woche 2026-W49**\n"
            "7T: 12 E-Mails (10 safe · 2 review)\n"
            "Open: https://dokimasia.example.com/"
        )
        self.assertTrue(wcr.is_privacy_safe_summary(summary), summary)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
