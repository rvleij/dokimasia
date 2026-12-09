"""Unit tests for detection_packs, validate_detection_packs CLI, and replay_gap_suite --benchmark."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import detection_packs, features  # noqa: E402


def _minimal_saas_pack(**overrides) -> dict:
    base = {
        "pack_version": 1,
        "pack_type": "saas_abuse",
        "name": "custom_saas",
        "description": "Test SaaS pack",
        "entries": [
            {
                "domain": "share-example.net",
                "category": "file_share",
                "risk_note": "Synthetic test domain",
            }
        ],
    }
    base.update(overrides)
    return base


def _minimal_tactic_rule(**overrides) -> dict:
    rule = {
        "id": "custom_test_rule",
        "lang": "any",
        "category": "scam",
        "severity": "soft",
        "description": "Synthetic test tactic rule",
        "required_asks": [],
        "subject_any": ["urgent transfer"],
        "body_any": ["same day wire"],
        "min_matches": 1,
        "requires_external_link": False,
        "requires_abused_saas": False,
        "requires_attachment_exts": [],
    }
    rule.update(overrides)
    return rule


def _minimal_tactic_pack(rules=None, **overrides) -> dict:
    base = {
        "pack_version": 1,
        "pack_type": "tactics",
        "name": "custom_tactics",
        "description": "Test tactic pack",
        "rules": [_minimal_tactic_rule()] if rules is None else rules,
    }
    base.update(overrides)
    return base


class BuiltinPacksTests(unittest.TestCase):
    def test_builtin_saas_pack_is_strict_superset_of_legacy(self):
        entries = detection_packs.load_saas_packs(("saas_abuse_global",))
        domains = detection_packs.load_saas_domains(("saas_abuse_global",))
        self.assertGreater(len(entries), len(features._FALLBACK_ABUSED_SAAS_DOMAINS))
        self.assertTrue(
            features._FALLBACK_ABUSED_SAAS_DOMAINS.issubset(domains),
            f"missing legacy domains: {sorted(features._FALLBACK_ABUSED_SAAS_DOMAINS - domains)}",
        )
        self.assertTrue(features.ABUSED_SAAS_DOMAINS.issubset(domains))
        self.assertEqual(len(domains), len(features.ABUSED_SAAS_DOMAINS))
        for entry in entries:
            self.assertIn(entry["category"], detection_packs.SAAS_CATEGORIES)
            self.assertTrue(entry["risk_note"])

    def test_builtin_tactic_pack_valid_and_matches_en_and_nl_lures(self):
        rules = detection_packs.load_tactic_packs(("tactics_community",))
        self.assertGreaterEqual(len(rules), 8)
        self.assertTrue(all(r["severity"] == "soft" for r in rules))

        # 1. BEC bank change (EN) gated on payment ask
        hits_no_ask = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Updated bank details for invoice",
            body="Please use our new bank account after treasury migration.",
            asks={},
        )
        self.assertNotIn("bec_bank_change_urgency", [h["id"] for h in hits_no_ask])

        hits_bec_nl = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Gewijzigd rekeningnummer factuur",
            body="Ons rekeningnummer is gewijzigd, gelieve naar het nieuwe rekeningnummer over te maken.",
            asks={"payment": True},
        )
        self.assertIn("bec_bank_change_urgency", [h["id"] for h in hits_bec_nl])

        # 2. Cloud-doc / e-sign credential lure requires abused SaaS + external link
        hits_cloud_no_saas = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Document shared with you",
            body="Please sign in with your email password to view the shared document.",
            has_external_link=True,
            abused_saas=(),
        )
        self.assertNotIn("cloud_doc_esign_cred_lure", [h["id"] for h in hits_cloud_no_saas])

        hits_cloud = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Document gedeeld ter ondertekening",
            body="Log in om het document te openen.",
            has_external_link=True,
            abused_saas=("contoso.sharepoint.com",),
        )
        self.assertIn("cloud_doc_esign_cred_lure", [h["id"] for h in hits_cloud])

        # 3. Off-channel WhatsApp / gift-card pivot
        hits_wa = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Quick favor",
            body="I cannot take calls right now, please message me on WhatsApp for Apple gift cards.",
        )
        self.assertIn("off_channel_whatsapp_favor", [h["id"] for h in hits_wa])

        # 4. Mailbox quota / password expiry
        hits_quota = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Mailbox full - password expires today",
            body="Click below to keep the same password and release pending messages.",
            has_external_link=True,
        )
        self.assertIn("mailbox_quota_password_expiry", [h["id"] for h in hits_quota])

        # 5. Callback fake invoice refund
        hits_cb = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Auto-renewal Geek Squad",
            body="Your account was auto-debited USD 399. Call our billing toll-free number to cancel.",
        )
        self.assertIn("callback_fake_invoice_refund", [h["id"] for h in hits_cb])

        # 6. Fake parcel customs fee (NL)
        hits_parcel = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Pakket tegengehouden - douanekosten",
            body="Betaal de douanekosten vandaag anders wordt uw pakket teruggestuurd.",
            has_external_link=True,
        )
        self.assertIn("fake_parcel_customs_fee", [h["id"] for h in hits_parcel])

        # 7. Phantom executive recruiter paid CV review
        hits_recruiter = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Confidential Executive Mandate - Board Opportunity",
            body="Impressed by your leadership background; reply EXPLORE or use my resume documentation specialist.",
        )
        self.assertIn("phantom_recruiter_paid_cv", [h["id"] for h in hits_recruiter])

        # 8. CEO secrecy wire request
        hits_ceo = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Strictly confidential - urgent wire",
            body="Process an urgent payment today and do not discuss with anyone.",
        )
        self.assertIn("ceo_secrecy_wire_request", [h["id"] for h in hits_ceo])

        # 9. Dutch gov urgency respects lang gate + accent folding
        hits_nl_en_lang = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Laatste aanmaning - DigiD heractiveren",
            body="Voorkom verhoging en uw gegevens verifiëren via onderstaande betaallink.",
            has_external_link=True,
            lang="en",
        )
        self.assertNotIn("gov_tax_fine_urgency_nl", [h["id"] for h in hits_nl_en_lang])

        hits_nl = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Laatste aanmaning - DigiD heractiveren",
            body="Voorkom verhoging en uw gegevens verifiëren via onderstaande betaallink.",
            has_external_link=True,
            lang="nl",
        )
        self.assertIn("gov_tax_fine_urgency_nl", [h["id"] for h in hits_nl])

        # 10. HTML smuggling attachment lure
        hits_smug = detection_packs.evaluate_tactic_rules(
            rules,
            subject="Secured document - remittance advice",
            body="Please open the attached file in your browser.",
            attachment_exts=[".html"],
        )
        self.assertIn("html_smuggling_attachment_lure", [h["id"] for h in hits_smug])

    def test_builtin_tactics_zero_fp_on_routine_mail(self):
        rules = detection_packs.load_tactic_packs(("tactics_community",))
        routine_samples = [
            dict(
                subject="Quick favor: slides for tomorrow",
                body="Hi, could you share the slides from yesterday's workshop before noon?",
            ),
            dict(
                subject="Monthly invoice #2026-11",
                body="Please find attached our regular monthly hosting invoice for EUR 49.00.",
                asks={"payment": True},
                attachment_exts=[".pdf"],
            ),
            dict(
                subject="Weekly Engineering Digest #42",
                body="Read this week's release notes and architecture posts on our blog.",
                has_external_link=True,
            ),
            dict(
                subject="Afspraak bevestiging dinsdag",
                body="Hoi, bedankt voor je bericht. Tot dinsdag om 14:00 op kantoor.",
                lang="nl",
            ),
        ]
        for sample in routine_samples:
            hits = detection_packs.evaluate_tactic_rules(rules, **sample)
            self.assertEqual(hits, [], f"unexpected false positive on routine sample {sample!r}: {hits}")


class ValidationAndSecurityTests(unittest.TestCase):
    def test_path_traversal_and_invalid_pack_names_rejected(self):
        for bad_name in ("../secret", "../../etc/passwd", "sub/pack", "pack.json", "", "UPPER/BAD", "bad space"):
            with self.assertRaises(ValueError):
                detection_packs.load_saas_packs((bad_name,))
            with self.assertRaises(ValueError):
                detection_packs.load_tactic_packs((bad_name,))

        with self.assertRaises(ValueError):
            detection_packs.load_saas_packs("saas_abuse_global")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            detection_packs.load_tactic_packs("tactics_community")  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            packs_dir = tmp_path / "packs"
            packs_dir.mkdir()
            outside = tmp_path / "outside.json"
            outside.write_text(json.dumps(_minimal_saas_pack()), encoding="utf-8")
            (packs_dir / "escape.json").symlink_to(outside)
            with self.assertRaises(ValueError):
                detection_packs.load_saas_packs(("escape",), packs_dir=packs_dir)

    def test_saas_pack_rejects_invalid_domains_duplicates_and_schema_errors(self):
        bad_domains = [
            "*.example.com",
            "com",
            "nl",
            "co.uk",
            "localhost",
            "sub.localhost",
            "printer.local",
            "intranet.internal",
            "192.0.2.1",
            "2001:db8::1",
            "https://example.com",
            "example.com/path",
            ".example.com",
            "example.com.",
            "bad host.com",
        ]
        for dom in bad_domains:
            pack = _minimal_saas_pack(
                entries=[{"domain": dom, "category": "file_share", "risk_note": "bad"}]
            )
            with self.assertRaises(ValueError, msg=f"expected invalid domain to fail: {dom!r}"):
                detection_packs.validate_saas_pack(pack)

        # Duplicate domains
        dup_pack = _minimal_saas_pack(
            entries=[
                {"domain": "docs.example.net", "category": "cloud_doc", "risk_note": "one"},
                {"domain": "DOCS.EXAMPLE.NET", "category": "cloud_doc", "risk_note": "dup"},
            ]
        )
        with self.assertRaises(ValueError):
            detection_packs.validate_saas_pack(dup_pack)

        # Unknown category
        bad_cat = _minimal_saas_pack(
            entries=[{"domain": "docs.example.net", "category": "unknown_cat", "risk_note": "bad"}]
        )
        with self.assertRaises(ValueError):
            detection_packs.validate_saas_pack(bad_cat)

        # Bad version, bad type, extra field
        with self.assertRaises(ValueError):
            detection_packs.validate_saas_pack(_minimal_saas_pack(pack_version=2))
        with self.assertRaises(ValueError):
            detection_packs.validate_saas_pack(_minimal_saas_pack(pack_type="tactics"))
        with self.assertRaises(ValueError):
            detection_packs.validate_saas_pack(_minimal_saas_pack(unexpected=True))

    def test_tactic_pack_rejects_hard_regex_duplicates_and_bounds(self):
        # severity='hard' rejected when allow_hard=False, accepted when allow_hard=True
        hard_pack = _minimal_tactic_pack(rules=[_minimal_tactic_rule(severity="hard")])
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(hard_pack, allow_hard=False)
        ok_hard = detection_packs.validate_tactic_pack(hard_pack, allow_hard=True)
        self.assertEqual(ok_hard[0]["severity"], "hard")

        # Forbidden regex field
        rule_with_regex = _minimal_tactic_rule()
        rule_with_regex["regex"] = "foo.*bar"
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(_minimal_tactic_pack(rules=[rule_with_regex]))

        # Regex-like syntax inside phrase
        for bad_phrase in ("urgent.*transfer", "(?i)wire", "/gift card/i", "pay [0-9]+"):
            with self.assertRaises(ValueError, msg=f"regex-like phrase must fail: {bad_phrase!r}"):
                detection_packs.validate_tactic_pack(
                    _minimal_tactic_pack(rules=[_minimal_tactic_rule(body_any=[bad_phrase])])
                )

        # Duplicate rule IDs
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(
                _minimal_tactic_pack(rules=[_minimal_tactic_rule(id="dup_id"), _minimal_tactic_rule(id="dup_id")])
            )

        # Invalid rule ID
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(
                _minimal_tactic_pack(rules=[_minimal_tactic_rule(id="Bad ID!")])
            )

        # Empty matchers
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(
                _minimal_tactic_pack(rules=[_minimal_tactic_rule(subject_any=[], body_any=[])])
            )

        # Phrase length > 120
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(
                _minimal_tactic_pack(rules=[_minimal_tactic_rule(body_any=["a" * 121])])
            )

        # Rule count > 200
        too_many = [_minimal_tactic_rule(id=f"rule_{i:03d}") for i in range(201)]
        with self.assertRaises(ValueError):
            detection_packs.validate_tactic_pack(_minimal_tactic_pack(rules=too_many))

    def test_custom_json_and_toml_pack_loading(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # Custom SaaS TOML
            saas_toml = tmp_path / "custom_saas.toml"
            saas_toml.write_text(
                'pack_version = 1\n'
                'pack_type = "saas_abuse"\n'
                'name = "operator_saas"\n'
                'description = "Operator custom SaaS domains"\n\n'
                '[[entries]]\n'
                'domain = "custom-share.example.org"\n'
                'category = "file_share"\n'
                'risk_note = "Observed abused file host"\n',
                encoding="utf-8",
            )
            domains = detection_packs.load_saas_domains(("saas_abuse_global",), custom_file=saas_toml)
            self.assertIn("custom-share.example.org", domains)
            self.assertIn("sharepoint.com", domains)

            # Custom Tactics TOML
            tactics_toml = tmp_path / "custom_tactics.toml"
            tactics_toml.write_text(
                'pack_version = 1\n'
                'pack_type = "tactics"\n'
                'name = "operator_tactics"\n'
                'description = "Operator custom tactics"\n\n'
                '[[rules]]\n'
                'id = "operator_custom_lure"\n'
                'lang = "en"\n'
                'category = "scam"\n'
                'severity = "soft"\n'
                'description = "Operator custom lure"\n'
                'required_asks = ["payment"]\n'
                'subject_any = ["special settlement"]\n'
                'body_any = ["transfer immediately to escrow"]\n'
                'min_matches = 1\n'
                'requires_external_link = false\n'
                'requires_abused_saas = false\n'
                'requires_attachment_exts = []\n',
                encoding="utf-8",
            )
            rules = detection_packs.load_tactic_packs(("tactics_community",), custom_file=tactics_toml)
            hits = detection_packs.evaluate_tactic_rules(
                rules,
                subject="Special settlement request",
                body="Please transfer immediately to escrow.",
                asks=["payment"],
                lang="en",
            )
            self.assertIn("operator_custom_lure", [h["id"] for h in hits])

            # Custom Tactics JSON requesting severity='hard' must fail
            hard_json = tmp_path / "hard_tactics.json"
            hard_json.write_text(
                json.dumps(_minimal_tactic_pack(rules=[_minimal_tactic_rule(severity="hard")])),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                detection_packs.load_tactic_packs(("tactics_community",), custom_file=hard_json)


class CliIntegrationTests(unittest.TestCase):
    def test_validate_detection_packs_cli_builtin_and_broken_custom(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate_detection_packs.py"), "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertTrue(summary["ok"])
        self.assertGreaterEqual(summary["total_saas_entries"], len(features.ABUSED_SAAS_DOMAINS))
        self.assertGreaterEqual(summary["total_tactic_rules"], 8)

        with tempfile.TemporaryDirectory() as tmp:
            bad_pack = Path(tmp) / "bad_tactics.json"
            bad_pack.write_text(
                json.dumps(_minimal_tactic_pack(rules=[_minimal_tactic_rule(severity="hard")])),
                encoding="utf-8",
            )
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "validate_detection_packs.py"),
                    "--custom-tactics",
                    str(bad_pack),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1)
            bad_summary = json.loads(proc_bad.stdout)
            self.assertFalse(bad_summary["ok"])
            self.assertTrue(bad_summary["errors"])

    def test_replay_gap_suite_benchmark_cli(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "replay_gap_suite.py"), "--benchmark"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["attack_recall"], 1.0)
        self.assertEqual(report["benign_hard_fp"], 0)
        self.assertEqual(report["attack_caught"], report["attack_count"])
        self.assertEqual(report["attack_count"], 14)
        self.assertEqual(report["benign_count"], 6)
        self.assertEqual(report["corpus_count"], 20)
        self.assertTrue(report["pack_stats"]["covers_legacy_abused_saas"])
        self.assertTrue(report["pack_stats"]["all_tactics_soft"])

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "bench.json"
            proc_out = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "replay_gap_suite.py"),
                    "--benchmark",
                    "--output",
                    str(out_file),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_out.returncode, 0, proc_out.stdout + proc_out.stderr)
            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["attack_recall"], 1.0)
            self.assertEqual(written["benign_hard_fp"], 0)
            self.assertEqual(len(written["cases"]), 20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
