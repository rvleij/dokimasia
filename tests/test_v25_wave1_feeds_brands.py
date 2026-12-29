"""v2026.12.25 Wave 1: feed TTL & pruning, grounded soft-intel clearance, match order, acronyms, brand inheritance."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from dokimasia import (
    brand_domains,
    classify,
    config as cfgmod,
    features,
    flag_investigation,
    investigator,
    ops,
    policy,
    portal_pages,
    portal_read,
    public_intel,
    round_handoff,
    service_env,
    signals,
)
from dokimasia.store import Store, migrate_schema
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture, db


def _load_sync_module():
    spec = importlib.util.spec_from_file_location("public_intel_sync_w1", ROOT / "scripts/public_intel_sync.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class Wave1OfflineTests(unittest.TestCase):
    def _verdict(self, **kw):
        defaults = dict(verdict="review", confidence=0.8, category="notification", reasons=[])
        defaults.update(kw)
        return classify.Verdict(**defaults)

    def test_1_3_openphish_match_ordering_never_drops_dedicated_host(self):
        """A dedicated OpenPhish host in any position among multi-tenant hits produces Level 3."""
        msg = EmailMessage()
        msg["From"] = "News <news@sender.test>"
        msg["To"] = "user@mailbox.test"
        msg["Subject"] = "Digest"
        msg.set_content("Links inside.")

        mt_entries = [
            {"host": "a-sub.pages.dev", "multi_tenant": True},
            {"host": "b-sub.pages.dev", "multi_tenant": True},
            {"host": "c-sub.pages.dev", "multi_tenant": True},
        ]
        ded_entry = {"host": "z-dedicated-phish.test", "multi_tenant": False}

        for entries in (
            [*mt_entries, ded_entry],
            [ded_entry, *mt_entries],
            [mt_entries[0], ded_entry, mt_entries[1], mt_entries[2]],
        ):
            with self.subTest(order=[e["host"] for e in entries]):
                sig = signals.rule_signals(
                    msg,
                    brands=(),
                    brand_domains={},
                    authserv="mx.mailbox.test",
                    public_intel={"openphish_hosts": entries},
                )
                # Dedicated bare host is NEVER masked by earlier multi-tenant entries; in Wave 3+
                # bare single-feed hosts route to Level-1 review while exact URL matches hit Level 3.
                self.assertEqual(sig["floor"], "review")
                self.assertIn("openphish_host", sig["signal_codes"])
                self.assertIn("openphish_multi_tenant_host", sig["signal_codes"])
                self.assertFalse(policy.is_high_confidence_hard(sig))

                sig_exact = signals.rule_signals(
                    msg,
                    brands=(),
                    brand_domains={},
                    authserv="mx.mailbox.test",
                    public_intel={
                        "openphish_hosts": entries,
                        "exact_url_matches": [
                            {"feed": "openphish_host", "host": "z-dedicated-phish.test", "threat_kind": "phishing"},
                        ],
                    },
                )
                self.assertEqual(sig_exact["floor"], "phishing")
                self.assertIn("public_intel_url_exact", sig_exact["signal_codes"])
                self.assertTrue(policy.is_high_confidence_hard(sig_exact))
                plan = policy.plan_action(
                    policy.decide(self._verdict(verdict="safe", confidence=0.95), sig_exact),
                    sig_exact,
                    target_folder=policy.DEFAULT_QUARANTINE_FOLDER,
                )
                self.assertEqual(plan.kind, "quarantine_move")
                self.assertEqual(plan.level, 3)

    def test_1_3_round_handoff_preserves_structured_openphish_entries(self):
        msg = EmailMessage()
        msg["From"] = "Sender <s@sender.test>"
        msg["To"] = "user@mailbox.test"
        msg["Subject"] = "Shared page"
        msg.set_content("See https://a-tenant.pages.dev/doc")
        view = round_handoff.build_independent_model_view(
            facts=features.sender_facts(msg),
            auth={"dmarc": "pass", "dkim": "pass"},
            signals={"floor": "review", "signal_codes": ["openphish_multi_tenant_host"]},
            payment={},
            links=[],
            pub_intel={
                "disposable_sender": False,
                "openphish_hosts": [
                    {"host": "a-tenant.pages.dev", "multi_tenant": True},
                ],
            },
        )
        pi_out = view.dossier["public_intel"]
        self.assertEqual(
            pi_out["openphish_hosts"],
            [{"host": "a-tenant.pages.dev", "multi_tenant": True}],
        )
        self.assertFalse(pi_out["hard_block"])

    def test_1_3_grounded_soft_public_intel_clearance_paired_sequences(self):
        """Soft public-intel hits clear ONLY with relevant affirmative proof; ungrounded/pivoted stay blocked."""
        auth_sig = {
            "floor": "review",
            "auth": {"dkim": "pass", "dmarc": "pass", "spf": "pass"},
            "signal_codes": ["disposable_email"],
            "facts": {"registrable_domain": "temp-mail.test", "from_domain": "temp-mail.test"},
        }
        inv_safe = {"verdict": "safe", "confidence": 0.93}

        # 1. Empty tool outcomes -> BLOCKED (no ungrounded clearance through Contract 3 or 4).
        r_empty = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=auth_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            pub_intel={"disposable_sender": True, "disposable_domain": "temp-mail.test"},
            tool_evidence={"tool_outcomes": []},
        )
        self.assertEqual(r_empty["outcome"], "keep_human")
        self.assertIn("public_intel_match", r_empty.get("blocked_reasons") or [r_empty["reason"]])

        # 2. Failed, inbound-only, or unrelated tool outcomes without Sent/two-way proof -> BLOCKED.
        for bad_outcome in (
            [{"tool": "get_thread_history", "status": "empty"}],
            [{"tool": "get_thread_history", "status": "failed"}],
            [{"tool": "get_passive_domain_intel", "status": "corroborated"}],
            [{"tool": "get_org_peer_history", "status": "corroborated"}],
            [{"tool": "get_sender_history", "status": "corroborated"}],
            [{"tool": "get_sender_history", "status": "observed"}],
            [{"tool": "query_web_entity", "status": "corroborated"}],
            [{"tool": "get_thread_history", "status": "observed"}],
        ):
            r_bad = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", signals=auth_sig,
                verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
                pub_intel={"disposable_sender": True, "disposable_domain": "temp-mail.test"},
                tool_evidence={"tool_outcomes": bad_outcome},
            )
            self.assertEqual(r_bad["outcome"], "keep_human", msg=f"should block for {bad_outcome}")
            self.assertEqual(r_bad.get("blocked_reason"), "public_intel_match")

        # 3a. User-initiated Sent solicitation proof + tool grounding -> CLEARS (Contract 4).
        r_sent_ok = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=auth_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            pub_intel={"disposable_sender": True, "disposable_domain": "temp-mail.test"},
            tool_evidence={
                "sent_solicitation_proof": True,
                "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
            },
        )
        self.assertEqual(r_sent_ok["outcome"], "soft_clear")

        # 3b. Exact-sender two-way history + tool grounding -> CLEARS (Contract 3).
        r_twoway_ok = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=auth_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
            pub_intel={"disposable_sender": True, "disposable_domain": "temp-mail.test"},
            tool_evidence={"tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
        )
        self.assertEqual(r_twoway_ok["outcome"], "soft_clear")

        # 4. Paired adversarial pivots: same Sent/two-way proof + credential or payment ask -> BLOCKED
        # (Contract 1 must NOT bypass soft public_intel when payment ask is present).
        for pivot_asks in ({"credentials": True}, {"payment": True}):
            r_pivot = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", signals=auth_sig,
                verdict_obj=self._verdict(asks_for=pivot_asks), payment={}, inv_result=inv_safe,
                relation={"in_n": 2, "out_n": 1, "in_junk": 0},
                pub_intel={"disposable_sender": True, "disposable_domain": "temp-mail.test"},
                tool_evidence={
                    "sent_solicitation_proof": True,
                    "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
                },
            )
            self.assertEqual(r_pivot["outcome"], "keep_human", msg=f"pivot {pivot_asks} must stay blocked")

        # 5. Compromised established vendor / hijacked Sent thread sending a NEW multi-tenant OpenPhish link
        # (absent from link_history) -> BLOCKED across Contracts 1, 2, 3, and 4!
        mt_sig = {
            "floor": "review",
            "auth": {"dkim": "pass", "dmarc": "pass", "spf": "pass"},
            "signal_codes": ["openphish_multi_tenant_host"],
            "facts": {"registrable_domain": "vendor.test", "from_domain": "vendor.test"},
        }
        for hijacked_asks, hijacked_ev in (
            ({}, {"tool_outcomes": [{"tool": "get_org_peer_history", "status": "corroborated"}]}),
            ({}, {"tool_outcomes": [{"tool": "get_thread_history", "status": "observed"}]}),
            (
                {"payment": True},
                {
                    "sent_solicitation_proof": True,
                    "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
                },
            ),
            (
                {},
                {
                    "sent_solicitation_proof": True,
                    "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
                },
            ),
        ):
            r_comp = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", signals=mt_sig,
                verdict_obj=self._verdict(asks_for=hijacked_asks), payment={}, inv_result=inv_safe,
                domain_relation={"dom": "vendor.test", "in_n": 15, "out_n": 4, "in_junk": 0},
                pub_intel={"openphish_hosts": [{"host": "phish-tenant.pages.dev", "multi_tenant": True}]},
                tool_evidence=hijacked_ev,
            )
            self.assertEqual(r_comp["outcome"], "keep_human")
            self.assertIn("public_intel_match", r_comp.get("blocked_reasons") or [])
            if not hijacked_asks:
                self.assertEqual(r_comp.get("blocked_reason"), "public_intel_match")

        # 6. Benign multi-tenant OpenPhish link present in link_history + affirmative grounding -> CLEARS.
        r_mt_ok = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=mt_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            link_history={"legit-tenant.pages.dev"},
            pub_intel={"openphish_hosts": [{"host": "legit-tenant.pages.dev", "multi_tenant": True}]},
            tool_evidence={"tool_outcomes": [{"tool": "get_thread_history", "status": "observed"}]},
        )
        self.assertEqual(r_mt_ok["outcome"], "soft_clear")

        # 6b. Single cold-inbound thread on disposable sender with fake out_n>=1 still blocked (Major 8: non-None blocked_reason).
        r_cold = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=auth_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            relation={"in_n": 1, "out_n": 1, "in_junk": 0},
            identity_ctx={"relationship_origin": "cold_inbound", "distinct_threads_n": 1},
            pub_intel={"disposable_sender": True, "disposable_domain": "temp-mail.test"},
            tool_evidence={"tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
        )
        self.assertEqual(r_cold["outcome"], "keep_human")
        self.assertEqual(r_cold.get("blocked_reason"), "public_intel_match")
        self.assertIn("public_intel_match", r_cold.get("blocked_reasons") or [])

        # 7. Exact malicious URL match & unclassified legacy matched=True -> ALWAYS BLOCKED
        # even with Sent proof AND matching link_history.
        sent_ev = {
            "sent_solicitation_proof": True,
            "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
        }
        exact_pi = {
            "exact_url_matches": [{"feed": "openphish_host", "host": "evil-phish.test", "threat_kind": "phishing"}],
        }
        self.assertTrue(public_intel.classify_public_intel(exact_pi)["hard_block"])
        for hard_pi in (exact_pi, {"matched": True}):
            r_hard = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", signals=mt_sig,
                verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
                link_history={"evil-phish.test"},
                pub_intel=hard_pi, tool_evidence=sent_ev,
            )
            self.assertEqual(r_hard["outcome"], "keep_human")
            self.assertEqual(r_hard["reason"], "public_intel_match")

        # 7b. Wave 3: Single-feed bare OpenPhish host is Level-1 soft review — blocked without
        # host-specific link_history even with Sent proof, clearable with link_history + grounding.
        bare_op_pi = {"openphish_hosts": [{"host": "evil-phish.test", "multi_tenant": False}]}
        r_bare_blocked = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=mt_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            pub_intel=bare_op_pi, tool_evidence=sent_ev,
        )
        self.assertEqual(r_bare_blocked["outcome"], "keep_human")
        self.assertEqual(r_bare_blocked.get("blocked_reason"), "public_intel_match")
        r_bare_ok = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=mt_sig,
            verdict_obj=self._verdict(), payment={}, inv_result=inv_safe,
            link_history={"evil-phish.test"},
            pub_intel=bare_op_pi, tool_evidence=sent_ev,
        )
        self.assertEqual(r_bare_ok["outcome"], "soft_clear")

        # 8. flag_investigation.evaluate_lowering keeps ungrounded disposable blocked, allows two-way.
        dec_ungrounded = flag_investigation.evaluate_lowering(
            report={"first": {"level": 1}}, sig=auth_sig, verdict=self._verdict(),
            payment={}, pub_intel={"disposable_sender": True},
        )
        self.assertFalse(dec_ungrounded.allowed)
        self.assertEqual(dec_ungrounded.blocked_reason, "public_intel_match")
        dec_twoway = flag_investigation.evaluate_lowering(
            report={"first": {"level": 1}}, sig=auth_sig, verdict=self._verdict(),
            payment={}, pub_intel={"disposable_sender": True},
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
        )
        self.assertTrue(dec_twoway.allowed)

    def test_1_4_brand_cleanup_case_merge_and_worker_isolation(self):
        self.assertNotIn("Kendrion", brand_domains.VERIFIED)
        self.assertIn("dhlpaket.de", brand_domains.VERIFIED["DHL"])
        self.assertIn("dpd.de", brand_domains.VERIFIED["DPD"])
        self.assertIn("ing.de", brand_domains.VERIFIED["ING"])
        self.assertIn("ing-diba.de", brand_domains.VERIFIED["ING"])

        merged = brand_domains.merge_brand_sets(
            {"PayPal": ("paypal.com",), "DHL": ("dhl.com",)},
            {"paypal": ("paypal.nl",), "dhl": ("dhlpaket.de",)},
        )
        self.assertEqual(set(merged.keys()), {"PayPal", "DHL"})
        self.assertEqual(merged["PayPal"], ("paypal.com", "paypal.nl"))
        self.assertEqual(merged["DHL"], ("dhl.com", "dhlpaket.de"))

        # Active set scoping: NL-only brand does not leak into a DE-only worker's brand_owners().
        nl_sets = brand_domains.load_brand_packs(("global", "nl"))
        de_sets = brand_domains.load_brand_packs(("global", "de"))
        self.assertEqual(signals.brand_owners("belastingdienst.nl", nl_sets), {"belastingdienst"})
        self.assertEqual(signals.brand_owners("belastingdienst.nl", de_sets), set())
        # Verified .brand TLDs still work for active brands in both workers.
        self.assertEqual(signals.brand_owners("registrar.amazon", de_sets), {"amazon"})

        # Symmetric foreign_brand anchor veto on DE-only worker:
        # Legitimate PostNL sender (in VERIFIED, absent from de_sets) linking via an approved
        # sister domain with postnl.nl anchor does not falsely treat its own domain as a foreign brand,
        # while a spoofed sender using a postnl.nl anchor stays hard suspicious.
        msg_postnl = EmailMessage()
        msg_postnl["From"] = "PostNL <noreply@postnl.nl>"
        msg_postnl["To"] = "user@mailbox.test"
        msg_postnl["Subject"] = "Pakketupdate"
        msg_postnl["Authentication-Results"] = (
            "mx.mailbox.test; dkim=pass header.d=postnl.nl; dmarc=pass header.from=postnl.nl"
        )
        msg_postnl.add_alternative(
            '<html><body><a href="https://track.postnl-partner.example/r/1">https://postnl.nl/track</a></body></html>',
            subtype="html",
        )
        sig_postnl = signals.rule_signals(
            msg_postnl,
            brands=tuple(de_sets.keys()),
            brand_domains=de_sets,
            authserv="mx.mailbox.test",
            trusted_sister_domains={("postnl.nl", "postnl-partner.example")},
        )
        self.assertEqual(sig_postnl["floor"], "safe")
        self.assertNotIn("link_text_mismatch", sig_postnl["signal_codes"])

        msg_spoof = EmailMessage()
        msg_spoof["From"] = "Delivery <notify@spoof-sender.example>"
        msg_spoof["To"] = "user@mailbox.test"
        msg_spoof["Subject"] = "Pakketupdate"
        msg_spoof["Authentication-Results"] = (
            "mx.mailbox.test; dkim=pass header.d=spoof-sender.example; dmarc=pass header.from=spoof-sender.example"
        )
        msg_spoof.add_alternative(
            '<html><body><a href="https://evil-dest.example/login">https://postnl.nl/track</a></body></html>',
            subtype="html",
        )
        sig_spoof = signals.rule_signals(
            msg_spoof,
            brands=tuple(de_sets.keys()),
            brand_domains=de_sets,
            authserv="mx.mailbox.test",
        )
        self.assertEqual(sig_spoof["floor"], "suspicious")
        self.assertIn("link_text_mismatch", sig_spoof["signal_codes"])

    def test_1_4_additive_mailbox_brands_config_and_opt_out(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "config"
            (cfg_dir / "mailboxes").mkdir(parents=True)
            (cfg_dir / "brands-custom.toml").write_text(
                '[brands]\n"CustomCo" = ["customco.test"]\n', encoding="utf-8",
            )
            inst_path = cfg_dir / "instance.toml"
            inst_path.write_text(
                '[instance]\nname = "test"\ntimezone = "UTC"\n\n'
                '[brands]\npacks = ["global"]\ncustom_file = "/config/brands-custom.toml"\n\n'
                '[mailboxes.primary]\naddress = "a@mailbox.test"\nrole = "operator"\n'
                'config = "mailboxes/primary.toml"\n',
                encoding="utf-8",
            )
            mb_path = cfg_dir / "mailboxes" / "primary.toml"
            mb_path.write_text(
                '[imap]\nhost = "imap.mailbox.test"\nmailbox = "a@mailbox.test"\npassword = "pw"\n'
                '[brands.domains]\n"LocalVendor" = ["localvendor.test"]\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}, clear=False):
                cfg_add = cfgmod.load_config(mb_path)
            self.assertIn("Amazon", cfg_add.brands.domains)
            self.assertIn("CustomCo", cfg_add.brands.domains)
            self.assertIn("LocalVendor", cfg_add.brands.domains)

            # Opt-out via replace_instance_packs = true drops instance packs & custom file.
            mb_path.write_text(
                '[imap]\nhost = "imap.mailbox.test"\nmailbox = "a@mailbox.test"\npassword = "pw"\n'
                '[brands]\nreplace_instance_packs = true\n'
                '[brands.domains]\n"LocalVendor" = ["localvendor.test"]\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}, clear=False):
                cfg_rep = cfgmod.load_config(mb_path)
            self.assertNotIn("Amazon", cfg_rep.brands.domains)
            self.assertNotIn("CustomCo", cfg_rep.brands.domains)
            self.assertEqual(cfg_rep.brands.domains, {"LocalVendor": ("localvendor.test",)})

    def test_1_5_raw_case_acronym_precision_and_obfuscation(self):
        # Benign title-case honorifics and common words must NOT match short all-caps acronyms.
        for text, brand in (
            ("Ing. Jan de Vries", "ING"),
            ("Ing. Jan de Vries — Factuur 2026-01", "ING"),
            ("Duo Piano Concert", "DUO"),
            ("Tui Bird Sanctuary", "TUI"),
            ("Ingrid van Dijk", "ING"),
        ):
            with self.subTest(benign=text, brand=brand):
                self.assertFalse(features.mentions_brand(text, (brand,)))

        # Uppercase, sentence-ending uppercase, domains, mixed-case/invisible obfuscation, and cued forms MUST match.
        for text, brand in (
            ("A message from ING.", "ING"),
            ("ING", "ING"),
            ("ing.nl", "ING"),
            ("Ing.nl", "ING"),
            ("ing.de", "ING"),
            ("Ing. Bank", "ING"),
            ("Ing. Klantenservice", "ING"),
            ("iNg Bank", "ING"),
            ("Ing Bank", "ING"),
            ("ing klantenservice", "ING"),
            ("ICS-card verify", "ICS"),
            ("ics-card verify", "ICS"),
            ("I\u200bng", "ING"),
            ("I\u200eNG", "ING"),
            ("\u0406ng", "ING"),  # Cyrillic capital I
            ("DUO Studiefinanciering", "DUO"),
            ("TUI", "TUI"),
            ("DHL", "DHL"),
            ("n26", "N26"),
        ):
            with self.subTest(match=text, brand=brand):
                self.assertTrue(features.mentions_brand(text, (brand,)))

    def test_1_2_ops_deduplicated_degradation_recovery_and_retry_on_notify_failure(self):
        sent: list[tuple[str, str, str]] = []
        fail_next = [False]

        class _Notifier:
            def send(self, recipient, text, *, txn_key=""):
                if fail_next[0]:
                    raise RuntimeError("matrix temporarily down")
                sent.append((recipient, text, txn_key))
                return "ev-1"

        row: dict = {}
        t0 = 1798000000.0
        degraded_out = json.dumps({
            "status": "failed",
            "feeds": {"openphish_host": {"status": "failed"}},
            "feed_health": {
                "openphish_host": {"state": "expired", "usable": False, "status": "failed"},
                "disposable_email": {"state": "fresh", "usable": True, "status": "ok"},
            },
        })
        # If notification delivery fails, degraded state is NOT marked sent -> next tick retries!
        fail_next[0] = True
        ev0 = ops.finish_public_intel_sync(row, degraded_out, 1, t0, notifier=_Notifier())
        self.assertEqual(ev0, [])
        self.assertNotIn("degraded_feeds", row)

        fail_next[0] = False
        ev1 = ops.finish_public_intel_sync(row, degraded_out, 1, t0 + 60, notifier=_Notifier())
        self.assertEqual(len(ev1), 1)
        self.assertEqual(ev1[0]["kind"], "degraded")
        self.assertEqual(ev1[0]["feed"], "openphish_host")

        # Repeat 6 hours later -> deduplicated (no duplicate alert within 24h).
        ev2 = ops.finish_public_intel_sync(row, degraded_out, 1, t0 + 6 * 3600, notifier=_Notifier())
        self.assertEqual(ev2, [])

        # Recovery -> emits single recovery notification and clears degraded state.
        fresh_out = json.dumps({
            "status": "ok",
            "feeds": {"openphish_host": {"status": "ok"}},
            "feed_health": {
                "openphish_host": {"state": "fresh", "usable": True, "status": "ok"},
                "disposable_email": {"state": "fresh", "usable": True, "status": "ok"},
            },
        })
        ev3 = ops.finish_public_intel_sync(row, fresh_out, 0, t0 + 12 * 3600, notifier=_Notifier())
        self.assertEqual(len(ev3), 1)
        self.assertEqual(ev3[0]["kind"], "recovered")
        self.assertNotIn("degraded_feeds", row)
        self.assertEqual(len(sent), 2)

        # Synthetic 'public_intel_sync' crash fallback clears and notifies recovery once rc==0 returns feed_health.
        crash_row: dict = {}
        ev_crash = ops.finish_public_intel_sync(crash_row, "traceback: fatal", 2, t0, notifier=_Notifier())
        self.assertEqual(len(ev_crash), 1)
        self.assertEqual(ev_crash[0]["feed"], "public_intel_sync")
        self.assertIn("public_intel_sync", crash_row.get("degraded_feeds", {}))
        ev_rec_crash = ops.finish_public_intel_sync(crash_row, fresh_out, 0, t0 + 3600, notifier=_Notifier())
        self.assertEqual(len(ev_rec_crash), 1)
        self.assertEqual(ev_rec_crash[0]["kind"], "recovered")
        self.assertEqual(ev_rec_crash[0]["feed"], "public_intel_sync")
        self.assertNotIn("degraded_feeds", crash_row)

        # Healthcheck stays 0 (non-fatal) when public-intel-sync has returncode=1.
        fake_jobs = {
            "public-intel-sync": {"interval": 21600, "timeout": 120},
            "digest": {"interval": 86400, "timeout": 120},
        }
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(ops, "STATE", Path(tmp)), \
                mock.patch.object(ops, "jobs", return_value=fake_jobs), \
                mock.patch("time.time", return_value=100):
            state = {"heartbeat": 100, "jobs": {n: {"returncode": 0} for n in fake_jobs}}
            state["jobs"]["public-intel-sync"]["returncode"] = 1
            ops.atomic(Path(tmp) / "scheduler.json", state)
            self.assertEqual(ops.healthcheck(), 0)

    def test_1_2_tactic_memory_feature_flag_gates_tool_prompt_and_learner(self):
        prompt_off = investigator.build_investigator_system_prompt("nonce123", tactic_memory_enabled=False)
        self.assertNotIn("search_tactic_memory", prompt_off)
        self.assertIn("at most 6 bounded tools", prompt_off)

        prompt_on = investigator.build_investigator_system_prompt("nonce123", tactic_memory_enabled=True)
        self.assertIn("search_tactic_memory", prompt_on)
        self.assertIn("at most 7 bounded tools", prompt_on)

        spec = importlib.util.spec_from_file_location("tactic_learn_tick_w1", ROOT / "scripts/tactic_learn_tick.py")
        tick_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(tick_mod)

        with tempfile.TemporaryDirectory() as td:
            inst_path = Path(td) / "instance.toml"
            inst_path.write_text(
                '[instance]\nname = "test"\ntimezone = "UTC"\n\n'
                '[features]\ntactic_memory = false\n\n'
                '[mailboxes.robin]\naddress = "robin@example.com"\nrole = "operator"\n'
                'config = "mailboxes/robin.toml"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}, clear=False):
                belt = investigator.ToolBelt(
                    None,
                    None,
                    mailbox="robin@example.com",
                    message_context={},
                    allowed_domains=set(),
                )
                self.assertFalse(belt._tactic_memory_enabled())
                res = belt.call("search_tactic_memory", {"query": "urgent gift card"})
                self.assertFalse(res.get("ok"))
                self.assertEqual(res.get("error"), "tactic_memory_disabled")
                self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "unavailable")

                with mock.patch.object(tick_mod.baseline, "resolve_dsn", side_effect=AssertionError("must not connect")):
                    self.assertEqual(tick_mod.main(), 0)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave1PublicIntelPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        migrate_schema(cls.admin, commit="test-v25-w1")

    def setUp(self):
        self.query("TRUNCATE dokimasia.public_threat_host, dokimasia.public_feed_sync RESTART IDENTITY CASCADE")

    def test_1_1_ttl_failure_preservation_legacy_last_seen_and_pruning(self):
        sync_mod = _load_sync_module()
        t_sync = datetime.now(timezone.utc)
        public_intel.replace_feed(
            self.admin,
            "openphish_host",
            ["phish-keep.test", "phish-drop.test"],
            sha256_hex=sha256(b"op1").hexdigest(),
        )
        public_intel.replace_feed(
            self.admin,
            "disposable_email",
            ["disp-keep.test"],
            sha256_hex=sha256(b"d1").hexdigest(),
        )

        # Record initial synced_at, then simulate repeated 6h sync failures.
        with self.admin.cursor() as cur:
            cur.execute("SELECT synced_at FROM dokimasia.public_feed_sync WHERE feed = 'openphish_host'")
            orig_synced_at = cur.fetchone()[0]

        res_fail = sync_mod.sync_all(self.admin, fetcher=mock.MagicMock(side_effect=OSError("offline")))
        self.assertEqual(res_fail["status"], "failed")
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT synced_at, item_count, status FROM dokimasia.public_feed_sync WHERE feed = 'openphish_host'"
            )
            after_synced_at, after_count, after_status = cur.fetchone()
        self.assertEqual(after_synced_at, orig_synced_at)
        self.assertEqual(after_count, 2)
        self.assertEqual(after_status, "failed")

        store = Store(self.admin.dsn)
        store.mailbox = "robin@example.com"
        try:
            # Before 72h TTL: failing_usable -> still matches!
            r_usable = public_intel.check_local(
                store, "disp-keep.test", ["phish-keep.test"],
                now=t_sync + timedelta(hours=48),
            )
            self.assertEqual(r_usable["feed_status"]["openphish_host"], "failing_usable")
            self.assertEqual(r_usable["openphish_hosts"], [{"host": "phish-keep.test", "multi_tenant": False}])
            self.assertTrue(r_usable["disposable_sender"])

            # Beyond 72h TTL (but within 14d disposable TTL): openphish expires, disposable stays usable!
            r_exp = public_intel.check_local(
                store, "disp-keep.test", ["phish-keep.test"],
                now=t_sync + timedelta(hours=73),
            )
            self.assertEqual(r_exp["feed_status"]["openphish_host"], "expired")
            self.assertEqual(r_exp["stale_feeds"], ["openphish_host"])
            self.assertEqual(r_exp["openphish_hosts"], [])
            self.assertTrue(r_exp["disposable_sender"])

            # Legacy transition: synced_at was overwritten to now(), but active last_seen is 80h old -> expires!
            with self.admin, self.admin.cursor() as cur:
                cur.execute(
                    "UPDATE dokimasia.public_feed_sync SET synced_at = now(), status = 'failed' WHERE feed = 'openphish_host'"
                )
                cur.execute(
                    "UPDATE dokimasia.public_threat_host SET last_seen = now() - interval '80 hours' WHERE feed = 'openphish_host'"
                )
            r_legacy = public_intel.check_local(store, "legit.test", ["phish-keep.test"])
            self.assertEqual(r_legacy["feed_status"]["openphish_host"], "expired")
            self.assertEqual(r_legacy["openphish_hosts"], [])

            # Disabled mode neutralizes retained rows completely.
            r_dis = public_intel.check_local(
                store, "disp-keep.test", ["phish-keep.test"], enabled=False,
            )
            self.assertTrue(r_dis["disabled"])
            self.assertFalse(r_dis["disposable_sender"])
            self.assertEqual(r_dis["openphish_hosts"], [])

            # Pruning spares active rows, recent (<30d) inactive rows, and other feeds, while removing >30d inactive rows.
            with self.admin, self.admin.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.public_threat_host(feed, host, first_seen, last_seen, active)
                    VALUES ('openphish_host', 'old-inactive.test', now() - interval '45 days', now() - interval '35 days', false),
                           ('openphish_host', 'recent-inactive.test', now() - interval '10 days', now() - interval '5 days', false),
                           ('disposable_email', 'old-other-feed.test', now() - interval '45 days', now() - interval '35 days', false)"""
                )
            rep = public_intel.replace_feed(
                self.admin, "openphish_host", ["phish-keep.test"], sha256_hex=sha256(b"op2").hexdigest(),
            )
            self.assertEqual(rep["pruned"], 1)
            with self.admin.cursor() as cur:
                cur.execute("SELECT feed, host, active FROM dokimasia.public_threat_host ORDER BY feed, host")
                remaining = cur.fetchall()
            hosts_left = {(f, h): a for f, h, a in remaining}
            self.assertNotIn(("openphish_host", "old-inactive.test"), hosts_left)
            self.assertIn(("openphish_host", "recent-inactive.test"), hosts_left)
            self.assertTrue(hosts_left[("openphish_host", "phish-keep.test")])
            self.assertIn(("disposable_email", "old-other-feed.test"), hosts_left)

            # Recovery: fresh openphish_host matches again.
            r_rec = public_intel.check_local(store, "legit.test", ["phish-keep.test"])
            self.assertEqual(r_rec["feed_status"]["openphish_host"], "fresh")
            self.assertEqual(r_rec["openphish_hosts"], [{"host": "phish-keep.test", "multi_tenant": False}])
        finally:
            store.close()

    def test_1_2_portal_reflects_feed_states_and_excludes_public_tactics_from_expiry(self):
        with self.admin, self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.public_feed_sync(feed, synced_at, item_count, sha256, status, detail)
                VALUES ('openphish_host', now() - interval '96 hours', 120, %s, 'ok', 'ok'),
                       ('public_tactics', now() - interval '120 days', 14, %s, 'ok', 'ok')""",
                ("a" * 64, "b" * 64),
            )
        cards_conn = db("dokimasia_cards")
        self.addCleanup(cards_conn.close)
        with tempfile.TemporaryDirectory() as td:
            inst_path = Path(td) / "instance.toml"
            inst_path.write_text(
                '[instance]\nname = "test"\ntimezone = "UTC"\n\n'
                '[features]\npublic_intel_feeds = true\n\n'
                '[mailboxes.robin]\naddress = "robin@example.com"\nrole = "operator"\n'
                'config = "mailboxes/robin.toml"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}, clear=False):
                stats = portal_read.statistics_overview(cards_conn, ["robin"])
                by_feed = {f["feed"]: f for f in stats["feeds"]}
                self.assertEqual(by_feed["openphish_host"]["state"], "expired")
                self.assertEqual(by_feed["disposable_email"]["state"], "never_synced")
                self.assertEqual(by_feed["public_tactics"]["state"], "fresh")
                html = portal_pages.statistics(stats, ["robin"], "")
                self.assertIn("Expired", html)
                self.assertIn("Not synced", html)

                # Failed 0-item public_tactics must report 'never_synced', never 'failing_usable'.
                with self.admin, self.admin.cursor() as cur:
                    cur.execute(
                        "UPDATE dokimasia.public_feed_sync SET status = 'failed', item_count = 0 WHERE feed = 'public_tactics'"
                    )
                stats_zero = portal_read.statistics_overview(cards_conn, ["robin"])
                by_feed_zero = {f["feed"]: f for f in stats_zero["feeds"]}
                self.assertEqual(by_feed_zero["public_tactics"]["state"], "never_synced")

                # SAVEPOINT protects subsequent statistics queries if inspect_feed_health hits a SQL error,
                # and fallback does not duplicate public_tactics.
                def _sql_boom(cur, **_kw):
                    cur.execute("SELECT 1 FROM dokimasia.nonexistent_table_for_savepoint_test")
                    return {}

                with mock.patch.object(public_intel, "inspect_feed_health", side_effect=_sql_boom):
                    stats_fb = portal_read.statistics_overview(cards_conn, ["robin"])
                feeds_fb = [f["feed"] for f in stats_fb["feeds"]]
                self.assertEqual(feeds_fb.count("public_tactics"), 1)
                self.assertIn("openphish_host", feeds_fb)
                self.assertIsInstance(stats_fb["memory"]["personal"], int)
                with cards_conn.cursor() as chk_cur:
                    chk_cur.execute("SELECT 1")
                    self.assertEqual(chk_cur.fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
