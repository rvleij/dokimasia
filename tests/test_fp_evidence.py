"""Synthetic, mailbox-local investigation replays. No live IMAP or model."""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
import json
import sqlite3
import unittest
from unittest.mock import MagicMock, patch

from dokimasia import card_intents, features, flag_investigation, investigation_evidence, investigator
from dokimasia import investigator_worker as worker, main, policy
from dokimasia.scoped_ledger import ScopedLedger
from tests.test_investigator_unit import _make_cfg
from tests.test_phase2_integration_pg import _make_mail, _verdict


class InvestigationEvidenceTests(unittest.TestCase):
    def setUp(self):
        cfg = _make_cfg()
        self.addr = "alice@supplier.example"
        self.cfg = replace(cfg, bills=replace(cfg.bills, trusted_senders=(self.addr,)))
        self.mid = "<invoice@supplier.example>"
        self.raw = _make_mail(12, message_id=self.mid,
                              body="https://pay.provider.example/payment\nhttps://other.example/help")
        self.msg = features.parse_message(self.raw)
        self.auth = features.auth_summary(self.msg, self.cfg.imap.authserv_id, main.own_domain(self.cfg))
        self.facts = features.sender_facts(self.msg)
        self.links = features.extract_links(self.msg, include_plain=True)
        self.sig = dict(auth=self.auth, facts=self.facts, trusted_bill=True, history_hits=1, sent_to=0,
                        floor="review", hits=[], hard=False, hard_hits=[], signal_codes=[],
                        learned_spam=False, rspamd_caught=False)
        self.verdict = _verdict(verdict="review", category="bill", payment_kind="routine_invoice",
                                asks_for={"payment": True}, bill={"amount": "24.99"})
        self.payment = dict(changed=False, uncertain=False, anchors=[], accounts=[],
                            unknown_accounts=[], anchor_status="missing", attachment_coverage=[])
        self.decision = policy.decide(self.verdict, self.sig)
        self.digest = sha256(self.raw).hexdigest()
        self.history = {"pay.provider.example", "unrelated.private.example"}

    def payload(self, **kw):
        args = dict(facts=self.facts, auth=self.auth, signals=self.sig, verdict=self.verdict,
                    payment=self.payment, decision=self.decision, links=self.links,
                    link_history=self.history, delivery_sha256=self.digest)
        return json.loads(json.dumps(worker.build_job_payload(**{**args, **kw})))

    def replay(self, payload, *, raw=None, human=False, cfg=None):
        job = dict(job_id=12, mailbox=self.cfg.imap.mailbox, uidvalidity=77, uid=12, message_id=self.mid,
                   gate_reasons=["human_requested" if human else "phase1_review"], phase1_level=1,
                   phase1_verdict="review", phase1_confidence=0.7, hold_alert=False, payload=payload)
        with (patch.object(worker, "_fetch_raw_peek_readonly", return_value=raw or self.raw),
              patch.object(investigator, "run_investigation",
                           return_value={"contract": {"outcome": "no_change"}}) as run):
            result = worker.process_one_job(MagicMock(), cfg or self.cfg, MagicMock(), job)
        self.assertEqual(result["status"], "completed")
        args = run.call_args.kwargs
        self.assertTrue(args["readonly_imap"])
        contract = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", inv_result={"verdict": "safe", "confidence": 0.96},
            **{key: args[key] for key in ("signals", "verdict_obj", "payment", "relation", "rdap_young",
                                          "pub_intel", "bill_warning", "links", "link_history")})
        return args, contract

    def human(self, changes=None, raw=None):
        meta = self.payload()["investigation_evidence"]
        ev = dict(self.sig, investigation_evidence=meta, effective_level=1, delivery_sha256=self.digest,
                  payment=self.payment, model_contact=dict(asks_for=self.verdict.asks_for,
                                                          payment_kind=self.verdict.payment_kind))
        ev.update(changes or {})
        mail = dict(from_addr=self.addr, from_domain="supplier.example", category="bill", verdict="review",
                    confidence=0.7, decision_evidence=json.dumps(ev))
        row = dict(mailbox=self.cfg.imap.mailbox, uid=12, uidvalidity=77, mid=self.mid)
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value.fetchone.side_effect = [{"ok": True}, mail]
        box = MagicMock()
        box.fetch_raw.return_value = raw or self.raw
        with (patch.object(card_intents, "_is_pg", return_value=True),
              patch.object(card_intents, "_locate", return_value=[12]),
              patch.object(card_intents, "_stamp"),
              patch.object(worker, "enqueue_job", return_value=12) as enqueue):
            result = card_intents._deep_investigate(conn, box, row, cfg=self.cfg, store=MagicMock(),
                                                    enqueue_investigator=main._enqueue_human_investigation)
        self.assertEqual(result, "applied")
        box.select.assert_called_with("INBOX", readonly=True)
        return enqueue.call_args.kwargs["payload"]

    def test_scoped_history_only_authenticated_earlier_same_sender_current_links(self):
        store = ScopedLedger()
        store.mailbox = self.cfg.imap.mailbox
        store.db = sqlite3.connect(":memory:")
        self.addCleanup(store.db.close)
        store.db.row_factory = sqlite3.Row
        store.db.execute("CREATE TABLE mail(mailbox, from_addr, status, verdict, message_id, first_seen, decision_evidence)")
        for box, addr, mid, dmarc, host in (
            (store.mailbox, self.addr, "old", "pass", "pay.provider.example"),
            (store.mailbox, self.addr, "older", "pass", "private.example"),
            ("other@example.org", self.addr, "wrong-box", "pass", "other.example"),
            (store.mailbox, "bob@supplier.example", "wrong-sender", "pass", "other.example"),
            (store.mailbox, self.addr, self.mid, "pass", "other.example"),
            (store.mailbox, self.addr, "no-auth", "none", "other.example"),
        ):
            ev = dict(effective_level=0, hard=False, display_risk={"auth": {"dmarc": dmarc}}, shape_link_hosts=[host])
            store.db.execute("INSERT INTO mail VALUES(?,?,'classified','safe',?,1,?)", (box, addr, mid, json.dumps(ev)))
        payload = self.payload(link_history=store.shape_link_history(self.addr, self.mid))
        self.assertEqual(investigation_evidence.link_history(payload), {"pay.provider.example"})
        self.assertNotIn("private.example", json.dumps(payload))
        self.assertNotIn("@", json.dumps(payload["investigation_evidence"]))
        self.assertIsNone(investigation_evidence.link_history(self.payload(link_history=None)))

    def test_inline_automatic_and_human_replay(self):
        for history, expected in ((self.history, "soft_clear"), (set(), "keep_human")):
            with self.subTest(history=history):
                self.history = history
                report, proof = flag_investigation.investigate(
                    MagicMock(), uid=12, validity=77, msg=self.msg, facts=self.facts, sig=self.sig,
                    decision=self.decision, verdict=self.verdict, relation=None, payment=self.payment, vt=[],
                    message_id=self.mid, attachments=[], verify_floor=lambda: True, authserv="mail.example.org",
                    own_domain=main.own_domain(self.cfg), allow_dns=False, allow_rdap=False,
                    ai_reviewer=lambda _: {"verdict": "legitiem", "confidence": 0.95},
                    link_history=history, current_links=self.links)
                self.assertEqual(bool(proof), expected == "soft_clear", report)
                for human, payload in ((False, self.payload()), (True, self.human())):
                    args, result = self.replay(payload, human=human)
                    self.assertEqual(result["outcome"], expected, result)
                    self.assertTrue(args["signals"]["trusted_bill"])
                    self.assertEqual(args["signals"]["history_hits"], 1)
                    self.assertEqual(args["verdict_obj"].asks_for, self.verdict.asks_for)
                    self.assertEqual(args["verdict_obj"].payment_kind, "routine_invoice")
                    self.assertTrue(args["payment"]["has_invoice_data"])
                    self.assertTrue(args["verdict_obj"].shape_requests_complete)

    def test_upgrade_corroboration_requires_matching_delivery_on_replay(self):
        evidence = {"signal_codes": ["brand_mismatch"]}
        bound = self.human(evidence)
        for payload, raw, expected in (
            (bound, self.raw, "move_review"),
            (bound, self.raw + b"Different", "flag_only"),
            (self.human(dict(evidence, delivery_sha256="wrong")), self.raw, "flag_only"),
            (self.human(dict(evidence, delivery_sha256=None)), self.raw, "flag_only"),
            (self.human({"signal_codes": {"brand_mismatch": False}}), self.raw, "flag_only"),
            (self.human({"payment": dict(self.payment, changed="false")}), self.raw, "flag_only"),
        ):
            args, _ = self.replay(payload, raw=raw, human=True)
            contract = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", inv_result={"verdict": "phishing", "confidence": .96},
                signals=args["signals"], verdict_obj=args["verdict_obj"], payment=args["payment"])
            self.assertEqual(contract["target_level"], 3)
            self.assertEqual(contract["target_action"], expected)
            # The writer has the original payload, but no access to the
            # refetched bytes that invalidated the investigator's evidence.
            row = dict(outbox_id=3, uidvalidity=77, uid=12, message_id=self.mid,
                       gate_reasons=["human_requested"], phase1_level=1, payload=payload,
                       outcome="upgrade", target_action=expected, target_level=3, target_colour="red")
            with patch.object(worker, "_update_mail_evidence") as save:
                worker._apply_outbox_row(MagicMock(), self.cfg, None, self.cfg.imap.mailbox,
                                         row, "AI Quarantine", {})
            patch_data = save.call_args.args[-1]
            self.assertEqual(patch_data["target_action"], expected)
            self.assertEqual(patch_data["upgrade_basis"], contract["upgrade_basis"])

    def test_new_sibling_payment_destination_is_not_the_previous_host(self):
        self.raw = _make_mail(12, message_id=self.mid,
                              body="https://pay.provider.org/payment\nhttps://new.provider.org/payment")
        self.msg = features.parse_message(self.raw)
        self.digest = sha256(self.raw).hexdigest()
        self.links = features.extract_links(self.msg, include_plain=True)
        self.history = {"pay.provider.org"}
        for human, payload in ((False, self.payload()), (True, self.human())):
            args, result = self.replay(payload, human=human)
            self.assertEqual(args["link_history"], self.history)
            self.assertEqual(result["blocked_reason"], "external_payment_link")

    def test_human_missing_evidence_and_changed_message_cannot_lower(self):
        for change in ({"investigation_evidence": {}}, {"model_contact": {}}, {"payment": {}},
                       {"payment": dict(self.payment, accounts=[{"source": "received_attachment"}])},
                       {"delivery_sha256": "0"*64}):
            args, result = self.replay(self.human(change), human=True)
            self.assertTrue(args["signals"]["inspection_incomplete"])
            self.assertEqual(result["outcome"], "keep_human")
        _, result = self.replay(self.payload(), raw=self.raw + b"changed")
        self.assertEqual(result["reason"], "inspection_incomplete")
        changed_edge = replace(self.cfg, imap=replace(self.cfg.imap, authserv_id="different.example.org"))
        _, result = self.replay(self.payload(), cfg=changed_edge)
        self.assertEqual(result["reason"], "inspection_incomplete")

    def test_manual_anomaly_coverage_and_original_asks_survive(self):
        for changes in ({"bill_warning_code": "amount_outlier"}, {"signal_codes": ["rdap_young"]},
                        {"public_intel": {"disposable_sender": True}},
                        {"payment": dict(self.payment, attachment_coverage=[{"status": "invalid"}])},
                        {"model_contact": dict(asks_for=dict(self.verdict.asks_for, off_channel=True),
                                               payment_kind="routine_invoice")}):
            _, result = self.replay(self.human(changes), human=True)
            self.assertEqual(result["outcome"], "keep_human", changes)

    def test_truncation_or_legacy_manual_snapshot_never_proves_safety(self):
        for payload in (
            self.payload(links=self.links * 13),
            self.payload(links=[{"href": "https://example.org/" + "x"*300 + "/payment"}]),
            self.payload(payment=dict(self.payment, attachment_coverage=[{"status": "ok"}]*10 + [{"status": "invalid"}])),
            self.payload(signals=dict(self.sig, signal_codes=["other"]*20 + ["personal_domain_lookalike"])),
            dict(self.payload(), version=1, investigation_evidence=None),
        ):
            _, result = self.replay(payload, human=True)
            self.assertEqual(result["reason"], "inspection_incomplete")

    def test_config_revocation_and_suffix_collisions(self):
        for sender in ("notalice@supplier.example", "alice@othersupplier.example", "alice@supplier.example.invalid"):
            self.assertFalse(investigation_evidence.configured_bill_sender(self.cfg, sender))
        args, result = self.replay(self.payload(), cfg=_make_cfg())
        self.assertFalse(args["signals"]["trusted_bill"])
        self.assertIn("ai_lowering_evaluated", result["evidence_routes"])
        ungrounded = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={"tools_called": []},
            **{key: args[key] for key in ("signals", "verdict_obj", "payment", "relation", "rdap_young",
                                          "pub_intel", "bill_warning", "links", "link_history")},
        )
        self.assertEqual(ungrounded["outcome"], "keep_human")
        self.assertIn("payment_request_unknown_sender", ungrounded["blocked_reasons"])

    def test_non_payment_newsletter_with_many_links_and_long_tracking_urls_stays_complete(self):
        # Non-payment mail (newsletter/notification) with 40 links, >300-char ESP tracking URLs,
        # and 100-char anchor texts: Phase-1 already ran full rule_signals on the raw message and
        # lowering does not inspect payload['links'], so snapshot display clipping must NOT set
        # inspection_incomplete.
        non_pay_verdict = _verdict(
            verdict="review", category="newsletter", payment_kind="none",
            asks_for={}, bill={},
        )
        long_href = "https://u123.ct.sendgrid.net/uni/ls/click?upn=" + ("a" * 380)
        long_anchor = "Read our full seasonal newsletter guide and store schedule update for members this week"
        self.assertGreater(len(long_anchor), 80)
        self.assertLessEqual(len(long_anchor), 120)
        many_links = [
            {"href": long_href, "anchor": long_anchor},
            *[{"href": f"https://supplier.example/p/{i}", "anchor": f"Item {i}"} for i in range(39)],
        ]
        # Works both with default LINK_LIMIT=25 AND with configured max_links=50.
        for max_links_arg in (None, 50):
            with self.subTest(max_links=max_links_arg):
                pl = self.payload(
                    verdict=non_pay_verdict,
                    links=many_links,
                    max_links=max_links_arg,
                )
                self.assertFalse(pl.get("inspection_incomplete", False))
                args, _ = self.replay(pl)
                self.assertFalse(args["signals"].get("inspection_incomplete", False))

    def test_payment_mail_honors_configured_max_links_50_and_catches_tail_external_payment_link(self):
        # 40-link bill with configured limits.max_links=50 and 100-char anchor:
        # routine links (all on own domain or known history) stay complete and clear.
        cfg50 = replace(self.cfg, limits=replace(self.cfg.limits, max_links=50))
        anchor_100 = "A" * 100
        benign_links = [
            {"href": "https://pay.provider.example/payment", "anchor": anchor_100},
            *[{"href": f"https://supplier.example/info/{i}", "anchor": f"Link {i}"} for i in range(39)],
        ]
        pl_ok = self.payload(links=benign_links, max_links=cfg50.limits.max_links)
        self.assertFalse(pl_ok.get("inspection_incomplete", False))
        self.assertEqual(len(pl_ok["links"]), 40)
        args_ok, result_ok = self.replay(pl_ok, cfg=cfg50)
        self.assertFalse(args_ok["signals"].get("inspection_incomplete", False))
        self.assertEqual(result_ok["outcome"], "soft_clear")

        # Paired adversarial pivot: 38th link points to an unknown external payment checkout -> BLOCKED!
        evil_links = list(benign_links)
        evil_links[37] = {"href": "https://evil-checkout.example/payment", "anchor": "Pay invoice"}
        pl_evil = self.payload(links=evil_links, max_links=cfg50.limits.max_links)
        self.assertFalse(pl_evil.get("inspection_incomplete", False))
        _, result_evil = self.replay(pl_evil, cfg=cfg50)
        self.assertEqual(result_evil["outcome"], "keep_human")
        self.assertEqual(result_evil["blocked_reason"], "external_payment_link")

        # Over-limit (51 links when max_links=50) on a payment mail STILL fails closed with explicit reason.
        over_links = benign_links + [
            {"href": f"https://supplier.example/extra/{i}", "anchor": "Extra"} for i in range(11)
        ]
        pl_over = self.payload(links=over_links, max_links=cfg50.limits.max_links)
        self.assertTrue(pl_over.get("inspection_incomplete"))
        self.assertIn("payment_links_clipped", pl_over.get("inspection_incomplete_reasons", []))
        _, result_over = self.replay(pl_over, cfg=cfg50)
        self.assertEqual(result_over["reason"], "inspection_incomplete")

    def test_incomplete_reasons_traced_and_rendered_in_diagnostics(self):
        from dokimasia import analysis_schema, diagnostics_pages, i18n, telemetry

        pl = self.payload(links=[{"href": "https://example.org/" + "x" * 300 + "/payment"}])
        self.assertEqual(pl.get("inspection_incomplete_reasons"), ["payment_link_text_clipped"])
        with telemetry.capture() as events:
            self.replay(pl, human=True)
        insp = [e for e in events if e.get("stage") == "check" and e["metrics"].get("name") == "investigator_inspection"]
        self.assertEqual(len(insp), 1)
        self.assertEqual(insp[0]["metrics"].get("incomplete_reasons"), ["payment_link_text_clipped"])
        # Verify analysis_schema preserves all defined incomplete_reasons and diagnostics renders them in en/nl/de
        for code in sorted(analysis_schema.ENUMS["incomplete_reasons"]):
            cleaned = analysis_schema.metrics({"incomplete_reasons": [code]})
            self.assertEqual(cleaned["incomplete_reasons"], [code])
        for lang in ("en", "nl", "de"):
            with i18n.use_language(lang):
                rendered = diagnostics_pages._event_facts(insp[0])
                self.assertIn("URL", rendered)
                self.assertNotIn("payment_link_text_clipped", rendered)

