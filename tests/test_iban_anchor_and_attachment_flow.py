"""Unit tests & paired synthetic sequences for aligned-DKIM IBAN anchoring,
benign vs blocking attachment coverage, web-verify prompt gating, and routine_payment doubt-gate suppression.
"""
from __future__ import annotations

from email.message import EmailMessage
import unittest
from unittest.mock import patch

from dokimasia import (
    attachment_channel,
    attachment_text,
    bills,
    classify,
    decision_explanation,
    diagnostics,
    escalation,
    features,
    flag_investigation,
    intake_trace,
    investigation_evidence,
    investigator,
    investigator_worker,
    signals,
    telemetry,
)


EDGE = "mail.example.com"
IBAN_VENDOR = "NL02ABNA0123456789"
IBAN_ATTACKER = "NL20INGB0001234567"


def _make_msg(
    *,
    from_hdr: str = "Billing <billing@vendor.example>",
    subject: str = "Invoice 2026-01",
    body: str = f"Please pay EUR 120,00 to {IBAN_VENDOR}.",
    auth: str | None = None,
    extra_auth: tuple[str, ...] = (),
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = "alice@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = "<seq@vendor.example>"
    if auth is not None:
        msg["Authentication-Results"] = auth
    for header in extra_auth:
        msg.add_header("Authentication-Results", header)
    msg.set_content(body)
    return msg


def _bill_verdict(
    *,
    verdict: str = "safe",
    confidence: float = 0.96,
    payment: bool = True,
    credentials: bool = False,
    personal_data: bool = False,
    off_channel: bool = False,
    payment_kind: str = "routine_invoice",
    iban: str = IBAN_VENDOR,
) -> classify.Verdict:
    return classify.Verdict(
        verdict=verdict,
        confidence=confidence,
        category="bill",
        reasons=["Routine invoice"],
        asks_for={
            "credentials": credentials,
            "payment": payment,
            "personal_data": personal_data,
            "attachment_open": False,
            "paid_service": False,
            "third_party_referral": False,
            "off_channel": off_channel,
        },
        bill={"payee": "Vendor", "amount": "120.00", "currency": "EUR", "iban": iban},
        payment_kind=payment_kind,
        shape_requests_complete=True,
    )


class DkimAlignedAndAuthCompatTests(unittest.TestCase):
    def test_aligned_header_d_and_subdomain(self):
        msg = _make_msg(
            from_hdr="Billing <billing@vendor.example.org>",
            auth=f"{EDGE}; spf=pass; dkim=pass header.d=mail.vendor.example.org; dmarc=none",
        )
        summary = features.auth_summary(msg, EDGE)
        self.assertEqual(summary["dkim"], "pass")
        self.assertEqual(summary["dmarc"], "none")
        self.assertTrue(summary["dkim_aligned"])
        diag = features.auth_diagnostics(msg, EDGE, summary)
        self.assertTrue(diag["dkim_aligned"])
        snap = decision_explanation.risk_snapshot({"auth": summary}, {})
        self.assertTrue(snap["auth"].get("dkim_aligned"))

        # Unknown suffixes (.example) stay exact-match only and fail closed on subdomains.
        exact_unknown = _make_msg(
            from_hdr="Billing <billing@vendor.example>",
            auth=f"{EDGE}; spf=pass; dkim=pass header.d=vendor.example; dmarc=none",
        )
        self.assertTrue(features.auth_summary(exact_unknown, EDGE)["dkim_aligned"])
        sub_unknown = _make_msg(
            from_hdr="Billing <billing@vendor.example>",
            auth=f"{EDGE}; spf=pass; dkim=pass header.d=mail.vendor.example; dmarc=none",
        )
        self.assertFalse(features.auth_summary(sub_unknown, EDGE)["dkim_aligned"])

    def test_aligned_gmail_header_i_without_header_d(self):
        msg = _make_msg(
            auth=f"{EDGE}; spf=none; dkim=pass header.i=@vendor.example; dmarc=none",
        )
        edge = features.trusted_auth_results(msg, EDGE)
        self.assertTrue(edge.dkim_aligned)

    def test_multi_signature_aligned_plus_esp_passes(self):
        msg = _make_msg(
            auth=(
                f"{EDGE}; spf=pass; "
                "dkim=pass header.d=flowmailer.net header.s=s1; "
                "dkim=pass header.d=vendor.example header.s=fm3; "
                "dmarc=none"
            ),
        )
        self.assertTrue(features.auth_summary(msg, EDGE)["dkim_aligned"])

    def test_unaligned_esp_and_conflicting_d_i_fail_closed(self):
        for auth in (
            f"{EDGE}; spf=pass; dkim=pass header.d=esp-sender.example; dmarc=none",
            f"{EDGE}; spf=pass; dkim=pass header.i=@esp-sender.example; dmarc=none",
            f"{EDGE}; spf=pass; dkim=pass header.d=vendor.example header.i=@other.example; dmarc=none",
            f"{EDGE}; spf=pass; dkim=pass header.d=vendor.example header.d=other.example; dmarc=none",
            f"{EDGE}; spf=pass; dkim=pass; dmarc=none",
            f'{EDGE}; spf=pass; dkim=pass smtp.mailfrom="x header.d=vendor.example"; dmarc=none',
            f"{EDGE}; spf=pass; dkim=pass (header.d=vendor.example); dmarc=none",
        ):
            with self.subTest(auth=auth):
                msg = _make_msg(auth=auth)
                self.assertFalse(features.auth_summary(msg, EDGE)["dkim_aligned"])

    def test_duplicate_edge_stamp_fails_closed(self):
        msg = _make_msg(
            auth=f"{EDGE}; dkim=pass header.d=vendor.example; dmarc=none",
            extra_auth=(f"{EDGE}; dkim=fail; dmarc=none",),
        )
        self.assertFalse(features.auth_summary(msg, EDGE)["dkim_aligned"])

    def test_private_psl_isolation(self):
        msg = _make_msg(
            from_hdr="User <a@alice.github.io>",
            auth=f"{EDGE}; dkim=pass header.d=bob.github.io; dmarc=none",
        )
        self.assertFalse(features.auth_summary(msg, EDGE)["dkim_aligned"])

    def test_auth_matches_legacy_replay_compat(self):
        legacy = {
            "spf": "pass", "dkim": "pass", "dmarc": "none",
            "stamped": True, "local_submission": False, "local_mta_injected": False,
        }
        new_true = {**legacy, "dkim_aligned": True}
        new_false = {**legacy, "dkim_aligned": False}
        self.assertTrue(investigation_evidence.auth_matches(legacy, new_true))
        self.assertTrue(investigation_evidence.auth_matches(new_false, legacy))
        self.assertFalse(investigation_evidence.auth_matches(new_true, new_false))
        self.assertFalse(investigation_evidence.auth_matches({**legacy, "dmarc": "fail"}, new_true))
        self.assertFalse(investigation_evidence.auth_matches({**legacy, "extra": True}, new_true))


class AttachmentCoverageSemanticsTests(unittest.TestCase):
    def test_risky_extensions_parity_and_bucket_classification(self):
        self.assertEqual(
            {ext.lstrip(".") for ext in features.RISKY_EXT},
            attachment_channel.RISKY_EXTENSIONS,
        )
        for mime, ext, expected in (
            ("text/html", "html", "risky"),
            ("application/javascript", "js", "risky"),
            ("application/x-msdownload", "exe", "risky"),
            ("application/octet-stream", "lnk", "risky"),
            ("application/pkcs7-signature", "p7s", "signature"),
            ("application/zip", "zip", "archive"),
            ("application/msword", "doc", "office"),
            ("message/rfc822", "eml", "message"),
            ("application/xml", "xml", "other"),
            ("text/csv", "csv", "text"),
            ("image/gif", "gif", "image"),
            ("audio/mpeg", "mp3", "audio_video"),
        ):
            with self.subTest(mime=mime, ext=ext):
                self.assertEqual(attachment_text._unsupported_bucket(mime, ext), expected)

    def test_benign_vs_blocking_coverage_helpers(self):
        for bucket in attachment_channel.BENIGN_UNSUPPORTED_BUCKETS:
            entry = {"status": "unsupported", "mime_bucket": bucket}
            self.assertFalse(attachment_channel.is_blocking_coverage_entry(entry))
        for bucket in attachment_channel.BLOCKING_UNSUPPORTED_BUCKETS:
            entry = {"status": "unsupported", "mime_bucket": bucket}
            self.assertTrue(attachment_channel.is_blocking_coverage_entry(entry))
        # Missing / unknown bucket and operational failures always fail closed.
        for entry in (
            {"status": "unsupported"},
            {"status": "unsupported", "mime_bucket": "unknown"},
            {"status": "encrypted"},
            {"status": "timeout"},
            {"status": "ocr_timeout"},
            {"status": "limit"},
            {"status": "invalid"},
            {"status": "disabled"},
            {"status": "sandbox_failed"},
        ):
            with self.subTest(entry=entry):
                self.assertTrue(attachment_channel.is_blocking_coverage_entry(entry))

    def test_build_job_payload_preserves_allowlisted_mime_bucket(self):
        pay = {
            "changed": False, "anchor_status": "missing", "uncertain": False,
            "accounts": [], "unknown_accounts": [], "anchors": [],
            "attachment_coverage": [
                {"status": "ok"},
                {"status": "unsupported", "mime_bucket": "other"},
                {"status": "unsupported", "mime_bucket": "risky"},
                {"status": "unsupported", "mime_bucket": "bogus_secret"},
            ],
        }
        payload = investigator_worker.build_job_payload(
            facts={"from_addr": "a@vendor.example", "from_domain": "vendor.example",
                   "registrable_domain": "vendor.example"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "none", "dkim_aligned": True},
            signals={"floor": "safe", "hard": False, "signal_codes": []},
            verdict=_bill_verdict(),
            decision=type("D", (), {"level": 1, "action": "flag_only", "colour": "yellow", "reasons": []})(),
            links=[], attachments=[], payment=pay,
        )
        cov = payload["payment"]["attachment_coverage"]
        self.assertEqual(cov, [
            {"status": "ok"},
            {"status": "unsupported", "mime_bucket": "other"},
            {"status": "unsupported", "mime_bucket": "risky"},
            {"status": "unsupported"},
        ])

    def test_intake_trace_and_diagnostics_markdown_omit_benign_unsupported_gaps(self):
        benign_cov = [{"status": "ok"}, {"status": "unsupported", "mime_bucket": "other"}]
        with telemetry.capture() as events:
            intake_trace.attachment_coverage(benign_cov, {})
        att_ev = [e for e in events if e["metrics"].get("name") == "attachment_coverage"][-1]
        self.assertEqual((att_ev["outcome"], att_ev["metrics"]["reason"]), ("no_match", "inspection_complete"))

        blocking_cov = [{"status": "ok"}, {"status": "unsupported", "mime_bucket": "archive"}]
        with telemetry.capture() as events:
            intake_trace.attachment_coverage(blocking_cov, {})
        att_ev2 = [e for e in events if e["metrics"].get("name") == "attachment_coverage"][-1]
        self.assertEqual((att_ev2["outcome"], att_ev2["metrics"]["reason"]), ("insufficient_evidence", "inspection_incomplete"))

        runs = [{
            "kind": "initial", "trigger": "live", "outcome": "review",
            "offset_ms": 0, "duration_ms": 50, "version": "2026.12.13", "attempt": 1,
            "trace": [],
            "events": [
                {"offset_ms": 1, "stage": "attachment", "outcome": "unsupported", "duration_ms": 0,
                 "metrics": {"attachment_no": 1, "kind": "other", "mime_bucket": "other"}},
                {"offset_ms": 2, "stage": "attachment", "outcome": "unsupported", "duration_ms": 0,
                 "metrics": {"attachment_no": 2, "kind": "other", "mime_bucket": "archive"}},
                {"offset_ms": 3, "stage": "attachment", "outcome": "unsupported", "duration_ms": 0,
                 "metrics": {"attachment_no": 3, "kind": "other"}},
            ],
        }]
        md = diagnostics._markdown(runs, partial=False)
        gap_section = md.split("### Errors and coverage gaps", 1)[1]
        self.assertEqual(gap_section.count("attachment: unsupported"), 2)

        md_clean = diagnostics._markdown([{
            **runs[0],
            "events": [runs[0]["events"][0]],
        }], partial=False)
        self.assertIn("None recorded.", md_clean.split("### Errors and coverage gaps", 1)[1])


class PromptAndDoubtGateImprovementsTests(unittest.TestCase):
    def test_verify_sender_website_iban_gated_on_dmarc_pass_while_search_kept(self):
        pay = {
            "changed": False, "anchor_status": "missing", "uncertain": False,
            "accounts": [{"iban": IBAN_VENDOR, "quoted": False}],
            "unknown_accounts": [IBAN_VENDOR], "anchors": [],
        }
        self.assertEqual(
            investigator._exposable_unverified_ibans(pay, auth={"dmarc": "none", "dkim": "pass"}),
            [],
        )
        self.assertEqual(
            investigator._exposable_unverified_ibans(pay, auth={"dmarc": "pass", "dkim": "pass"}),
            [IBAN_VENDOR],
        )

        captured_prompts: list[list[dict[str, str]]] = []

        def fake_transport(messages, _cfg):
            if len(messages) == 2:
                captured_prompts.append(messages)
            return {
                "action": "final", "verdict": "safe", "confidence": 0.92,
                "pivot_detected": False, "solicitation_verified": False,
                "summary": "Done", "reasoning": ["Check"], "evidence_refs": [],
            }

        cfg = type("Cfg", (), {
            "imap": type("Imap", (), {"mailbox": "alice@example.org"})(),
            "llm": type("Llm", (), {"model": "m", "base_url": "http://127.0.0.1", "key_env": "K",
                                    "timeout": 5, "max_body_chars": 4000, "max_tokens": 0,
                                    "reasoning_effort": "", "temperature": 0.0})(),
            "investigator_llm": None,
            "folders": None,
        })()
        common_kwargs = dict(
            cfg=cfg, store=None, box=None, mailbox="alice@example.org",
            facts={"from_addr": "billing@vendor.example", "from_domain": "vendor.example",
                   "registrable_domain": "vendor.example"},
            signals={"floor": "review", "hard": False, "signal_codes": []},
            verdict_obj=_bill_verdict(),
            decision=type("D", (), {"level": 1, "action": "flag_only", "colour": "yellow", "reasons": []})(),
            body=f"Pay to {IBAN_VENDOR}", payment=pay, doubt_reasons=["unanchored_or_changed_iban"],
            web_search_cfg={"allow_canonical_domain_fetch": True, "provider": "brave", "api_key_env": "BRAVE_KEY"},
            transport=fake_transport,
        )
        with patch.dict("os.environ", {"BRAVE_KEY": "test-key"}):
            investigator.run_investigation(auth={"spf": "pass", "dkim": "pass", "dmarc": "none"}, **common_kwargs)
            investigator.run_investigation(auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"}, **common_kwargs)

        sys_none, user_none = captured_prompts[0][0]["content"], captured_prompts[0][1]["content"]
        self.assertNotIn("verify_sender_website_iban", sys_none)
        self.assertNotIn("unverified_iban_refs", user_none)
        self.assertNotIn("unverified_ibans", user_none)
        self.assertIn("query_web_entity", sys_none)

        sys_pass, user_pass = captured_prompts[1][0]["content"], captured_prompts[1][1]["content"]
        self.assertIn("verify_sender_website_iban", sys_pass)
        self.assertIn("unverified_iban_refs", user_pass)
        self.assertNotIn("unverified_ibans", user_pass)

    def test_doubt_gate_suppresses_routine_payment_only_at_level_zero(self):
        v_pay = _bill_verdict()
        d0 = type("D", (), {"level": 0, "action": "none"})()
        d1 = type("D", (), {"level": 1, "action": "flag_only"})()
        pay_ok = {
            "changed": False, "anchor_status": "verified", "uncertain": False,
            "accounts": [{"iban": IBAN_VENDOR, "quoted": False}],
            "unknown_accounts": [], "anchors": [IBAN_VENDOR],
        }
        with telemetry.capture() as events:
            gate = investigator.evaluate_doubt_gate(
                verdict=v_pay,
                signals={"floor": "safe", "hard": False, "routine_payment": True},
                decision=d0,
                identity_ctx={"maturity_tier": "inbound_only"},
                payment=pay_ok,
                mailbox_surprise={"high_surprise": True, "surprise_asks": ["payment"]},
            )
        self.assertFalse(gate["investigate"])
        self.assertEqual(gate["reasons"], [])
        self.assertEqual(
            [e["metrics"]["reason"] for e in events if e["metrics"].get("name") == "gate_non_mature_ask"][-1],
            "routine_billing",
        )
        self.assertEqual(
            [e["metrics"]["reason"] for e in events if e["metrics"].get("name") == "gate_mailbox_surprise"][-1],
            "routine_billing",
        )

        # Non-payment sensitive ask, level >= 1, or changed IBAN must still trigger Stage 2.
        gate_cred = investigator.evaluate_doubt_gate(
            verdict=_bill_verdict(credentials=True),
            signals={"floor": "safe", "hard": False, "routine_payment": True},
            decision=d0,
            identity_ctx={"maturity_tier": "inbound_only"},
            payment=pay_ok,
            mailbox_surprise={"high_surprise": True, "surprise_asks": ["payment", "credentials"]},
        )
        self.assertTrue(gate_cred["investigate"])
        self.assertIn("ask_non_mature:credentials", gate_cred["reasons"])
        self.assertIn("mailbox_ask_surprise:credentials", gate_cred["reasons"])

        gate_lvl1 = investigator.evaluate_doubt_gate(
            verdict=v_pay,
            signals={"floor": "review", "hard": False, "routine_payment": True},
            decision=d1,
            identity_ctx={"maturity_tier": "inbound_only"},
            payment=pay_ok,
        )
        self.assertTrue(gate_lvl1["investigate"])
        self.assertIn("phase1_review", gate_lvl1["reasons"])

        gate_chg = investigator.evaluate_doubt_gate(
            verdict=v_pay,
            signals={"floor": "safe", "hard": False, "routine_payment": True},
            decision=d0,
            identity_ctx={"maturity_tier": "inbound_only"},
            payment={**pay_ok, "changed": True},
        )
        self.assertTrue(gate_chg["investigate"])
        self.assertIn("payment_anchor_changed", gate_chg["reasons"])


class PairedConversationSequenceTests(unittest.TestCase):
    """Paired synthetic sequences per AGENTS.md for aligned-DKIM dmarc=none vendor billing."""

    def _base_pay(self, iban: str, anchors: list[str], cov: list[dict]) -> dict:
        pay = bills.payment_deviation(
            [{"iban": iban, "quoted": False, "source": "received_attachment"}],
            [{"iban": a, "trust_state": "verified"} for a in anchors],
            mailbox="alice@example.org",
            from_addr="billing@vendor.example",
            message_id="<m@vendor.example>",
        )
        pay["attachment_coverage"] = cov
        return pay

    def test_paired_aligned_dkim_vendor_routine_vs_bec_and_spoof_pivots(self):
        auth_aligned = {"spf": "pass", "dkim": "pass", "dmarc": "none", "dkim_aligned": True}
        auth_unaligned = {"spf": "pass", "dkim": "pass", "dmarc": "none", "dkim_aligned": False}
        auth_dmarc_fail = {"spf": "fail", "dkim": "pass", "dmarc": "fail", "dkim_aligned": True}
        benign_cov = [{"status": "ok"}, {"status": "unsupported", "mime_bucket": "other"}]
        rel_est = {"in_n": 6, "out_n": 0, "in_junk": 0}
        v_bill = _bill_verdict()

        # Step 1 (before human anchor, missing anchor baseline): legitimate first-time dmarc=none invoice
        # MUST NOT auto-observe in Stage 2 (strict dmarc=pass required for iban_context_ok).
        pay_first = self._base_pay(IBAN_VENDOR, [], benign_cov)
        res_first = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals={"floor": "review", "hard": False, "signal_codes": [], "auth": auth_aligned,
                     "facts": {"from_addr": "billing@vendor.example", "from_domain": "vendor.example",
                               "registrable_domain": "vendor.example", "freemail": False}},
            verdict_obj=v_bill,
            payment=pay_first,
            inv_result={"verdict": "safe", "confidence": 0.96, "iban_context_logical": True,
                        "pivot_detected": False, "evidence_refs": ["sender_history"]},
            tool_evidence={"tools_called": ["get_sender_history"],
                           "tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
            relation={"in_n": 6, "out_n": 2, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res_first["outcome"], "keep_human")
        self.assertEqual(res_first["reason"], "unverified_or_changed_iban")
        self.assertNotIn("payment_attachment_unreadable", res_first.get("blocked_reasons") or ())

        # Step 2 (after human manually anchors IBAN_VENDOR) — Paired continuations:
        # 2A. Routine continuation with same IBAN + PDF + benign unsupported .xml (established history)
        pay_routine = self._base_pay(IBAN_VENDOR, [IBAN_VENDOR], benign_cov)
        self.assertTrue(escalation.routine_established_payment(
            signals={"auth": auth_aligned, "floor": "safe", "hard": False, "rspamd_caught": False, "history_hits": 6},
            verdict=v_bill, payment=pay_routine, relation=rel_est,
        ))
        self.assertFalse(flag_investigation.evaluate_lowering(
            report={"first": {"level": 1, "bill": True}},
            sig={"auth": auth_aligned, "floor": "review", "hard": False, "history_hits": 6},
            verdict=v_bill, payment=pay_routine, relation=rel_est,
        ).blocked_reasons)

        # 2A-missing. Missing history: routine_established_payment does NOT waive without relationship
        self.assertFalse(escalation.routine_established_payment(
            signals={"auth": auth_aligned, "floor": "safe", "hard": False, "rspamd_caught": False, "history_hits": 0},
            verdict=v_bill, payment=pay_routine, relation={"in_n": 0, "out_n": 0, "in_junk": 0},
        ))

        # 2A-blocking. Blocking unsupported attachment (archive/risky) still blocks routine_payment
        for blk_bucket in ("archive", "risky", "office", "message"):
            pay_blk = self._base_pay(IBAN_VENDOR, [IBAN_VENDOR], [{"status": "ok"}, {"status": "unsupported", "mime_bucket": blk_bucket}])
            self.assertFalse(escalation.routine_established_payment(
                signals={"auth": auth_aligned, "floor": "safe", "hard": False, "rspamd_caught": False, "history_hits": 6},
                verdict=v_bill, payment=pay_blk, relation=rel_est,
            ))

        # 2B. BEC pivot: changed beneficiary IBAN MUST stay flagged & non-lowerable
        pay_pivot = self._base_pay(IBAN_ATTACKER, [IBAN_VENDOR], benign_cov)
        self.assertTrue(pay_pivot["changed"])
        self.assertFalse(escalation.routine_established_payment(
            signals={"auth": auth_aligned, "floor": "safe", "hard": False, "rspamd_caught": False, "history_hits": 6},
            verdict=_bill_verdict(iban=IBAN_ATTACKER), payment=pay_pivot, relation=rel_est,
        ))
        res_pivot = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals={"floor": "review", "hard": False, "signal_codes": [], "auth": auth_aligned,
                     "facts": {"from_addr": "billing@vendor.example", "from_domain": "vendor.example",
                               "registrable_domain": "vendor.example", "freemail": False}},
            verdict_obj=_bill_verdict(iban=IBAN_ATTACKER), payment=pay_pivot,
            inv_result={"verdict": "safe", "confidence": 0.99, "iban_context_logical": True, "pivot_detected": False},
            tool_evidence={"tools_called": ["get_sender_history"],
                           "tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
            relation=rel_est, require_tool_grounding=True,
        )
        self.assertEqual(res_pivot["outcome"], "keep_human")
        self.assertEqual(res_pivot["reason"], "payment_anchor_changed")

        # 2C. Compromised / unaligned DKIM or DMARC=fail spoof with same IBAN MUST stay flagged
        for bad_auth in (auth_unaligned, auth_dmarc_fail):
            with self.subTest(bad_auth=bad_auth):
                self.assertFalse(escalation.routine_established_payment(
                    signals={"auth": bad_auth, "floor": "safe", "hard": False, "rspamd_caught": False, "history_hits": 6},
                    verdict=v_bill, payment=pay_routine, relation=rel_est,
                ))
                dec = flag_investigation.evaluate_lowering(
                    report={"first": {"level": 1, "bill": True}},
                    sig={"auth": bad_auth, "floor": "review", "hard": False, "history_hits": 6},
                    verdict=v_bill, payment=pay_routine, relation=rel_est,
                )
                self.assertIn("sender_auth_unverified", dec.blocked_reasons)

        # 2D. Credential / Reply-To redirect pivot on verified-anchor invoice MUST stay flagged
        self.assertFalse(escalation.routine_established_payment(
            signals={"auth": auth_aligned, "floor": "safe", "hard": False, "rspamd_caught": False, "history_hits": 6},
            verdict=_bill_verdict(credentials=True), payment=pay_routine, relation=rel_est,
        ))
        res_cred = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals={"floor": "review", "hard": False, "signal_codes": ["freemail_reply_to"], "auth": auth_aligned,
                     "facts": {"from_addr": "billing@vendor.example", "from_domain": "vendor.example",
                               "registrable_domain": "vendor.example", "freemail": False}},
            verdict_obj=_bill_verdict(credentials=True), payment=pay_routine,
            inv_result={"verdict": "safe", "confidence": 0.99, "pivot_detected": False},
            tool_evidence={"tools_called": ["get_sender_history"],
                           "tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
            relation=rel_est, require_tool_grounding=True,
        )
        self.assertEqual(res_cred["outcome"], "keep_human")

        # Confirm _tracker_coverage treats benign unsupported as complete and blocking as incomplete
        msg_ok = _make_msg(body="Hello")
        self.assertEqual(
            signals._tracker_coverage(
                msg_ok, [], [], {}, {}, {"changed": False, "attachment_coverage": benign_cov}, {}, False,
            ),
            "",
        )
        self.assertEqual(
            signals._tracker_coverage(
                msg_ok, [], [], {}, {},
                {"changed": False, "attachment_coverage": [{"status": "unsupported", "mime_bucket": "risky"}]},
                {}, False,
            ),
            "incomplete",
        )


if __name__ == "__main__":
    unittest.main()
