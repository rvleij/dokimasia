"""PR 3 tests: Narrow Round-2 newsletter payment reassessment & deferred-learning hygiene.

Covers the complete adversarial threat & conversation-lifetime matrix:
- Config parsing & payload serialization for `[mailbox_profile].newsletter_payment_reassessment`
- Case 233 archetype end-to-end (40 links: 22 >300-char HTML + 18 plain-text incl. known social footer,
  compact 25-link PG payload -> raw refetch link recovery -> strict Option 2A quiet clearance)
- Shadow / disabled / enabled mode behavior & finite trace codes
- Single-factor adversarial flips back to `keep_human`:
  - External checkout link at position #35 (HTML or plain-text)
  - Brand-new unknown external link host at position #35
  - User-hosted SaaS / shortener / sensitive path link
  - Brand-new sender at established org (`wire@kiva.org`, rel_in=0, dom_in=84)
  - Unnamed PDF attachment (`has_attachments=True` or `None`)
  - IBAN present in payment or bill
  - Cross-domain / freemail Reply-To
  - Cold first-contact fake charity scam (`rel_in=0`, `dom_est_days < 14`)
  - Prompt injection returning `safe @ 0.95` with missing/incomplete `asks_for`
  - `strict_personal` mailbox policy preset
  - Non-newsletter category / missing `shape_requests_complete` / non-bulk sender / DNS-only grounding
- Deferred-learning & thread-turn hygiene:
  - Cleared disputed `"payment"` ask is withheld from BOTH `_commit_deferred_thread_turn` (preserving
    turn N+1 `ask_escalation` when a real payment request arrives later) AND `_commit_deferred_learning`
    (so sender/domain style baselines do not learn `"payment"` as routine), while preserving Stage-1
    `model_contact` untouched for audit.
- Paired synthetic conversation-lifetime sequences (benign buildup -> routine continuation vs pivot
  to changed beneficiary / external checkout / new reply route, with and without history).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import json
import unittest
from unittest import mock

from dokimasia import (
    classify,
    config,
    conversation,
    decision_trace,
    features,
    investigation_evidence as inv_ev,
    investigator,
    investigator_worker,
    review_trace,
)


def _all_false_asks(**overrides: bool) -> dict[str, bool]:
    asks = {k: False for k in investigator.INVESTIGATOR_ASK_KEYS}
    asks.update(overrides)
    return asks


def _case233_links(*, extra_link: dict | None = None) -> list[dict]:
    """Build 40 Case-233-style links: 22 long (>300-char) first-party HTML + 18 plain-text incl. social footer."""
    links: list[dict] = []
    long_tok = "a" * 310
    for i in range(22):
        links.append({
            "href": f"https://click.kiva.org/ls/click?upn={long_tok}&idx={i}",
            "anchor": f"Support project {i}",
        })
    plain_hosts = [
        "https://www.kiva.org/lend",
        "https://www.kiva.org/impact",
        "https://www.kiva.org/about",
        "https://www.kiva.org/blog/story-1",
        "https://www.kiva.org/blog/story-2",
        "https://www.kiva.org/blog/story-3",
        "https://www.kiva.org/blog/story-4",
        "https://www.kiva.org/blog/story-5",
        "https://www.kiva.org/blog/story-6",
        "https://www.kiva.org/blog/story-7",
        "https://www.kiva.org/blog/story-8",
        "https://www.kiva.org/blog/story-9",
        "https://www.kiva.org/blog/story-10",
        "https://www.kiva.org/blog/story-11",
        "https://www.kiva.org/unsubscribe",
        "https://www.facebook.com/kiva",
        "https://www.instagram.com/kiva.org",
        "https://bsky.app/profile/kiva.org",
    ]
    for url in plain_hosts:
        links.append({"href": url, "anchor": ""})
    if extra_link is not None:
        links[34] = extra_link  # position #35 (1-indexed)
    assert len(links) == 40
    return links


def _case233_kwargs(**overrides):
    now = datetime.now(timezone.utc)
    first_seen = (now - timedelta(days=400)).isoformat()
    verdict = classify.Verdict(
        verdict="safe",
        confidence=0.92,
        category="newsletter",
        asks_for=_all_false_asks(payment=True),
        shape_requests_complete=True,
        payment_kind="manual_payment_request",
    )
    signals = {
        "auth": {"dmarc": "pass", "dkim": "pass", "dkim_aligned": True, "spf": "pass"},
        "facts": {
            "from_addr": "newsletter@kiva.org",
            "from_domain": "kiva.org",
            "registrable_domain": "kiva.org",
            "freemail": False,
        },
        "bulk": True,
        "bulk_esp_header": True,
        "signal_codes": [],
        "hard": False,
        "hard_hits": [],
        "inspection_incomplete": False,
    }
    inv_result = {
        "verdict": "safe",
        "confidence": 0.93,
        "pivot_detected": False,
        "solicitation_verified": False,
        "iban_context_logical": False,
        "asks_for": _all_false_asks(),
        "asks_for_complete": True,
        "summary": "Recurring fundraising newsletter from established org with no payment obligation.",
        "reasoning": ["Established recurring sender with 40 prior messages and clean links."],
        "evidence_refs": ["auth:dmarc=pass"],
    }
    tool_evidence = {
        "tools_called": ["get_sender_history"],
        "tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}],
    }
    links = _case233_links()
    link_history = {"click.kiva.org", "www.kiva.org", "www.facebook.com", "www.instagram.com", "bsky.app"}
    base = dict(
        phase1_level=1,
        phase1_verdict="safe",
        signals=signals,
        verdict_obj=verdict,
        payment={"accounts": [], "unknown_accounts": [], "anchors": [], "changed": False, "uncertain": False},
        inv_result=inv_result,
        tool_evidence=tool_evidence,
        relation={"in_n": 40, "out_n": 0, "in_junk": 0, "first_seen": first_seen},
        domain_relation={"dom": "kiva.org", "in_n": 84, "out_n": 0, "in_junk": 0, "first_seen": first_seen},
        links=links,
        link_history=link_history,
        has_attachments=False,
        mailbox_profile=config.MailboxProfileCfg(newsletter_payment_reassessment="enabled"),
        require_tool_grounding=True,
    )
    base.update(overrides)
    return base


class TestConfigAndSerialization(unittest.TestCase):
    def test_mailbox_profile_reassessment_defaults_and_validation(self):
        self.assertEqual(config._mailbox_profile(None).newsletter_payment_reassessment, "enabled")
        self.assertEqual(config._mailbox_profile({}).newsletter_payment_reassessment, "enabled")
        for mode in ("enabled", "shadow", "disabled"):
            mp = config._mailbox_profile({"newsletter_payment_reassessment": mode})
            self.assertEqual(mp.newsletter_payment_reassessment, mode)
        with self.assertRaises(ValueError):
            config._mailbox_profile({"newsletter_payment_reassessment": "always"})
        with self.assertRaises(ValueError):
            config._mailbox_profile({"newsletter_payment_reassessment": True})

    def test_resolve_reassessment_fails_closed_on_invalid(self):
        self.assertEqual(investigator._resolve_newsletter_payment_reassessment(None), "enabled")
        self.assertEqual(
            investigator._resolve_newsletter_payment_reassessment({"newsletter_payment_reassessment": "shadow"}),
            "shadow",
        )
        self.assertEqual(
            investigator._resolve_newsletter_payment_reassessment({"newsletter_payment_reassessment": "bogus"}),
            "disabled",
        )
        self.assertEqual(
            investigator._resolve_newsletter_payment_reassessment({"newsletter_payment_reassessment": 123}),
            "disabled",
        )

    def test_job_payload_serializes_non_default_reassessment_mode(self):
        verdict = classify.Verdict(verdict="safe", confidence=0.9, category="newsletter")
        decision = type("D", (), {"level": 1, "action": "flag_only", "route": "", "colour": "orange",
                                  "kind": "review", "alert": True, "reasons": [], "bill": None})()
        p_shadow = investigator_worker.build_job_payload(
            facts={"from_addr": "a@example.org"},
            auth={"dmarc": "pass"},
            signals={"inspection_incomplete": False},
            verdict=verdict,
            decision=decision,
            mailbox_profile=config.MailboxProfileCfg(newsletter_payment_reassessment="shadow"),
        )
        self.assertEqual(p_shadow["mailbox_profile"]["newsletter_payment_reassessment"], "shadow")

        p_default = investigator_worker.build_job_payload(
            facts={"from_addr": "a@example.org"},
            auth={"dmarc": "pass"},
            signals={"inspection_incomplete": False},
            verdict=verdict,
            decision=decision,
            mailbox_profile=config.MailboxProfileCfg(newsletter_payment_reassessment="enabled"),
        )
        self.assertNotIn("mailbox_profile", p_default)


class TestRound2PromptAndParser(unittest.TestCase):
    def test_round2_prompt_includes_asks_for_payment_guidance(self):
        prompt = investigator.build_investigator_system_prompt("nonce123")
        self.assertIn("all 7 boolean keys explicitly", prompt)
        self.assertIn("fundraising/donation CTAs", prompt)
        self.assertIn('"paid_service": true', prompt)

    def test_parse_step_json_tracks_asks_for_complete(self):
        complete = json.dumps({
            "action": "final",
            "verdict": "safe",
            "confidence": 0.93,
            "asks_for": _all_false_asks(),
            "pivot_detected": False,
            "solicitation_verified": False,
            "iban_context_logical": False,
            "summary": "Safe newsletter.",
            "reasoning": ["Established sender."],
            "evidence_refs": [],
        })
        parsed_ok = investigator._parse_step_json(complete)
        self.assertTrue(parsed_ok["asks_for_complete"])

        partial = json.dumps({
            "action": "final",
            "verdict": "safe",
            "confidence": 0.93,
            "asks_for": {"payment": False},
            "summary": "Safe newsletter.",
            "reasoning": ["Established sender."],
            "evidence_refs": [],
        })
        parsed_partial = investigator._parse_step_json(partial)
        self.assertFalse(parsed_partial["asks_for_complete"])

        missing = json.dumps({
            "action": "final",
            "verdict": "safe",
            "confidence": 0.93,
            "summary": "Safe newsletter.",
            "reasoning": ["Established sender."],
            "evidence_refs": [],
        })
        parsed_missing = investigator._parse_step_json(missing)
        self.assertFalse(parsed_missing["asks_for_complete"])
        self.assertFalse(investigator._fail_closed_result("timeout")["asks_for_complete"])


class TestNewsletterPaymentReassessmentMatrix(unittest.TestCase):
    def test_case233_archetype_clears_quietly_in_enabled_mode(self):
        captured: list[tuple[str, str, str]] = []
        with mock.patch.object(
            decision_trace, "check",
            side_effect=lambda name, outcome, reason, **kw: captured.append((name, outcome, reason)),
        ):
            res = investigator.verify_evidence_contract(**_case233_kwargs())
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertEqual(res["reason"], "grounded_ai_clear")
        self.assertEqual(res["target_level"], 0)
        self.assertIn("contract:stage2_payment_reassessed", res["evidence_refs"])
        self.assertEqual(res.get("disputed_asks_cleared"), ["payment"])
        self.assertIn(("stage2_payment_reassessment", "triggered", "stage2_payment_cleared"), captured)

    def test_shadow_and_disabled_modes_retain_warning(self):
        captured: list[tuple[str, str, str]] = []
        with mock.patch.object(
            decision_trace, "check",
            side_effect=lambda name, outcome, reason, **kw: captured.append((name, outcome, reason)),
        ):
            res_shadow = investigator.verify_evidence_contract(
                **_case233_kwargs(mailbox_profile=config.MailboxProfileCfg(newsletter_payment_reassessment="shadow"))
            )
        self.assertEqual(res_shadow["outcome"], "keep_human")
        self.assertNotIn("disputed_asks_cleared", res_shadow)
        self.assertIn(("stage2_payment_reassessment", "triggered", "stage2_payment_retained"), captured)

        captured_dis: list[tuple[str, str, str]] = []
        with mock.patch.object(
            decision_trace, "check",
            side_effect=lambda name, outcome, reason, **kw: captured_dis.append((name, outcome, reason)),
        ):
            res_dis = investigator.verify_evidence_contract(
                **_case233_kwargs(mailbox_profile=config.MailboxProfileCfg(newsletter_payment_reassessment="disabled"))
            )
        self.assertEqual(res_dis["outcome"], "keep_human")
        self.assertFalse(any(c[0] == "stage2_payment_reassessment" for c in captured_dis))

    def test_case233_end_to_end_compact_snapshot_and_raw_recovery(self):
        """Compact 25-link PG payload -> verified raw refetch recovers all 40 links -> Contract 4 clears."""
        msg = EmailMessage()
        msg["From"] = "Kiva <newsletter@kiva.org>"
        msg["To"] = "user@example.nl"
        msg["Subject"] = "Monthly impact update"
        msg["Message-ID"] = "<case233-e2e@kiva.org>"
        msg["List-Unsubscribe"] = "<https://www.kiva.org/unsubscribe>"
        msg["Authentication-Results"] = "mail.example.nl; spf=pass; dkim=pass header.d=kiva.org; dmarc=pass"
        long_tok = "a" * 310
        html_links = "".join(
            f'<a href="https://click.kiva.org/ls/click?upn={long_tok}&amp;idx={i}">Story {i}</a> '
            for i in range(22)
        )
        plain_urls = [
            *(f"https://www.kiva.org/blog/story-{i}" for i in range(1, 15)),
            "https://www.kiva.org/unsubscribe",
            "https://www.facebook.com/kiva",
            "https://www.instagram.com/kiva.org",
            "https://bsky.app/profile/kiva.org",
        ]
        msg.set_content("Monthly impact update\n" + "\n".join(plain_urls))
        msg.add_alternative(f"<html><body>{html_links}</body></html>", subtype="html")
        raw = msg.as_bytes()
        digest = hashlib.sha256(raw).hexdigest()

        full_links = features.extract_links(msg, features.LINK_SCAN_LIMIT, include_plain=True)
        self.assertEqual(len(full_links), 40)
        self.assertFalse(features.has_any_attachment(msg))

        cfg = config.Config(
            imap=config.ImapCfg(
                host="mail.example.nl",
                port=993,
                mailbox="user@example.nl",
                password="x",
                authserv_id="mail.example.nl",
            ),
            folders=config.FoldersCfg(),
            delivery=config.DeliveryCfg(),
            llm=config.LlmCfg(),
            limits=config.LimitsCfg(),
            actions=config.ActionsCfg(),
            bills=config.BillsCfg(),
            brands=config.BrandsCfg(),
            rspamd=config.RspamdCfg(),
            escalation=config.EscalationCfg(),
        )
        auth = inv_ev.edge_auth(msg, cfg, "user@example.nl")
        verdict = classify.Verdict(
            verdict="safe", confidence=0.92, category="newsletter",
            asks_for=_all_false_asks(payment=True), shape_requests_complete=True,
            payment_kind="manual_payment_request",
        )
        pay = {
            "accounts": [],
            "unknown_accounts": [],
            "anchors": [],
            "attachment_coverage": [],
            "anchor_status": "missing",
            "changed": False,
            "uncertain": False,
        }
        hist = {"click.kiva.org", "www.kiva.org", "www.facebook.com", "www.instagram.com", "bsky.app"}
        decision = type("D", (), {"level": 1, "action": "flag_only", "route": "", "colour": "orange",
                                  "kind": "review", "alert": True, "reasons": [], "bill": None})()
        payload = investigator_worker.build_job_payload(
            facts={"from_addr": "newsletter@kiva.org", "from_domain": "kiva.org", "registrable_domain": "kiva.org"},
            auth=auth,
            signals={"auth": auth, "bulk": "list-unsubscribe", "bulk_esp_header": True, "inspection_incomplete": False},
            verdict=verdict,
            decision=decision,
            payment=pay,
            links=full_links,
            link_history=hist,
            delivery_sha256=digest,
            has_attachments=features.has_any_attachment(msg),
        )
        # Compact PG payload keeps only 25 links and <=300-char hrefs, initially flagged as clipped.
        self.assertEqual(len(payload["links"]), 25)
        self.assertTrue(all(len(item["href"]) <= inv_ev.HREF_LIMIT for item in payload["links"]))
        self.assertIn("payment_links_clipped", payload["inspection_incomplete_reasons"])
        self.assertIn("payment_link_text_clipped", payload["inspection_incomplete_reasons"])

        # Raw refetch recovers all 40 links & intake link_history cleanly.
        recon_links, recon_hist, recovered = inv_ev.reconstruct_payment_links(
            payload, cfg=cfg, mailbox="user@example.nl", raw=raw, msg=msg, verdict=verdict,
        )
        self.assertTrue(recovered)
        self.assertEqual(len(recon_links), 40)
        self.assertIn("www.facebook.com", recon_hist)
        replay_reasons = inv_ev.replay_incomplete_reasons(
            payload,
            cfg=cfg,
            mailbox="user@example.nl",
            raw=raw,
            msg=msg,
            human=False,
            history=recon_hist,
            verdict=verdict,
            reconstructed_links=recon_links,
        )
        self.assertEqual(replay_reasons, [])

        # Contract 4 clears quietly with full recovered links.
        kw = _case233_kwargs(links=recon_links, link_history=recon_hist, has_attachments=features.has_any_attachment(msg))
        res = investigator.verify_evidence_contract(**kw)
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertEqual(res.get("disputed_asks_cleared"), ["payment"])

    def test_single_factor_adversarial_flips_stay_keep_human(self):
        # 1. External checkout link at #35 (HTML)
        ext_checkout = {"href": "https://pay.evil-checkout.example/pay/order-99", "anchor": "Pay now"}
        res = investigator.verify_evidence_contract(**_case233_kwargs(links=_case233_links(extra_link=ext_checkout)))
        self.assertEqual(res["outcome"], "keep_human")

        # 2. Brand-new unknown external link host at #35 (plain text)
        new_ext = {"href": "https://new-promo-partner.example/offer", "anchor": ""}
        res = investigator.verify_evidence_contract(**_case233_kwargs(links=_case233_links(extra_link=new_ext)))
        self.assertEqual(res["outcome"], "keep_human")

        # 3. Shortener at #35 even if host was in history
        short_link = {"href": "https://bit.ly/3xyz", "anchor": ""}
        res = investigator.verify_evidence_contract(
            **_case233_kwargs(
                links=_case233_links(extra_link=short_link),
                link_history={"click.kiva.org", "www.kiva.org", "www.facebook.com", "www.instagram.com", "bsky.app", "bit.ly"},
            )
        )
        self.assertEqual(res["outcome"], "keep_human")

        # 4. User-hosted SaaS link at #35
        saas_link = {"href": "https://docs.google.com/forms/d/123", "anchor": ""}
        res = investigator.verify_evidence_contract(
            **_case233_kwargs(
                links=_case233_links(extra_link=saas_link),
                link_history={"click.kiva.org", "www.kiva.org", "www.facebook.com", "www.instagram.com", "bsky.app", "docs.google.com"},
            )
        )
        self.assertEqual(res["outcome"], "keep_human")

        # 5. Sensitive path token on first-party link at #35
        sens_link = {"href": "https://www.kiva.org/payment/checkout", "anchor": ""}
        res = investigator.verify_evidence_contract(**_case233_kwargs(links=_case233_links(extra_link=sens_link)))
        self.assertEqual(res["outcome"], "keep_human")

        # 6. Compromised real account using brand-new sender address at established org (rel_in=0, dom_in=84)
        res = investigator.verify_evidence_contract(
            **_case233_kwargs(relation={"in_n": 0, "out_n": 0, "in_junk": 0})
        )
        self.assertEqual(res["outcome"], "keep_human")

        # 7. Unnamed PDF attachment (has_attachments=True) or unavailable (has_attachments=None)
        res_att = investigator.verify_evidence_contract(**_case233_kwargs(has_attachments=True))
        self.assertEqual(res_att["outcome"], "keep_human")
        res_none = investigator.verify_evidence_contract(**_case233_kwargs(has_attachments=None))
        self.assertEqual(res_none["outcome"], "keep_human")

        # 8. IBAN present in message
        res_iban = investigator.verify_evidence_contract(
            **_case233_kwargs(
                payment={
                    "accounts": [{"iban": "NL91ABNA0417164300", "source": "body"}],
                    "unknown_accounts": [{"iban": "NL91ABNA0417164300"}],
                    "anchors": [],
                    "changed": False,
                    "uncertain": False,
                }
            )
        )
        self.assertEqual(res_iban["outcome"], "keep_human")

        # 9. Cross-domain Reply-To
        kw_rt = _case233_kwargs()
        kw_rt["signals"]["facts"]["reply_domain"] = "external-reply.example"
        kw_rt["signals"]["signal_codes"] = ["cross_domain_reply_to"]
        res_rt = investigator.verify_evidence_contract(**kw_rt)
        self.assertEqual(res_rt["outcome"], "keep_human")

        # 10. Cold first-contact fake charity scam (rel_in=0, dom_in=1, young org span)
        now = datetime.now(timezone.utc)
        res_cold = investigator.verify_evidence_contract(
            **_case233_kwargs(
                relation={"in_n": 0, "out_n": 0, "in_junk": 0},
                domain_relation={"dom": "kiva.org", "in_n": 1, "out_n": 0, "in_junk": 0,
                                 "first_seen": (now - timedelta(days=2)).isoformat()},
            )
        )
        self.assertEqual(res_cold["outcome"], "keep_human")

        # 11. Prompt injection tricks R2 to emit safe @ 0.95 with missing/partial asks_for
        kw_inj = _case233_kwargs()
        kw_inj["inv_result"]["asks_for"] = {"payment": False}
        kw_inj["inv_result"]["asks_for_complete"] = False
        res_inj = investigator.verify_evidence_contract(**kw_inj)
        self.assertEqual(res_inj["outcome"], "keep_human")

        # 12. strict_personal mailbox policy preset blocks reassessment
        res_strict = investigator.verify_evidence_contract(
            **_case233_kwargs(
                mailbox_profile=config.MailboxProfileCfg(
                    policy_preset="strict_personal",
                    newsletter_payment_reassessment="enabled",
                )
            )
        )
        self.assertEqual(res_strict["outcome"], "keep_human")

        # 13. DNS-only grounding (not correspondence tool) blocks reassessment
        res_dns = investigator.verify_evidence_contract(
            **_case233_kwargs(
                tool_evidence={
                    "tools_called": ["get_passive_domain_intel"],
                    "tool_outcomes": [{"tool": "get_passive_domain_intel", "status": "observed"}],
                }
            )
        )
        self.assertEqual(res_dns["outcome"], "keep_human")

        # 14. Missing link_history when non-brand social links are present fails closed
        res_nohist = investigator.verify_evidence_contract(**_case233_kwargs(link_history=None))
        self.assertEqual(res_nohist["outcome"], "keep_human")

        # 15. Non-newsletter category stays blocked
        kw_cat = _case233_kwargs()
        kw_cat["verdict_obj"] = classify.Verdict(
            verdict="safe", confidence=0.92, category="personal",
            asks_for=_all_false_asks(payment=True), shape_requests_complete=True,
            payment_kind="manual_payment_request",
        )
        res_cat = investigator.verify_evidence_contract(**kw_cat)
        self.assertEqual(res_cat["outcome"], "keep_human")

        # 16. R2 confirms payment=True -> stays blocked
        kw_r2pay = _case233_kwargs()
        kw_r2pay["inv_result"]["asks_for"] = _all_false_asks(payment=True)
        res_r2pay = investigator.verify_evidence_contract(**kw_r2pay)
        self.assertEqual(res_r2pay["outcome"], "keep_human")


class _FakeDeferredCursor:
    def __init__(self, row_store: dict):
        self._store = row_store
        self._result = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql: str, params=None):
        sql_l = " ".join(sql.lower().split())
        if "to_regclass('dokimasia.decision_audit')" in sql_l:
            self._result = (False,)
        elif "select decision_evidence" in sql_l and "from dokimasia.mail" in sql_l:
            self._result = (self._store["decision_evidence"], self._store["message_id"])
        elif "update dokimasia.mail set decision_evidence" in sql_l:
            self._store["decision_evidence"] = params[0]
            self._result = None
        else:
            self._result = None

    def fetchone(self):
        return self._result


class _FakeDeferredDB:
    def __init__(self, row_store: dict):
        self._store = row_store
        self.autocommit = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self, *args, **kwargs):
        return _FakeDeferredCursor(self._store)

    def rollback(self):
        pass


class TestDeferredLearningHygieneAndLifetimes(unittest.TestCase):
    def test_disputed_cleared_payment_withheld_from_thread_turn_and_style_baselines(self):
        ev_initial = {
            "model_contact": {"asks_for": {"payment": True, "credentials": False}},
            "investigator": {"outcome": "soft_clear", "disputed_asks_cleared": ["payment"]},
            "thread_turn_snapshot": {
                "message_id": "<turn-1@kiva.org>",
                "refs": [],
                "subject_key_text": "monthly update",
                "from_addr": "newsletter@kiva.org",
                "reply_to_domain": "",
                "cc_addrs": [],
                "asks_for": _all_false_asks(payment=True),
                "initiated_by": "external",
                "has_external_links": False,
                "has_attachments": False,
                "origin_pretext_flags": [],
                "dmarc": "pass",
            },
            "deferred_learning": {
                "message_id": "<turn-1@kiva.org>",
                "from_addr": "newsletter@kiva.org",
                "from_domain": "kiva.org",
                "domain": "kiva.org",
                "display_name": "Kiva",
                "auth_ok": True,
                "dmarc_pass": True,
                "established_contact": True,
                "asks_for": _all_false_asks(payment=True),
                "intent": "newsletter",
                "style_feats": {"word_count": 120, "greeting_style": "formal"},
            },
        }
        row_store = {
            "decision_evidence": json.dumps(ev_initial),
            "message_id": "<turn-1@kiva.org>",
        }
        fake_store = type("FakeStore", (), {"db": _FakeDeferredDB(row_store)})()

        recorded_turns: list[dict] = []
        recorded_sender_styles: list[dict] = []
        recorded_domain_styles: list[dict] = []

        with (
            mock.patch("dokimasia.virustotal.has_pending_deferred_vt", return_value=False),
            mock.patch.object(
                conversation, "record_thread_turn",
                side_effect=lambda *a, **kw: recorded_turns.append(kw),
            ),
            mock.patch("dokimasia.tone.record_sender_infra"),
            mock.patch.object(
                conversation, "check_and_update_sender_style",
                side_effect=lambda *a, **kw: recorded_sender_styles.append(kw),
            ),
            mock.patch.object(
                conversation, "check_and_update_domain_style",
                side_effect=lambda *a, **kw: recorded_domain_styles.append(kw),
            ),
            mock.patch.object(conversation, "record_contact_display_name"),
        ):
            ok_turn = investigator_worker._commit_deferred_thread_turn(fake_store, "mb@example.nl", 1, 10)
            ok_learn = investigator_worker._commit_deferred_learning(fake_store, "mb@example.nl", 1, 10)

        self.assertTrue(ok_turn)
        self.assertTrue(ok_learn)
        self.assertEqual(len(recorded_turns), 1)
        self.assertFalse(recorded_turns[0]["asks_for"]["payment"])
        self.assertEqual(len(recorded_sender_styles), 1)
        self.assertFalse(recorded_sender_styles[0]["asks_for"]["payment"])
        self.assertEqual(len(recorded_domain_styles), 1)
        self.assertFalse(recorded_domain_styles[0]["asks_for"]["payment"])

        # Original Stage-1 audit evidence stays untouched.
        final_ev = json.loads(row_store["decision_evidence"])
        self.assertTrue(final_ev["model_contact"]["asks_for"]["payment"])
        self.assertEqual(final_ev["investigator"]["disputed_asks_cleared"], ["payment"])

        # Turn N+1: because turn N recorded payment=False, a real first payment request in turn N+1
        # triggers conversation.apply_ask_escalation with new_asks=["payment"].
        prior_asks_seen = [k for k, v in recorded_turns[0]["asks_for"].items() if v]
        self.assertNotIn("payment", prior_asks_seen)
        tp = conversation.apply_ask_escalation(
            {"known_thread": True, "turn_count": 1, "prior_asks": prior_asks_seen},
            {"payment": True},
        )
        self.assertTrue(tp["ask_escalation"])
        self.assertIn("payment", tp["new_asks"])

    def test_paired_conversation_lifetime_routine_vs_pivot_with_and_without_history(self):
        """Paired synthetic sequence: benign buildup -> routine newsletter vs compromised pivot (with/without history)."""
        # Turn 1 (routine Case 233 newsletter with established history): clears quietly.
        routine_res = investigator.verify_evidence_contract(**_case233_kwargs())
        self.assertEqual(routine_res["outcome"], "soft_clear")

        # Turn 1 WITHOUT history (cold/missing history): stays keep_human.
        missing_hist_res = investigator.verify_evidence_contract(
            **_case233_kwargs(relation=None, domain_relation=None)
        )
        self.assertEqual(missing_hist_res["outcome"], "keep_human")

        # Paired pivot A: compromised account adds external checkout link at #35.
        pivot_link_res = investigator.verify_evidence_contract(
            **_case233_kwargs(
                links=_case233_links(
                    extra_link={"href": "https://billing-portal.attacker.example/pay", "anchor": "Pay invoice"}
                )
            )
        )
        self.assertEqual(pivot_link_res["outcome"], "keep_human")

        # Paired pivot B: compromised account introduces a thread ask_escalation + new Reply-To route.
        pivot_route_kw = _case233_kwargs(
            thread_pivot={"found": True, "turn_count": 2, "ask_escalation": True, "new_asks": ["payment"]},
        )
        pivot_route_kw["signals"]["facts"]["reply_domain"] = "wire-desk.example"
        pivot_route_res = investigator.verify_evidence_contract(**pivot_route_kw)
        self.assertEqual(pivot_route_res["outcome"], "keep_human")

        # Paired legitimate unusual request: real first-time invoice with new IBAN from same org stays
        # protected by IBAN contract (never silently cleared by newsletter reassessment).
        legit_unusual_res = investigator.verify_evidence_contract(
            **_case233_kwargs(
                payment={
                    "accounts": [{"iban": "NL91ABNA0417164300", "source": "body"}],
                    "unknown_accounts": [{"iban": "NL91ABNA0417164300"}],
                    "anchors": [],
                    "changed": False,
                    "uncertain": False,
                },
            )
        )
        self.assertEqual(legit_unusual_res["outcome"], "keep_human")

    def test_review_trace_registers_new_finite_codes(self):
        self.assertIn("stage2_payment_reassessment", review_trace.CHECKS)
        self.assertIn("stage2_payment_cleared", review_trace.REASONS)
        self.assertIn("stage2_payment_retained", review_trace.REASONS)


if __name__ == "__main__":
    unittest.main()
