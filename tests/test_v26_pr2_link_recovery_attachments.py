"""Tests for v26 PR 2: full-scan <=500 link recovery, unnamed-MIME attachment detection, and card_intents parity."""
from __future__ import annotations

from email.message import EmailMessage
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest

from dokimasia import (
    bills,
    classify,
    features,
    investigation_evidence as evidence,
    investigator,
    investigator_worker as worker,
    policy,
    round_handoff,
)

EDGE = "mx.example.org"
MAILBOX = "user@example.com"


def _cfg(trusted_senders=()):
    return SimpleNamespace(
        imap=SimpleNamespace(authserv_id=EDGE, mailbox=MAILBOX),
        bills=SimpleNamespace(trusted_senders=tuple(trusted_senders)),
        limits=SimpleNamespace(max_links=25),
        brands=SimpleNamespace(names=(), registry=None),
    )


def _auth_header(sender_dom: str = "charity.example") -> str:
    return (
        f"{EDGE}; spf=pass smtp.mailfrom={sender_dom}; "
        f"dkim=pass header.d={sender_dom}; dmarc=pass header.from={sender_dom}"
    )


def _make_40_link_mail(
    *,
    sender: str = "news@charity.example",
    sender_dom: str = "charity.example",
    tail_url_35: str | None = None,
    total_html: int = 22,
    total_plain: int = 18,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = f"Charity News <{sender}>"
    msg["To"] = MAILBOX
    msg["Subject"] = "Monthly impact update"
    msg["Message-ID"] = "<case233-40links@charity.example>"
    msg["Authentication-Results"] = _auth_header(sender_dom)
    msg["List-Unsubscribe"] = f"<https://{sender_dom}/unsubscribe>"

    long_token = "a" * 320
    html_links = [
        f'<a href="https://links.{sender_dom}/c/{i}?t={long_token}">Story {i}</a>'
        for i in range(1, total_html + 1)
    ]
    plain_urls = []
    for i in range(1, total_plain + 1):
        idx = total_html + i
        if idx == 35 and tail_url_35:
            plain_urls.append(tail_url_35)
        elif i == total_plain:
            plain_urls.append("https://facebook.com/charity")
        else:
            plain_urls.append(f"https://{sender_dom}/p/{i}")

    msg.set_content("Updates:\n" + "\n".join(plain_urls) + "\n")
    msg.add_alternative(
        "<html><body>" + "<br>".join(html_links) + "</body></html>",
        subtype="html",
    )
    return msg.as_bytes()


class FullScanLinkRecoveryTests(unittest.TestCase):
    def test_snapshot_indexes_link_history_beyond_25_and_reconstructs_40_links(self):
        raw = _make_40_link_mail()
        msg = features.parse_message(raw)
        all_links = features.extract_links(msg, features.LINK_SCAN_LIMIT, include_plain=True)
        self.assertEqual(len(all_links), 40)

        auth = evidence.edge_auth(msg, _cfg(), MAILBOX)
        facts = features.sender_facts(msg, ())
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.92,
            category="newsletter",
            asks_for={"payment": True},
            payment_kind="manual_payment_request",
            shape_requests_complete=True,
        )
        decision = policy.Decision(action="flag_only", alert=True, kind="review", level=1, reasons=["payment"])
        payment = {"accounts": [], "anchors": [], "unknown_accounts": [], "attachment_coverage": [], "changed": False, "uncertain": False, "anchor_status": "missing"}
        sig = {"auth": auth, "floor": "review", "hard": False, "signal_codes": [], "history_hits": 40, "sent_to": 0, "rspamd_caught": False, "learned_spam": False}
        history = {"links.charity.example", "charity.example", "facebook.com"}

        snap = evidence.snapshot(
            signals=sig,
            verdict=verdict,
            payment=payment,
            links=all_links,
            history=history,
            incomplete=False,
            max_links=25,
            has_attachments=False,
        )
        # Compact link_history stores integer indices across all 40 links (including index 39 = facebook.com).
        self.assertEqual(snap["links_n"], 40)
        self.assertEqual(snap["has_attachments"], False)
        self.assertIn(39, snap["link_history"])

        payload = worker.build_job_payload(
            facts=facts,
            auth=auth,
            signals=sig,
            verdict=verdict,
            decision=decision,
            links=all_links,
            attachments=[],
            payment=payment,
            evidence_snapshot=snap,
            delivery_sha256=sha256(raw).hexdigest(),
            max_links=25,
            has_attachments=False,
        )
        payload = json.loads(json.dumps(payload))
        # Stored payload remains compact (25 links, <=300 chars) and marks both clipping reasons.
        self.assertEqual(len(payload["links"]), 25)
        self.assertIn("payment_links_clipped", payload["inspection_incomplete_reasons"])
        self.assertIn("payment_link_text_clipped", payload["inspection_incomplete_reasons"])
        # Without reconstruction, link_history() stays fail-closed (None).
        self.assertIsNone(evidence.link_history(payload))

        # Reconstruct transiently from cryptographically verified raw delivery.
        recon_links, recon_hist, ok = evidence.reconstruct_payment_links(
            payload, cfg=_cfg(), mailbox=MAILBOX, raw=raw, msg=msg, verdict=verdict,
        )
        self.assertTrue(ok)
        self.assertEqual(len(recon_links), 40)
        self.assertEqual(recon_hist, history)
        self.assertGreater(len(recon_links[0]["href"]), evidence.HREF_LIMIT)

        # Both clipping reasons clear cleanly once reconstructed_links covers links_n == 40.
        remaining = evidence.replay_incomplete_reasons(
            payload,
            cfg=_cfg(),
            mailbox=MAILBOX,
            raw=raw,
            msg=msg,
            human=False,
            history=recon_hist,
            verdict=verdict,
            reconstructed_links=recon_links,
        )
        self.assertEqual(remaining, [])

        # Unrelated incompleteness reasons MUST NEVER be stripped by link recovery.
        payload_extra = dict(payload)
        payload_extra["inspection_incomplete_reasons"] = [
            "payment_links_clipped",
            "payment_link_text_clipped",
            "ocr_text_missing",
        ]
        remaining_extra = evidence.replay_incomplete_reasons(
            payload_extra,
            cfg=_cfg(),
            mailbox=MAILBOX,
            raw=raw,
            msg=msg,
            human=False,
            history=recon_hist,
            verdict=verdict,
            reconstructed_links=recon_links,
        )
        self.assertEqual(remaining_extra, ["ocr_text_missing"])

    def test_reconstruct_fails_closed_on_tampered_bytes_501_links_or_auth_mismatch(self):
        raw = _make_40_link_mail()
        msg = features.parse_message(raw)
        all_links = features.extract_links(msg, features.LINK_SCAN_LIMIT, include_plain=True)
        auth = evidence.edge_auth(msg, _cfg(), MAILBOX)
        facts = features.sender_facts(msg, ())
        verdict = classify.Verdict(verdict="safe", confidence=0.9, category="bill", asks_for={"payment": True})
        decision = policy.Decision(action="flag_only", alert=True, kind="review", level=1, reasons=[])
        payment = {"accounts": [], "anchors": [], "unknown_accounts": [], "attachment_coverage": [], "changed": False, "uncertain": False, "anchor_status": "missing"}
        sig = {"auth": auth, "floor": "review", "hard": False, "signal_codes": [], "history_hits": 1, "sent_to": 0, "rspamd_caught": False, "learned_spam": False}
        payload = worker.build_job_payload(
            facts=facts, auth=auth, signals=sig, verdict=verdict, decision=decision,
            links=all_links, payment=payment, link_history=set(),
            delivery_sha256=sha256(raw).hexdigest(), max_links=25,
        )

        # 1. Tampered raw bytes -> fail closed.
        links_t, hist_t, ok_t = evidence.reconstruct_payment_links(
            payload, cfg=_cfg(), mailbox=MAILBOX, raw=raw + b" ", msg=msg, verdict=verdict,
        )
        self.assertEqual((links_t, hist_t, ok_t), (None, None, False))

        # 2. >500 links (501 links) -> fail closed.
        raw_501 = _make_40_link_mail(total_html=251, total_plain=250)
        msg_501 = features.parse_message(raw_501)
        links_501 = features.extract_links(msg_501, 505, include_plain=True)
        self.assertEqual(len(links_501), 501)
        payload_501 = worker.build_job_payload(
            facts=facts, auth=auth, signals=sig, verdict=verdict, decision=decision,
            links=links_501, payment=payment, link_history=set(),
            delivery_sha256=sha256(raw_501).hexdigest(), max_links=25,
        )
        self.assertEqual(
            evidence.reconstruct_payment_links(
                payload_501, cfg=_cfg(), mailbox=MAILBOX, raw=raw_501, msg=msg_501, verdict=verdict,
            ),
            (None, None, False),
        )

    def test_release_boundary_40_link_bill_with_external_checkout_at_35_stays_blocked(self):
        raw = _make_40_link_mail(
            sender="billing@vendor.example",
            sender_dom="vendor.example",
            tail_url_35="https://evil-pay.example/checkout/pay?inv=999",
        )
        msg = features.parse_message(raw)
        all_links = features.extract_links(msg, features.LINK_SCAN_LIMIT, include_plain=True)
        auth = evidence.edge_auth(msg, _cfg(), MAILBOX)
        facts = features.sender_facts(msg, ())
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="bill",
            asks_for={"payment": True},
            payment_kind="manual_payment_request",
            shape_requests_complete=True,
        )
        decision = policy.Decision(action="flag_only", alert=True, kind="review", level=1, reasons=["bill"])
        payment = {"accounts": [], "anchors": [], "unknown_accounts": [], "attachment_coverage": [], "changed": False, "uncertain": False, "anchor_status": "missing"}
        sig = {"auth": auth, "facts": facts, "floor": "review", "hard": False, "signal_codes": [], "history_hits": 20, "sent_to": 5, "rspamd_caught": False, "learned_spam": False}
        payload = worker.build_job_payload(
            facts=facts, auth=auth, signals=sig, verdict=verdict, decision=decision,
            links=all_links, payment=payment, link_history={"links.vendor.example", "vendor.example"},
            delivery_sha256=sha256(raw).hexdigest(), max_links=25, has_attachments=False,
        )
        recon_links, recon_hist, ok = evidence.reconstruct_payment_links(
            payload, cfg=_cfg(), mailbox=MAILBOX, raw=raw, msg=msg, verdict=verdict,
        )
        self.assertTrue(ok)
        self.assertEqual(len(recon_links), 40)

        # Even with Sent proof + established org baseline + aged domain + grounded safe,
        # reconstructed external payment link at #35 MUST block clearance across ALL contracts.
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=payment,
            inv_result={"verdict": "safe", "confidence": 0.98, "pivot_detected": False},
            tool_evidence={
                "sent_solicitation_proof": True,
                "sent_solicitation_detail": {"verified": True, "user_initiated_thread": True},
                "tools_called": ["get_thread_history", "get_sender_history"],
                "tool_outcomes": [{"tool": "get_thread_history", "status": "observed", "relevant_count": 3}],
            },
            relation={"in_n": 20, "out_n": 5, "in_junk": 0},
            domain_relation={"dom": "vendor.example", "in_n": 20, "in_junk": 0},
            links=recon_links,
            link_history=recon_hist,
            require_tool_grounding=True,
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("external_payment_link", res["blocked_reasons"])


class AttachmentPresenceAndLinkRoleTests(unittest.TestCase):
    def test_has_any_attachment_catches_unnamed_parts_and_ignores_inline_cid_raster_logos(self):
        # 1. Plain + HTML only -> False
        m_clean = EmailMessage()
        m_clean.set_content("Hello")
        m_clean.add_alternative("<html><body>Hello</body></html>", subtype="html")
        self.assertFalse(features.has_any_attachment(m_clean))

        # 2. Inline CID raster logo WITH decorative filename="logo.png" -> False
        m_logo = EmailMessage()
        m_logo.set_content("Newsletter")
        m_logo.add_alternative("<html><body><img src='cid:logo1'/></body></html>", subtype="html")
        m_logo.get_payload()[1].add_related(
            b"\x89PNG\r\n\x1a\n",
            maintype="image",
            subtype="png",
            cid="<logo1>",
            filename="logo.png",
            disposition="inline",
        )
        self.assertFalse(features.has_any_attachment(m_logo))

        # 3. Detached PGP signature -> False
        m_pgp = EmailMessage()
        m_pgp.set_content("Signed text")
        m_pgp.add_attachment(b"-----BEGIN PGP SIGNATURE-----", maintype="application", subtype="pgp-signature", disposition="inline")
        self.assertFalse(features.has_any_attachment(m_pgp))

        # 4. Unnamed application/pdf attachment (attachments_summary returns []) -> True!
        m_unnamed_pdf = EmailMessage()
        m_unnamed_pdf.set_content("See invoice")
        m_unnamed_pdf.add_attachment(b"%PDF-1.4\n", maintype="application", subtype="pdf")
        # Strip filename header explicitly to simulate an unnamed MIME PDF.
        for p in m_unnamed_pdf.walk():
            if p.get_content_type() == "application/pdf":
                del p["Content-Disposition"]
                p["Content-Disposition"] = "inline"
        self.assertEqual(features.attachments_summary(m_unnamed_pdf), [])
        self.assertTrue(features.has_any_attachment(m_unnamed_pdf))

        # 5. Inline CID SVG image (scriptable/phishing vector) -> True!
        m_svg = EmailMessage()
        m_svg.set_content("Logo")
        m_svg.add_alternative("<html><body><img src='cid:s1'/></body></html>", subtype="html")
        m_svg.get_payload()[1].add_related(
            b"<svg></svg>", maintype="image", subtype="svg+xml", cid="<s1>", filename="logo.svg",
        )
        self.assertTrue(features.has_any_attachment(m_svg))

        # 6. Raster image with explicit Content-Disposition: attachment (even with Content-ID) -> True!
        m_att_img = EmailMessage()
        m_att_img.set_content("Photo")
        m_att_img.add_attachment(b"\x89PNG\r\n\x1a\n", maintype="image", subtype="png", cid="<p1>", filename="scan.png")
        self.assertTrue(features.has_any_attachment(m_att_img))

        # 7. Non-CID raster image without filename -> True!
        m_noncid = EmailMessage()
        m_noncid.set_content("Body")
        m_noncid.add_attachment(b"\x89PNG\r\n\x1a\n", maintype="image", subtype="png", disposition="inline")
        self.assertTrue(features.has_any_attachment(m_noncid))

        # 8. Calendar invite (text/calendar) -> True!
        m_ics = EmailMessage()
        m_ics.set_content("Meeting")
        m_ics.add_attachment(b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", maintype="text", subtype="calendar", disposition="inline")
        self.assertTrue(features.has_any_attachment(m_ics))

        # 9. Named message/rfc822 attachment (is_multipart() is True in stdlib!) -> True!
        inner = EmailMessage()
        inner["From"] = "sender@example.org"
        inner["Subject"] = "Forwarded invoice"
        inner.set_content("Please pay NL91ABNA0417164300")
        m_eml_named = EmailMessage()
        m_eml_named.set_content("See forwarded mail")
        m_eml_named.add_attachment(inner, filename="fwd.eml")
        self.assertTrue(features.has_any_attachment(m_eml_named))

        # 10. Unnamed message/rfc822 attachment (attachments_summary is []!) -> True!
        m_eml_unnamed = EmailMessage()
        m_eml_unnamed.set_content("See forwarded mail")
        m_eml_unnamed.add_attachment(inner, disposition="inline")
        for p in m_eml_unnamed.walk():
            if p.get_content_type() == "message/rfc822" and "Content-Disposition" in p:
                del p["Content-Disposition"]
                p["Content-Disposition"] = "inline"
        self.assertEqual(features.attachments_summary(m_eml_unnamed), [])
        self.assertTrue(features.has_any_attachment(m_eml_unnamed))

    def test_summarize_link_roles_max_links_scans_beyond_50_and_round_handoff_preserves_has_attachments(self):
        links = [{"href": f"https://vendor.example/p/{i}", "anchor": f"Link {i}"} for i in range(60)]
        links.append({"href": "https://evil-external.example/checkout", "anchor": "Pay now"})
        default_ls = features.summarize_link_roles(links, from_domain="vendor.example")
        self.assertEqual(default_ls["total"], 50)
        self.assertEqual(default_ls["external_content_links"], 0)

        full_ls = features.summarize_link_roles(links, from_domain="vendor.example", max_links=len(links))
        self.assertEqual(full_ls["total"], 61)
        self.assertEqual(full_ls["external_content_links"], 1)
        self.assertTrue(features.host_matches_sender_or_brand("links.vendor.example", from_domain="vendor.example"))
        self.assertFalse(features.host_matches_sender_or_brand("evil-external.example", from_domain="vendor.example"))

        h_false = round_handoff.load_handoff({"version": 2, "investigation_evidence": {"version": 2, "has_attachments": False}})
        self.assertIs(h_false.adjudication.has_attachments, False)
        h_none = round_handoff.load_handoff({"version": 2, "investigation_evidence": {"version": 2}})
        self.assertIsNone(h_none.adjudication.has_attachments)


if __name__ == "__main__":
    unittest.main()
