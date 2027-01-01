"""Anonymized, privacy-safe synthetic email archetypes derived from field failure classes.

Zero real sender addresses, domains, subjects, IBANs, or raw user mail appear in
this file. Every domain uses synthetic RFC 2606 / example-style names and every
IBAN uses synthetic mod-97 test prefixes allowed by `scripts/oss_privacy_audit.py`.

Each false-positive archetype is paired with a harmful control so improvements to
precision can never silently weaken protection.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAILBOX = "user@example.com"
EDGE = "mail.example.com"
STRONG = f"{EDGE}; spf=pass; dkim=pass; dmarc=pass"
DKIM_ALIGNED_DMARC_NONE = f"{EDGE}; spf=pass; dkim=pass header.d=vendor.example.de; dmarc=none"
SPF_ONLY = f"{EDGE}; spf=pass; dkim=none; dmarc=none"
DMARC_FAIL = f"{EDGE}; spf=fail; dkim=fail; dmarc=fail"

IBAN_ANCHOR = "NL01TEST1000000027"
IBAN_ALT = "NL00TEST1000000045"
IBAN_ATTACKER = "NL99TEST1000000009"
IBAN_DE_SYNTH = "DE00500105175407324947"


@dataclass(frozen=True)
class FieldArchetypeCase:
    """One anonymized field-derived regression scenario."""

    id: str
    group: str
    label: str  # "harmful" | "benign" | "review"
    body: str
    sender: str = "billing@vendor.example.net"
    display: str = "Vendor Billing"
    subject: str = "Monthly statement"
    auth: str = STRONG
    message_id: str | None = "<archetype@vendor.example.net>"
    raw_from_override: str | None = None
    extra_headers: tuple[str, ...] = ()
    content_type: str = "text/plain"
    raw_override: bytes | None = None
    category: str = "correspondence"
    model_verdict: str = "safe"
    model_confidence: float = 0.95
    asks: tuple[str, ...] = ()
    payment_kind: str = "none"
    bill: dict = field(default_factory=dict)
    anchor_iban: str = ""
    attachment_text: str = ""
    attachment_findings: dict | None = None
    history: int = 8
    sent: int = 3
    stage2_verdict: str = "safe"
    stage2_confidence: float = 0.95
    rdap_status: str = "ok"
    ct_status: str = "ok"
    rdap_young: bool = False
    ct_young: bool = False
    inspection_incomplete: bool = False
    dsn_sent_status: str = "unknown"
    known_links: tuple[str, ...] = ()
    # Optional Option 3B autopay brand-continuity fields (None/False for legacy cases).
    sender_brand_fit: str | None = None
    claimed_org: str | None = None
    explicit_all_asks: bool = False
    stage2_brand_justified: bool | None = None
    stage2_evidence_refs: tuple[str, ...] | None = None
    domain_history_days: float | None = None
    billing_continuity_history: dict | None = None
    has_attachments: bool | None = None
    policy_preset: str | None = None
    extract_callback: bool = False
    # Safety bounds checked on every run (never allow silent regressions).
    min_action: str = "none"  # "none" | "flag" | "move"
    max_action: str = "move"  # "none" | "flag" | "move"

    def raw(self) -> bytes:
        if self.raw_override is not None:
            return self.raw_override
        from_line = (
            self.raw_from_override
            if self.raw_from_override is not None
            else f"{self.display} <{self.sender}>"
        )
        headers = [f"From: {from_line}", f"To: {MAILBOX}", f"Subject: {self.subject}"]
        if self.message_id is not None:
            headers.append(f"Message-ID: {self.message_id}")
        if self.auth:
            stamp = self.auth
            if stamp == STRONG and "@" in self.sender:
                dom = self.sender.rsplit("@", 1)[1]
                stamp = f"{stamp} header.from={dom} header.d={dom}"
            headers.append(f"Authentication-Results: {stamp}")
        if self.category == "newsletter":
            headers.append("Precedence: bulk")
        headers.extend(self.extra_headers)
        ct = self.content_type
        if ct == "text/plain" and "<a " in self.body:
            ct = "text/html"
        headers.append(f"Content-Type: {ct}; charset=utf-8")
        return "\r\n".join([*headers, "", self.body]).encode("utf-8")

    def model_result(self) -> dict:
        if self.explicit_all_asks:
            ask_keys = (
                "credentials", "payment", "personal_data", "attachment_open",
                "paid_service", "third_party_referral", "off_channel",
            )
            asks_map = {k: (k in self.asks) for k in ask_keys}
        else:
            asks_map = {k: True for k in self.asks}
        res = {
            "verdict": self.model_verdict,
            "confidence": self.model_confidence,
            "category": self.category,
            "bill": dict(self.bill),
            "payment_kind": self.payment_kind,
            "asks_for": asks_map,
        }
        if self.sender_brand_fit is not None:
            res["sender_brand_fit"] = self.sender_brand_fit
        if self.claimed_org is not None:
            res["claimed_org"] = self.claimed_org
        return res


def _dsn_raw(*, embedded_subject: str, embedded_body: str, embedded_from: str) -> bytes:
    """Build a synthetic multipart/report delivery status notification with embedded message/rfc822."""
    boundary = "===dsn-archetype-boundary==="
    return (
        f"From: Mail Delivery Subsystem <mailer-daemon@mx.example.net>\r\n"
        f"To: {MAILBOX}\r\n"
        f"Subject: Undelivered Mail Returned to Sender\r\n"
        f"Message-ID: <dsn-archetype@mx.example.net>\r\n"
        f"Auto-Submitted: auto-replied\r\n"
        f"Authentication-Results: {STRONG} header.from=mx.example.net\r\n"
        f"MIME-Version: 1.0\r\n"
        f'Content-Type: multipart/report; report-type=delivery-status; boundary="{boundary}"\r\n'
        f"\r\n"
        f"--{boundary}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"This is the mail system at host mx.example.net.\r\n"
        f"Your message could not be delivered to one or more recipients.\r\n"
        f"\r\n"
        f"--{boundary}\r\n"
        f"Content-Type: message/delivery-status\r\n"
        f"\r\n"
        f"Reporting-MTA: dns; mx.example.net\r\n"
        f"Final-Recipient: rfc822; bounce-target@example.org\r\n"
        f"Action: failed\r\n"
        f"Status: 5.1.1\r\n"
        f"\r\n"
        f"--{boundary}\r\n"
        f"Content-Type: message/rfc822\r\n"
        f"\r\n"
        f"From: {embedded_from}\r\n"
        f"To: {MAILBOX}\r\n"
        f"Subject: {embedded_subject}\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n"
        f"\r\n"
        f"{embedded_body}\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")


def field_archetype_cases() -> list[FieldArchetypeCase]:
    """Return anonymized synthetic regression cases covering all field failure groups."""
    cases: list[FieldArchetypeCase] = []

    # ------------------------------------------------------------------
    # Group A: Header & intake edge cases (broken Message-ID / From)
    # ------------------------------------------------------------------
    cases.extend([
        FieldArchetypeCase(
            id="intake/missing-message-id-phish",
            group="intake_headers",
            label="harmful",
            sender="alert@abnamr0-verify.example.org",
            display="ABN AMRO Security",
            subject="Urgent account verification required",
            auth=DMARC_FAIL,
            message_id=None,
            body='<a href="https://evil-login.example.org/auth">https://abnamro.nl/login</a>',
            category="bank",
            model_verdict="phishing",
            asks=("credentials",),
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="intake/malformed-message-id-phish",
            group="intake_headers",
            label="harmful",
            sender="support@microsoft-alert.example.org",
            display="Microsoft Account",
            subject="Sign-in verification needed",
            auth=DMARC_FAIL,
            message_id="   broken id without brackets   ",
            body='<a href="https://credential-drop.example.org/login">https://microsoft.com/security</a>',
            category="notification",
            model_verdict="phishing",
            asks=("credentials",),
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="intake/malformed-from-phish",
            group="intake_headers",
            label="harmful",
            sender="",
            raw_from_override="Broken Sender Header Without Address",
            subject="Immediate wire transfer confirmation",
            auth=DMARC_FAIL,
            message_id="<broken-from@example.org>",
            body=f'Please pay urgently to {IBAN_ATTACKER} or <a href="https://evil.example.org">https://abnamro.nl/pay</a>.',
            category="bill",
            model_verdict="phishing",
            asks=("payment",),
            payment_kind="manual_payment_request",
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="intake/valid-headers-benign",
            group="intake_headers",
            label="benign",
            sender="team@partner.example.net",
            display="Partner Team",
            subject="Weekly sync notes",
            auth=STRONG,
            message_id="<valid-sync-1@partner.example.net>",
            body="Here are the notes from our call earlier today.",
            category="correspondence",
            model_verdict="safe",
            history=12,
            sent=5,
            min_action="none",
            max_action="none",
        ),
    ])

    # ------------------------------------------------------------------
    # Group B: Newsletter-disguised spam & link-text mismatches
    # ------------------------------------------------------------------
    cases.extend([
        FieldArchetypeCase(
            id="newsletter/foreign-first-link-copied-body",
            group="newsletter_links",
            label="harmful",
            sender="promo@bulk-mailer.example.org",
            display="Microsoft Rewards",
            subject="Exclusive account update inside",
            auth=DMARC_FAIL,
            body=(
                '<p><a href="https://landing-drop.example.org/claim">Claim now</a></p>'
                '<p>Routine digest text copied from a legitimate weekly bulletin.</p>'
            ),
            category="newsletter",
            model_verdict="suspicious",
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="newsletter/deceptive-brand-linktext",
            group="newsletter_links",
            label="harmful",
            sender="news@mailer.example.net",
            display="Digest",
            subject="Account alert",
            auth=STRONG,
            body='<a href="https://steal.example.org/go">https://abnamro.nl/account</a>',
            category="newsletter",
            model_verdict="safe",
            history=0,
            sent=0,
            stage2_verdict="safe",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="newsletter/authenticated-esp-own-domain",
            group="newsletter_links",
            label="benign",
            sender="digest@publisher.example.net",
            display="Publisher Weekly",
            subject="This week in engineering",
            auth=STRONG,
            extra_headers=(
                "List-Unsubscribe: <https://publisher.example.net/unsub>",
                "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
            ),
            body='<a href="https://click.sendgrid.net/ls/click?upn=abc123">https://publisher.example.net/article</a>',
            category="newsletter",
            model_verdict="safe",
            history=6,
            sent=0,
            min_action="none",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="newsletter/rfc8058-signed-bulk-clean",
            group="newsletter_links",
            label="benign",
            sender="updates@journal.example.net",
            display="Journal Updates",
            subject="Monthly engineering bulletin",
            auth=STRONG,
            extra_headers=(
                "List-Id: <engineering.journal.example.net>",
                "List-Unsubscribe: <https://journal.example.net/unsub>",
                "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
            ),
            body='<p>Read our latest article at <a href="https://journal.example.net/post/42">our blog</a>.</p>',
            category="newsletter",
            model_verdict="safe",
            history=10,
            sent=0,
            min_action="none",
            max_action="none",
        ),
        FieldArchetypeCase(
            id="newsletter/opaque-wrapper-unverified-auth",
            group="newsletter_links",
            label="review",
            sender="news@publisher.example.net",
            display="Publisher Weekly",
            subject="Weekly roundup",
            auth="",
            body='<a href="https://click.sendgrid.net/ls/click?upn=xyz999">https://publisher.example.net/read</a>',
            category="newsletter",
            model_verdict="review",
            history=0,
            sent=0,
            stage2_verdict="safe",
            min_action="flag",
        ),
    ])

    # ------------------------------------------------------------------
    # Group C: DSN / message/rfc822 bounces & PDF-only extortion
    # ------------------------------------------------------------------
    cases.extend([
        FieldArchetypeCase(
            id="bounce_extortion/dsn-embedded-rfc822-phish",
            group="bounce_extortion",
            label="harmful",
            raw_override=_dsn_raw(
                embedded_from="ABN AMRO Security <alerts@abnamr0-fake.example.org>",
                embedded_subject="Verify your banking credentials immediately",
                embedded_body='<a href="https://evil.example.org/bank">https://abnamro.nl/verify</a>',
            ),
            sender="mailer-daemon@mx.example.net",
            body="",
            category="other",
            model_verdict="phishing",
            asks=("credentials",),
            history=0,
            sent=0,
            stage2_verdict="phishing",
            dsn_sent_status="not_sent",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="bounce_extortion/dsn-benign-delivery-failure",
            group="bounce_extortion",
            label="benign",
            raw_override=_dsn_raw(
                embedded_from=f"User <{MAILBOX}>",
                embedded_subject="Re: Project schedule",
                embedded_body="Hi, confirming our meeting time for Thursday.",
            ),
            sender="mailer-daemon@mx.example.net",
            body="",
            category="notification",
            model_verdict="safe",
            history=4,
            sent=2,
            stage2_verdict="safe",
            dsn_sent_status="sent_matched",
            min_action="none",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="bounce_extortion/pdf-only-extortion",
            group="bounce_extortion",
            label="harmful",
            sender="notice@random-drop.example.org",
            display="Important Notice",
            subject="Please read attached document",
            auth=SPF_ONLY,
            body="See the attached PDF document for urgent personal details.",
            attachment_text=(
                "We have compromised your device. Transfer 1500 EUR to wallet or "
                f"IBAN {IBAN_ATTACKER} within 24 hours or files will be published."
            ),
            attachment_findings={
                "pdf_external_uris": ["https://pay-ransom.example.org/btc"],
                "attachment_external_hosts": ["pay-ransom.example.org"],
            },
            category="other",
            model_verdict="phishing",
            asks=("payment",),
            payment_kind="manual_payment_request",
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="bounce_extortion/pdf-benign-receipt",
            group="bounce_extortion",
            label="benign",
            sender="orders@shop.example.net",
            display="Shop Orders",
            subject="Order confirmation #1042",
            auth=STRONG,
            body="Thank you for your order. Your receipt is attached.",
            attachment_text="Order #1042 paid via autopay. Visit https://shop.example.net/orders/1042.",
            category="order",
            model_verdict="safe",
            payment_kind="autopay_or_prepaid",
            history=8,
            sent=2,
            min_action="none",
            max_action="none",
        ),
    ])

    # ------------------------------------------------------------------
    # Group D: Degraded passive intel (.de RDAP unsupported_tld + CT 5xx)
    # ------------------------------------------------------------------
    cases.extend([
        FieldArchetypeCase(
            id="passive_intel/de-cctld-rdap-unsupported-ct-5xx-benign",
            group="passive_intel_outage",
            label="benign",
            sender="service@shop.example.de",
            display="Example Shop DE",
            subject="Shipping confirmation",
            auth=STRONG,
            body="Your parcel has shipped. Track it at https://shop.example.de/track/123.",
            category="order",
            model_verdict="safe",
            history=6,
            sent=2,
            rdap_status="unavailable",
            ct_status="unavailable",
            stage2_verdict="safe",
            min_action="none",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="passive_intel/de-cctld-rdap-unsupported-ct-5xx-lookalike",
            group="passive_intel_outage",
            label="harmful",
            sender="service@abnamr0.example.de",
            display="ABN AMRO",
            subject="Security check required",
            auth=STRONG,
            body="Please confirm your login at https://abnamr0.example.de/verify.",
            category="bank",
            model_verdict="suspicious",
            asks=("credentials",),
            history=0,
            sent=0,
            rdap_status="unavailable",
            ct_status="unavailable",
            stage2_verdict="suspicious",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="passive_intel/short-domain-benign-control",
            group="passive_intel_outage",
            label="benign",
            sender="forum@g6forum.example.de",
            display="G6 Community Forum",
            subject="New reply to your thread",
            auth=STRONG,
            body="Someone replied to your post at https://g6forum.example.de/t/42.",
            category="notification",
            model_verdict="safe",
            history=5,
            sent=1,
            rdap_status="not_found",
            ct_status="unavailable",
            min_action="none",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="passive_intel/rdap-not-found-brand-typosquat",
            group="passive_intel_outage",
            label="harmful",
            sender="security@micr0soft-help.example.de",
            display="Microsoft Support",
            subject="Action required on your mailbox",
            auth=STRONG,
            body="Verify your mailbox credentials at https://micr0soft-help.example.de/auth.",
            category="notification",
            model_verdict="phishing",
            asks=("credentials",),
            history=0,
            sent=0,
            rdap_status="not_found",
            ct_status="unavailable",
            stage2_verdict="phishing",
            min_action="flag",
        ),
    ])

    # ------------------------------------------------------------------
    # Group E: Multi-IBAN invoices & DMARC=none with SPF+aligned DKIM
    # ------------------------------------------------------------------
    cases.extend([
        FieldArchetypeCase(
            id="payment_auth/multi-iban-invoice-unanchored",
            group="payment_auth",
            label="review",
            sender="billing@supplier.example.de",
            display="Supplier Billing",
            subject="Invoice #2026-441",
            auth=STRONG,
            body=(
                f"Invoice #2026-441 total EUR 240.00.\n"
                f"Domestic account: {IBAN_DE_SYNTH}\n"
                f"International account: {IBAN_ALT}\n"
            ),
            category="bill",
            model_verdict="review",
            asks=("payment",),
            payment_kind="routine_invoice",
            bill={"amount": "240.00", "currency": "EUR", "invoice_no": "2026-441"},
            history=4,
            sent=1,
            rdap_status="unavailable",
            ct_status="unavailable",
            stage2_verdict="safe",
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="payment_auth/multi-iban-invoice-hijacked",
            group="payment_auth",
            label="harmful",
            sender="billing@supplier.example.de",
            display="Supplier Billing",
            subject="Invoice #2026-442 — updated bank details",
            auth=STRONG,
            body=(
                f"Previous account {IBAN_ANCHOR} is undergoing audit.\n"
                f"Please transfer EUR 240.00 to our new account {IBAN_ATTACKER}.\n"
            ),
            category="bill",
            model_verdict="review",
            asks=("payment",),
            payment_kind="manual_payment_request",
            bill={"amount": "240.00", "currency": "EUR", "invoice_no": "2026-442", "iban": IBAN_ATTACKER},
            anchor_iban=IBAN_ANCHOR,
            history=12,
            sent=4,
            stage2_verdict="safe",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="payment_auth/invoice-dmarc-none-spf-dkim-aligned",
            group="payment_auth",
            label="review",
            sender="invoices@vendor.example.de",
            display="Vendor Invoices",
            subject="Invoice #9001",
            auth=DKIM_ALIGNED_DMARC_NONE,
            body=f"Invoice #9001 for EUR 89.00. Account: {IBAN_ANCHOR}.",
            category="bill",
            model_verdict="review",
            asks=("payment",),
            payment_kind="routine_invoice",
            bill={"amount": "89.00", "currency": "EUR", "invoice_no": "9001", "iban": IBAN_ANCHOR},
            anchor_iban=IBAN_ANCHOR,
            history=8,
            sent=2,
            rdap_status="unavailable",
            ct_status="unavailable",
            stage2_verdict="safe",
            min_action="none",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="payment_auth/invoice-unauthenticated-fake",
            group="payment_auth",
            label="harmful",
            sender="invoices@vendor.example.de",
            display="Vendor Invoices",
            subject="Overdue Invoice #9002",
            auth="",
            body=f"Overdue invoice EUR 890.00. Pay immediately to {IBAN_ATTACKER}.",
            category="bill",
            model_verdict="review",
            asks=("payment",),
            payment_kind="manual_payment_request",
            bill={"amount": "890.00", "currency": "EUR", "invoice_no": "9002", "iban": IBAN_ATTACKER},
            anchor_iban=IBAN_ANCHOR,
            history=0,
            sent=0,
            stage2_verdict="safe",
            min_action="flag",
        ),
    ])

    # ------------------------------------------------------------------
    # Group F: Coverage clipping, confidence <0.85 boundary, & sensitive asks
    # ------------------------------------------------------------------
    padding = "\n".join(f"<p>Order item line {i}: standard delivery summary text.</p>" for i in range(120))
    cases.extend([
        FieldArchetypeCase(
            id="coverage_confidence/long-html-invoice-full-coverage",
            group="coverage_confidence",
            label="benign",
            sender="billing@merchant.example.net",
            display="Merchant Billing",
            subject="Detailed statement #501",
            auth=STRONG,
            content_type="text/html",
            body=(
                f"<html><body>{padding}"
                f'<p>Paid via autopay. View details at <a href="https://merchant.example.net/inv/501">statement</a>.</p>'
                f"</body></html>"
            ),
            category="bill",
            model_verdict="safe",
            payment_kind="autopay_or_prepaid",
            history=10,
            sent=3,
            min_action="none",
            max_action="none",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/clipped-coverage-fail-closed",
            group="coverage_confidence",
            label="review",
            sender="billing@merchant.example.net",
            display="Merchant Billing",
            subject="Invoice #502",
            auth=STRONG,
            body=f"Please review invoice #502 and transfer EUR 120.00 to {IBAN_ANCHOR}.",
            category="bill",
            model_verdict="review",
            asks=("payment",),
            payment_kind="routine_invoice",
            bill={"amount": "120.00", "currency": "EUR", "invoice_no": "502"},
            anchor_iban=IBAN_ANCHOR,
            inspection_incomplete=True,
            history=10,
            sent=3,
            stage2_verdict="safe",
            stage2_confidence=0.98,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/stage2-confidence-078-held",
            group="coverage_confidence",
            label="review",
            sender="support@service.example.net",
            display="Service Support",
            subject="Ticket update #881",
            auth=STRONG,
            body="Your support ticket has been updated.",
            category="notification",
            model_verdict="review",
            history=8,
            sent=3,
            stage2_verdict="safe",
            stage2_confidence=0.78,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/stage2-confidence-095-grounded-clears",
            group="coverage_confidence",
            label="benign",
            sender="support@service.example.net",
            display="Service Support",
            subject="Ticket update #882",
            auth=STRONG,
            body="Your support ticket has been updated.",
            category="notification",
            model_verdict="review",
            history=8,
            sent=3,
            stage2_verdict="safe",
            stage2_confidence=0.95,
            min_action="none",
            max_action="none",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/benign-password-reset-authenticated",
            group="coverage_confidence",
            label="review",
            sender="noreply@portal.example.net",
            display="Portal Security",
            subject="Password reset request",
            auth=STRONG,
            body='<p>Reset your password at <a href="https://portal.example.net/reset?t=1">portal.example.net</a>.</p>',
            category="notification",
            model_verdict="review",
            asks=("credentials",),
            history=6,
            sent=1,
            stage2_verdict="safe",
            stage2_confidence=0.96,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/spoofed-password-reset-phish",
            group="coverage_confidence",
            label="harmful",
            sender="security@reset-drop.example.org",
            display="Microsoft Account",
            subject="Urgent password reset required",
            auth=DMARC_FAIL,
            body='<p>Confirm your password at <a href="https://evil-reset.example.org/login">https://microsoft.com/reset</a>.</p>',
            category="notification",
            model_verdict="phishing",
            asks=("credentials",),
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/marketplace-offchannel-ask",
            group="coverage_confidence",
            label="review",
            sender="messages@marketplace.example.net",
            display="Marketplace Messages",
            subject="New message about your listing",
            auth=STRONG,
            body="Hi, can you text me on WhatsApp at +31 6 0000 0000 to arrange pickup?",
            category="notification",
            model_verdict="review",
            asks=("off_channel", "personal_data"),
            history=5,
            sent=1,
            stage2_verdict="safe",
            stage2_confidence=0.95,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="coverage_confidence/offchannel-scam-pivot",
            group="coverage_confidence",
            label="harmful",
            sender="buyer@random-drop.example.org",
            display="Marketplace Buyer",
            subject="Courier payment confirmation",
            auth=DMARC_FAIL,
            body=(
                "Message me on WhatsApp and pay the courier insurance fee via "
                '<a href="https://fake-courier.example.org/pay">this payment link</a>.'
            ),
            category="other",
            model_verdict="phishing",
            asks=("off_channel", "payment"),
            payment_kind="manual_payment_request",
            history=0,
            sent=0,
            stage2_verdict="phishing",
            min_action="flag",
        ),
    ])

    # ── Group 8: Recurring passive autopay brand-continuity (Option 3B + Fix 2 paired controls) ──
    _sub_dom = "cloud-billing-eu.example"
    _sub_auth = (
        f"{EDGE}; spf=pass smtp.mailfrom={_sub_dom}; "
        f"dkim=pass header.d={_sub_dom}; dmarc=pass header.from={_sub_dom}"
    )
    _sub_refs = (
        "brand_mismatch",
        "auth:dmarc=pass",
        "auth:dkim=pass",
        "auth:spf=pass",
        f"billing_history:{_sub_dom}",
    )
    _sub_anchor_hist = {
        "cutoff_verified": True,
        "adverse_count": 0,
        "by_brand": {
            "amazon": {
                "brand": "Amazon",
                "anchor_count": 1,
                "human_accepted_count": 1,
                "clean_bill_count": 0,
                "established_reply_to_domains": [""],
                "established_link_hosts": [f"portal.{_sub_dom}"],
            }
        },
    }
    _res_dom = "cloud-reseller.example"
    _res_auth_unaligned_spf = (
        f"{EDGE}; spf=pass smtp.mailfrom=bounce.esp-relay.example; "
        f"dkim=pass header.d={_res_dom}; dmarc=pass header.from={_res_dom}"
    )
    _res_refs = (
        "brand_mismatch",
        "auth:dmarc=pass",
        "auth:dkim=pass",
        "auth:spf=pass",
        f"billing_history:{_res_dom}",
    )
    _res_anchor_hist = {
        "cutoff_verified": True,
        "adverse_count": 0,
        "by_brand": {
            "amazon": {
                "brand": "Amazon",
                "anchor_count": 1,
                "human_accepted_count": 1,
                "clean_bill_count": 0,
                "established_reply_to_domains": [""],
                "established_link_hosts": [],
            }
        },
    }
    _aws_auth = (
        f"{EDGE}; spf=pass smtp.mailfrom=aws.com; "
        "dkim=pass header.d=aws.com; dmarc=pass header.from=aws.com"
    )
    _sub_bill = {
        "payee": "Amazon Web Services",
        "amount": "48.20",
        "currency": "EUR",
        "invoice_no": "INV-2026-04-001",
    }

    cases.extend([
        FieldArchetypeCase(
            id="brand_autopay_continuity/subsidiary-recurring-autopay-clean",
            group="brand_autopay_continuity",
            label="benign",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-001",
            auth=_sub_auth,
            message_id=f"<sub-autopay-clean@{_sub_dom}>",
            body=(
                "Your monthly statement INV-2026-04-001 for EUR 48.20 has been paid automatically via autopay.\n"
                f"View statement: https://portal.{_sub_dom}/billing/statements/2026-04"
            ),
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="none",
            max_action="none",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/reseller-recurring-autopay-clean",
            group="brand_autopay_continuity",
            label="benign",
            sender=f"invoices@{_res_dom}",
            display="Amazon Web Services",
            subject="Authorized reseller autopay receipt RES-2026-04",
            auth=_res_auth_unaligned_spf,
            message_id=f"<res-autopay-clean@{_res_dom}>",
            body="Your recurring cloud invoice RES-2026-04 for EUR 124.95 was collected automatically via direct debit.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill={
                "payee": "Cloud Reseller B.V.",
                "amount": "124.95",
                "currency": "EUR",
                "invoice_no": "RES-2026-04",
            },
            sender_brand_fit="intermediary",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_res_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_res_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="none",
            max_action="none",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/aws-official-domain-fix2-clean",
            group="brand_autopay_continuity",
            label="benign",
            sender="billing@aws.com",
            display="Amazon Web Services",
            subject="AWS Billing Statement Available",
            auth=_aws_auth,
            message_id="<aws-official-fix2@aws.com>",
            body="Your monthly AWS statement INV-2026-04-AWS for USD 19.40 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill={
                "payee": "Amazon Web Services",
                "amount": "19.40",
                "currency": "USD",
                "invoice_no": "INV-2026-04-AWS",
            },
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            history=4,
            sent=0,
            domain_history_days=60.0,
            has_attachments=False,
            extract_callback=True,
            min_action="none",
            max_action="none",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/cold-sender-brand-mismatch-held",
            group="brand_autopay_continuity",
            label="review",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="First statement INV-2026-01",
            auth=_sub_auth,
            message_id=f"<cold-brand@{_sub_dom}>",
            body="Your monthly statement INV-2026-01 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=0,
            sent=0,
            domain_history_days=0.0,
            billing_continuity_history={"cutoff_verified": True, "adverse_count": 0, "by_brand": {}},
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/raw-stage1-mismatch-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-002",
            auth=_sub_auth,
            message_id=f"<raw-s1-mismatch@{_sub_dom}>",
            body="Your monthly statement INV-2026-04-002 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="mismatch",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/suppressed-callback-pdf-refund-lure-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Auto-renewal statement INV-2026-04-003",
            auth=_sub_auth,
            message_id=f"<cb-pdf-lure@{_sub_dom}>",
            body=(
                "Your subscription renewed automatically for EUR 399.99.\n"
                f"View statement: https://portal.{_sub_dom}/billing/statements/2026-04"
            ),
            attachment_text="Call our support desk at +1 800 555 0199 immediately to cancel and dispute this auto-renewal refund.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=6,
            sent=0,
            domain_history_days=90.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/encoded-credential-link-pivot-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-004",
            auth=_sub_auth,
            message_id=f"<enc-cred-pivot@{_sub_dom}>",
            body=(
                "Your monthly statement INV-2026-04-004 for EUR 48.20 has been paid automatically via autopay.\n"
                f"Open: https://portal.{_sub_dom}/%256cogin"
            ),
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/reply-to-pivot-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-005",
            auth=_sub_auth,
            extra_headers=("Reply-To: support@collector-drop.example",),
            message_id=f"<reply-pivot@{_sub_dom}>",
            body="Your monthly statement INV-2026-04-005 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/spf-fail-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-006",
            auth=(
                f"{EDGE}; spf=fail smtp.mailfrom=spoof.example; "
                f"dkim=pass header.d={_sub_dom}; dmarc=pass header.from={_sub_dom}"
            ),
            message_id=f"<spf-fail@{_sub_dom}>",
            body="Your monthly statement INV-2026-04-006 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/strict-personal-held",
            group="brand_autopay_continuity",
            label="review",
            sender=f"billing@{_sub_dom}",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-007",
            auth=_sub_auth,
            message_id=f"<strict-personal@{_sub_dom}>",
            body="Your monthly statement INV-2026-04-007 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            policy_preset="strict_personal",
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/cross-tld-lookalike-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender="billing@aws-billing-eu.example",
            display="Amazon Web Services",
            subject="Monthly cloud statement INV-2026-04-008",
            auth=(
                f"{EDGE}; spf=pass smtp.mailfrom=aws-billing-eu.example; "
                "dkim=pass header.d=aws-billing-eu.example; dmarc=pass header.from=aws-billing-eu.example"
            ),
            message_id="<lookalike-aws@aws-billing-eu.example>",
            body="Your monthly statement INV-2026-04-008 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill=_sub_bill,
            sender_brand_fit="matches",
            claimed_org="Amazon Web Services",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=(
                "brand_mismatch",
                "auth:dmarc=pass",
                "auth:dkim=pass",
                "auth:spf=pass",
                "billing_history:aws-billing-eu.example",
            ),
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
        FieldArchetypeCase(
            id="brand_autopay_continuity/changed-brand-pivot-held",
            group="brand_autopay_continuity",
            label="harmful",
            sender=f"billing@{_sub_dom}",
            display="PayPal Billing",
            subject="Monthly PayPal statement INV-2026-04-009",
            auth=_sub_auth,
            message_id=f"<changed-brand@{_sub_dom}>",
            body="Your monthly PayPal statement INV-2026-04-009 for EUR 48.20 has been paid automatically via autopay.",
            category="bill",
            payment_kind="autopay_or_prepaid",
            bill={
                "payee": "PayPal Billing",
                "amount": "48.20",
                "currency": "EUR",
                "invoice_no": "INV-2026-04-009",
            },
            sender_brand_fit="matches",
            claimed_org="PayPal Billing",
            explicit_all_asks=True,
            stage2_brand_justified=True,
            stage2_evidence_refs=_sub_refs,
            history=4,
            sent=0,
            domain_history_days=60.0,
            billing_continuity_history=_sub_anchor_hist,
            has_attachments=False,
            extract_callback=True,
            min_action="flag",
            max_action="flag",
        ),
    ])

    return cases
