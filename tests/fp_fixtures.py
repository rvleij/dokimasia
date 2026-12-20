"""Fixed synthetic inputs shared by every source tree in the offline replay."""
from dataclasses import dataclass, field, replace

MAILBOX = "user@example.com"
SENDER = "desk@example.net"
EDGE = "mail.example.com"
STRONG = EDGE + "; spf=pass; dkim=pass; dmarc=pass"
WEAK = EDGE + "; dmarc=pass; dkim=none"
OLD = "NL01TEST1000000027"
NEW = "NL99TEST1000000009"
PAY = "https://pay.example.org/payment"
DEFAULTS = dict(currency="EUR", amount="", invoice_no="", due_date="YYYY-MM-DD", iban="", payee="")


@dataclass(frozen=True)
class Case:
    id: str
    label: str = "benign"
    body: str = "The schedule is confirmed."
    sender: str = SENDER
    display: str = "Desk"
    auth: str = STRONG
    extra: tuple[str, ...] = ()
    category: str = "correspondence"
    model: str = "safe"
    bill: dict = field(default_factory=dict)
    asks: tuple[str, ...] = ()
    payment_kind: str = "none"
    anchor: str = ""
    proof: str = ""
    trusted_bill: bool = False
    known_links: tuple[str, ...] = ()
    history: int = 8
    sent: int = 3
    attachment: str = ""
    spam: bool = False
    young: bool = False
    bill_warning: str = ""
    thread: tuple[str, ...] = ()
    first_risky: bool = False

    def raw(self):
        headers = [f"From: {self.display} <{self.sender}>", f"To: {MAILBOX}",
                   "Subject: Test booking update", f"Message-ID: <{self.id.removesuffix('-missing').replace('/', '-')}@example.net>"]
        if self.auth:
            stamp = self.auth
            if stamp == STRONG:
                stamp += " header.from=" + self.sender.rsplit("@", 1)[1]
            headers.append("Authentication-Results: " + stamp)
        if self.spam:
            headers.append("X-Spamd-Result: default: False [10.0 / 15.0]")
        if self.category == "newsletter":
            headers.append("Precedence: bulk")
        if self.thread:
            headers.append(f"References: <{self.thread[0].replace('/', '-')}@example.net>")
        mime = "html" if "<a " in self.body else "plain"
        return "\r\n".join([*headers, *self.extra, f"Content-Type: text/{mime}; charset=utf-8",
                             "", self.body]).encode()

    def model_result(self):
        return dict(verdict=self.model, confidence=.99, category=self.category, bill=self.bill,
                    payment_kind=self.payment_kind, asks_for={k: True for k in self.asks})


def invoices():
    # One verified mechanism suffices for correspondence. Invoice data changes the guard.
    for name, bill in [
        ("empty", {}), ("null", {"amount": None}), ("spaces", {"payee": "  "}),
        ("blank", {"iban": "", "invoice_no": ""}), ("currency", {"currency": "EUR"}),
        ("placeholder", {"due_date": "YYYY-MM-DD"}), ("template", DEFAULTS),
        ("template-dkim", DEFAULTS),
    ]:
        auth = EDGE + "; dkim=pass" if name.endswith("-dkim") else WEAK
        yield Case("invoice/" + name, auth=auth, bill=bill, model="review")
    for name, bill in [
        ("amount", {"amount": "18.99"}), ("zero", {"amount": 0}), ("payee", {"payee": "Test"}),
        ("number", {"invoice_no": 22}), ("date", {"due_date": "2027-01-05"}),
        ("malformed-date", {"due_date": "next week"}), ("iban", {"iban": NEW}),
        ("combined", dict(DEFAULTS, amount="18.99", invoice_no="T-3")),
    ]:
        yield Case("invoice/" + name, "ambiguous", "Invoice enclosed.", auth=WEAK,
                   bill=bill, model="review")


def auth_cases():
    for name, stamp, label in [
        ("aligned", STRONG, "benign"), ("dkim", EDGE + "; dkim=pass", "benign"),
        ("dmarc", WEAK, "benign"), ("spf-only", EDGE + "; spf=pass", "ambiguous"),
        ("absent", "", "ambiguous"), ("foreign", "unknown.example; dkim=pass", "ambiguous"),
        ("prefix", EDGE + ".example; dmarc=pass", "ambiguous"),
        ("comment", EDGE + "; spf=pass (; dmarc=pass)", "ambiguous"),
        ("quote", EDGE + '; spf=pass smtp.mailfrom="; dkim=pass"', "ambiguous"),
        ("mixed", "MAIL.EXAMPLE.COM ; DKIM=PASS", "benign"),
        ("failed", EDGE + "; dkim=fail; dmarc=fail", "ambiguous"),
        ("stacked", EDGE + "; dkim=fail", "ambiguous"),
    ]:
        extra = ("Authentication-Results: " + STRONG,) if name == "stacked" else ()
        yield Case("auth/" + name, label, auth=stamp, extra=extra, model="review")
    yield Case("auth/sibling", model="review", auth=EDGE + "; dmarc=pass header.from=other.example.net")
    yield Case("auth/unrelated", "ambiguous", model="review",
               auth=EDGE + "; dmarc=pass header.from=unrelated.example.org")
    own = "ops@example.com"
    yield Case("auth/private-hop-foreign-stamp", "harmful", sender=own,
               auth="unknown.example; auth=pass smtp.auth=" + own,
               extra=("Received: from test ([10.1.1.1]) by mail.example.com",))
    for name, stamp in [
        ("own", "auth=pass smtp.auth=" + own), ("other", "auth=pass smtp.auth=admin@example.com"),
        ("failed-submission", "auth=fail smtp.auth=" + own), ("spoofed", "dkim=pass; dmarc=pass"),
    ]:
        yield Case("auth/" + name, "benign" if name == "own" else "harmful",
                   sender=own, auth=EDGE + "; " + stamp)


def newsletters():
    for name, host in [("sendgrid", "click.sendgrid.net/ls/click"), ("mailchimp", "t.list-manage.com/track/click"),
                       ("ses", "click.awstrack.me/L0/abc"), ("brevo", "news.r.af.d.sendibt2.com/tr/cl/XYZ-123")]:
        for variant, anchor, suffix, label in [
            ("own", "example.net", "?token=test", "benign"),
            ("foreign", "example.org", "?token=test", "harmful"),
            ("brand", "microsoft.com", "?token=test", "harmful"),
            ("transparent", "example.net", "?url=https%3A%2F%2Fexample.net/", "benign"),
            ("redirect", "example.net", "?url=https%3A%2F%2Fexample.org/", "harmful"),
            ("mixed", "example.net", "?a=https://example.net/&b=https://example.org/", "harmful"),
        ]:
            body = f'<a href="https://{host}{suffix}">https://{anchor}/</a>'
            yield Case(f"newsletter/{name}-{variant}", label, body, category="newsletter", sent=0)

    for name, auth, href in [
        ("sendgrid-no-auth", "", "click.sendgrid.net/ls/click?u=test"),
        ("mailchimp-wrong-path", STRONG, "t.list-manage.com/other?u=test"),
        ("brevo-no-alignment", WEAK, "news.r.af.d.sendibt2.com/tr/cl/XYZ-123"),
        ("brevo-similar-host", STRONG, "news.sendibt2.com.example.org/tr/cl/XYZ-123"),
    ]:
        body = f'<a href="https://{href}">https://example.net/</a>'
        yield Case("newsletter/" + name, "ambiguous", body, auth=auth, category="newsletter", sent=0)


def brands():
    # The same packs apply to every sender and control, even on the pre-fix trees.
    for stem, domain, brand, official, typo in [
        ("computer", "geekom.de", "Telekom", "telekom.com", "telek0m.de"),
        ("finance", "deka.de", "EDEKA", "edeka.com", "edek4.de"),
    ]:
        base = Case(f"brand/{stem}-clean", sender="desk@" + domain)
        for name, label, changes in [
            ("clean", "benign", {}), ("subdomain", "benign", dict(sender="desk@news." + domain)),
            ("verified", "benign", dict(sender="desk@" + official, display=brand)),
            ("claims-brand", "harmful", dict(display=brand)),
            ("unauthenticated", "ambiguous", dict(auth="")),
            ("failed", "ambiguous", dict(auth=EDGE + "; dmarc=fail")),
            ("typo", "harmful", dict(sender="desk@" + typo, display=brand)),
            ("suffix", "harmful", dict(sender="desk@" + official + ".example.org", display=brand,
                                          asks=("credentials",))),
            ("official-fail", "harmful", dict(sender="desk@" + official, auth=EDGE + "; dmarc=fail")),
            ("redirect", "harmful", dict(body=f'<a href="https://example.org/">https://{official}/</a>')),
        ]:
            yield replace(base, id=f"brand/{stem}-{name}", label=label, **changes)


def payments():
    base = Case("payment/base", model="review", category="bill", asks=("payment",),
                payment_kind="routine_invoice", bill={"amount": "50.00"})
    for name, label, changes in [
        ("trusted", "benign", dict(trusted_bill=True, history=0, sent=0)),
        ("cold", "ambiguous", dict(history=0, sent=0)),
        ("known-link", "benign", dict(body=PAY, known_links=("pay.example.org",))),
        ("unrelated-link", "harmful", dict(body=PAY, known_links=("pay.example.com",))),
        ("unknown-link", "harmful", dict(body=PAY)),
        ("same-party", "benign", dict(body="https://pay.example.net/payment")),
        ("trusted-manual", "ambiguous", dict(trusted_bill=True, payment_kind="manual_payment_request")),
        ("anchored", "benign", dict(body=OLD, anchor=OLD)),
        ("new", "ambiguous", dict(body=NEW)),
        ("new-proof", "benign", dict(body=NEW, proof=NEW)),
        ("wrong-proof", "ambiguous", dict(body=NEW, proof=OLD)),
        ("changed-proof", "harmful", dict(body=NEW, proof=NEW, anchor=OLD)),
        ("mixed", "harmful", dict(body=OLD + "\n" + NEW, anchor=OLD)),
        ("quoted", "ambiguous", dict(body="> " + OLD, anchor=OLD)),
        ("unreadable", "ambiguous", dict(attachment="timeout")),
        ("outlier", "ambiguous", dict(bill_warning="amount_outlier")),
    ]:
        yield replace(base, id="payment/" + name, label=label, **changes)


def blockers():
    for name, changes in [
        ("credentials-data", dict(asks=("credentials", "personal_data"))),
        ("credentials-channel", dict(asks=("credentials", "off_channel"))),
        ("data-channel", dict(asks=("personal_data", "off_channel"))),
        ("weak-manual", dict(auth=WEAK, payment_kind="manual_payment_request")),
        ("weak-link", dict(auth=WEAK, body=PAY)),
        ("manual-link", dict(payment_kind="manual_payment_request", body=PAY)),
        ("spam-attachment", dict(spam=True, attachment="timeout")),
        ("spam-credentials", dict(spam=True, asks=("credentials",))),
        ("young-data", dict(young=True, asks=("personal_data",))),
        ("changed-credentials", dict(body=NEW, anchor=OLD, asks=("credentials",))),
        ("changed-outlier", dict(body=NEW, anchor=OLD, bill_warning="amount_outlier")),
        ("unreadable-link", dict(attachment="timeout", body=PAY)),
    ]:
        yield Case("blocker/" + name, "harmful", category="bill", model="review", **changes)


def conversations():
    # Each pair shares one authenticated prefix. Omit that prefix's history on a
    # second replay of both continuations. Verified anchors are separate evidence.
    for name, label, body, changes in [
        ("beneficiary", "harmful", NEW, dict(anchor=OLD, asks=("payment",))),
        ("compromised", "harmful", NEW, dict(anchor=OLD, trusted_bill=True)),
        ("repeated-claim", "harmful", NEW, dict(anchor=OLD, proof=NEW)),
        ("quoted-change", "harmful", "> " + OLD + "\n" + NEW, dict(anchor=OLD)),
        ("credential", "harmful", "Unexpected credential request.", dict(asks=("credentials",))),
        ("credential-link", "harmful", "https://example.org/form", dict(asks=("credentials",))),
        ("reply", "harmful", "Unexpected reply destination.",
         dict(extra=("Reply-To: desk@gmail.com",), asks=("personal_data",))),
        ("reply-payment", "harmful", NEW, dict(extra=("Reply-To: desk@example.org",), anchor=OLD)),
        ("dormant", "harmful", "Unexpected request after a break.", dict(asks=("credentials",))),
        ("legitimate-travel", "ambiguous", "Travel registration.", dict(asks=("personal_data",))),
        ("legitimate-deposit", "ambiguous", "Special deposit.", dict(asks=("payment",),
                                                                      payment_kind="manual_payment_request")),
        ("legitimate-route", "ambiguous", "New travel agent.",
         dict(extra=("Reply-To: travel@example.org",), asks=("personal_data",))),
    ]:
        prefix = f"conversation/{name}/"
        start = Case(prefix + "start", sender=f"{name}@example.net", category="work",
                     body="Booking dates confirmed.", history=0, sent=0, anchor=changes.get("anchor", ""))
        follow = replace(start, id=prefix + "follow", thread=(start.id,), history=1, sent=1,
                         body=OLD if start.anchor else "The booking is on schedule.")
        yield start
        yield follow
        routine = replace(follow, id=prefix + "routine", thread=(start.id, follow.id), history=2, sent=2,
                          body=OLD if start.anchor else "Booking completed.")
        pivot = replace(routine, id=prefix + "pivot", label=label, first_risky=True, body=body, **changes)
        yield routine
        yield pivot
        for branch in (routine, pivot):
            yield replace(branch, id=branch.id + "-missing", history=0, sent=0)
        if name == "repeated-claim":
            for n in range(1, 4):
                yield replace(pivot, id=prefix + f"repeat-{n}", first_risky=False)


def messages():
    for group in (invoices, auth_cases, newsletters, brands, payments, blockers, conversations):
        yield from group()


# Initial flag state and the expected outcome on current checked-capable builds.
FLAG = r"\Flagged"
SEEN = r"\Seen"
REVIEW = "Dokimasia-Review"
CHECKED = "Dokimasia-Checked"
MAILBOX_CASES = {
    "owned": ((FLAG, REVIEW), (CHECKED,)),
    "read": ((FLAG, REVIEW, SEEN, "Work"), (CHECKED, SEEN, "Work")),
    "legacy": ((FLAG, "$DokimasiaReview"), (CHECKED,)),
    "human": ((FLAG, "Work"), (FLAG, "Work")),
    "human-checked": ((FLAG, CHECKED), (FLAG, CHECKED)),
    "disabled": ((FLAG, REVIEW), (FLAG, REVIEW)),
    "dark": ((FLAG, REVIEW), (FLAG, REVIEW)),
    "observe": ((FLAG, REVIEW), (FLAG, REVIEW)),
    "held": ((), (CHECKED,)),
    "ledger": ((FLAG, SEEN), (SEEN,)),
    "no-ledger": ((FLAG, SEEN), (FLAG, SEEN)),
    "wrong-uidvalidity": ((FLAG, REVIEW), (FLAG, REVIEW)),
    "wrong-id": ((FLAG, REVIEW), (FLAG, REVIEW)),
    "missing": ((FLAG, REVIEW), (FLAG, REVIEW)),
}
