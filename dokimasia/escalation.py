"""Trigger v2 — which unknown mails earn a full investigation (tier 3).

The daemon cannot investigate: it has no tools, no web and no time. What it *can* do is decide
which mail deserves one, and put it in a queue that a Hermes worker drains.

**Why this is not a category list.** The first draft fired on high-stakes categories (recruiter,
bank, government, new-payee invoice). Phase 0 measured that predicate on seven real campaigns
and it burned a dossier on generic vendor marketing (haimaker.ai) and on bulk advertising
(teater-wand.lol) — four of twelve mails. Robin's own definition is the better one: *a stranger
opens a conversation with a proposal, a suggestion or a conversation starter, whatever the
topic*. Taken literally that still includes the shoe-insert spam, so the discriminator that
actually separates them is not topic, it is **whether the mail was written to him**.

Trigger v2 fires only when all four hold:

1. **No verified relationship** — never answered him, never received an answer, not on the
   trusted list. This is the condition the `count_from` self-count broke: it counted the mail
   under judgement as prior history, so the branch was unreachable in production.
2. **Personal approach** — his first name, his employer or career, or a local-part built from a
   role word plus a name. Haimaker greets "Hi," and carries a Resend unsubscribe token;
   Dickson Esther recites the Kendrion progression and asks him to reply EXPLORE.
3. **It wants something or opens a channel** — a question, an ask, a form, an attachment, an
   invitation to reply or to call.
4. **Not our own infrastructure, not routine** — own domain, authenticated local submission,
   local MTA injection, `[skip_review]`, bulk headers, newsletter, a bill from a known payee.

Deliberately absent: **the model's verdict**. Dickson Esther was `safe 0.74` and the model's
reasons were correct. Tier 2 is evidence inside the dossier, never a gate on it.

Everything here is string work on the message we already parsed — no lookups, no rendering,
no connection to anything. The never-open rule is untouched.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import replace

# Reuse the folding used for brand matching rather than growing a second one. Private in
# features, imported on purpose: two word-folders that drift apart is how whole-word matching
# broke the first time (commit ca6af66).
from .baseline import DORMANT_DAYS, human_trusted, own_domain_status, raising_devs
from .classify import CATEGORIES
from .features import _words, bulk_reason, bulk_suppression_authenticated
from .signals import DEV_TEXTS
from . import attachment_channel, bills, decision_trace as trace, policy


def _clean_claimed_org(verdict) -> str:
    """Strip invisible/BiDi Cf characters and collapse whitespace in model-reported claimed_org."""
    raw = str(getattr(verdict, "claimed_org", "") or "")
    return re.sub(
        r"\s+",
        " ",
        "".join(ch for ch in raw if unicodedata.category(ch) != "Cf"),
    ).strip()[:80].strip()


# Local-parts built from a role word: the address itself is the campaign's signature.
# dixonjane.executivesearch@, careerpathways78@, career.dicksonesther@ — three funnels, one shape.
ROLE_WORDS = frozenset({
    "career", "careers", "recruit", "recruiter", "recruiting", "recruitment", "talent",
    "executive", "executivesearch", "execsearch", "headhunter", "hiring", "hr", "hrm",
    "job", "jobs", "vacancy", "vacancies", "opportunity", "opportunities", "mandate",
    "search", "staffing", "consultancy", "consultant", "sourcing",
})

# Phrases that open a channel: an answer is expected from Robin.
CHANNEL_WORDS = (
    "reply", "reageren", "antwoord", "laat het weten", "let me know", "get in touch",
    "neem contact", "bel me", "call me", "schedule a call", "plan een gesprek",
    "kennismaken", "quick chat", "kort gesprek", "interested", "geinteresseerd",
    "geïnteresseerd", "solliciteer", "apply", "rsvp", "akkoord", "approve", "bevestig",
    "confirm", "onderteken", "sign",
)

# Hosts whose links are a form: answering means submitting data. Matched on the href string
# only — the link is never opened.
FORM_HOSTS = (
    "forms.gle", "forms.cloud.microsoft", "forms.office.com", "docs.google.com/forms",
    "typeform.com", "jotform.com", "surveymonkey.com", "form.jotform.com", "tally.so",
)

_STOP = frozenset(
    "de het een en van voor met the and for our your this that zijn is op in te of to a "
    "je jou uw uwe we wij ik".split()
)

_ROLE_SORTED = tuple(sorted(ROLE_WORDS, key=len, reverse=True))


def address_class(addr: str) -> str:
    """What shape the local-part has — the cross-campaign fingerprint.

    `dixonjane.executivesearch@gmail.com` -> roleword+name@gmail.com and
    `career.dicksonesther@gmail.com` -> roleword+name@gmail.com: the same class, which is the
    point. Kept as a readable string, not a hash, so a dossier can quote it.

    A role word is matched as a *prefix of a token*, not as a whole token: `careerpathways78` is
    one token because it has no separator, and splitting on separators alone missed it
    (caught by the test that asserts the three known funnels share one class).
    """
    local, _, domain = (addr or "").strip().lower().partition("@")
    if not domain:
        return "no-address"
    role = ""
    rest: list[str] = []
    for part in [p for p in re.split(r"[._+\-]+", local) if p]:
        letters = re.sub(r"\d+", "", part)
        hit = next((rw for rw in _ROLE_SORTED if letters.startswith(rw)), "")
        if hit and not role:
            role = hit
            tail = letters[len(hit):]
            if tail:
                rest.append(tail)
        elif letters:
            rest.append(letters)
    if role and rest:
        return f"roleword+name@{domain}"
    if role:
        return f"roleword@{domain}"
    if re.search(r"\d{2,}", local):
        return f"name+digits@{domain}"
    return f"plain@{domain}"


def subject_class(subject: str) -> str:
    """The first six content words of the subject, order preserved — a readable template."""
    seen: list[str] = []
    for word in _words(subject or ""):
        if word in _STOP or len(word) <= 2 or word in seen:
            continue
        seen.append(word)
    return " ".join(seen[:6])


def campaign_label(from_addr: str, subject: str) -> str:
    return f"{address_class(from_addr)} :: {subject_class(subject)}"


def campaign_key(from_addr: str, subject: str) -> str:
    """Stable id for "this campaign", so a second instance never pays for a second dossier.

    Built from the address class *and* the subject template, not from the address: the whole
    reason the three recruiter funnels are recognisable is that the sock account changes and the
    shape does not. A near-miss falls through to a fresh investigation, which is the safe
    direction — a stale reputation entry that suppresses a real attack would not be.
    """
    raw = campaign_label(from_addr, subject)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def personal_signals(*, facts: dict, body: str, employers, first_name: str) -> tuple[int, list[str]]:
    """Evidence that this mail was written to Robin, not to a mailing list."""
    reasons: list[str] = []
    score = 0
    words = set(_words(body or ""))
    if first_name and first_name.lower() in words:
        score += 1
        reasons.append(f"noemt je bij je voornaam ({first_name})")
    named = [e for e in employers if e and e.lower() in words]
    if named:
        score += 1
        reasons.append("noemt je werkgever of loopbaan: " + ", ".join(named[:3]))
    cls = address_class(facts.get("from_addr", ""))
    if cls.startswith("roleword"):
        score += 1
        reasons.append(f"adrespatroon `{cls}` — zelfde constructie als de bekende funnels")
    return score, reasons


def channel_signals(*, verdict, body: str, links, attachments) -> tuple[bool, list[str]]:
    """Does it want something, or does it open a channel that expects an answer?"""
    reasons: list[str] = []
    asks = getattr(verdict, "asks_for", None) or {}
    asked = [k for k, v in asks.items() if v]
    if asked:
        reasons.append("vraagt om: " + ", ".join(asked))
    low = (body or "").lower()
    if "?" in (body or ""):
        reasons.append("stelt een vraag")
    for phrase in CHANNEL_WORDS:
        if phrase in low:
            reasons.append(f"opent een kanaal (\"{phrase}\")")
            break
    if attachments:
        reasons.append(f"bijlage: {attachments[0]}")
    for link in links or ():
        href = (link.get("href") or "").lower()
        if any(host in href for host in FORM_HOSTS):
            reasons.append("bevat een invulformulier")
            break
    return bool(reasons), reasons


_PAYMENT_LINK_TOKENS = (
    "tikkie", "betaalverzoek", "betaallink", "ideal", "bunq.me", "paypal",
    "mollie", "stripe", "adyen", "checkout", "pay.", "/pay/", "/payment",
)

_PAYMENT_TEXT_TOKENS = (
    "betaal", "betalen", "overmaken", "afrekenen", "pay now", "pay invoice",
    "make payment", "settle invoice",
)


def _relation_counts(relation: dict | None) -> tuple[int, int, int]:
    """Return (in_n, out_n, in_junk) from either profile_relation_v1 or legacy relation dict."""
    if not isinstance(relation, dict):
        return 0, 0, 0
    in_junk = int(relation.get("in_junk") or 0)
    counts = relation.get("counts")
    if isinstance(counts, dict) and counts.get("version") == "profile_relation_v1":
        if (counts.get("status") == "actueel"
                and isinstance(counts.get("in_n"), int)
                and isinstance(counts.get("out_n"), int)):
            return int(counts["in_n"]), int(counts["out_n"]), in_junk
        return 0, 0, in_junk
    return int(relation.get("in_n") or 0), int(relation.get("out_n") or 0), in_junk


def _has_external_payment_link(links, sender_domain: str, link_history=None, *, body: str = "",
                               exact_history: bool = False) -> bool:
    """True when an email carries an external, shortener, or unparseable payment link outside known hosts."""
    from .features import SHORTENERS, extract_plain_urls, safe_urlparse
    from .public_suffix import registrable_domain as tenant_domain

    body_urls = extract_plain_urls(body) if body else []
    if not links and not body_urls:
        return False

    own_td = tenant_domain(sender_domain or "")
    known_hosts = {str(h).strip().lower() for h in (link_history or ()) if h}
    known_tds = set() if exact_history else {td for h in known_hosts if (td := tenant_domain(h))}
    candidates = list(links or ()) + body_urls
    for link in candidates:
        if isinstance(link, dict):
            href = str(link.get("href") or "").strip()
            text = str(link.get("anchor") or link.get("text") or "").strip().lower()
        else:
            href = str(link or "").strip()
            text = ""
        if not href:
            continue
        parsed = safe_urlparse(href if "://" in href else f"https://{href}")
        if parsed is None:
            return True
        host = (parsed.hostname or "").strip(".").lower()
        if not host:
            continue
        td = tenant_domain(host)
        from .brand_domains import BUILTIN_REGISTRY as _BUILTIN_BRANDS
        if td in SHORTENERS or _BUILTIN_BRANDS.is_shortener_domain(host):
            return True
        if own_td and td == own_td:
            continue
        if host in known_hosts or (td and td in known_tds):
            continue
        low = href.lower()
        if any(tok in low for tok in _PAYMENT_LINK_TOKENS):
            return True
        if text and any(tok in text for tok in _PAYMENT_TEXT_TOKENS):
            return True
    return False


def _routine_confidence_low(verdict, check):
    confidence = float(getattr(verdict, "confidence", 0.0) or 0.0)
    low = confidence < 0.85
    trace.check(check, "triggered" if low else "no_match", "low_confidence" if low else "confidence_met",
                confidence=confidence, threshold=0.85, comparison="lt", met=low)
    return low


def routine_established_payment(*, signals: dict, verdict, payment: dict | None,
                                relation: dict | None,
                                domain_relation: dict | None = None,
                                brand_verified: bool = False,
                                links=None,
                                link_history=None,
                                body: str = "") -> bool:
    """True only when a bill/autopay from an established sender satisfies every BEC guardrail.

    Never exempts: hard signals, Rspamd threshold hits, prior rule raises, weak/missing auth,
    non-payment active asks, IBAN changes, uncertain/quoted IBANs, unanchored IBANs, cold senders,
    unreadable attachments, or external unhistorised payment links.
    """
    if (getattr(verdict, "verdict", None) != "safe"
            or _routine_confidence_low(verdict, "payment_confidence")
            or getattr(verdict, "category", None) != "bill"):
        return False

    pay = payment if payment is not None else (signals.get("payment") or {})
    auth = signals.get("auth") or {}
    verified_match = bills.verified_anchor_matches_payment(verdict, pay)
    if not bills.payment_auth_satisfied(auth, verified_anchor_match=verified_match):
        return False

    if (signals.get("hard") or signals.get("hard_hits")
            or signals.get("rspamd_caught")
            or signals.get("floor", "safe") != "safe"):
        return False

    asks = getattr(verdict, "asks_for", None) or {}
    if any(asks.get(k) for k in ("credentials", "personal_data", "off_channel")):
        return False

    if pay.get("changed") or pay.get("uncertain"):
        return False

    if attachment_channel.has_blocking_coverage_gap(pay.get("attachment_coverage")):
        return False

    accounts = pay.get("accounts") or []

    from .baseline import is_shared_mailbox_domain
    rel_kind = (relation or {}).get("kind") if isinstance(relation, dict) else None
    rel_source = (relation or {}).get("kind_source") if isinstance(relation, dict) else None
    in_n, out_n, in_junk = _relation_counts(relation)
    hist_in = int(signals.get("history_hits") or 0)
    hist_out = int(signals.get("sent_to") or 0)
    dom_name = str(domain_relation.get("dom") or "") if isinstance(domain_relation, dict) else ""
    dom_ok = bool(
        isinstance(domain_relation, dict)
        and auth.get("dmarc") == "pass"
        and not is_shared_mailbox_domain(dom_name)
        and int(domain_relation.get("in_n") or 0) >= 5
        and int(domain_relation.get("in_junk") or 0) == 0
    )
    established = bool(
        signals.get("trusted_bill")
        or human_trusted(rel_kind, rel_source)
        or (brand_verified and in_junk == 0 and (in_n >= 2 or hist_in >= 2))
        or (in_junk == 0 and (in_n >= 3 or out_n >= 1 or hist_in >= 3 or hist_out >= 1))
        or dom_ok
    )
    if not established:
        return False

    if getattr(verdict, "payment_kind", "none") == "manual_payment_request":
        return False

    anchors = {re.sub(r"\s+", "", str(a)).upper() for a in (pay.get("anchors") or ()) if a}
    bill = getattr(verdict, "bill", None) or {}
    bill_iban = re.sub(r"\s+", "", str(bill.get("iban") or "")).upper() if isinstance(bill, dict) else ""
    if bill_iban and bill_iban not in anchors:
        return False

    if accounts:
        account_ibans = {re.sub(r"\s+", "", str(a.get("iban") or "")).upper() for a in accounts if isinstance(a, dict)}
        if (pay.get("anchor_status") != "verified"
                or pay.get("unknown_accounts")
                or not account_ibans
                or not account_ibans.issubset(anchors)):
            return False
    else:
        sender_domain = (signals.get("facts") or {}).get("from_domain") or ""
        if _has_external_payment_link(links, sender_domain, link_history, body=body):
            return False

    return True


def routine_newsletter_paid_service(*, signals: dict, verdict,
                                    payment: dict | None,
                                    facts: dict | None = None,
                                    relation: dict | None = None,
                                    domain_relation: dict | None = None,
                                    brand_verified: bool = False,
                                    links=None,
                                    attachments=None,
                                    body: str = "") -> bool:
    """True only when a paid_service ask is a benign authenticated first-party newsletter promo.

    Never exempts: non-newsletter/non-bulk mail, weak/missing auth, freemail or shared sender
    domains, hard/Rspamd/prior rule hits, attachments or unreadable attachment coverage, any other
    ask (payment/credentials/data/off-channel/third-party referral), IBANs or manual payment
    requests, bulk-suppressed OCR/QR/attachment/SaaS external links, junk history, cold
    unestablished domains, or any external/shortener/malformed link.
    """
    sender_facts = facts or signals.get("facts") or {}
    if (getattr(verdict, "verdict", None) != "safe"
            or _routine_confidence_low(verdict, "offer_confidence")
            or getattr(verdict, "category", None) != "newsletter"
            or not (signals.get("bulk") or sender_facts.get("bulk"))):
        return False

    if sender_facts.get("freemail"):
        return False

    auth = signals.get("auth") or {}
    if not (auth.get("dkim") == "pass" and auth.get("dmarc") == "pass"):
        return False

    if (signals.get("hard") or signals.get("hard_hits")
            or signals.get("rspamd_caught")
            or signals.get("floor", "safe") != "safe"
            or attachments):
        return False

    if (signals.get("ocr_link_hosts")
            or signals.get("attachment_link_hosts_external")
            or signals.get("qr_hosts_external")
            or signals.get("abused_saas_hosts")
            or sender_facts.get("abused_saas_hosts")):
        return False

    asks = getattr(verdict, "asks_for", None) or {}
    if not asks.get("paid_service"):
        return False
    if any(asks.get(k) for k in ("payment", "credentials", "personal_data",
                                 "attachment_open", "third_party_referral", "off_channel")):
        return False

    if getattr(verdict, "payment_kind", "none") == "manual_payment_request":
        return False

    bill = getattr(verdict, "bill", None)
    if isinstance(bill, dict) and str(bill.get("iban") or "").strip():
        return False

    pay = payment if payment is not None else (signals.get("payment") or {})
    if (pay.get("changed") or pay.get("uncertain")
            or pay.get("accounts") or pay.get("unknown_accounts")):
        return False

    if attachment_channel.has_blocking_coverage_gap(pay.get("attachment_coverage")):
        return False

    from .baseline import is_shared_mailbox_domain
    from .features import SHORTENERS, extract_plain_urls, safe_urlparse
    from .public_suffix import registrable_domain as tenant_domain

    raw_from_dom = str(sender_facts.get("from_domain") or "").strip().lower()
    raw_reg_dom = str(sender_facts.get("registrable_domain") or "").strip().lower()
    sender_dom = raw_reg_dom or raw_from_dom
    if not sender_dom:
        return False
    own_td = tenant_domain(sender_dom)
    if (not own_td
            or is_shared_mailbox_domain(own_td)
            or is_shared_mailbox_domain(sender_dom)
            or (raw_from_dom and is_shared_mailbox_domain(raw_from_dom))):
        return False

    in_n, out_n, in_junk = _relation_counts(relation)
    if in_junk > 0:
        return False
    if isinstance(domain_relation, dict) and int(domain_relation.get("in_junk") or 0) > 0:
        return False

    hist_in = int(signals.get("history_hits") or 0)
    mail_hist = (relation or {}).get("mail_history") if isinstance(relation, dict) else None
    mail_safe_n = int((mail_hist or {}).get("safe_n") or 0) if isinstance(mail_hist, dict) else 0
    dom_name = str(domain_relation.get("dom") or "").strip().lower() if isinstance(domain_relation, dict) else ""
    dom_ok = bool(
        isinstance(domain_relation, dict)
        and dom_name
        and not is_shared_mailbox_domain(dom_name)
        and tenant_domain(dom_name) == own_td
        and int(domain_relation.get("in_n") or 0) >= 2
        and int(domain_relation.get("in_junk") or 0) == 0
    )
    established = bool(
        (brand_verified and (in_n >= 2 or hist_in >= 2 or mail_safe_n >= 2 or dom_ok))
        or (in_n >= 2 or out_n >= 1 or hist_in >= 2 or mail_safe_n >= 2)
        or dom_ok
    )
    if not established:
        return False

    from urllib.parse import unquote as _url_unquote
    from . import fp_domains
    from .brand_domains import BUILTIN_REGISTRY as _BUILTIN_BRANDS
    from .signals import unwrapped_destinations

    def _is_verified_esp_click_wrapper(norm_href: str, parsed_url, host_l: str, td_l: str) -> bool:
        if td_l in SHORTENERS or _BUILTIN_BRANDS.is_shortener_domain(host_l) or parsed_url.params:
            return False
        if any(segment in {".", ".."} for segment in parsed_url.path.split("/")):
            return False
        if (parsed_url.netloc or "").lower() != host_l:
            return False
        if any(c.isspace() or c in "@\\" for c in norm_href):
            return False
        # Any exposed redirect destination must belong to the sender's own tenant.
        embedded = unwrapped_destinations(norm_href, limit=None, mixed_case=True)
        if any(tenant_domain(h) != own_td for h in embedded):
            return False
        # Reject ambiguous schemeless redirect parameters (mirroring _tracker_decision)
        # unless every unwrapped destination already matched own_td above.
        if not embedded:
            tail = norm_href.split("://", 1)[-1][len(host_l):]
            for _ in range(2):
                tail = _url_unquote(tail)
            if re.search(r"//|[:\\%#]|(?:^|[?&])(?:url|target|dest|redirect|next|return)=", tail, re.I):
                return False
        if parsed_url.path in fp_domains.LEGACY_CLICK_PATHS.get(td_l, ()):
            return True
        for path in (
            fp_domains.EXACT_HOST_CLICK_PATHS.get(host_l, ())
            + fp_domains.CLICK_PATHS.get(td_l, ())
        ):
            if (
                (path.endswith("/") and parsed_url.path.startswith(path) and len(parsed_url.path) > len(path))
                or (parsed_url.path == path and parsed_url.query and not path.endswith("/"))
            ):
                return True
        return False

    body_urls = extract_plain_urls(body) if body else []
    for link in list(links or ()) + body_urls:
        href = str(link.get("href") or "").strip() if isinstance(link, dict) else str(link or "").strip()
        if not href or href.lower().startswith(("mailto:", "tel:", "#")):
            continue
        if href.startswith("//"):
            norm_href = f"https:{href}"
        elif "://" in href:
            norm_href = href
        else:
            norm_href = f"https://{href}"
        parsed = safe_urlparse(norm_href)
        if parsed is None:
            return False
        host = (parsed.hostname or "").strip(".").lower()
        if parsed.scheme.lower() not in ("http", "https") or not host:
            return False
        td = tenant_domain(host)
        if not td or td in SHORTENERS or _BUILTIN_BRANDS.is_shortener_domain(host):
            return False
        if td != own_td and not _is_verified_esp_click_wrapper(norm_href, parsed, host, td):
            return False

    return True


def assess_contact(*, signals: dict, verdict, body: str, links, attachments,
                   personal_score: int, facts: dict | None = None,
                   payment: dict | None = None, relation: dict | None = None,
                   domain_relation: dict | None = None, brand_verified: bool = False,
                   link_history=None, mailbox_profile=None) -> dict:
    """Classify the ask; novelty weights are context, never severity floors.

    Two asks are counted here that the tier-3 path used to miss:

    * `paid_service` — a mail that pitches or recommends a paid service asks for money even
      when it carries no IBAN, invoice or payment instruction, so the model reports it as its
      own field and it enters `intent`/`evidence` like any other ask. It is suppressed for a
      sender Dokimasia already bills (`signals['trusted_bill']`), where a paid offer is normal.
    * a repeat of the same campaign reference by a role-word address in a recruitment shape —
      the pattern Robin asked to have teeth. It only ever raises the floor to `review`.
    """
    asks = verdict.asks_for or {}
    labels = {'credentials': 'inloggegevens', 'payment': 'betaling',
              'personal_data': 'persoonsgegevens', 'attachment_open': 'bijlage openen',
              'paid_service': 'een betaalde dienst',
              'third_party_referral': 'doorverwijzing naar externe dienst/specialist',
              'off_channel': 'overstap naar ander kanaal'}
    intent = [key for key in labels if asks.get(key)]
    for soft_paid in ('paid_service', 'third_party_referral'):
        if soft_paid in intent and signals.get('trusted_bill'):
            # An existing bill relation may pitch extra work; that is not an unexpected ask.
            trace.check("routine_offer", "suppressed", "trusted_biller")
            intent.remove(soft_paid)
    pay = payment if payment is not None else (signals.get('payment') or {})
    routine_payment = False
    routine_payment_note = ''
    if verdict.category == 'bill' and routine_established_payment(
        signals=signals,
        verdict=verdict,
        payment=pay,
        relation=relation,
        domain_relation=domain_relation,
        brand_verified=brand_verified,
        links=links,
        link_history=link_history,
        body=body,
    ):
        routine_payment = True
        trace.check("routine_payment", "suppressed", "routine_billing")
        if 'payment' in intent:
            intent.remove('payment')
        if pay.get('accounts'):
            routine_payment_note = 'routinematige factuur/incasso van bekende afzender (betaalanker geverifieerd)'
        else:
            routine_payment_note = 'routinematige factuur/incasso van bekende afzender (geen IBAN in bericht)'
    elif verdict.category == 'bill':
        trace.check("routine_payment", "no_match", "criteria_not_met")
    routine_paid_service = False
    if 'paid_service' in intent and routine_newsletter_paid_service(
        signals=signals,
        verdict=verdict,
        payment=pay,
        facts=facts,
        relation=relation,
        domain_relation=domain_relation,
        brand_verified=brand_verified,
        links=links,
        attachments=attachments,
        body=body,
    ):
        routine_paid_service = True
        trace.check("routine_offer", "suppressed", "routine_newsletter")
        intent.remove('paid_service')
    in_n, out_n, in_junk = _relation_counts(relation)
    _raw_preset = (
        mailbox_profile.get('policy_preset')
        if isinstance(mailbox_profile, dict)
        else getattr(mailbox_profile, 'policy_preset', None)
    )
    policy_preset = str(_raw_preset or 'balanced').strip().lower()
    dom_in_junk = int((domain_relation or {}).get('in_junk') or 0) if isinstance(domain_relation, dict) else 0
    if (
        policy_preset == 'inbound_support'
        and intent == ['third_party_referral']
        and verdict.verdict == 'safe'
        and float(verdict.confidence or 0.0) >= 0.90
        and not signals.get('hard')
        and not signals.get('hard_hits')
        and not pay.get('changed')
        and not pay.get('accounts')
        and in_junk == 0
        and dom_in_junk == 0
    ):
        trace.check("routine_offer", "suppressed", "inbound_support_referral")
        intent.remove('third_party_referral')
    severer = [key for key in intent if key not in ('paid_service', 'third_party_referral', 'off_channel')]
    first = bool(signals.get('new_sender'))
    low_confidence = verdict.confidence < .60
    low_conf_or_invalid = low_confidence or verdict.category not in CATEGORIES
    trace.check("model_confidence", "triggered" if low_confidence else "no_match",
                "low_confidence" if low_confidence else "confidence_met",
                confidence=verdict.confidence, comparison="lt", threshold=.60, met=low_confidence)
    # Unknown category ('other') alone is context, NOT a reason to flag when the model is confident
    # it is safe and there are no active asks or cold-contact links/attachments.
    has_link = bool(links) or ('http://' in (body or '').lower() or 'https://' in (body or '').lower())
    other_low = verdict.category == 'other' and verdict.verdict == 'safe' and verdict.confidence < .80
    if verdict.category == 'other' and verdict.verdict == 'safe':
        trace.check("other_confidence", "triggered" if other_low else "no_match",
                    "low_confidence" if other_low else "confidence_met",
                    confidence=verdict.confidence, comparison="lt", threshold=.80, met=other_low)
    other_uncertain = (
        verdict.category == 'other'
        and (
            verdict.verdict != 'safe'
            or other_low
            or bool(intent)
            or (first and (has_link or bool(attachments)))
        )
    )
    uncertain = low_conf_or_invalid or other_uncertain
    wants, _ = channel_signals(verdict=verdict, body=body, links=links, attachments=attachments)
    _sig_auth = signals.get('auth') if isinstance(signals.get('auth'), dict) else {}
    _trusted_bulk = bool(signals.get('bulk') and bulk_suppression_authenticated(_sig_auth))
    routine = _trusted_bulk or verdict.category in ('notification', 'newsletter', 'bill')
    changed = pay.get('changed')
    if changed or any(key != 'attachment_open' for key in severer):
        kind = 'D'
    elif uncertain:
        kind = 'E'
    elif not routine and personal_score and wants:
        kind = 'C'
    elif signals.get('credible_link'):
        kind = 'B'
    else:
        kind = 'A'
    evidence = []
    asked = [key for key in severer if key != 'attachment_open']
    if asked:
        trace.check("contact_evidence", "triggered", "sensitive_request")
        evidence.append('vraagt om: ' + ', '.join(labels[key] for key in asked))
    if 'paid_service' in intent:
        trace.check("contact_evidence", "triggered", "paid_service")
        evidence.append('prijst een betaalde dienst aan (geen betaalopdracht, geen rekeningnummer)')
    if 'third_party_referral' in intent:
        trace.check("contact_evidence", "triggered", "referral")
        evidence.append('verwijst door naar een externe dienst of specialist')
    if 'off_channel' in intent and not routine:
        trace.check("contact_evidence", "triggered", "off_channel")
        evidence.append('vraagt om overstap naar een ander communicatiekanaal')
    claimed_org = _clean_claimed_org(verdict)
    sender_facts = facts or signals.get('facts') or {}
    freemail_org_claim = bool(claimed_org and sender_facts.get('freemail') and not routine
                              and (signals.get('first_contact') or signals.get('new_sender')))
    if freemail_org_claim:
        trace.check("contact_evidence", "triggered", "freemail_claim")
        evidence.append(f"claimt organisatie '{claimed_org}' vanaf vrije mail")
    sender_brand_fit = str(getattr(verdict, 'sender_brand_fit', 'unknown') or 'unknown').strip().lower()
    auth = signals.get('auth') or {}
    is_local_or_own = bool(signals.get('own_auth') or auth.get('local_submission') or auth.get('local_mta_injected'))
    rel_kind = (relation or {}).get('kind') if isinstance(relation, dict) else None
    rel_source = (relation or {}).get('kind_source') if isinstance(relation, dict) else None
    trusted_override = human_trusted(rel_kind, rel_source)
    is_trusted = bool(trusted_override or signals.get('trusted_bill'))
    trace.check("contact_trust", "triggered" if is_trusted else "no_match",
                "human_trusted" if trusted_override else "trusted_biller" if is_trusted else "not_trusted")
    hist_in = int(signals.get('history_hits') or 0)
    hist_out = int(signals.get('sent_to') or 0)
    from .baseline import is_shared_mailbox_domain
    dom_name = str(domain_relation.get('dom') or '').strip().lower() if isinstance(domain_relation, dict) else ''
    dom_established = bool(
        isinstance(domain_relation, dict)
        and dom_name
        and not is_shared_mailbox_domain(dom_name)
        and int(domain_relation.get('in_n') or 0) >= 2
        and int(domain_relation.get('in_junk') or 0) == 0
    )
    is_established = bool(
        (in_junk == 0 and (in_n >= 2 or out_n >= 1 or hist_in >= 2 or hist_out >= 1))
        or dom_established
    )
    existing_codes = set(signals.get('signal_codes') or ())
    has_hard = bool(signals.get('hard') or signals.get('hard_hits'))
    ai_brand_mismatch = bool(
        sender_brand_fit == 'mismatch'
        and (signals.get('first_contact') or signals.get('new_sender'))
        and not brand_verified
        and not has_hard
        and not is_trusted
        and not is_local_or_own
        and not is_established
        and not freemail_org_claim
        and 'brand_mismatch' not in existing_codes
    )
    if ai_brand_mismatch:
        trace.check("contact_brand", "triggered", "brand_conflict")
        if claimed_org:
            evidence.append(f"afzenderdomein past niet bij geclaimd merk '{claimed_org}'")
        else:
            evidence.append("afzenderdomein past niet bij geclaimd merk")
    elif sender_brand_fit == 'mismatch':
        trace.check("contact_brand", "suppressed", "criteria_not_met")
    if uncertain:
        trace.check("contact_evidence", "triggered", "model_uncertain")
        evidence.append('te weinig data: categorie onbekend of model onvoldoende zeker')
    campaign_repeat = int(signals.get('campaign_prior') or 0) >= 1
    role_campaign = (campaign_repeat and verdict.category == 'recruiter'
                     and str(signals.get('campaign_fingerprint') or '').startswith('roleword'))
    if role_campaign:
        trace.check("contact_evidence", "triggered", "repeat_campaign")
        evidence.append(f"herhaalde wervingscampagne: {int(signals['campaign_prior'])} eerdere mail(s) "
                        f"met dezelfde campagnereferentie en hetzelfde rolwoord-adres")
    if not evidence:
        trace.check("contact_evidence", "no_match", "no_contact_evidence")
    out = dict(kind=kind, first_contact=first,
               weight={'B': 'small', 'C': 'review'}.get(kind, 'none') if first else 'none',
               intent=intent, campaign_repeat=campaign_repeat,
               research_candidate=bool(uncertain
                                       or (campaign_repeat and 'paid_service' in intent)
                                       or ('third_party_referral' in intent and not routine)
                                       or freemail_org_claim
                                       or ai_brand_mismatch),
               evidence=evidence)
    if ai_brand_mismatch:
        out['ai_brand_mismatch'] = True
    if routine_payment:
        out['routine_payment'] = True
        out['routine_payment_note'] = routine_payment_note
    if routine_paid_service:
        out['routine_paid_service'] = True
    return out


def contact_decision(verdict, signals: dict, assessment: dict) -> tuple[dict, policy.Decision]:
    """Apply only independently supported floors; never mutate replay inputs."""
    evidence = assessment['evidence']
    sig = dict(signals)
    if assessment.get('routine_payment'):
        sig['routine_payment'] = True
        note = assessment.get('routine_payment_note') or ''
        if note and note not in sig.get('hits', ()):
            sig['hits'] = [*sig.get('hits', ()), note]
    if assessment.get('routine_paid_service'):
        sig['routine_paid_service'] = True
    if assessment.get('ai_brand_mismatch'):
        codes = list(sig.get('signal_codes') or ())
        if 'ai_brand_domain_mismatch' not in codes:
            codes.append('ai_brand_domain_mismatch')
        sig['signal_codes'] = codes
    # §3.2 post-ask re-evaluation: a softened dist1/token lookalike (lookalike_domain_soft)
    # MUST re-harden to lookalike_domain if structured asks request credentials/payment/
    # personal_data/off_channel or if a brand mismatch was established.
    soft_lk = sig.get('lookalike_soft_detail')
    asks = getattr(verdict, 'asks_for', None) or {}
    if isinstance(soft_lk, dict) and 'lookalike_domain_soft' in (sig.get('signal_codes') or ()):
        pay_d = sig.get('payment') if isinstance(sig.get('payment'), dict) else {}
        has_risky_ask = bool(
            any(asks.get(k) for k in ('credentials', 'payment', 'personal_data', 'off_channel'))
            or getattr(verdict, 'payment_kind', 'none') == 'manual_payment_request'
            or pay_d.get('changed') is True
        )
        brand_conflict = bool(
            assessment.get('ai_brand_mismatch')
            or getattr(verdict, 'sender_brand_fit', None) == 'mismatch'
        )
        if has_risky_ask or brand_conflict:
            s_dom = str(soft_lk.get('sender_domain') or (sig.get('facts') or {}).get('registrable_domain') or '')
            t_dom = str(soft_lk.get('target') or '')
            hard_label = f"lijken-op-domein {s_dom}" if s_dom else "lijken-op-domein"
            hard_hit_line = f"lijken-op-domein {s_dom} ~ {t_dom}" if (s_dom and t_dom) else hard_label
            sig['hard_hits'] = list(dict.fromkeys([*(sig.get('hard_hits') or ()), hard_label]))
            sig['hard'] = True
            sig['hits'] = [
                hard_hit_line,
                *[
                    h for h in (sig.get('hits') or ())
                    if h != hard_hit_line and not str(h).startswith('mogelijk lijken-op-domein (controle nodig)')
                ],
            ]
            sig.pop('lookalike_soft_detail', None)
            codes = [c for c in (sig.get('signal_codes') or ()) if c != 'lookalike_domain_soft']
            if 'lookalike_domain' not in codes:
                codes.append('lookalike_domain')
            sig['signal_codes'] = sorted(codes)
            if policy.ORDER.get(sig.get('floor', 'safe'), 0) < policy.ORDER['suspicious']:
                from .decision_explanation import add_raise
                add_raise(sig, sig.get('floor', 'review'), 'suspicious', [hard_hit_line], hits=[hard_hit_line])
                sig['floor'] = 'suspicious'
    if evidence:
        sig['hits'] = [*evidence, *sig['hits']]
        if sig['floor'] == 'safe':
            from .decision_explanation import add_raise
            add_raise(sig, 'safe', 'review', evidence)
            sig['floor'] = 'review'
        trace.transition("contact_floor", "contact_evidence", before=policy.ORDER.get(signals["floor"]),
                         after=policy.ORDER.get(sig["floor"]), floor=sig["floor"])
    # Explicitly novelty-only model opinions are not independent evidence,
    # including on the otherwise identical known-history counterfactual.
    effective = replace(verdict, verdict='safe', reasons=[]) if verdict.novelty_only else verdict
    if verdict.novelty_only:
        trace.check("model_novelty", "suppressed", "novelty_only", verdict=verdict.verdict,
                    confidence=verdict.confidence, before=policy.ORDER.get(verdict.verdict), after=0)
    decision = policy.decide(effective, sig)
    if decision.level:
        decision.reasons = list(dict.fromkeys([*sig['hard_hits'], *evidence, *decision.reasons]))
    elif assessment['first_contact'] and assessment['kind'] == 'A':
        decision.reasons.append('eerste contact, geen verder signaal')
    return sig, decision


def should_escalate(*, msg, facts: dict, verdict, auth: dict, history_hits: int, sent_to: int,
                    cfg, body: str, links, attachments, own_domain: str,
                    trusted=(), personal_score: int | None = None,
                    relation: dict | None = None, dev=None, payment=None) -> tuple[bool, list[str]]:
    """Trigger v2 + the relation baseline (Fase D1). Returns (escalate, reasons).

    The four conditions of trigger v2 stand unchanged; what the baseline changes is only
    the FIRST one, and only when it is actually available:

    * `relation is None` (no baseline configured, or it is down): "no verified
      relationship" is exactly what it is today — `history_hits or sent_to` means there
      is one, and the function is logically identical to the pre-baseline trigger. This
      is the path the live daemon runs on until Fase F flips the config.
    * with a `relation`: a stranger is a MEASUREMENT, `in_n == 0 and out_n == 0` per
      this mailbox — a sender that only ever landed in Junk measures as a stranger here,
      whatever the folder holds. A dormant contact (`days_since > 180`) is reachable
      again: a sleeping relation that suddenly writes is exactly the "long time no hear"
      shape a binary heard_from counter cannot express.
    * a separate DEV GATE: an established, active contact whose mail deviates
      (nieuwe_vorm / intentie_verschuiving / antwoordpatroon_gebroken) escalates without
      the personalisation test — the deviation IS the personalisation. This is the gate
      that re-opens the case today's `history_hits` check silences outright: the known
      supplier announcing a new IBAN.

      Fase G (2026-11-15): "established" is now a MEASUREMENT, not a hope — a relation of
      a single mail (in_n + out_n < 2) is the baseline itself, not a pattern to deviate
      from, and does not open the gate (measured: the ONVZ sibling case, 1 of 29 raises).
      The kinds that may open the gate are owned by `baseline.raising_devs`, the same
      function that owns the floor raise — één beleid, één plek.

    The structural gates (own domain, trusted list, own infrastructure, bulk, newsletter
    category) keep applying to every path, including the dev gate.
    """
    if not cfg.enabled:
        trace.check("escalation", "skipped", "disabled")
        return False, ["escalatie staat uit"]
    from_addr = (facts.get("from_addr") or "").strip().lower()
    if not from_addr:
        trace.check("escalation", "insufficient_evidence", "sender_missing")
        return False, ["geen afzender"]
    # The infrastructure bypass is enforced before this call in process_uid.
    # All other relationship/category/own-domain gates cannot approve a payment account.
    if payment and payment.get('changed'):
        trace.check("escalation", "triggered", "payment_changed", baseline="changed")
        return True, ['IBAN-afwijking: ' + payment['explanation']]
    # Authenticated own domain: no dossier (structurally not wanted). The floor
    # is a separate question and is not decided here. An unauthenticated claim
    # of our address is not this — same predicate signals.py calls.
    if own_domain_status(from_addr, own_domain, auth) == "authenticated":
        trace.check("escalation", "suppressed", "authenticated_domain")
        return False, ["eigen domein"]
    if from_addr in {a.strip().lower() for a in trusted if a.strip()}:
        trace.check("escalation", "suppressed", "trusted_sender")
        return False, []
    # Our own infrastructure already has a structural exemption; escalation must not undo it.
    if auth.get("local_submission") or auth.get("local_mta_injected"):
        trace.check("escalation", "suppressed", "local_infrastructure")
        return False, ["eigen infrastructuur"]

    rel_kind = (relation or {}).get("kind") if relation is not None else None
    rel_source = (relation or {}).get("kind_source") if relation is not None else None
    if human_trusted(rel_kind, rel_source):
        # The thin-relation gate is satisfied by the recorded override, and the
        # dev gate stays shut (raising_devs returns () for the same pair).
        # Hard signals are not decided here.
        trace.check("escalation", "suppressed", "human_trusted")
        return False, ["menselijke keuze: vertrouwd — afwijkingen stil vanaf nu"]

    # --- condition 1: is there a relationship? -----------------------------------
    stranger = True
    dormant = False
    if relation is None or 'counts' in relation:
        # Exactly the pre-baseline trigger: prior contact in either direction means a
        # relationship, and a relationship means no dossier.
        if history_hits or sent_to:
            trace.check("escalation", "suppressed", "history_present")
            return False, []
    else:
        in_n = int(relation.get("in_n") or 0)
        out_n = int(relation.get("out_n") or 0)
        stranger = in_n == 0 and out_n == 0
        days = relation.get("days_since")
        dormant = (bool(relation.get("dormant"))
                   or (days is not None and float(days) > DORMANT_DAYS))
        if not stranger and not dormant:
            raising = raising_devs(dev, relation, kind=rel_kind, kind_source=rel_source)
            if not raising:
                if in_n + out_n < 2:
                    trace.check("escalation", "insufficient_evidence", "baseline_insufficient", baseline="insufficient")
                    return False, [f"relatie te dun voor de afwijkingstoets "
                                   f"({in_n} in / {out_n} uit) — pas bij een tweede mail"]
                trace.check("escalation", "no_match", "active_relation", baseline="established")
                return False, [f"bekende actieve relatie: {in_n} in / {out_n} uit, geen afwijking"]
            # An established contact whose mail deviates: keep going — the dev gate below
            # decides after the shared sanity gates.

    bulk = bulk_reason(msg)
    if bulk and bulk_suppression_authenticated(auth):
        trace.check("escalation", "suppressed", "bulk_mail")
        return False, [f"bulkmail ({bulk})"]
    if getattr(verdict, "category", "") in ("newsletter", "notification"):
        trace.check("escalation", "suppressed", "routine_category")
        return False, [f"categorie {verdict.category}"]

    # --- the dev gate (Fase D1; policy owned by baseline.raising_devs since Fase G) ----
    if relation is not None and not stranger and not dormant:
        in_n = int(relation.get("in_n") or 0)
        out_n = int(relation.get("out_n") or 0)
        raising = raising_devs(dev, relation, kind=rel_kind, kind_source=rel_source)
        reasons = [f"gevestigde relatie ({in_n} in / {out_n} uit), maar de mail wijkt af: "
                   + ", ".join(DEV_TEXTS[k] for k in raising)]
        wants, channel = channel_signals(verdict=verdict, body=body, links=links,
                                          attachments=attachments)
        if wants:
            reasons.extend(channel)
        trace.check("escalation", "triggered", "relation_changed", baseline="changed")
        return True, reasons

    score, personal = personal_signals(facts=facts, body=body,
                                       employers=cfg.employers, first_name=cfg.first_name)
    if personal_score is not None:
        score = personal_score
    asks = getattr(verdict, "asks_for", None) or {}
    claimed_org = _clean_claimed_org(verdict)
    referral_pitch = bool(asks.get("third_party_referral"))
    freemail_org = bool(claimed_org and facts.get("freemail"))
    if score == 0 and not referral_pitch and not freemail_org:
        # Generic advertising and mass marketing land here, and must: phase 0 measured that
        # spending a dossier on them is the failure mode of a category-based trigger.
        trace.check("escalation", "no_match", "not_personal")
        return False, ["geen persoonlijke benadering"]
    extra_reasons: list[str] = []
    if referral_pitch:
        extra_reasons.append("onbekende afzender verwijst naar externe dienst/specialist")
    if freemail_org:
        extra_reasons.append(f"onbekende vrije-mail-afzender claimt organisatie '{claimed_org}'")
    wants, channel = channel_signals(verdict=verdict, body=body, links=links,
                                      attachments=attachments)
    if not wants and not extra_reasons:
        trace.check("escalation", "no_match", "no_request")
        return False, ["vraagt niets en opent geen kanaal"]
    trace.check("escalation", "triggered",
                "referral" if referral_pitch else "freemail_claim" if freemail_org else "personal_request")
    return True, personal + extra_reasons + channel
