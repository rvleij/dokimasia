"""Bill fields from the model, validated. A hallucinated amount or IBAN must not reach the digest."""
from __future__ import annotations

import re
from datetime import date

from . import attachment_channel

AMOUNT = re.compile(r"(\d{1,6})[.,](\d{2})")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def valid_iban(iban: str) -> bool:
    iban = (iban or "").replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", iban):
        return False
    digits = "".join(str(int(c, 36)) for c in iban[4:] + iban[:4])
    return int(digits) % 97 == 1


def format_iban(iban: str) -> str:
    """Group a normalised IBAN into readable 4-character blocks (e.g. NL18 ABNA 0607 5865 08)."""
    clean = re.sub(r"\s+", "", str(iban or "")).upper()
    return " ".join(clean[i:i + 4] for i in range(0, len(clean), 4))


def has_invoice_data(raw: dict | None) -> bool:
    """Distinguish the model schema template from actual or ambiguous bill fields.

    Use the original fields. Normalization discards unparseable evidence and
    supplies defaults, both of which would be unsafe inputs to this decision.
    """
    if raw is None:
        return False
    if not isinstance(raw, dict):
        return True
    for key, value in raw.items():
        if value is None:
            continue
        if not isinstance(value, str):
            return True  # includes numeric zero
        text = value.strip()
        if not text or (key == "currency" and text.upper() == "EUR"):
            continue
        if key == "due_date" and text == "YYYY-MM-DD":
            continue
        return True
    return False


def is_payment_context(verdict, payment: dict | None = None) -> bool:
    """Shared by the feedback profile, inline review and queued investigator."""
    pay = payment or {}
    pkind = str(getattr(verdict, "payment_kind", None) or "none").strip().lower()
    return bool(
        getattr(verdict, "category", "") == "bill"
        or (getattr(verdict, "asks_for", None) or {}).get("payment")
        or pkind not in ("", "none", "autopay_or_prepaid")
        or has_invoice_data(getattr(verdict, "bill", None))
        or pay.get("has_invoice_data") is True
        or pay.get("accounts") or pay.get("unknown_accounts") or pay.get("changed")
    )


_PASSIVE_IBAN_CATEGORIES = frozenset({
    "newsletter", "notification", "correspondence", "personal",
    "work", "automated", "marketing", "other",
})


def anchor_trust_state(row: object) -> str:
    """Return normalized anchor trust state ('verified', 'observed', or 'revoked')."""
    if isinstance(row, dict):
        raw_state = str(row.get("trust_state") or "").strip().lower()
        if raw_state in ("observed", "verified", "revoked"):
            return raw_state
        vby = str(row.get("verified_by") or "").strip().lower()
        if vby.startswith("observed:"):
            return "observed"
    return "verified"


def verified_anchor_matches_payment(verdict, payment: dict | None) -> bool:
    """True when >=1 extracted account matches a verified anchor with zero changes/uncertainties."""
    if not isinstance(payment, dict):
        return False
    if payment.get("changed") or payment.get("uncertain") or payment.get("revoked_match"):
        return False
    if payment.get("anchor_status") != "verified" or payment.get("unknown_accounts"):
        return False
    anchors = {_norm_iban(a) for a in (payment.get("anchors") or ()) if a}
    accounts = payment.get("accounts") or ()
    account_ibans = {_norm_iban(a.get("iban")) for a in accounts if isinstance(a, dict) and a.get("iban")}
    if not anchors or not account_ibans or not account_ibans.issubset(anchors):
        return False
    bill = getattr(verdict, "bill", None) if verdict is not None else None
    bill_iban = _norm_iban(bill.get("iban")) if isinstance(bill, dict) else ""
    if bill_iban and bill_iban not in anchors:
        return False
    return True


def payment_auth_satisfied(auth: dict | None, *, verified_anchor_match: bool = False) -> bool:
    """Strict DKIM+DMARC pass (or local submission) by default; aligned DKIM + non-fail DMARC
    is additionally accepted ONLY when the message matches a human-verified payment anchor."""
    a = auth if isinstance(auth, dict) else {}
    if a.get("local_submission") or a.get("local_mta_injected"):
        return True
    if a.get("dkim") == "pass" and a.get("dmarc") == "pass":
        return True
    if (
        verified_anchor_match is True
        and a.get("dkim") == "pass"
        and a.get("dkim_aligned") is True
        and a.get("dmarc") != "fail"
    ):
        return True
    return False


def sibling_anchor_auth_satisfied(auth: dict | None) -> bool:
    """Strong authentication gate for same-domain sibling payment anchor continuity.

    Requires local submission, DMARC pass, or aligned DKIM pass with non-failing DMARC
    (never satisfied when DMARC fails or authentication is absent/unaligned).
    """
    a = auth if isinstance(auth, dict) else {}
    if a.get("local_submission") or a.get("local_mta_injected"):
        return True
    if a.get("dmarc") == "fail":
        return False
    if a.get("dmarc") == "pass":
        return True
    return bool(a.get("dkim") == "pass" and a.get("dkim_aligned") is True)


def is_passive_iban(verdict, payment: dict | None = None) -> bool:
    """True when a single unquoted body IBAN appears in a non-bill, non-payment-ask message.

    Examples: business signatures (Impressum), newsletters, promos, or autopay/prepaid receipts
    where there is no existing anchor (verified, observed, or revoked), no change, no uncertainty,
    complete body/attachment payment inspection, explicit model payment fields, no attachment IBAN,
    and no invoice data or payment request.
    """
    if verdict is None or not isinstance(payment, dict):
        return False
    if getattr(verdict, "payment_fields_missing", False):
        return False
    if payment.get("changed") or payment.get("uncertain") or payment.get("body_truncated"):
        return False
    if attachment_channel.has_blocking_coverage_gap(payment.get("attachment_coverage")):
        return False
    if (
        payment.get("anchors")
        or payment.get("observed_anchors")
        or payment.get("revoked_anchors")
        or payment.get("revoked_match")
        or payment.get("unknown_accounts")
    ):
        return False
    if payment.get("has_invoice_data") is True:
        return False
    if str(payment.get("source") or "").strip().lower() != "received_body":
        return False
    accounts = payment.get("accounts") or ()
    if len(accounts) != 1 or not isinstance(accounts[0], dict):
        return False
    if (
        accounts[0].get("quoted")
        or accounts[0].get("quote_conflict")
        or str(accounts[0].get("source") or "received_body") != "received_body"
    ):
        return False
    iban = _norm_iban(accounts[0].get("iban"))
    if not valid_iban(iban):
        return False
    cat = str(getattr(verdict, "category", "") or "").strip().lower()
    if cat not in _PASSIVE_IBAN_CATEGORIES:
        return False
    pkind = str(getattr(verdict, "payment_kind", "none") or "none").strip().lower()
    if pkind not in ("none", "autopay_or_prepaid"):
        return False
    asks = getattr(verdict, "asks_for", None) or {}
    if asks.get("payment"):
        return False
    if has_invoice_data(getattr(verdict, "bill", None)):
        return False
    return True


def normalise_bill(raw: dict) -> dict:
    out = {"payee": str(raw.get("payee", ""))[:80], "currency": "EUR", "due_date": "",
           "invoice_no": str(raw.get("invoice_no", ""))[:40], "iban": "", "amount_cents": None}
    m = AMOUNT.search(str(raw.get("amount", "")).replace(" ", ""))
    if m:
        out["amount_cents"] = int(m.group(1)) * 100 + int(m.group(2))
    due = str(raw.get("due_date", "")).strip()
    if ISO_DATE.match(due):
        try:
            date.fromisoformat(due)
            out["due_date"] = due
        except ValueError:
            pass
    iban = str(raw.get("iban", "")).replace(" ", "").upper()
    out["iban"] = iban if valid_iban(iban) else ""
    return out


# Length is structural validation, not proof of account ownership. This scanner
# performs no I/O; attachments are extracted exclusively in attachment_text's sandbox.
IBAN_LENGTHS = dict(AD=24,AE=23,AL=28,AT=20,AZ=28,BA=20,BE=16,BG=22,BH=22,
 BR=29,BY=28,CH=21,CR=22,CY=28,CZ=24,DE=22,DK=18,DO=28,EE=20,EG=29,ES=24,
 FI=18,FO=18,FR=27,GB=22,GE=22,GI=23,GL=18,GR=27,GT=28,HR=21,HU=28,IE=22,
 IL=23,IS=26,IT=27,IQ=23,JO=30,KW=30,KZ=20,LB=28,LC=32,LI=21,LT=20,LU=20,
 LV=21,MC=27,MD=24,ME=22,MK=19,MR=27,MT=31,MU=30,NL=18,NO=15,PK=24,PL=28,
 PS=29,PT=25,QA=29,RO=24,RS=22,SA=24,SC=31,SE=24,SI=19,SK=24,SM=27,ST=25,
 SV=28,TL=23,TN=24,TR=26,UA=29,VA=22,VG=24,XK=20)

def extract_body_ibans(body: str) -> list[dict]:
    found = {}
    for line in (body or '').splitlines():
        text=line.upper()
        for match in re.finditer(r'(?<![A-Z0-9])[A-Z]{2}[0-9]{2}',text):
            n=IBAN_LENGTHS.get(match.group()[:2])
            if not n:continue
            chars=[];end=match.start()
            for end in range(match.start(),len(text)):
                c=text[end]
                if c in ' \t':continue
                if not c.isascii() or not c.isalnum():break
                chars.append(c)
                if len(chars)==n:break
            iban=''.join(chars)
            if len(iban)!=n or (end+1<len(text) and text[end+1].isascii() and text[end+1].isalnum()):continue
            if valid_iban(iban):
                is_quoted = line.lstrip().startswith('>')
                prev = found.get(iban)
                if prev is None:
                    found[iban] = dict(iban=iban, quoted=is_quoted, source='received_body')
                else:
                    if prev['quoted'] != is_quoted:
                        prev['quote_conflict'] = True
                    prev['quoted'] = bool(prev['quoted'] or is_quoted)
    return list(found.values())

def _norm_iban(raw: object) -> str:
    return "".join(str(raw or "").split()).upper()


def payment_deviation(
    accounts,
    anchors,
    *,
    mailbox,
    from_addr,
    message_id,
    sibling_anchors=None,
    sibling_auth_ok: bool = False,
):
    verified: set[str] = set()
    observed: set[str] = set()
    revoked: set[str] = set()
    for r in (anchors or ()):
        norm = _norm_iban(r.get("iban") if isinstance(r, dict) else r)
        if not norm:
            continue
        state = anchor_trust_state(r)
        if state == "revoked":
            revoked.add(norm)
        elif state == "observed":
            observed.add(norm)
        else:
            verified.add(norm)
    # Verified takes precedence over observed/revoked; revoked always beats unverified observed.
    observed -= (verified | revoked)
    revoked -= verified
    has_exact_anchors = bool(verified or observed or revoked)
    active_continuity = verified | observed

    # Parse domain-sibling anchors (caller enforces non-shared business domain).
    # Only explicitly `verified` sibling anchors may provide continuity; any `revoked`
    # sibling anchor on the domain ALWAYS dominates and fails closed.
    sib_verified_map: dict[str, set[str]] = {}
    sib_revoked: set[str] = set()
    for r in (sibling_anchors or ()):
        norm = _norm_iban(r.get("iban") if isinstance(r, dict) else r)
        if not norm:
            continue
        state = anchor_trust_state(r)
        if state == "revoked":
            sib_revoked.add(norm)
        elif state == "verified":
            src_addr = str((r.get("from_addr") if isinstance(r, dict) else "") or "").strip().lower()
            sib_verified_map.setdefault(norm, set())
            if src_addr:
                sib_verified_map[norm].add(src_addr)
    for rev_iban in sib_revoked:
        sib_verified_map.pop(rev_iban, None)
    sib_verified = set(sib_verified_map.keys())

    normalized = [
        _norm_iban(r.get("iban")) if isinstance(r, dict) else ""
        for r in accounts
    ]
    has_missing_iban = any(not norm for norm in normalized)
    distinct_ibans = {norm for norm in normalized if norm}
    sib_revoked_hits = sorted(distinct_ibans & sib_revoked)
    revoked_hits = sorted((distinct_ibans & revoked) | set(sib_revoked_hits))
    effective_revoked = revoked | set(sib_revoked_hits)
    unknown_set = (distinct_ibans - active_continuity) if active_continuity else set()
    unknown = sorted(unknown_set | set(revoked_hits))
    quote_conflict = any(
        isinstance(r, dict) and bool(r.get("quote_conflict"))
        for r in accounts
    )
    has_quoted_iban = any(
        isinstance(r, dict) and bool(r.get("quoted"))
        for r in accounts
    )
    multi_iban = len(distinct_ibans) > 1
    uncertain = (
        has_missing_iban
        or multi_iban
        or quote_conflict
        or has_quoted_iban
    )
    if quote_conflict:
        uncertain_reason = "quote_conflict"
    elif multi_iban:
        uncertain_reason = "multi_iban_ambiguous"
    elif has_quoted_iban:
        uncertain_reason = "quoted_iban"
    elif has_missing_iban:
        uncertain_reason = "missing_iban"
    else:
        uncertain_reason = ""

    sibling_verified_matched: list[str] = []
    sibling_anchor_sources: list[str] = []
    if (
        not has_exact_anchors
        and sibling_auth_ok is True
        and not revoked_hits
        and not uncertain
        and distinct_ibans
        and all(valid_iban(i) for i in distinct_ibans)
        and distinct_ibans.issubset(sib_verified)
    ):
        sibling_verified_matched = sorted(distinct_ibans)
        sibling_anchor_sources = sorted(
            {addr for ib in sibling_verified_matched for addr in sib_verified_map.get(ib, ()) if addr}
        )[:5]

    verified_unrevoked = verified - set(sib_revoked_hits)
    if verified_unrevoked:
        anchor_status = "verified"
        anchor_scope = "exact_sender"
    elif observed and not sib_revoked_hits:
        anchor_status = "observed"
        anchor_scope = "exact_sender"
    elif revoked:
        anchor_status = "revoked"
        anchor_scope = "exact_sender"
    elif sibling_verified_matched:
        anchor_status = "verified"
        anchor_scope = "domain_sibling"
    elif sib_revoked_hits:
        anchor_status = "revoked"
        anchor_scope = "domain_sibling"
    else:
        anchor_status = "missing"
        anchor_scope = "none"

    if revoked_hits:
        explanation = "ingetrokken betaalrekening aangetroffen; handmatige controle vereist"
    elif unknown:
        anchor_kind = "geverifieerd betaalanker" if verified else "eerder geobserveerd betaalanker"
        explanation = (
            f"onbekend IBAN tegenover {anchor_kind}; rekeninghouder niet bewezen"
            + ("; meerdere/gequote accounts, context onzeker" if uncertain else "")
        )
    elif multi_iban:
        explanation = (
            f"meerdere verschillende IBANs ({len(distinct_ibans)}) in hetzelfde bericht; "
            "handmatige controle vereist (automatisch vastleggen uitgeschakeld)"
        )
    elif verified_unrevoked:
        explanation = "geen onbekend IBAN"
    elif sibling_verified_matched:
        explanation = "geverifieerd betaalanker op hetzelfde geauthenticeerde domein"
    elif observed:
        explanation = "eerder geobserveerd betaalanker (nog niet expliciet geverifieerd)"
    else:
        explanation = "geen geverifieerd betaalanker; wijziging niet vast te stellen"

    effective_verified = sorted(verified_unrevoked | set(sibling_verified_matched))
    out = dict(
        mailbox=mailbox,
        from_addr=from_addr,
        message_id=message_id,
        source=(
            "received_attachment"
            if accounts and all(r.get("source") == "received_attachment" for r in accounts)
            else "received_mixed"
            if any(r.get("source") == "received_attachment" for r in accounts)
            else "received_body"
        ),
        anchor_status=anchor_status,
        anchor_scope=anchor_scope,
        anchors=effective_verified,
        observed_anchors=sorted(observed),
        revoked_anchors=sorted(effective_revoked),
        revoked_match=bool(revoked_hits),
        quote_conflict=quote_conflict,
        accounts=accounts,
        unknown_accounts=unknown,
        changed=bool(unknown),
        uncertain=uncertain,
        explanation=explanation,
    )
    if sibling_verified_matched:
        out["sibling_verified_anchors"] = sibling_verified_matched
        out["sibling_anchor_sources"] = sibling_anchor_sources
    if uncertain_reason:
        out["uncertain_reason"] = uncertain_reason
    return out


def payment_auth_shadow_candidate(auth: dict | None, payment: dict | None, verdict=None) -> bool:
    """Shadow-only (§3.6) indicator for routine non-IBAN bills with explicit dmarc=none + SPF=pass + aligned DKIM=pass.

    Never alters live `payment_auth_satisfied()` decisions; used strictly for telemetry evaluation.
    """
    a = auth if isinstance(auth, dict) else {}
    pay = payment if isinstance(payment, dict) else {}
    if payment_auth_satisfied(a, verified_anchor_match=False):
        return False
    if pay.get("accounts") or pay.get("unknown_accounts") or pay.get("changed") or pay.get("uncertain"):
        return False
    bill = getattr(verdict, "bill", None) if verdict is not None else None
    if isinstance(bill, dict) and str(bill.get("iban") or "").strip():
        return False
    return bool(
        a.get("dmarc") == "none"
        and str(a.get("dmarc_reason") or "").strip().lower() == "explicit_none"
        and a.get("spf") == "pass"
        and a.get("dkim") == "pass"
        and a.get("dkim_aligned") is True
    )
