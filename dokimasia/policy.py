"""Decision table. Deterministic; the model's verdict is an INPUT, never the decision-maker."""
from __future__ import annotations

from dataclasses import dataclass, field, replace

ORDER = {"safe": 0, "review": 1, "suspicious": 2, "phishing": 3}
COLOUR = {1: "yellow", 2: "orange", 3: "red"}   # Apple Mail flag colours; 0 = no flag at all
DEFAULT_QUARANTINE_FOLDER = "AI Quarantine"
KNOWN_QUARANTINE_FOLDERS = frozenset({DEFAULT_QUARANTINE_FOLDER, "AI Reviewed"})
VALID_POLICY_PRESETS = ("strict_personal", "balanced", "business_ap", "inbound_support")
MAX_ROLE_DESCRIPTION_CHARS = 300

# Provable, high-confidence hard signals that trigger immediate quarantine even if
# the LLM disagreed (e.g. prompt injection attempting to coerce a "safe" verdict).
HIGH_CONFIDENCE_HARD_CODES = frozenset({
    "openphish_host",
    "virustotal_malicious",
    "weaponized_attachment_active_content",
    "prompt_injection_suspected",
})

ACTION_PLAN_KINDS = frozenset({
    "none",
    "flag_inbox",
    "quarantine_move",
    "unflag_restore",
    "spam_junk",
})


@dataclass(frozen=True)
class ActionPlan:
    """Unified deterministic action plan shared across Phase-1, Investigator, Clawback, and Portal."""

    kind: str = "none"              # none | flag_inbox | quarantine_move | unflag_restore | spam_junk
    colour: str = ""                # yellow | orange | red | blue | ""
    level: int = 0                  # effective severity 0..3
    target_folder: str = ""         # e.g. "AI Quarantine" | "INBOX" | "Junk" | ""
    require_unread: bool = True     # quarantine_move falls back to flag_inbox if \Seen is set
    reason: str = ""


@dataclass
class Decision:
    action: str = "none"          # none | flag_only | flag_and_move
    alert: bool = False
    kind: str = "info"            # info | review | high
    colour: str = ""              # yellow | orange | red | blue  (Apple Mail flag colour)
    level: int = 0                # EFFECTIVE severity (max of model verdict and rule floor)
    reasons: list[str] = field(default_factory=list)
    bill: dict = field(default_factory=dict)
    route: str = ""               # "" = no move | "review" (quarantine, teaches nothing) | "junk" (human-only)


def is_high_confidence_hard(signals: dict | None) -> bool:
    """True when provable high-confidence malware/phishing signals fired.

    Covers OpenPhish active phishing hosts, VirusTotal malicious detections,
    weaponized attachment active content, and suspected prompt injection.
    Borderline/softer hard signals (brand DMARC fail, lookalike, link-text
    mismatch, own-address spoof, IBAN change) stay flagged in INBOX until confirmed.
    """
    if not isinstance(signals, dict):
        return False
    codes = {str(c).strip().lower() for c in (signals.get("signal_codes") or ()) if c}
    if codes & HIGH_CONFIDENCE_HARD_CODES:
        return True
    # Structured fallbacks for callers that omit `signal_codes`.
    pub = signals.get("public_intel")
    if isinstance(pub, dict):
        for entry in pub.get("openphish_hosts") or ():
            if isinstance(entry, dict):
                if entry.get("host") and not entry.get("multi_tenant"):
                    return True
            elif isinstance(entry, str) and entry.strip():
                return True
    if signals.get("attachment_active_content"):
        return True
    hc = signals.get("hidden_content")
    if isinstance(hc, dict) and hc.get("prompt_injection"):
        return True
    for hit in signals.get("hard_hits") or ():
        low = str(hit).lower()
        if (
            "virustotal:" in low
            or (
                "openphish" in low
                and "gedeeld platform" not in low
                and "shared platform" not in low
                and "multi_tenant" not in low
            )
            or "prompt-injectie" in low
            or "prompt injection" in low
            or "actieve inhoud" in low
            or "active content" in low
        ):
            return True
    return False


def plan_action(
    decision: Decision,
    signals: dict | None = None,
    *,
    target_folder: str = "",
) -> ActionPlan:
    """Translate a Decision + signals into a single deterministic ActionPlan."""
    if decision.action == "none":
        return ActionPlan(kind="none", level=0)
    high_hard = is_high_confidence_hard(signals)
    effective_level = max(int(decision.level or 0), 3 if high_hard else 0)
    colour = decision.colour or COLOUR.get(effective_level, "yellow")
    if decision.action == "flag_and_move" or high_hard:
        return ActionPlan(
            kind="quarantine_move",
            colour="red" if effective_level >= 3 else colour,
            level=max(effective_level, 2),
            target_folder=target_folder,
            require_unread=True,
            reason="high_confidence_hard" if high_hard else ("phishing" if effective_level >= 3 else "confirmed_quarantine"),
        )
    return ActionPlan(
        kind="flag_inbox",
        colour=colour,
        level=effective_level,
        target_folder="",
        require_unread=False,
        reason="flag_only",
    )


def bypass_reason(addresses, from_addr: str, auth: dict) -> str:
    """Why this mail may skip the model entirely — '' means it must not.

    Robin, 2026-11-03: monitoring mail from our own infrastructure is addressed to a human and
    must stay in the INBOX. Sending it through the classifier is both wasted tokens and the
    only way it can end up in quarantine.

    The From header alone is not enough: anyone can type `ops@example.com`. The mail must also be
    one our own edge stamped as an *authenticated submission of that same address*
    (`smtp.auth=ops@example.com`), which a forged message cannot produce.
    """
    from . import decision_trace as trace
    addr = (from_addr or "").strip().lower()
    if not addr or addr not in {a.strip().lower() for a in addresses if a.strip()}:
        trace.check("self_submission", "no_match", "address_not_listed")
        return ""
    if (auth.get("submitted_as") or "").strip().lower() == addr:
        trace.check("self_submission", "triggered", "authenticated_bypass")
        return f"eigen inzending van {addr}, geauthenticeerd bij onze eigen edge"
    trace.check("self_submission", "suppressed", "submission_unverified")
    return ""


def escalate_decision(
    decision: Decision,
    reasons: list[str],
    *,
    suppress_alert: bool = True,
) -> Decision:
    """An escalation never changes the route — it guarantees a marker and hands the reasoning on.

    Two cases. If the mail would otherwise have been left alone, it gets a yellow flag in place
    (the stranger-opened-a-conversation marker) and — when an external Tier-3 dossier DM is active
    (``suppress_alert=True``) — suppresses the alert so the dossier DM is the sole notification.
    When no external Tier-3 hook is active (``suppress_alert=False``), alerts are preserved so the
    portal / built-in Async Investigator path still surfaces the review.
    """
    if decision.action == "none":
        return Decision("flag_only", alert=not suppress_alert, kind="review", colour="yellow", level=1,
                        reasons=list(reasons))
    if suppress_alert:
        decision.alert = False
    decision.reasons = list(reasons) + list(decision.reasons)
    return decision


def annotate_known(decision: Decision, rep: dict) -> Decision:
    """A campaign we already investigated: the cheapest possible verdict.

    The model has still been called; this annotation only avoids redundant research.
    The stored conclusion travels with the mail so the colour it
    already got means something, and the dossier path is in the reason line.
    """
    note = f"bekende campagne: {rep.get('verdict', '?')}" + (
        f" ({rep['stage']})" if rep.get("stage") else "") + (
        f" — dossier {rep['dossier']}" if rep.get("dossier") else "")
    decision.reasons = [note, *decision.reasons]
    return decision


def decide(verdict, signals: dict) -> Decision:
    """Tiered quarantine decision table.

    - Safe (level 0): untouched (`action="none"`).
    - Review (level 1): yellow flag in INBOX (`action="flag_only"`).
    - Suspicious (level 2, incl. borderline hard signals): orange flag in INBOX
      (`action="flag_only"`); moves out of INBOX only if AI Investigator / Tier-3 upgrades it to phishing.
    - Phishing (level 3) OR provable high-confidence hard risk (OpenPhish, VirusTotal
      malicious, weaponized active attachment, prompt injection — even if the LLM called
      it safe): red flag + immediate quarantine move (`action="flag_and_move"`, `route="review"`).

    Automatic decisions NEVER route to Junk (Junk requires an explicit human click).
    `mode` (dark / flag_only / move) is honoured by actions.py, not here — the decision stays pure.
    """
    model_level = ORDER.get(verdict.verdict, 1)
    floor_level = ORDER.get(signals.get("floor", "safe"), 0)
    high_hard = is_high_confidence_hard(signals)
    level = max(model_level, floor_level, 3 if high_hard else 0)
    reasons = list(verdict.reasons) or list(signals.get("hits", []))
    bill = verdict.bill if verdict.category == "bill" else {}

    def record(result):
        from . import decision_trace as trace, intake_trace
        trace.transition("classification", intake_trace.classification_reason(model_level, floor_level, level),
                         before=floor_level, after=result.level, verdict=verdict.verdict,
                         confidence=getattr(verdict, "confidence", None), floor=signals.get("floor", "safe"),
                         hard=bool(signals.get("hard")), action=result.action)
        return result

    if level == 0:
        # safe: nothing happens to the mail. A trusted or routine established bill is still
        # recorded for the digest and for ledger_bills amount_outlier / iban_changed checks.
        if verdict.category == "bill" and (signals.get("trusted_bill") or signals.get("routine_payment")):
            return record(Decision("none", bill=verdict.bill))
        return record(Decision("none"))

    # Immediate quarantine: LLM phishing (level 3) OR provable high-confidence hard signals
    # (even when the model disagreed, e.g. prompt injection). Automatic routes never target Junk.
    # Structural RFC 3464 DSNs whose outer envelope has zero links/hard hits and zero
    # high-confidence hard threats keep an inbox warning rather than moving backscatter bounces.
    dsn_cap_flag_only = bool(
        not high_hard
        and signals.get("structural_dsn") is True
        and signals.get("dsn_outer_clean") is True
    )
    if (model_level >= 3 and not dsn_cap_flag_only) or high_hard:
        return record(Decision(
            "flag_and_move",
            alert=True,
            kind="high",
            colour=COLOUR[3],
            level=3,
            reasons=reasons,
            bill=bill,
            route="review",
        ))

    # Review (level 1), Suspicious (level 2), or non-high-confidence rule-only lifts stay
    # flagged in INBOX; Investigator or Tier-3 may later upgrade and quarantine unread mail.
    return record(Decision(
        "flag_only",
        alert=True,
        kind="high" if level >= 2 else "review",
        colour=COLOUR[level],
        level=level,
        reasons=reasons,
        bill=bill,
        route="",
    ))


def apply_review_feedback(decision, *, match, indicators):
    if match == 'review_spam':
        level = max(decision.level, ORDER['suspicious'])
        return replace(decision, level=level, action='flag_and_move', route='review',
                       alert=True, kind='high', colour=COLOUR[level],
                       reasons=['Geleerd spam-patroon (exact adres en patroon)', *decision.reasons])
    if indicators:
        reason = 'Nieuw signaal sinds menselijk oordeel: ' + ', '.join(indicators)
        if decision.level == 0:
            decision = replace(decision, level=1, action='flag_only', route='', colour='yellow', kind='review')
        return replace(decision, alert=True, reasons=[reason, *decision.reasons])
    return decision
