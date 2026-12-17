"""Side effects — guarded IMAP flagging, quarantine move, and legitimate restore/unflag.

Core safety invariants:
- Never set \\Seen on reviewed mail and never overwrite or clear human-set flags.
- Automatic paths NEVER route to Junk, Spam, or Trash (Junk is strictly human-only).
- Every move requires Message-ID-verified COPY before guarded EXPUNGE, and respects
  unread/unflagged guards (falling back to in-place flagging if already \\Seen).
"""
from __future__ import annotations

import logging
import re

from .policy import DEFAULT_QUARANTINE_FOLDER, KNOWN_QUARANTINE_FOLDERS
from .policy import ORDER, plan_action

log = logging.getLogger(__name__)

LEVEL_NL = {1: "review", 2: "suspicious", 3: "phishing"}

# Apple Mail encodes its seven flag colours as \Flagged + a 3-bit keyword mask (RFC 9979;
# empirical mapping measured against Apple Mail in 2023 — see plan §2.5).
# red is the bit-less state, which is why every non-Apple client shows red for any flag.
FLAG_COLOURS = {
    "red": (),
    "orange": ("$MailFlagBit0",),
    "yellow": ("$MailFlagBit1",),
    "green": ("$MailFlagBit0", "$MailFlagBit1"),
    "blue": ("$MailFlagBit2",),
    "purple": ("$MailFlagBit0", "$MailFlagBit2"),
    "gray": ("$MailFlagBit1", "$MailFlagBit2"),
}
ALL_BITS = ("$MailFlagBit0", "$MailFlagBit1", "$MailFlagBit2")

# Standardized Dokimasia ownership & severity IMAP keywords (on servers supporting PERMANENTFLAGS \*).
# Presence of a Dokimasia ownership keyword proves Dokimasia applied the flag, allowing safe
# unflagging on human "This is legitimate" without ever touching human-set flags.
DOKIMASIA_KEYWORDS = {
    1: "$DokimasiaReview",
    2: "$DokimasiaSuspicious",
    3: "$DokimasiaPhishing",
}
ALL_DOKIMASIA_KEYWORDS = tuple(DOKIMASIA_KEYWORDS.values())
_OWNERSHIP_PREFIXES = ("$dokimasia", "mgaction", "mginv", "mgclawback")

# Optional opt-in Thunderbird $label tags (disabled by default via [actions].thunderbird_labels).
THUNDERBIRD_LABELS = {
    1: "$label4",   # Personal / Yellow-ish review marker
    2: "$label2",   # Work / Orange suspicious marker
    3: "$label1",   # Important / Red phishing marker
}
ALL_THUNDERBIRD_LABELS = tuple(THUNDERBIRD_LABELS.values())

FORBIDDEN_AUTOMATIC_TARGETS = frozenset({
    "junk", "spam", "trash", "deleted", "deleted items", "prullenbak",
})

# Normalized path-segment names for folders that must NEVER be queried as context.
FORBIDDEN_FOLDER_SEGMENTS = frozenset({
    "trash",
    "deleted",
    "deleted items",
    "deleted messages",
    "prullenbak",
    "verwijderde items",
    "papierkorb",
    "gelöschte elemente",
    "geloeschte elemente",
    "gelöschte objekte",
    "geloeschte objekte",
    "corbeille",
    "cestino",
    "papelera",
    "junk",
    "junk email",
    "junk e-mail",
    "junk-e-mail",
    "spam",
    "spamverdacht",
    "ongewenst",
    "ongewenste email",
    "ongewenste e-mail",
    "unerwünscht",
    "unerwuenscht",
    "werbung",
    "bin",
})

# Normalized path-segment names for Trash/Deleted folders (human Junk moves also refuse Trash).
TRASH_FOLDER_SEGMENTS = frozenset({
    "trash",
    "deleted",
    "deleted items",
    "deleted messages",
    "prullenbak",
    "verwijderde items",
    "papierkorb",
    "gelöschte elemente",
    "geloeschte elemente",
    "gelöschte objekte",
    "geloeschte objekte",
    "corbeille",
    "cestino",
    "papelera",
    "bin",
})

# Normalized path-segment names identifying Sent folders (user-authored outbound mail).
SENT_FOLDER_SEGMENTS = frozenset({
    "sent",
    "sent items",
    "sent messages",
    "sent mail",
    "verzonden",
    "verzonden items",
    "verzonden berichten",
    "gesendet",
    "gesendete objekte",
    "gesendete elemente",
    "envoyés",
    "messages envoyés",
    "enviados",
    "posta inviata",
})

_FOLDER_SPLIT_RE = re.compile(r"[/\\.]")


def quote_imap_mailbox(name: str) -> str:
    """Quote an IMAP mailbox wire name cleanly without decoding modified UTF-7."""
    escaped = str(name or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _folder_segments(folder: str) -> list[str]:
    raw = (folder or "").strip().strip('"').strip()
    if not raw:
        return []
    segments: list[str] = []
    for part in _FOLDER_SPLIT_RE.split(raw):
        norm = " ".join(part.strip().lower().split())
        if norm:
            segments.append(norm)
    return segments


def _box_special_use(box, folder: str, flag: str) -> bool:
    if box is None:
        return False
    fn = getattr(box, "is_special_use", None)
    if not callable(fn):
        return False
    try:
        return fn(folder, flag) is True
    except Exception:
        return False


def is_trash_folder(folder: str, box=None) -> bool:
    """True for Trash, Deleted Items, Prullenbak, Papierkorb, Bin, or RFC 6154 ``\\Trash``."""
    if any(seg in TRASH_FOLDER_SEGMENTS for seg in _folder_segments(folder)):
        return True
    return _box_special_use(box, folder, r"\trash")


def is_forbidden_folder(folder: str, box=None) -> bool:
    """True for Trash, Deleted Items, Prullenbak, Papierkorb, Junk, Spam, Bin, or ``\\Trash``/``\\Junk``."""
    if any(seg in FORBIDDEN_FOLDER_SEGMENTS for seg in _folder_segments(folder)):
        return True
    return _box_special_use(box, folder, r"\trash") or _box_special_use(box, folder, r"\junk")


def is_sent_folder(folder: str, box=None) -> bool:
    """True for Sent / Verzonden / Gesendet or RFC 6154 ``\\Sent`` folders (never forbidden ones)."""
    if is_forbidden_folder(folder, box=box):
        return False
    if any(seg in SENT_FOLDER_SEGMENTS for seg in _folder_segments(folder)):
        return True
    return _box_special_use(box, folder, r"\sent")


def _level_for_mark(level: int | None, colour: str) -> int:
    if isinstance(level, int) and level in DOKIMASIA_KEYWORDS:
        return level
    return {"red": 3, "orange": 2, "yellow": 1, "blue": 1}.get((colour or "").lower(), 1)


def dokimasia_keyword_for(level: int | None = None, colour: str = "") -> str:
    return DOKIMASIA_KEYWORDS[_level_for_mark(level, colour)]


def thunderbird_label_for(level: int | None = None, colour: str = "") -> str:
    return THUNDERBIRD_LABELS[_level_for_mark(level, colour)]


def is_dokimasia_owned(flags) -> bool:
    """Return True iff `flags` contain a Dokimasia-owned keyword (proving Dokimasia set the flag)."""
    for f in flags or ():
        low = str(f).strip().lower()
        if any(low.startswith(prefix) for prefix in _OWNERSHIP_PREFIXES):
            return True
    return False


def can_modify_existing_flag(
    flags,
    *,
    supports_custom_keywords: bool = True,
    ledger_owned: bool = False,
) -> bool:
    """Return True iff an existing flag on the message is provably Dokimasia-owned.

    On custom-keyword servers (``supports_custom_keywords is not False``), strictly
    requires an IMAP Dokimasia ownership keyword and never falls back to ``ledger_owned``.
    On servers without custom keywords (e.g. Gmail), permits ``ledger_owned=True`` proof.
    """
    if supports_custom_keywords is not False:
        return is_dokimasia_owned(flags)
    return is_dokimasia_owned(flags) or bool(ledger_owned)


def stale_dokimasia_flags(
    current_flags,
    colour: str,
    *,
    level: int | None = None,
    thunderbird_labels: bool = False,
) -> list[str]:
    """Return stale Dokimasia colour bits, severity keywords, and Thunderbird labels to clear on upgrade.

    Never includes ``\\Flagged`` or any unknown/non-Dokimasia custom keyword.
    """
    wanted_bits_low = {b.lower() for b in FLAG_COLOURS.get(colour, ())}
    all_bits_low = {b.lower() for b in ALL_BITS}
    wanted_kw_low = dokimasia_keyword_for(level, colour).lower()
    all_kw_low = {k.lower() for k in ALL_DOKIMASIA_KEYWORDS}
    wanted_tb_low = thunderbird_label_for(level, colour).lower() if thunderbird_labels else ""
    all_tb_low = {t.lower() for t in ALL_THUNDERBIRD_LABELS} if thunderbird_labels else set()

    stale: list[str] = []
    seen_low: set[str] = set()
    for f in current_flags or ():
        tok = str(f).strip()
        if not tok:
            continue
        low = tok.lower()
        if low in seen_low or low == "\\flagged":
            continue
        is_stale_bit = low in all_bits_low and low not in wanted_bits_low
        is_stale_kw = low in all_kw_low and low != wanted_kw_low
        is_stale_tb = bool(thunderbird_labels and low in all_tb_low and low != wanted_tb_low)
        if is_stale_bit or is_stale_kw or is_stale_tb:
            seen_low.add(low)
            stale.append(tok)
    return stale


def _flag_review_enabled(cfg) -> bool:
    return bool(getattr(cfg.actions, "flag_review", True))


def _thunderbird_enabled(cfg) -> bool:
    return getattr(cfg.actions, "thunderbird_labels", False) is True


def set_flag_colour(
    box,
    uid: int,
    colour: str,
    *,
    level: int | None = None,
    thunderbird_labels: bool = False,
    allow_dokimasia_upgrade: bool = False,
    ledger_owned: bool = False,
) -> bool:
    r"""Set \Flagged + Apple Mail colour bits + $Dokimasia* ownership keyword (unless human-flagged).

    Apple Mail ignores the bits when \Flagged is absent, so both are applied together. A flag
    set by a human is a human signal: never overwrite it, just leave the message alone.
    When ``allow_dokimasia_upgrade=True`` and ``can_modify_existing_flag`` proves Dokimasia
    ownership, upgrades Dokimasia's own colour bits / keywords in place while clearing stale bits.

    For IMAP servers that do not advertise ``\*`` in ``PERMANENTFLAGS`` (such as Gmail IMAP),
    skip custom keywords and fall back cleanly to standard ``\Flagged``.
    """
    current = list(box.current_flags(uid) or ())
    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    if any(str(f).strip().lower() == "\\flagged" for f in current):
        if not (
            allow_dokimasia_upgrade
            and can_modify_existing_flag(
                current,
                supports_custom_keywords=supports_kw,
                ledger_owned=ledger_owned,
            )
        ):
            log.info("uid=%s already flagged by a human; not touching flags", uid)
            return False
    if supports_kw:
        wanted_bits = FLAG_COLOURS[colour]
        for bit in ALL_BITS:
            if bit not in wanted_bits:
                try:
                    box.remove_flag(uid, bit)      # clears a stale colour from an earlier pass
                except Exception as exc:
                    log.debug("uid=%s ignoring custom keyword remove %s: %s", uid, bit, exc)
        mg_kw = dokimasia_keyword_for(level, colour)
        for old_kw in ALL_DOKIMASIA_KEYWORDS:
            if old_kw != mg_kw and any(str(f).strip().lower() == old_kw.lower() for f in current):
                try:
                    box.remove_flag(uid, old_kw)
                except Exception as exc:
                    log.debug("uid=%s ignoring custom keyword remove %s: %s", uid, old_kw, exc)
        wanted_keywords = [*wanted_bits, mg_kw]
        if thunderbird_labels:
            tb_lbl = thunderbird_label_for(level, colour)
            for old_tb in ALL_THUNDERBIRD_LABELS:
                if old_tb != tb_lbl and any(str(f).strip().lower() == old_tb.lower() for f in current):
                    try:
                        box.remove_flag(uid, old_tb)
                    except Exception as exc:
                        log.debug("uid=%s ignoring thunderbird label remove %s: %s", uid, old_tb, exc)
            wanted_keywords.append(tb_lbl)
        for kw in wanted_keywords:
            try:
                box.add_flag(uid, kw)
            except Exception as exc:
                log.info("uid=%s server rejected custom keyword %s (%s); continuing with \\Flagged",
                         uid, kw, exc)
                break
    else:
        log.info("uid=%s server lacks PERMANENTFLAGS \\*; applying standard \\Flagged only (colour=%s)",
                 uid, colour)
    return box.add_flag(uid, r"\Flagged")


def clear_dokimasia_flag(
    box,
    uid: int,
    *,
    thunderbird_labels: bool = False,
    ledger_owned: bool = False,
) -> dict:
    r"""Remove Dokimasia-owned flags only. Never removes a human-set \Flagged.

    On servers supporting ``PERMANENTFLAGS \*`` (Dovecot/Mailcow/Fastmail), strictly requires a
    ``$Dokimasia*`` IMAP keyword and never falls back to ``ledger_owned``. On servers without custom
    keywords (Gmail), allows clearing ``\Flagged`` only when ``ledger_owned=True`` proves
    Dokimasia applied the flag.
    """
    current = list(box.current_flags(uid) or ())
    if not current:
        return {"cleared": False, "reason": "no_flags"}
    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    has_flagged = any(str(f).strip().lower() == "\\flagged" for f in current)
    if supports_kw:
        if not is_dokimasia_owned(current):
            log.info("uid=%s has no Dokimasia ownership keyword; refusing to clear flags", uid)
            return {"cleared": False, "reason": "not_dokimasia_owned"}
    else:
        if not (is_dokimasia_owned(current) or (ledger_owned and has_flagged)):
            log.info(
                "uid=%s lacks Dokimasia ledger ownership proof on non-keyword server; refusing to clear flags",
                uid,
            )
            return {"cleared": False, "reason": "not_dokimasia_owned"}

    to_remove = [r"\Flagged"]
    if supports_kw:
        to_remove.extend(ALL_BITS)
    for f in current:
        low = str(f).strip().lower()
        if any(low.startswith(prefix) for prefix in _OWNERSHIP_PREFIXES):
            to_remove.append(str(f).strip())
    if supports_kw and thunderbird_labels:
        for tb in ALL_THUNDERBIRD_LABELS:
            if any(str(f).strip().lower() == tb.lower() for f in current):
                to_remove.append(tb)
    removed_any = False
    for flag in dict.fromkeys(to_remove):
        if flag == r"\Flagged" or any(str(f).strip().lower() == flag.lower() for f in current):
            try:
                if box.remove_flag(uid, flag):
                    removed_any = True
            except Exception as exc:
                log.debug("uid=%s ignoring flag remove %s: %s", uid, flag, exc)
    return {"cleared": removed_any, "reason": "cleared" if removed_any else "remove_failed"}


def guarded_quarantine_move(
    box,
    uid: int,
    message_id: str,
    target_folder: str,
    *,
    colour: str = "red",
    level: int = 3,
    flag_review: bool = True,
    thunderbird_labels: bool = False,
    require_unread: bool = True,
    allow_dokimasia_owned: bool = True,
    ledger_owned: bool = False,
) -> dict:
    """Shared guarded quarantine move: flag (if unflagged or Dokimasia-owned), verify unread, COPY, guarded EXPUNGE."""
    done = {
        "mode": "move",
        "flagged": False,
        "copied": False,
        "moved": False,
        "in_place": False,
        "folder": "",
        "reason": "",
    }
    target = (target_folder or DEFAULT_QUARANTINE_FOLDER).strip() or DEFAULT_QUARANTINE_FOLDER
    if target.lower() in FORBIDDEN_AUTOMATIC_TARGETS or is_forbidden_folder(target, box=box):
        log.error("uid=%s refusing automatic move to forbidden target %r", uid, target)
        done["reason"] = "forbidden_target"
        return done

    current = [str(f) for f in (box.current_flags(uid) or ())] if hasattr(box, "current_flags") else []
    flags_low = {f.strip().lower() for f in current}
    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    if "\\flagged" in flags_low and not (
        allow_dokimasia_owned
        and can_modify_existing_flag(
            current,
            supports_custom_keywords=supports_kw,
            ledger_owned=ledger_owned,
        )
    ):
        log.info("uid=%s already flagged by a human; skipping quarantine move", uid)
        done["in_place"] = True
        done["reason"] = "human_flag_preserved"
        return done

    if flag_review and colour:
        done["flagged"] = set_flag_colour(
            box, uid, colour, level=level, thunderbird_labels=thunderbird_labels,
            allow_dokimasia_upgrade=allow_dokimasia_owned, ledger_owned=ledger_owned,
        )

    if require_unread and "\\seen" in flags_low:
        log.info("uid=%s already \\Seen; keeping flagged in INBOX instead of moving", uid)
        done["in_place"] = True
        done["reason"] = "already_seen_flagged_only"
        return done

    if not message_id:
        log.error("uid=%s has no Message-ID; refusing to move (the copy cannot be verified)", uid)
        done["in_place"] = True
        done["reason"] = "missing_message_id"
        return done

    if hasattr(box, "ensure_folder") and box.ensure_folder(target) is False:
        log.error("uid=%s: could not create or verify quarantine folder %s — leaving it in INBOX", uid, target)
        done["in_place"] = True
        done["reason"] = "folder_create_failed"
        return done
    done["folder"] = target
    done["copied"] = bool(box.copy_to(uid, target, message_id))
    if not done["copied"]:
        log.error("uid=%s: copy into %s did not verify — leaving it in INBOX", uid, target)
        done["in_place"] = True
        done["reason"] = "copy_unverified"
        return done
    done["moved"] = bool(box.safe_expunge(uid))
    done["reason"] = "moved" if done["moved"] else "expunge_unverified"
    return done


def guarded_restore_and_unflag(
    box,
    uid: int,
    message_id: str,
    source_folder: str,
    *,
    thunderbird_labels: bool = False,
    ledger_owned: bool = False,
) -> dict:
    """Restore a legitimate message from quarantine to INBOX and clear Dokimasia-owned flags."""
    src = (source_folder or "INBOX").strip() or "INBOX"
    if src.lower() in FORBIDDEN_AUTOMATIC_TARGETS or is_forbidden_folder(src, box=box):
        return {"restored": False, "unflagged": False, "reason": "forbidden_source"}
    unflag = clear_dokimasia_flag(
        box,
        uid,
        thunderbird_labels=thunderbird_labels,
        ledger_owned=ledger_owned,
    )
    if src.upper() == "INBOX":
        return {
            "restored": False,
            "unflagged": bool(unflag.get("cleared")),
            "reason": unflag.get("reason", "ok"),
        }
    if src not in KNOWN_QUARANTINE_FOLDERS and not src.lower().startswith("ai "):
        return {
            "restored": False,
            "unflagged": bool(unflag.get("cleared")),
            "reason": "not_quarantine_folder",
        }
    if not message_id:
        return {
            "restored": False,
            "unflagged": bool(unflag.get("cleared")),
            "reason": "missing_message_id",
        }
    copied = bool(box.copy_to(uid, "INBOX", message_id))
    if not copied:
        return {
            "restored": False,
            "unflagged": bool(unflag.get("cleared")),
            "reason": "copy_unverified",
        }
    if hasattr(box, "select"):
        box.select(src, readonly=False)
    expunged = bool(box.safe_expunge(uid))
    return {
        "restored": expunged,
        "unflagged": bool(unflag.get("cleared")),
        "reason": "restored" if expunged else "expunge_unverified",
    }


def apply_decision(*, cfg, uid: int, message_id: str, decision, box, signals: dict | None = None) -> dict:
    """Execute the deterministic ActionPlan for a classified message.

    - `dark`: write nothing.
    - `flag_only` mode or `flag_inbox` plan: apply colour + `$Dokimasia*` keyword in INBOX.
    - `move` mode + `quarantine_move` plan: run `guarded_quarantine_move` into the quarantine
      folder (never Junk, respects unread/unflagged guards, Message-ID-verified COPY + EXPUNGE).
    """
    done = {"mode": cfg.actions.mode, "flagged": False, "copied": False, "moved": False,
            "in_place": False, "folder": ""}
    if cfg.actions.mode == "dark":
        return done

    # Defence in depth: even a stale/hand-built automatic Decision may never target Junk.
    target = (cfg.folders.review or DEFAULT_QUARANTINE_FOLDER).strip() or DEFAULT_QUARANTINE_FOLDER
    plan = plan_action(decision, signals, target_folder=target)
    if plan.kind == "none":
        return done

    tb_labels = _thunderbird_enabled(cfg)
    flag_review = _flag_review_enabled(cfg)

    if plan.kind == "flag_inbox" or cfg.actions.mode != "move":
        if flag_review and plan.colour:
            done["flagged"] = set_flag_colour(
                box, uid, plan.colour, level=plan.level, thunderbird_labels=tb_labels,
            )
        if plan.kind == "flag_inbox":
            done["in_place"] = True
        return done

    # plan.kind == "quarantine_move" and cfg.actions.mode == "move"
    res = guarded_quarantine_move(
        box,
        uid,
        message_id,
        target,
        colour=plan.colour,
        level=plan.level,
        flag_review=flag_review,
        thunderbird_labels=tb_labels,
        require_unread=plan.require_unread,
    )
    done.update(res)
    return done


def alert_text(*, decision, facts: dict, verdict, done: dict, folder: str,
               signals: dict | None = None, lang: str | None = None) -> str:
    """The "full report" per mail: subject first, then who, why, and what was done.

    The header names the EFFECTIVE severity, never the model's verdict alone. A rule floor can
    lift a mail the model called safe, and a DM reading "SAFE ... moved" is a lie about what
    just happened (live: Trade Republic, 2026-11-03).
    """
    from . import i18n

    active = i18n.active_language(lang)
    signals = signals or {}
    # The icon follows the FLAG colour, not `kind`: "review" is a yellow flag, and an orange
    # icon on it reads as suspicious — the same contradiction this function exists to avoid.
    icon = {"yellow": "🟡", "orange": "🟠", "red": "🔴", "blue": "🔵"}.get(
        decision.colour, {"high": "🔴", "review": "🟠"}.get(decision.kind, "·"))
    colour_lbl = i18n.lookup("ALERT_COLOURS", decision.colour, "-", lang=active)
    level = decision.level or ORDER.get(verdict.verdict, 0)
    model_level = ORDER.get(verdict.verdict, 0)
    if level > model_level:
        label = LEVEL_NL.get(level) or verdict.verdict or "review"
        model_part = i18n.t(
            "alert.model_said", lang=active,
            verdict=verdict.verdict, conf=f"{verdict.confidence:.0%}", category=verdict.category,
        )
        headline = f"{icon} **{label.upper()}** — {model_part}"
    else:
        headline = (f"{icon} **{(verdict.verdict or 'review').upper()}** "
                    f"({verdict.confidence:.0%}) — {verdict.category}")
    if done.get("in_place"):
        action = i18n.t("alert.action.in_place", lang=active, colour=colour_lbl)
    elif done.get("moved"):
        action = i18n.t("alert.action.moved", lang=active, folder=folder, colour=colour_lbl)
    elif done.get("mode") == "move":
        action = i18n.t("alert.action.move_failed", lang=active, colour=colour_lbl)
    elif done.get("flagged"):
        action = i18n.t("alert.action.flagged", lang=active, colour=colour_lbl)
    else:
        action = i18n.t("alert.action.logged", lang=active)
    history = signals.get("history_hits", facts.get("history_hits", 0))
    freemail_tag = i18n.t("alert.freemail_tag", lang=active) if facts.get("freemail") else ""
    lines = [headline,
             f"📧 {facts.get('subject', '')[:120]}",
             f"👤 {facts.get('display_name', '')[:60]} <{facts['from_addr']}>",
             i18n.t("alert.domain_line", lang=active,
                    domain=facts["registrable_domain"], freemail=freemail_tag, history=history),
             f"✅ {action}"]
    lines.append(i18n.t("alert.evidence_line", lang=active,
                        floor=signals.get("floor", "safe"), level=level, hard=bool(signals.get("hard"))))
    from .i18n.localize import localize_signal_text
    vt_hits = [localize_signal_text(h, active) for h in signals.get('hits', []) if h.startswith('virustotal:')]
    if vt_hits:
        lines.append('🦠 ' + ' · '.join(vt_hits))
    asks = getattr(verdict, "asks_for", {}) or {}
    asks_map = i18n.catalog(active).get("EXPLAIN_ASKS") or {}
    wanted = [asks_map.get(key, key) for key in ("credentials", "payment", "personal_data", "attachment_open")
              if asks.get(key)]
    if wanted:
        lines.append(i18n.t("alert.asks_line", lang=active, wanted=", ".join(wanted)))
    from .i18n.localize import localize_signal_text
    blocked = [h for h in (signals.get("hits") or []) if "geblokkeerd (kaart)" in h]
    if blocked:
        lines.append("🚫 " + localize_signal_text(blocked[0], active))
    from .decision_explanation import risk_snapshot, text_sections
    view = dict(signals, display_risk=signals.get('display_risk') or
                risk_snapshot(signals, getattr(verdict, 'asks_for', {})))
    with i18n.use_language(active):
        lines.extend(text_sections(view, verdict.verdict, verdict.category))
    reasons = [localize_signal_text(r, active) for r in decision.reasons if r not in signals.get('hits', ())][:3]
    if reasons:
        lines.append(i18n.t("alert.why_heading", lang=active) + "\n" + "\n".join(f"• {r}" for r in reasons))
    return "\n".join(lines)


def record_bill(store, bill: dict, message_id: str, *, from_addr: str = '') -> dict | None:
    """Persist a validated bill and return it, or None when the model produced nothing usable."""
    from .bills import normalise_bill

    norm = normalise_bill(bill or {})
    if not norm["payee"] or not norm["amount_cents"]:
        return None
    norm['iban_changed'] = store.iban_changed(norm['payee'], norm['iban'], from_addr=from_addr)
    norm['amount_outlier'] = store.amount_is_outlier(norm['payee'], norm['amount_cents'], from_addr=from_addr)
    store.add_bill(message_id, norm["payee"], norm["amount_cents"], norm["currency"],
                   norm["due_date"], norm["invoice_no"], norm["iban"], from_addr=from_addr)
    return norm
