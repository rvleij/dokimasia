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
from dataclasses import dataclass, replace

from . import telemetry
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

# Unified Dokimasia state taxonomy (#106 / #112). Each message carries AT MOST ONE state:
#   0 Checked (opt-in, never \Flagged) · 1 Review · 2 Suspicious · 3 Phishing.
# Keywords are written without the `$` prefix so FairEmail/Thunderbird show them as clean,
# human-readable labels (on servers supporting PERMANENTFLAGS \*).
CHECKED_KEYWORD = "Dokimasia-Checked"
DOKIMASIA_KEYWORDS = {
    1: "Dokimasia-Review",
    2: "Dokimasia-Suspicious",
    3: "Dokimasia-Phishing",
}
ALL_DOKIMASIA_KEYWORDS = tuple(DOKIMASIA_KEYWORDS.values())
# Pre-#112 keywords: recognised read-only (ownership + clean-up), never written any more.
LEGACY_DOKIMASIA_KEYWORDS = ("$DokimasiaReview", "$DokimasiaSuspicious", "$DokimasiaPhishing")
# Every state keyword: swapping state always removes all others (mutual exclusion).
ALL_DOKIMASIA_STATE_KEYWORDS = (CHECKED_KEYWORD, *ALL_DOKIMASIA_KEYWORDS, *LEGACY_DOKIMASIA_KEYWORDS)
# Proof that Dokimasia set \Flagged. `Dokimasia-Checked` is deliberately NOT a warning-ownership
# keyword: it never accompanies \Flagged, so a human star on a Checked mail stays human-owned.
# Legacy per-ID markers (MGAction<id>, MGInv<id>, MGClawback<id>) stay recognised read-only.
_WARNING_OWNERSHIP_PREFIXES = (
    "dokimasia-review", "dokimasia-suspicious", "dokimasia-phishing",
    "$dokimasia", "mgaction", "mginv", "mgclawback",
)
_OWNERSHIP_PREFIXES = _WARNING_OWNERSHIP_PREFIXES  # backwards-compatible alias

# Optional opt-in Thunderbird $label tags (disabled by default via [actions].thunderbird_labels).
THUNDERBIRD_LABELS = {
    1: "$label4",   # Personal / Yellow-ish review marker
    2: "$label2",   # Work / Orange suspicious marker
    3: "$label1",   # Important / Red phishing marker
}
ALL_THUNDERBIRD_LABELS = tuple(THUNDERBIRD_LABELS.values())

DEFAULT_GMAIL_LABELS = {
    0: "Dokimasia/Checked",
    1: "Dokimasia/Review",
    2: "Dokimasia/Suspicious",
    3: "Dokimasia/Phishing",
}


@dataclass(frozen=True)
class LabelOpts:
    """Per-mailbox marker options resolved from ``[actions]`` (see ``label_opts``)."""

    thunderbird_labels: bool = False
    apple_mail_colours: bool = True
    gmail_labels: bool = True
    gmail_star_warnings: bool = True
    mark_checked: bool = False
    gmail_label_map: tuple[tuple[int, str], ...] = tuple(sorted(DEFAULT_GMAIL_LABELS.items()))

    def gmail_label(self, level: int) -> str:
        return dict(self.gmail_label_map).get(level, DEFAULT_GMAIL_LABELS.get(level, ""))

    def gmail_labels_all(self) -> tuple[str, ...]:
        return tuple(lbl for _, lbl in self.gmail_label_map)


def label_opts(cfg_or_actions=None, **overrides) -> LabelOpts:
    """Resolve marker options from a ``Config``, an ``ActionsCfg``, or nothing (defaults)."""
    if isinstance(cfg_or_actions, LabelOpts):
        return replace(cfg_or_actions, **overrides) if overrides else cfg_or_actions
    acts = getattr(cfg_or_actions, "actions", cfg_or_actions)

    def flag(name: str, default: bool) -> bool:
        value = getattr(acts, name, default) if acts is not None else default
        return value if isinstance(value, bool) else default

    resolver = getattr(acts, "gmail_label_map", None)
    labels = dict(DEFAULT_GMAIL_LABELS)
    if callable(resolver):
        try:
            resolved = resolver()
        except Exception:  # pragma: no cover - defensive against odd config doubles
            resolved = None
        if isinstance(resolved, dict):
            labels.update({int(k): str(v) for k, v in resolved.items() if str(v or "").strip()})
    opts = LabelOpts(
        thunderbird_labels=flag("thunderbird_labels", False),
        apple_mail_colours=flag("apple_mail_colours", True),
        gmail_labels=flag("gmail_labels", True),
        gmail_star_warnings=flag("gmail_star_warnings", True),
        mark_checked=flag("mark_checked", False),
        gmail_label_map=tuple(sorted(labels.items())),
    )
    return replace(opts, **overrides) if overrides else opts


def _resolve_opts(opts: LabelOpts | None, thunderbird_labels: bool) -> LabelOpts:
    if opts is None:
        return LabelOpts(thunderbird_labels=bool(thunderbird_labels))
    if thunderbird_labels and not opts.thunderbird_labels:
        return replace(opts, thunderbird_labels=True)
    return opts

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
    "éléments supprimés",
    "elements supprimes",
    "messages supprimés",
    "messages supprimes",
    "cestino",
    "papelera",
    "junk",
    "junk email",
    "junk e-mail",
    "junk-e-mail",
    "spam",
    "spams",
    "spamverdacht",
    "ongewenst",
    "ongewenste email",
    "ongewenste e-mail",
    "unerwünscht",
    "unerwuenscht",
    "werbung",
    "indésirables",
    "indesirables",
    "courrier indésirable",
    "courrier indesirable",
    "pourriel",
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
    "éléments supprimés",
    "elements supprimes",
    "messages supprimés",
    "messages supprimes",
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
    "envoyes",
    "messages envoyés",
    "messages envoyes",
    "éléments envoyés",
    "elements envoyes",
    "enviados",
    "posta inviata",
})

DRAFT_FOLDER_SEGMENTS = frozenset({
    "draft",
    "drafts",
    "concept",
    "concepten",
    "entwürfe",
    "entwuerfe",
    "brouillon",
    "brouillons",
    "borradores",
    "bozze",
})

_FOLDER_SPLIT_RE = re.compile(r"[/\\.]")
_MUTF7_SHIFT_RE = re.compile(r"&([A-Za-z0-9+,]*)-")


def decode_imap_utf7(name: str) -> str:
    """Best-effort RFC 3501 modified UTF-7 decoder for display/alias checks (never mutates wire identity)."""
    raw = str(name or "")
    if "&" not in raw:
        return raw
    import base64

    def _repl(match: re.Match[str]) -> str:
        token = match.group(1)
        if not token:
            return "&"
        b64 = token.replace(",", "/")
        pad = (-len(b64)) % 4
        try:
            data = base64.b64decode(b64 + ("=" * pad), validate=False)
            return data.decode("utf-16-be")
        except Exception:
            return match.group(0)

    return _MUTF7_SHIFT_RE.sub(_repl, raw)


def quote_imap_mailbox(name: str) -> str:
    """Quote an IMAP mailbox wire name cleanly without decoding modified UTF-7."""
    escaped = str(name or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _folder_segments(folder: str) -> list[str]:
    raw = (folder or "").strip().strip('"').strip()
    if not raw:
        return []
    candidates = [raw]
    decoded = decode_imap_utf7(raw)
    if decoded != raw:
        candidates.append(decoded)
    segments: list[str] = []
    seen: set[str] = set()
    for text in candidates:
        for part in _FOLDER_SPLIT_RE.split(text):
            norm = " ".join(part.strip().lower().split())
            if norm and norm not in seen:
                seen.add(norm)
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


def is_draft_folder(folder: str, box=None) -> bool:
    """True for Drafts / Concepten / Entwürfe / Brouillons or RFC 6154 ``\\Drafts``."""
    if any(seg in DRAFT_FOLDER_SEGMENTS for seg in _folder_segments(folder)):
        return True
    return _box_special_use(box, folder, r"\drafts")


def is_nonselectable_folder(folder: str, box=None) -> bool:
    """True when the IMAP server marks `folder` with ``\\Noselect`` or ``\\NonExistent``."""
    return (
        _box_special_use(box, folder, r"\noselect")
        or _box_special_use(box, folder, r"\nonexistent")
    )


def folder_matches_exclude(folder: str, patterns) -> bool:
    """Case-insensitive exact or child-hierarchy match across ``/`` and ``.`` separators."""
    raw = (folder or "").strip().strip('"').strip()
    if not raw or not patterns:
        return False
    forms = {raw.lower()}
    decoded = decode_imap_utf7(raw).strip()
    if decoded:
        forms.add(decoded.lower())
    for pat in patterns:
        clean_pat = str(pat or "").strip().strip('"').strip()
        if not clean_pat:
            continue
        pat_forms = {clean_pat.lower()}
        pat_dec = decode_imap_utf7(clean_pat).strip()
        if pat_dec:
            pat_forms.add(pat_dec.lower())
        for f_low in forms:
            for p_low in pat_forms:
                if f_low == p_low:
                    return True
                p_trim = p_low.rstrip("/.")
                if p_trim and (
                    f_low == p_trim
                    or f_low.startswith(p_trim + "/")
                    or f_low.startswith(p_trim + ".")
                ):
                    return True
    return False


def is_context_excluded_folder(
    folder: str,
    *,
    box=None,
    review_folder: str = "",
    spam_folder: str = "",
    context_exclude=(),
    allow_quarantine: bool = False,
) -> bool:
    """Authoritative exclusion predicate for read-only IMAP context search (and optional refetch).

    Always rejects empty names, Trash/Junk/Spam (and configured spam + descendants), Drafts,
    ``\\Noselect``/``\\NonExistent``, and any folder matching `context_exclude`. Rejects
    review/quarantine folders unless `allow_quarantine=True` (reserved strictly for targeted
    delivery refetch, never history searches).
    """
    clean = (folder or "").strip().strip('"').strip()
    if not clean:
        return True
    if is_forbidden_folder(clean, box=box):
        return True
    if is_draft_folder(clean, box=box):
        return True
    if is_nonselectable_folder(clean, box=box):
        return True
    spam_clean = (spam_folder or "").strip()
    if spam_clean and spam_clean.lower() != "auto" and folder_matches_exclude(clean, (spam_clean,)):
        return True
    if not allow_quarantine:
        quarantine_names = [n for n in (review_folder, DEFAULT_QUARANTINE_FOLDER, *KNOWN_QUARANTINE_FOLDERS) if n]
        if folder_matches_exclude(clean, quarantine_names):
            return True
    if context_exclude and folder_matches_exclude(clean, context_exclude):
        return True
    return False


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
    r"""True iff `flags` carry a Dokimasia WARNING-ownership keyword (proving Dokimasia set \Flagged).

    ``Dokimasia-Checked`` is never ownership proof: it is applied without ``\Flagged``, so a
    human star on a Checked mail must stay untouchable.
    """
    for f in flags or ():
        low = str(f).strip().lower()
        if any(low.startswith(prefix) for prefix in _WARNING_OWNERSHIP_PREFIXES):
            return True
    return False


is_dokimasia_warning_owned = is_dokimasia_owned


def has_dokimasia_warning_keyword(flags) -> bool:
    """True iff a current or legacy Dokimasia warning STATE keyword is present (no MG* markers)."""
    warn_low = {k.lower() for k in (*ALL_DOKIMASIA_KEYWORDS, *LEGACY_DOKIMASIA_KEYWORDS)}
    return any(str(f).strip().lower() in warn_low for f in flags or ())


def can_modify_existing_flag(
    flags,
    *,
    supports_custom_keywords: bool = True,
    ledger_owned: bool = False,
) -> bool:
    """Return True iff an existing flag on the message is provably Dokimasia-owned.

    On custom-keyword servers (``supports_custom_keywords is not False``), strictly
    requires an IMAP Dokimasia warning-ownership keyword and never falls back to ``ledger_owned``.
    On servers without custom keywords (e.g. Gmail), permits ``ledger_owned=True`` proof.
    ``Dokimasia-Checked`` never counts as ownership proof.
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
    apple_mail_colours: bool = True,
) -> list[str]:
    """Return stale Dokimasia colour bits, state keywords, and Thunderbird labels to clear on upgrade.

    State keywords include ``Dokimasia-Checked`` and legacy ``$Dokimasia*`` so a state swap always
    leaves exactly one Dokimasia state. Never includes ``\\Flagged`` or any unknown custom keyword.
    """
    wanted_bits_low = {b.lower() for b in FLAG_COLOURS.get(colour, ())} if apple_mail_colours else set()
    all_bits_low = {b.lower() for b in ALL_BITS}
    wanted_kw_low = dokimasia_keyword_for(level, colour).lower()
    all_kw_low = {k.lower() for k in ALL_DOKIMASIA_STATE_KEYWORDS}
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


def _gmail_active(box, opts: LabelOpts) -> bool:
    return bool(opts.gmail_labels) and getattr(box, "supports_gmail_labels", False) is True


def gmail_labels_only(box, opts: LabelOpts | None) -> bool:
    r"""True when warnings on this (Gmail) box are labels-only: no Star / ``\Flagged``."""
    resolved = opts if opts is not None else LabelOpts()
    return _gmail_active(box, resolved) and not resolved.gmail_star_warnings


def stale_state_keywords(current_flags, *, keep: str = "") -> list[str]:
    """Dokimasia state keywords present in `current_flags` other than `keep` (exact tokens)."""
    state_low = {k.lower() for k in ALL_DOKIMASIA_STATE_KEYWORDS}
    keep_low = (keep or "").strip().lower()
    out: list[str] = []
    for f in current_flags or ():
        tok = str(f).strip()
        low = tok.lower()
        if low in state_low and low != keep_low and tok not in out:
            out.append(tok)
    return out


def _current_gmail_labels(box, uid: int, *, effects: list[str] | None = None) -> list[str]:
    fn = getattr(box, "current_gmail_labels", None)
    if not callable(fn):
        return []
    try:
        return [str(lbl) for lbl in (fn(uid) or ())]
    except Exception as exc:
        if effects is not None:
            effects.append("imap_error")
        log.debug("uid=%s ignoring X-GM-LABELS read failure: %s", uid, exc)
        return []


def apply_gmail_state_label(box, uid: int, level: int, opts: LabelOpts) -> bool:
    """Set the Gmail label for `level` (0..3) and remove the other Dokimasia state labels.

    Only labels in Dokimasia's own namespace are ever removed; user labels stay untouched.
    Returns True iff the wanted label was stored.
    """
    if not _gmail_active(box, opts):
        return False
    wanted = opts.gmail_label(level)
    if not wanted:
        return False
    current_low = {lbl.lower() for lbl in _current_gmail_labels(box, uid)}
    stale = [lbl for lvl, lbl in opts.gmail_label_map if lvl != level and lbl.lower() in current_low]
    # Add-before-remove: keep the previous Dokimasia label intact if adding the new one fails.
    try:
        added = bool(box.add_gmail_labels(uid, [wanted]))
    except Exception as exc:
        log.info("uid=%s server rejected Gmail label (%s); continuing", uid, exc)
        return False
    if added and stale:
        try:
            box.remove_gmail_labels(uid, stale)
        except Exception as exc:
            log.debug("uid=%s ignoring X-GM-LABELS remove failure: %s", uid, exc)
    return added


def clear_gmail_state_labels(box, uid: int, opts: LabelOpts, *, levels=(1, 2, 3), effects: list[str] | None = None) -> bool:
    """Remove Dokimasia Gmail state labels for `levels` that are present. Never touches user labels."""
    if not _gmail_active(box, opts):
        return False
    current_low = {lbl.lower() for lbl in _current_gmail_labels(box, uid, effects=effects)}
    present = [opts.gmail_label(lvl) for lvl in levels if opts.gmail_label(lvl).lower() in current_low]
    if not present:
        return False
    try:
        removed = bool(box.remove_gmail_labels(uid, present))
    except Exception as exc:
        log.debug("uid=%s ignoring X-GM-LABELS remove failure: %s", uid, exc)
        removed = False
    if effects is not None:
        effects.append("warning_removed" if removed else "imap_error")
    return removed


def _set_flag_colour_detail(
    box,
    uid: int,
    colour: str,
    *,
    level: int | None = None,
    thunderbird_labels: bool = False,
    allow_dokimasia_upgrade: bool = False,
    ledger_owned: bool = False,
    opts: LabelOpts | None = None,
) -> tuple[bool, bool, bool]:
    """Internal implementation returning ``(ok, starred, gmail_labelled)``.

    Callers that persist flag-ownership ledgers MUST record ``starred`` (whether ``\\Flagged``
    was actually written), never ``ok`` alone — in Gmail labels-only mode
    (``gmail_star_warnings=False``) ``ok`` is ``True`` while ``starred`` is ``False``.
    """
    opts = _resolve_opts(opts, thunderbird_labels)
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
            return False, False, False
    state_level = _level_for_mark(level, colour)
    if supports_kw:
        wanted_bits = FLAG_COLOURS[colour] if opts.apple_mail_colours else ()
        current_low = {str(f).strip().lower() for f in current}
        mg_kw = dokimasia_keyword_for(level, colour)
        wanted_keywords = [*wanted_bits, mg_kw]
        tb_lbl = ""
        if opts.thunderbird_labels:
            tb_lbl = thunderbird_label_for(level, colour)
            wanted_keywords.append(tb_lbl)
        # Add-before-remove: keep any previous Dokimasia ownership keyword intact unless mg_kw succeeds.
        kw_added = False
        for kw in wanted_keywords:
            try:
                stored = bool(box.add_flag(uid, kw))
                if kw == mg_kw and stored:
                    kw_added = True
            except Exception as exc:
                log.info("uid=%s server rejected custom keyword %s (%s); continuing with \\Flagged",
                         uid, kw, exc)
                break
        if kw_added:
            for bit in ALL_BITS:
                if bit not in wanted_bits and (opts.apple_mail_colours or bit.lower() in current_low):
                    try:
                        box.remove_flag(uid, bit)      # clears a stale colour from an earlier pass
                    except Exception as exc:
                        log.debug("uid=%s ignoring custom keyword remove %s: %s", uid, bit, exc)
            for old_kw in ALL_DOKIMASIA_STATE_KEYWORDS:
                if old_kw != mg_kw and old_kw.lower() in current_low:
                    try:
                        box.remove_flag(uid, old_kw)
                    except Exception as exc:
                        log.debug("uid=%s ignoring custom keyword remove %s: %s", uid, old_kw, exc)
            if opts.thunderbird_labels:
                for old_tb in ALL_THUNDERBIRD_LABELS:
                    if old_tb != tb_lbl and old_tb.lower() in current_low:
                        try:
                            box.remove_flag(uid, old_tb)
                        except Exception as exc:
                            log.debug("uid=%s ignoring thunderbird label remove %s: %s", uid, old_tb, exc)
    else:
        log.info("uid=%s server lacks PERMANENTFLAGS \\*; applying standard \\Flagged only (colour=%s)",
                 uid, colour)
    labelled = apply_gmail_state_label(box, uid, state_level, opts)
    if not supports_kw and labelled and not opts.gmail_star_warnings:
        return True, False, True
    flag_ok = bool(box.add_flag(uid, r"\Flagged"))
    return flag_ok, flag_ok, bool(labelled)


def set_flag_colour(
    box,
    uid: int,
    colour: str,
    *,
    level: int | None = None,
    thunderbird_labels: bool = False,
    allow_dokimasia_upgrade: bool = False,
    ledger_owned: bool = False,
    opts: LabelOpts | None = None,
) -> bool:
    r"""Set \Flagged + optional Apple Mail colour bits + ``Dokimasia-<State>`` keyword (unless human-flagged).

    Apple Mail ignores the bits when \Flagged is absent, so both are applied together. A flag
    set by a human is a human signal: never overwrite it, just leave the message alone.
    When ``allow_dokimasia_upgrade=True`` and ``can_modify_existing_flag`` proves Dokimasia
    ownership, upgrades Dokimasia's own colour bits / keywords in place while clearing stale bits.
    Any other Dokimasia state keyword (including ``Dokimasia-Checked``) is removed: one state only.

    For IMAP servers that do not advertise ``\*`` in ``PERMANENTFLAGS`` (such as Gmail IMAP),
    skip custom keywords and fall back cleanly to standard ``\Flagged``. When the server
    advertises ``X-GM-EXT-1`` and ``gmail_labels`` is on, the state is mirrored as a Gmail label;
    ``gmail_star_warnings=False`` then skips the Star (``\Flagged``).
    """
    ok, _starred, _labelled = _set_flag_colour_detail(
        box,
        uid,
        colour,
        level=level,
        thunderbird_labels=thunderbird_labels,
        allow_dokimasia_upgrade=allow_dokimasia_upgrade,
        ledger_owned=ledger_owned,
        opts=opts,
    )
    return ok


def mark_checked(box, uid: int, cfg_actions=None, *, opts: LabelOpts | None = None) -> bool:
    r"""Apply the opt-in ``Dokimasia-Checked`` state (#106) on a FINAL clean verdict.

    Never touches ``\Flagged`` or ``\Seen``. Refuses when ``mark_checked`` is off, in ``dark``
    mode, or while a Dokimasia warning state is still present (warnings always win; callers clear
    the warning first on a downgrade). Returns True iff a Checked keyword or label was stored.
    """
    if getattr(cfg_actions, "mode", "") == "dark":
        return False
    resolved = opts if opts is not None else label_opts(cfg_actions)
    if not resolved.mark_checked:
        return False
    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    gmail = _gmail_active(box, resolved)
    if not supports_kw and not gmail:
        return False
    try:
        current = list(box.current_flags(uid) or ())
    except Exception as exc:
        log.debug("uid=%s cannot read flags for Checked marker: %s", uid, exc)
        return False
    if has_dokimasia_warning_keyword(current):
        log.info("uid=%s still carries a Dokimasia warning; not marking Checked", uid)
        return False
    applied = False
    if supports_kw and not any(str(f).strip().lower() == CHECKED_KEYWORD.lower() for f in current):
        try:
            applied = bool(box.add_flag(uid, CHECKED_KEYWORD))
        except Exception as exc:
            log.info("uid=%s server rejected %s (%s)", uid, CHECKED_KEYWORD, exc)
    elif supports_kw:
        applied = True
    if gmail:
        labels_low = {lbl.lower() for lbl in _current_gmail_labels(box, uid)}
        if any(resolved.gmail_label(lvl).lower() in labels_low for lvl in (1, 2, 3)):
            log.info("uid=%s still carries a Dokimasia Gmail warning label; not marking Checked", uid)
            return applied
        if resolved.gmail_label(0).lower() in labels_low:
            return True
        try:
            applied = bool(box.add_gmail_labels(uid, [resolved.gmail_label(0)])) or applied
        except Exception as exc:
            log.info("uid=%s server rejected Gmail Checked label (%s)", uid, exc)
    return applied


def remove_checked(box, uid: int, *, opts: LabelOpts | None = None) -> bool:
    """Remove the Checked keyword / Gmail label if present (used on Clean -> Warning upgrades)."""
    resolved = opts if opts is not None else LabelOpts()
    removed = False
    try:
        current = list(box.current_flags(uid) or ())
    except Exception:
        current = []
    if any(str(f).strip().lower() == CHECKED_KEYWORD.lower() for f in current):
        try:
            removed = bool(box.remove_flag(uid, CHECKED_KEYWORD))
        except Exception as exc:
            log.debug("uid=%s ignoring %s remove: %s", uid, CHECKED_KEYWORD, exc)
    if clear_gmail_state_labels(box, uid, resolved, levels=(0,)):
        removed = True
    return removed


def clear_dokimasia_flag(
    box,
    uid: int,
    *,
    thunderbird_labels: bool = False,
    ledger_owned: bool = False,
    opts: LabelOpts | None = None,
    mark_checked_after_clear: bool = False,
    effects: list[str] | None = None,
) -> dict:
    r"""Remove Dokimasia-owned warning flags only. Never removes a human-set \Flagged.

    On servers supporting ``PERMANENTFLAGS \*`` (Dovecot/Mailcow/Fastmail), strictly requires a
    Dokimasia warning-ownership keyword (``Dokimasia-Review/Suspicious/Phishing``, legacy
    ``$Dokimasia*`` / ``MG*<id>``) and never falls back to ``ledger_owned``. On servers without
    custom keywords (Gmail), allows clearing ``\Flagged`` only when ``ledger_owned=True`` proves
    Dokimasia applied the flag. Dokimasia Gmail warning labels are in Dokimasia's own namespace
    and are always removed. With ``mark_checked_after_clear`` and ``opts.mark_checked`` the
    message transitions Warning -> Checked (e.g. the portal "This is legitimate" restore).
    """
    opts = _resolve_opts(opts, thunderbird_labels)
    labels_cleared = clear_gmail_state_labels(box, uid, opts, effects=effects)
    result = _clear_warning_flags(box, uid, opts=opts, ledger_owned=ledger_owned, effects=effects)
    # The legacy success bit means *any* successful STORE. Report partial
    # changes independently, without changing its meaning for callers.
    if effects is not None:
        if "warning_removed" in effects and "imap_error" in effects:
            effects.append("partial_clear")
        elif "warning_removed" not in effects:
            effects.append("no_warning" if result["reason"] == "no_flags" and
                           "imap_error" not in effects else "warning_unchanged")
    if labels_cleared and not result.get("cleared"):
        result = {"cleared": True, "reason": "cleared"}
    if mark_checked_after_clear and opts.mark_checked:
        if result.get("cleared") or result.get("reason") == "no_flags":
            result["checked"] = mark_checked(box, uid, opts=opts)
        else:
            result["checked"] = False
    return result


def _clear_warning_flags(box, uid: int, *, opts: LabelOpts, ledger_owned: bool,
                         effects: list[str] | None = None) -> dict:
    current = list(box.current_flags(uid) or ())
    if not current:
        return {"cleared": False, "reason": "no_flags"}
    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    has_flagged = any(str(f).strip().lower() == "\\flagged" for f in current)
    owned = is_dokimasia_owned(current)
    if not has_flagged and not owned:
        return {"cleared": False, "reason": "no_flags"}
    if not (owned or (not supports_kw and ledger_owned and has_flagged)):
        log.info("uid=%s has no Dokimasia flag ownership proof", uid)
        if effects is not None and has_flagged:
            effects.extend(("ownership_unproven", "human_flag_preserved"))
        return {"cleared": False, "reason": "not_dokimasia_owned"}

    to_remove = [r"\Flagged"]
    if supports_kw:
        to_remove.extend(ALL_BITS)
    for f in current:
        low = str(f).strip().lower()
        if any(low.startswith(prefix) for prefix in _WARNING_OWNERSHIP_PREFIXES):
            to_remove.append(str(f).strip())
    if supports_kw and opts.thunderbird_labels:
        for tb in ALL_THUNDERBIRD_LABELS:
            if any(str(f).strip().lower() == tb.lower() for f in current):
                to_remove.append(tb)
    removed_any = False
    for flag in dict.fromkeys(to_remove):
        if flag == r"\Flagged" or any(str(f).strip().lower() == flag.lower() for f in current):
            try:
                removed = bool(box.remove_flag(uid, flag))
                removed_any |= removed
            except Exception as exc:
                log.debug("uid=%s ignoring flag remove %s: %s", uid, flag, exc)
                removed = False
            if effects is not None and (flag != r"\Flagged" or has_flagged):
                effect = "warning_removed" if removed else "imap_error"
                if effect not in effects:
                    effects.append(effect)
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
    opts: LabelOpts | None = None,
) -> dict:
    """Shared guarded quarantine move: flag (if unflagged or Dokimasia-owned), verify unread, COPY, guarded EXPUNGE."""
    opts = _resolve_opts(opts, thunderbird_labels)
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
        _ok, starred, gmail_labelled = _set_flag_colour_detail(
            box, uid, colour, level=level,
            allow_dokimasia_upgrade=allow_dokimasia_owned, ledger_owned=ledger_owned, opts=opts,
        )
        done["flagged"] = starred
        if gmail_labelled:
            done["gmail_labelled"] = True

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
    with telemetry.span("copy_verify") as step:
        done["copied"] = bool(box.copy_to(uid, target, message_id))
        step.finish("ok" if done["copied"] else "error", verified=done["copied"])
    if not done["copied"]:
        log.error("uid=%s: copy into %s did not verify — leaving it in INBOX", uid, target)
        done["in_place"] = True
        done["reason"] = "copy_unverified"
        return done
    with telemetry.span("expunge_verify") as step:
        done["moved"] = bool(box.safe_expunge(uid))
        step.finish("ok" if done["moved"] else "error", verified=done["moved"])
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
    opts: LabelOpts | None = None,
    mark_checked_after_clear: bool = False,
) -> dict:
    """Restore a legitimate message from quarantine to INBOX and clear Dokimasia-owned flags.

    With ``mark_checked_after_clear`` (and ``[actions].mark_checked``), the warning state is
    swapped for ``Dokimasia-Checked`` before the verified COPY, so the INBOX copy carries it.
    """
    src = (source_folder or "INBOX").strip() or "INBOX"
    if src.lower() in FORBIDDEN_AUTOMATIC_TARGETS or is_forbidden_folder(src, box=box):
        return {"restored": False, "unflagged": False, "reason": "forbidden_source"}
    if src.upper() != "INBOX":
        if src not in KNOWN_QUARANTINE_FOLDERS and not src.lower().startswith("ai "):
            return {"restored": False, "unflagged": False, "reason": "not_quarantine_folder"}
        if not message_id:
            return {"restored": False, "unflagged": False, "reason": "missing_message_id"}
    unflag = clear_dokimasia_flag(
        box,
        uid,
        thunderbird_labels=thunderbird_labels,
        ledger_owned=ledger_owned,
        opts=opts,
        mark_checked_after_clear=mark_checked_after_clear,
    )
    if src.upper() == "INBOX":
        return {
            "restored": False,
            "unflagged": bool(unflag.get("cleared")),
            "reason": unflag.get("reason", "ok"),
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


def apply_decision(
    *,
    cfg,
    uid: int,
    message_id: str,
    decision,
    box,
    signals: dict | None = None,
    mark_clean: bool = False,
) -> dict:
    """Execute the deterministic ActionPlan for a classified message.

    - `dark`: write nothing.
    - `flag_only` mode or `flag_inbox` plan: apply colour + `Dokimasia-<State>` keyword in INBOX.
    - `move` mode + `quarantine_move` plan: run `guarded_quarantine_move` into the quarantine
      folder (never Junk, respects unread/unflagged guards, Message-ID-verified COPY + EXPUNGE).
    - clean plan (`none`) with ``mark_clean=True``: apply the opt-in ``Dokimasia-Checked`` state
      (#106). Callers pass ``mark_clean`` only for FINAL verdicts (no Stage 2 still pending).
    """
    done = {"mode": cfg.actions.mode, "flagged": False, "copied": False, "moved": False,
            "in_place": False, "folder": ""}
    if cfg.actions.mode == "dark":
        return done

    # Defence in depth: even a stale/hand-built automatic Decision may never target Junk.
    target = (cfg.folders.review or DEFAULT_QUARANTINE_FOLDER).strip() or DEFAULT_QUARANTINE_FOLDER
    plan = plan_action(decision, signals, target_folder=target)
    opts = label_opts(cfg)
    if plan.kind == "none":
        if mark_clean and opts.mark_checked:
            done["checked"] = mark_checked(box, uid, cfg.actions, opts=opts)
        return done

    flag_review = _flag_review_enabled(cfg)

    if plan.kind == "flag_inbox" or cfg.actions.mode != "move":
        if flag_review and plan.colour:
            _ok, starred, gmail_labelled = _set_flag_colour_detail(
                box, uid, plan.colour, level=plan.level, opts=opts,
            )
            done["flagged"] = starred
            if gmail_labelled:
                done["gmail_labelled"] = True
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
        require_unread=plan.require_unread,
        opts=opts,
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
    model_label = verdict.verdict or "review"
    if active == "fr":
        model_label = i18n.lookup("VERDICT_META", model_label, (model_label, "info"), lang=active)[0]
    if level > model_level:
        label = LEVEL_NL.get(level) or verdict.verdict or "review"
        if active == "fr":
            label = i18n.lookup("VERDICT_META", label, (label, "info"), lang=active)[0]
        model_part = i18n.t(
            "alert.model_said", lang=active,
            verdict=model_label if active == "fr" else verdict.verdict, conf=f"{verdict.confidence:.0%}", category=verdict.category,
        )
        headline = f"{icon} **{label.upper()}** — {model_part}"
    else:
        headline = (f"{icon} **{model_label.upper()}** "
                    f"({verdict.confidence:.0%}) — {verdict.category}")
    if done.get("gmail_labelled") and not done.get("flagged") and not done.get("moved") and (
        done.get("in_place") or done.get("mode") != "move"
    ):
        action = i18n.t("alert.action.labelled", lang=active)
    elif done.get("in_place"):
        action = i18n.t("alert.action.in_place", lang=active, colour=colour_lbl)
    elif done.get("moved"):
        action = i18n.t("alert.action.moved", lang=active, folder=folder, colour=colour_lbl)
    elif done.get("mode") == "move":
        action = i18n.t("alert.action.move_failed", lang=active, colour=colour_lbl)
    elif done.get("flagged"):
        action = i18n.t("alert.action.flagged", lang=active, colour=colour_lbl)
    else:
        action = i18n.t("alert.action.logged", lang=active)
    history = i18n.contact_counts(
        signals.get("history_hits", facts.get("history_hits")),
        signals.get("sent_to", facts.get("sent_to")),
        lang=active,
    )
    freemail_tag = i18n.t("alert.freemail_tag", lang=active) if facts.get("freemail") else ""
    lines = [headline,
             f"📧 {facts.get('subject', '')[:120]}",
             f"👤 {facts.get('display_name', '')[:60]} <{facts['from_addr']}>",
             i18n.t("alert.domain_line" if history else "alert.domain_only_line", lang=active,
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
