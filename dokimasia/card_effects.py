"""Mailbox effects for the answer cards. The only place a card touches IMAP.

This server advertises MOVE, but Junk learning is an imapsieve rule on COPY
into Junk (``docs/junk-rspamd-besluit.md``). A human Junk click therefore
always COPY + guarded EXPUNGE, never UID MOVE — MOVE would skip the learn the
owner asked for. Never Trash. Never an rspamd learn *call*: the sieve is the
training, and only this one message. Future mail from a blocked sender is not
filed here at all.

The card server does not call this. A human click is an intent; the daemon
applies it here even when its own mode is dark. ``dark`` governs the daemon's
automatic decisions, not a human click. ``DOKIMASIA_CARDS_IMAP`` defaults off
and is not a second writer: turning it on in the card server would be two
processes mutating one mailbox, which is the failure this split exists to
prevent.
"""
from __future__ import annotations

import logging

from .actions import is_trash_folder, quote_imap_mailbox, set_flag_colour

log = logging.getLogger("dokimasia.card_effects")

# A card must not be able to aim at Trash, whatever the caller passes.
_TRASH = frozenset({"trash", "deleted", "deleted items", "deleted messages"})
HOLD_COLOUR = "orange"


def _blob(data) -> bytes:
    parts = []
    for part in data or []:
        if isinstance(part, bytes):
            parts.append(part)
        elif isinstance(part, tuple):
            parts.append(b" ".join(p if isinstance(p, bytes) else str(p).encode()
                                   for p in part))
        else:
            parts.append(str(part).encode())
    return b" ".join(parts)


def server_can_move(box) -> bool:
    """True only when the server advertises MOVE. This one does not."""
    try:
        typ, data = box.conn.capability()
    except Exception:
        return False
    if typ != "OK":
        return False
    tokens = {t.decode("ascii", "replace").upper() for t in _blob(data).split()}
    return "MOVE" in tokens


def _uids_for_mid(box, message_id: str) -> list[int]:
    """UID SEARCH HEADER Message-ID on the currently selected folder. Read-only."""
    typ, data = box.conn.uid("SEARCH", None, "HEADER", "Message-ID", message_id)
    if typ != "OK" or not data or not data[0]:
        return []
    raw = data[0] if isinstance(data[0], bytes) else str(data[0]).encode()
    return [int(x) for x in raw.split()]


def _refuse(reason: str, **extra) -> dict:
    out = {"moved": False, "flagged": False, "in_place": True, "reason": reason,
           "how": "refused", "uid": None, "folder": ""}
    out.update(extra)
    return out


def move_to_junk(box, *, message_id: str, source_folder: str,
                 junk_folder: str = "Junk") -> dict:
    """Move one message to Junk. COPY + guarded EXPUNGE — MOVE is unavailable.

    Selects only ``source_folder`` and ``junk_folder``. Refuses Trash, an
    ambiguous Message-ID, and a copy it cannot prove. Does not expunge the
    source unless the Junk copy was found, and ``safe_expunge`` still refuses
    if any other message in the source folder is already ``\\Deleted``.
    """
    junk = (junk_folder or "").strip()
    source = (source_folder or "").strip()
    mid = (message_id or "").strip()
    if not mid or not source:
        return _refuse("no_target")
    if (
        junk.lower() in _TRASH
        or source.lower() in _TRASH
        or is_trash_folder(junk, box=box)
        or is_trash_folder(source, box=box)
    ):
        return _refuse("refused_trash")
    if junk.lower() == source.lower():
        return _refuse("already_there", folder=junk)

    how = "COPY+EXPUNGE"  # not MOVE: imapsieve learns rspamd only on COPY into Junk
    try:
        box.select(source, readonly=True)
        uids = _uids_for_mid(box, mid)
    except Exception as exc:
        log.warning("junk locate failed (%s)", type(exc).__name__)
        return _refuse("locate_failed", how=how)
    if len(uids) != 1:
        return _refuse("not_found" if not uids else "ambiguous", how=how)
    uid = uids[0]

    try:
        box.select(source, readonly=False)
        typ, data = box.conn.uid("COPY", str(uid), quote_imap_mailbox(junk))
        if typ != "OK":
            log.error("COPY uid=%s -> %s failed", uid, junk)
            return _refuse("copy_failed", how=how, uid=uid)
        box.select(junk, readonly=True)
        landed = _uids_for_mid(box, mid)
        if not landed:
            return _refuse("copy_unverified", how=how, uid=uid, folder=junk)
        box.select(source, readonly=False)
        expunged = box.safe_expunge(uid)
    except Exception as exc:
        log.warning("junk move failed (%s)", type(exc).__name__)
        return _refuse("move_failed", how=how, uid=uid)
    if not expunged:
        # The copy is in Junk and the original is still here. Not "moved".
        return _refuse("expunge_refused", how=how, uid=uid, folder=junk)
    log.info("junk how=%s uid=%s -> %s", how, uid, junk)
    return {"moved": True, "flagged": False, "in_place": False, "reason": "ok",
            "how": how, "uid": uid, "folder": junk, "junk_uid": landed[0]}


def flag_hold(box, *, message_id: str, source_folder: str) -> dict:
    """Flag one message so it is not missed. No copy, no expunge, no move.

    An already-flagged message is left alone (a human flag is not overwritten)
    and still counts as held: it will not be missed.
    """
    source = (source_folder or "").strip()
    mid = (message_id or "").strip()
    if not mid or not source:
        return _refuse("no_target")
    if source.lower() in _TRASH or is_trash_folder(source, box=box):
        return _refuse("refused_trash")
    try:
        box.select(source, readonly=True)
        uids = _uids_for_mid(box, mid)
    except Exception as exc:
        log.warning("hold locate failed (%s)", type(exc).__name__)
        return _refuse("locate_failed", how="FLAG")
    if len(uids) != 1:
        return _refuse("not_found" if not uids else "ambiguous", how="FLAG")
    uid = uids[0]
    try:
        box.select(source, readonly=False)
        before = box.current_flags(uid)
        already = any(f.lower() == "\\flagged" for f in before)
        if already:
            flagged, reason = True, "already_flagged"
        else:
            flagged = bool(set_flag_colour(box, uid, HOLD_COLOUR))
            reason = "flagged" if flagged else "flag_failed"
        after = box.current_flags(uid)
        still = uid in set(_uids_for_mid(box, mid))
    except Exception as exc:
        log.warning("hold flag failed (%s)", type(exc).__name__)
        return _refuse("flag_failed", how="FLAG", uid=uid)
    return {"moved": False, "flagged": flagged and still, "in_place": still,
            "reason": reason if still else "vanished", "how": "FLAG",
            "uid": uid, "folder": source, "flags_before": before,
            "flags_after": after}
