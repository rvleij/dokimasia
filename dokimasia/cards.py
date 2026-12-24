"""Fase E: signed one-time answer links ("the card") for an escalated mail.

Mechanism only — exposing the links publicly (Traefik route, published port) is a later,
separate decision. Everything here is stdlib + psycopg2. Junk and hold do not
touch IMAP: the card server records the intent, the daemon applies it.
``DOKIMASIA_CARDS_IMAP`` defaults off (a card-server IMAP client would be a
second writer). This module names no IMAP verb.

Pieces:

* ``mint(action, mailbox=, addr=, mid=, ...)`` — a token ``<payload-b64url>.<mac-b64url>``
  where the payload is the compact base64url of
  ``action|mailbox|addr|mid|exp_epoch|nonce(16 random bytes, hex)`` and the mac is
  HMAC-SHA256 over that payload string, keyed by ``DOKIMASIA_CARD_SECRET`` (env first,
  then the 0600 secrets file). The secret is never printed, never passed via argv.
* ``verify(token)`` → dict. Every rejection is a dict ``{"ok": False, "reason": r}`` with a
  distinct reason code — ``bad_mac``, ``expired``, ``unknown_action``, ``malformed``,
  ``no_secret`` — never an exception that prints a traceback to the caller.
* ``apply(payload, store_like)`` — the effect in ONE transaction. The nonce is claimed by
  a single atomic ``INSERT … ON CONFLICT (nonce) DO UPDATE … WHERE card_action.used_at IS
  NULL RETURNING``: an already-used row matches the WHERE of nobody and the statement
  returns no row, so a second (or simultaneous) click gets exactly ``already_used`` while
  the click was recorded exactly once. ``trust`` writes ``contact.kind='vertrouwd'`` /
  ``kind_source='human'`` immediately (a database write, no IMAP). ``investigate`` inserts
  a queued ``escalations`` row. ``junk`` and ``hold`` record an intent
  (``result='wacht'``, ``applied_at`` NULL) and do not touch the mailbox: the daemon
  applies that intent, even when its own mode is dark. dark governs the daemon's
  automatic decisions, not a human click. ``DOKIMASIA_CARDS_IMAP=on`` is a break-glass
  that re-enables the old immediate path when a caller also passes a box; it defaults
  off because a card-server IMAP client would be a second writer on the same mailbox.
* when a store is available, ``mint`` pre-inserts the nonce row (``used_at IS NULL``) so a
  minted link visibly exists before it is exposed; without a store the claim's upsert
  inserts-and-claims it on first use, still atomically.
* ``links_for(...)`` / ``render_text(...)`` — the four URLs and the Dutch block for an
  alert text.

The store adapters speak the two backends that exist: psycopg2 connections (Fase A
PostgreSQL, the baseline's home) and sqlite3 connections or a Store wrapper (the live
daemon's ledger — writing its own tables only, never the daemon's IMAP state).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets as _secrets
import sqlite3
import time

import psycopg2
import psycopg2.extras

from .features import registrable_domain

ACTIONS = ("trust", "junk", "hold", "investigate", "dismiss")
NOVELTY_TTL_SECONDS = 90 * 86400
ACTION_SET = frozenset(ACTIONS)

ACTION_LABELS = {"trust": "Vertrouwd", "junk": "Junk",
                 "hold": "Vasthouden", "investigate": "Onderzoek",
                 "dismiss": "Laat maar — niets doen"}

# What the confirmation page and the alert actually say. A junk/hold click is
# queued, never claimed done. dark does not change that text: dark governs the
# daemon's own automatic decisions, not a human click.
QUEUED_EFFECT = "in de wachtrij — wordt binnen een minuut uitgevoerd"
CARDS_IMAP_ENV = "DOKIMASIA_CARDS_IMAP"
EFFECT_TEXT = {
    "wacht": QUEUED_EFFECT,
    "junked": "verplaatst naar Junk — rspamd leert deze afzender nu",
    "held": "gemarkeerd, blijft staan",
    "trusted": "vertrouwd — afwijkingen stil vanaf nu",
    "queued": "aangemeld voor onderzoek",
    "dismissed": "niets uitgevoerd — afzender geregistreerd als bekend",
    "move_failed": "verplaatsen mislukt, niets verplaatst",
    "flag_failed": "markeren mislukt, niets verplaatst",
}


def _effective_lang(lang: str | None = None) -> str:
    """Resolve active language via i18n when request or instance explicitly sets one, else preserve NL default."""
    from . import i18n, instance as _instance
    if lang is not None:
        return i18n.normalize_language(lang)
    req_var = getattr(i18n, "_REQUEST_LANG", None)
    req_val = req_var.get() if req_var is not None else None
    if req_val is not None:
        return i18n.normalize_language(req_val)
    if _instance.has_explicit_instance():
        return i18n.active_language()
    return "nl"


def cards_imap_enabled() -> bool:
    """Break-glass only. Default off.

    The running card server never opens IMAP. A fallback that did would be a
    second writer on the same mailbox — the failure this split exists to
    prevent. The env re-enables the old immediate path only when a caller also
    passes a box (a one-process test, not the published server).
    """
    return os.environ.get(CARDS_IMAP_ENV, "").strip().lower() == "on"

SECRET_ENV = "DOKIMASIA_CARD_SECRET"
CARD_SECRET_PREV_ENV = "DOKIMASIA_CARD_SECRET_PREV"
PORTAL_SESSION_SECRET_ENV = "DOKIMASIA_PORTAL_SESSION_SECRET"
PORTAL_SESSION_SECRET_PREV_ENV = "DOKIMASIA_PORTAL_SESSION_SECRET_PREV"
KEY_FILES = ()
DEFAULT_TTL_DAYS = 14
DEFAULT_BASE_URL = "http://127.0.0.1:8791"
_PORTAL_SECRET_FALLBACK_WARNED = False

# The longest RFC 5322 header field is ~998 chars; 320 is generous headroom per part.
_MAX_FIELD = 320
_NONCE_HEX_LEN = 32                      # 16 random bytes, hex


class CardError(Exception):
    """A failed card operation with a distinct, testable reason code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# --------------------------------------------------------------------------
# secret handling: env first, then the 0600 file — never printed, never in argv
# --------------------------------------------------------------------------

def _dotenv_value(path: str, name: str) -> str:
    """One NAME=value line from a KEY=VALUE file; never logged, never exported."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith(name + "="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def _secret_files() -> tuple[str, ...]:
    from . import instance as _instance
    direct = str(os.environ.get("DOKIMASIA_SECRETS_FILE", "")).strip()
    if direct:
        return (direct,)
    if _instance.has_explicit_instance():
        configured = _instance.current_instance().instance.secrets_file.strip()
        if configured:
            return (configured,)
    return KEY_FILES


def _resolve_named_secret(name: str) -> bytes | None:
    value = os.environ.get(name, "")
    if value:
        return value.encode("utf-8")
    for path in _secret_files():
        value = _dotenv_value(path, name)
        if value:
            return value.encode("utf-8")
    return None


def resolve_secret(explicit=None) -> bytes:
    """The card-link HMAC key. Explicit argument wins (tests pass one); else env, else the file."""
    if explicit is not None:
        if not isinstance(explicit, (str, bytes)) or not explicit:
            raise CardError("no_secret")
        return explicit.encode("utf-8") if isinstance(explicit, str) else explicit
    found = _resolve_named_secret(SECRET_ENV)
    if found:
        return found
    raise CardError("no_secret")


def resolve_card_keys(explicit=None) -> tuple[bytes, ...]:
    """Return active card-link verification keys: primary plus optional DOKIMASIA_CARD_SECRET_PREV."""
    primary = resolve_secret(explicit)
    if explicit is not None:
        return (primary,)
    prev = _resolve_named_secret(CARD_SECRET_PREV_ENV)
    if prev and not hmac.compare_digest(prev, primary):
        return (primary, prev)
    return (primary,)


def resolve_portal_session_secret(explicit=None) -> bytes:
    """Return the portal-only session/CSRF signing secret (isolated from shared card-link secret).

    Falls back to DOKIMASIA_CARD_SECRET with a one-time warning during upgrades on existing
    installations that have not yet configured DOKIMASIA_PORTAL_SESSION_SECRET.
    """
    global _PORTAL_SECRET_FALLBACK_WARNED
    if explicit is not None:
        if not isinstance(explicit, (str, bytes)) or not explicit:
            raise CardError("no_secret")
        return explicit.encode("utf-8") if isinstance(explicit, str) else explicit
    dedicated = _resolve_named_secret(PORTAL_SESSION_SECRET_ENV)
    if dedicated:
        return dedicated
    if not _PORTAL_SECRET_FALLBACK_WARNED:
        _PORTAL_SECRET_FALLBACK_WARNED = True
        import logging
        logging.getLogger(__name__).warning(
            "DOKIMASIA_PORTAL_SESSION_SECRET is not set; falling back to DOKIMASIA_CARD_SECRET "
            "(configure a dedicated portal session secret to isolate portal sessions from worker containers)"
        )
    return resolve_secret()


def resolve_portal_session_keys(explicit=None) -> tuple[bytes, ...]:
    """Return active portal session/CSRF verification keys (primary + optional _PREV for rotation)."""
    primary = resolve_portal_session_secret(explicit)
    if explicit is not None:
        return (primary,)
    prev = _resolve_named_secret(PORTAL_SESSION_SECRET_PREV_ENV)
    if prev and not hmac.compare_digest(prev, primary):
        return (primary, prev)
    return (primary,)


# --------------------------------------------------------------------------
# token encoding
# --------------------------------------------------------------------------

def _b64e(raw: bytes) -> str:
    """Compact base64url (no padding)."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str):
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError):
        return None


def _field_bad(value) -> bool:
    """| is the payload separator; control characters never belong in a mail identity."""
    if not isinstance(value, str) or not value or len(value) > _MAX_FIELD:
        return True
    return (("|" in value) or (any(ord(c) < 0x20 for c in value))
            or (value != value.strip()))


def mint(action, *, mailbox, addr, mid, now=None, ttl_days=DEFAULT_TTL_DAYS,
         secret=None, store=None, source_folder=None) -> str:
    """Mint one answer link for one mail. ``store`` (optional) pre-inserts the nonce row.

    ``source_folder`` is an optional 7th payload field. Old 6-field tokens stay
    valid; the daemon then looks in INBOX.
    """
    if action not in ACTION_SET:
        raise CardError("unknown_action")
    if _field_bad(mailbox) or _field_bad(addr):
        raise CardError("malformed")
    mid = "" if mid is None else str(mid)
    if mid and _field_bad(mid):
        raise CardError("malformed")
    now = time.time() if now is None else float(now)
    exp = int(now + float(ttl_days) * 86400)
    nonce = _secrets.token_hex(16)
    secret_bytes = resolve_secret(secret)
    folder = (source_folder or "").strip()
    if folder and _field_bad(folder):
        raise CardError("malformed")

    payload = f"{action}|{mailbox}|{addr}|{mid}|{exp}|{nonce}"
    if folder:
        payload = f"{payload}|{folder}"
    body = _b64e(payload.encode("utf-8"))
    mac = hmac.new(secret_bytes, body.encode("ascii"), hashlib.sha256).digest()
    token = f"{body}.{_b64e(mac)}"

    if store is not None:
        _insert_nonce(_conn_of(store), nonce, action, mailbox, addr, mid, now)
    return token


def verify(token, *, now=None, secret=None) -> dict:
    """Check a token. Returns the payload dict on success, ``{"ok": False, "reason": …}``
    on every rejection — the caller never sees an exception traceback."""
    try:
        keys = resolve_card_keys(secret)
    except CardError as exc:
        return {"ok": False, "reason": exc.reason}
    body, mac = _mac_ok(token, keys)
    if body is None:
        return {"ok": False, "reason": "malformed"}
    if mac is None:
        return {"ok": False, "reason": "bad_mac"}
    return _trusted_payload(body, now)


def _mac_ok(token, secret_bytes):
    """(payload_segment, mac-or-sentinel): None = malformed, None mac = bad mac."""
    if not isinstance(token, str):
        return None, None
    parts = token.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None, None
    body, mac_part = parts
    raw_mac = _b64d(mac_part)
    if raw_mac is None:
        return None, None
    keys = (secret_bytes,) if isinstance(secret_bytes, (bytes, bytearray)) else tuple(secret_bytes)
    body_bytes = body.encode("ascii")
    for key in keys:
        expected = hmac.new(key, body_bytes, hashlib.sha256).digest()
        if hmac.compare_digest(raw_mac, expected):
            return body, raw_mac
    return body, None


def _trusted_payload(body: str, now) -> dict:
    payload_bytes = _b64d(body)
    if payload_bytes is None:
        return {"ok": False, "reason": "malformed"}
    try:
        payload = payload_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return {"ok": False, "reason": "malformed"}
    parts = payload.split("|")
    if len(parts) == 6:
        action, mailbox, addr, mid, exp_s, nonce = parts
        source_folder = ""
    elif len(parts) == 7:
        action, mailbox, addr, mid, exp_s, nonce, source_folder = parts
        if source_folder and _field_bad(source_folder):
            return {"ok": False, "reason": "malformed"}
    else:
        return {"ok": False, "reason": "malformed"}
    if _field_bad(mailbox) or _field_bad(addr) or (mid and _field_bad(mid)):
        return {"ok": False, "reason": "malformed"}
    if len(nonce) != _NONCE_HEX_LEN or any(c not in "0123456789abcdef" for c in nonce):
        return {"ok": False, "reason": "malformed"}
    if action not in ACTION_SET:
        return {"ok": False, "reason": "unknown_action"}
    if not exp_s.isdigit():
        return {"ok": False, "reason": "malformed"}
    now = time.time() if now is None else float(now)
    if float(now) >= float(exp_s):
        return {"ok": False, "reason": "expired"}
    return {"ok": True, "reason": "ok", "action": action, "mailbox": mailbox,
            "addr": addr, "mid": mid, "exp": int(exp_s), "nonce": nonce,
            "source_folder": source_folder}


# --------------------------------------------------------------------------
# store adapters
# --------------------------------------------------------------------------

def _conn_of(store_like):
    """A Store wrapper (PG or SQLite) exposes .db; a raw connection passes through."""
    conn = getattr(store_like, "db", store_like)
    if isinstance(conn, psycopg2.extensions.connection):
        return conn
    if isinstance(conn, sqlite3.Connection):
        return conn
    raise CardError("malformed")


def _insert_nonce(conn, nonce, action, mailbox, addr, mid, minted_at) -> None:
    """Mint-time nonce row (used_at IS NULL). Idempotent; the claim does the real work."""
    if isinstance(conn, psycopg2.extensions.connection):
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at) "
                "VALUES(%s,%s,%s,%s,%s,now()) ON CONFLICT (nonce) DO NOTHING",
                (nonce, action, mailbox, addr, mid))
    else:
        conn.execute(
            "INSERT OR IGNORE INTO card_action(nonce,action,mailbox,addr,mid,minted_at) "
            "VALUES(?,?,?,?,?,?)", (nonce, action, mailbox, addr, mid, minted_at))


# One statement per backend; the WHERE on card_action.used_at IS NULL is what makes the
# claim atomic under concurrency, also across two processes on the same database.
_CLAIM_PG = (
    "INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,remote,"
    "source_folder) "
    "VALUES(%s,%s,%s,%s,%s,now(),now(),%s,%s) "
    "ON CONFLICT (nonce) DO UPDATE "
    "  SET used_at = now(), remote = EXCLUDED.remote, "
    "      source_folder = COALESCE(NULLIF(EXCLUDED.source_folder, ''), "
    "                               card_action.source_folder, 'INBOX') "
    "  WHERE card_action.used_at IS NULL "
    "RETURNING nonce, action, mailbox, addr, mid")
_CLAIM_SQ = (
    "INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,remote,"
    "source_folder) "
    "VALUES(?,?,?,?,?,?,?,?,?) "
    "ON CONFLICT(nonce) DO UPDATE "
    "  SET used_at = excluded.used_at, remote = excluded.remote, "
    "      source_folder = COALESCE(NULLIF(excluded.source_folder, ''), "
    "                               card_action.source_folder, 'INBOX') "
    "  WHERE card_action.used_at IS NULL "
    "RETURNING nonce, action, mailbox, addr, mid")


def action_alert(*, action: str, result: str, mailbox: str, addr: str, mid: str = "") -> str:
    """The alert-lane line for one applied card. The phrase is what happened."""
    phrase = EFFECT_TEXT.get(result, result)
    lines = [phrase, f"👤 <{addr}>", f"mailbox {mailbox}"]
    if mid:
        lines.append(f"bericht {mid}")
    if action == "junk" and result == "wacht":
        lines.append(
            "rspamd leert deze afzender zodra de daemon de mail naar Junk kopieert "
            "— nog niet gebeurd.")
    if action == "junk" and result == "junked":
        lines.append(
            f"afzender {addr} geblokkeerd (kaart) — vloer suspicious, "
            "niet automatisch junk, geen rspamd-training. "
            "Ongedaan: zet contact.kind terug (approved_by=card).")
    return "\n".join(lines) + "\n"


def apply(action_payload, store_like, *, remote="", mode="dark",
          box=None, source_folder=None, junk_folder="Junk") -> str:
    """The effect of one answered card, in one transaction.

    ``action_payload`` is what ``verify`` returned (``ok`` truthy). Returns the result
    string: ``trusted``, ``wacht``, ``queued``, ``junked``, ``held``, ``move_failed``,
    ``flag_failed`` or ``already_used``. ``junk`` and ``hold`` return ``wacht`` and
    leave ``applied_at`` NULL — the daemon applies them, even in dark mode. dark
    governs the daemon's own automatic decisions, not a human click. The immediate
    IMAP path runs only when ``DOKIMASIA_CARDS_IMAP=on`` and a box is passed.
    Raises only for a broken store or argument — never for a user-visible card
    condition.
    """
    if not isinstance(action_payload, dict) or not action_payload.get("ok"):
        raise CardError("malformed")
    if mode not in ("dark", "move"):
        mode = "dark"
    conn = _conn_of(store_like)
    folder = (source_folder or action_payload.get("source_folder") or "").strip()
    kw = dict(mode=mode, box=box, source_folder=folder, junk_folder=junk_folder)
    if isinstance(conn, psycopg2.extensions.connection):
        return _apply_pg(conn, action_payload, remote, **kw)
    return _apply_sq(conn, action_payload, remote, **kw)


def _apply_pg(conn, payload, remote, *, mode, box, source_folder, junk_folder) -> str:
    prev_autocommit = conn.autocommit
    conn.autocommit = False
    try:
        result = None
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            from . import decisions
            options = dict(mode=mode, box=box, source_folder=source_folder, junk_folder=junk_folder)
            if decisions.available(cur):
                result = decisions.legacy_mail(cur, payload, **options)
            else:
                result = apply_pg_effect(cur, payload, remote=remote, **options)
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.autocommit = prev_autocommit


def apply_pg_effect(cur, payload, *, remote, mode, box, source_folder, junk_folder):
    """Existing effect/intent contract, in the caller's already locked transaction."""
    cur.execute(_CLAIM_PG, (payload['nonce'], payload['action'], payload['mailbox'],
                           payload['addr'], payload['mid'] or '', remote, source_folder or ''))
    if cur.fetchone() is None:
        return 'already_used'
    result = _effect_pg(cur, payload, mode=mode, box=box,
                        source_folder=source_folder, junk_folder=junk_folder)
    cur.execute('UPDATE card_action SET result=%s WHERE nonce=%s', (result, payload['nonce']))
    return result


def _apply_sq(conn, payload, remote, *, mode, box, source_folder, junk_folder) -> str:
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(_CLAIM_SQ,
                           (payload["nonce"], payload["action"], payload["mailbox"],
                            payload["addr"], payload["mid"] or "", time.time(),
                            time.time(), remote, source_folder or "")).fetchone()
        if row is None:
            conn.execute("ROLLBACK")
            return "already_used"
        result = _effect_sq(conn, payload, mode=mode, box=box,
                            source_folder=source_folder, junk_folder=junk_folder)
        conn.execute("UPDATE card_action SET result=? WHERE nonce=?",
                     (result, payload["nonce"]))
        conn.execute("COMMIT")
        return result
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


def receipt_text(result, payload, store_like):
    from . import i18n
    active = _effective_lang()
    effect_str = str(i18n.lookup("CARD_EFFECTS", result, EFFECT_TEXT.get(result, result), lang=active))
    if result != 'dismissed':
        return effect_str
    conn = _conn_of(store_like)
    if isinstance(conn, psycopg2.extensions.connection):
        with conn.cursor() as cur:
            cur.execute('SELECT until_at FROM ledger_novelty_ok WHERE mailbox=%s AND addr=%s',
                        (payload['mailbox'], payload['addr']))
            until = cur.fetchone()[0]
    else:
        until = conn.execute('SELECT until_at FROM ledger_novelty_ok WHERE mailbox=? AND addr=?',
                             (payload['mailbox'], payload['addr'])).fetchone()[0]
    deadline = time.strftime('%d-%m-%Y %H:%M UTC', time.gmtime(until))
    return i18n.t("card.receipt.dismissed_until", lang=active, effect=effect_str, deadline=deadline)


def _trust_dom(addr: str):
    host = addr.rpartition("@")[2].lower()
    return registrable_domain(host) or None


def _compact(payload: dict) -> str:
    """The payload as a compact evidence string, stored with the escalation row."""
    return "|".join((payload.get("action") or "", payload.get("mailbox") or "",
                     payload.get("addr") or "", payload.get("mid") or "",
                     str(payload.get("exp") or ""), payload.get("nonce") or ""))


def _queue_alert_pg(cur, kind: str, text: str, mailbox: str = "") -> None:
    """Eén alert, gelabeld met de mailbox. De pg-ledger is gedeeld door vier mailboxen: zonder
    label is de rij voor elke flush onzichtbaar (en met het verkeerde label bij de verkeerde
    persoon), dus het label is verplicht — een lege waarde laat hem bewust onzichtbaar."""
    cur.execute(
        "INSERT INTO alerts(created_at, kind, text, mailbox) VALUES(%s,%s,%s,%s)",
        (time.time(), kind, text, mailbox or ""))


def _queue_alert_sq(conn, kind: str, text: str, mailbox: str = "") -> None:
    """SQLite: één database per mailbox, dus `mailbox` wordt geaccepteerd en genegeerd — de
    scoping is daar al structureel. De parameter bestaat zodat de aanroepers niet per backend
    hoeven te verschillen."""
    conn.execute(
        "INSERT INTO alerts(created_at, kind, text) VALUES(?,?,?)",
        (time.time(), kind, text))


def _mailbox_junk(box, mid, source_folder, junk_folder) -> dict:
    if box is None:
        return {"moved": False, "reason": "no_mailbox"}
    from .card_effects import move_to_junk
    return move_to_junk(box, message_id=mid, source_folder=source_folder or "",
                        junk_folder=junk_folder or "Junk")


def _mailbox_hold(box, mid, source_folder) -> dict:
    if box is None:
        return {"flagged": False, "reason": "no_mailbox"}
    from .card_effects import flag_hold
    return flag_hold(box, message_id=mid, source_folder=source_folder or "")


def block_pg_sender(cur, mailbox, addr):
    """Record the reversible, mailbox-scoped human block in the caller's transaction."""
    cur.execute(
        "UPDATE contact SET kind='geblokkeerd', kind_source='human', "
        "approved_by='card', approved_at=now() WHERE mailbox=%s AND addr=%s",
        (mailbox, addr))
    cur.execute("SELECT 1 FROM contact WHERE mailbox=%s AND addr=%s", (mailbox, addr))
    if cur.fetchone() is None:
        cur.execute(
            "INSERT INTO contact(mailbox, addr, dom, kind, kind_source, approved_by, "
            "approved_at, first_seen, last_seen) "
            "VALUES(%s,%s,%s,'geblokkeerd','human','card',now(),now(),now())",
            (mailbox, addr, _trust_dom(addr)))


def _effect_pg(cur, payload, *, mode, box, source_folder, junk_folder) -> str:
    """The actions' effects, PG dialect."""
    action = payload["action"]
    mailbox, addr, mid = payload["mailbox"], payload["addr"], payload["mid"] or ""
    if action == "dismiss":
        now = time.time()
        cur.execute(
            "INSERT INTO ledger_novelty_ok(mailbox,addr,decided_at,until_at) "
            "VALUES(%s,%s,%s,%s) ON CONFLICT(mailbox,addr) DO UPDATE "
            "SET decided_at=excluded.decided_at,until_at=excluded.until_at",
            (mailbox, addr, now, now + NOVELTY_TTL_SECONDS))
        return "dismissed"
    if action == "trust":
        # A non-card human choice is never overwritten. A card may revise a card
        # (trust undoes a block; both are approved_by='card').
        cur.execute(
            "UPDATE contact SET kind='vertrouwd', kind_source='human', "
            "approved_by='card', approved_at=now() "
            "WHERE mailbox=%s AND addr=%s "
            "AND (COALESCE(kind_source,'') <> 'human' OR approved_by = 'card')",
            (mailbox, addr))
        cur.execute("SELECT 1 FROM contact WHERE mailbox=%s AND addr=%s", (mailbox, addr))
        if cur.fetchone() is None:
            cur.execute(
                "INSERT INTO contact(mailbox, addr, dom, kind, kind_source, approved_by, "
                "approved_at, first_seen, last_seen) "
                "VALUES(%s,%s,%s,'vertrouwd','human','card',now(),now(),now())",
                (mailbox, addr, _trust_dom(addr)))
        _queue_alert_pg(cur, "review", action_alert(
            action="trust", result="trusted", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
        return "trusted"
    if action == "investigate":
        if mid:
            # Serialize distinct card nonces for one incident, not just one click.
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                        (json.dumps([mailbox, mid]),))
            cur.execute("SELECT 1 FROM escalations WHERE mailbox=%s AND message_id=%s "
                        "AND status IN ('queued','investigated') LIMIT 1", (mailbox, mid))
            if cur.fetchone() is not None:
                return "queued"
        cur.execute(
            "INSERT INTO escalations(created_at, mailbox, message_id, from_addr, "
            "trigger_reasons, status) VALUES(%s,%s,%s,%s,%s,'queued')",
            (time.time(), mailbox, mid or None, addr,
             "card:" + EFFECT_TEXT["queued"] + "|" + _compact(payload)))
        return "queued"
    if action == "junk":
        # Intent only, unless the break-glass env is on AND a box was passed.
        # Default off: the card server must not be a second writer.
        if cards_imap_enabled() and box is not None:
            effect = _mailbox_junk(box, mid, source_folder, junk_folder)
            if not effect.get("moved"):
                return "move_failed"
            cur.execute("UPDATE card_action SET applied_at=now() WHERE nonce=%s "
                        "AND applied_at IS NULL", (payload["nonce"],))
            block_pg_sender(cur, mailbox, addr)
            _queue_alert_pg(cur, "high", action_alert(
                action="junk", result="junked", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
            return "junked"
        _queue_alert_pg(cur, "card", action_alert(
            action="junk", result="wacht", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
        return "wacht"
    if action == "hold":
        if cards_imap_enabled() and box is not None:
            effect = _mailbox_hold(box, mid, source_folder)
            if not effect.get("flagged"):
                return "flag_failed"
            cur.execute("UPDATE card_action SET applied_at=now() WHERE nonce=%s "
                        "AND applied_at IS NULL", (payload["nonce"],))
            _queue_alert_pg(cur, "review", action_alert(
                action="hold", result="held", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
            return "held"
        _queue_alert_pg(cur, "card", action_alert(
            action="hold", result="wacht", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
        return "wacht"
    return "wacht"


def _effect_sq(conn, payload, *, mode, box, source_folder, junk_folder) -> str:
    """The same effects, SQLite dialect (conn.execute, ?-params, epoch floats)."""
    action = payload["action"]
    mailbox, addr, mid = payload["mailbox"], payload["addr"], payload["mid"] or ""
    now = time.time()
    if action == "dismiss":
        conn.execute(
            "INSERT INTO ledger_novelty_ok(mailbox,addr,decided_at,until_at) "
            "VALUES(?,?,?,?) ON CONFLICT(mailbox,addr) DO UPDATE "
            "SET decided_at=excluded.decided_at,until_at=excluded.until_at",
            (mailbox, addr, now, now + NOVELTY_TTL_SECONDS))
        return "dismissed"
    if action == "trust":
        conn.execute(
            "UPDATE contact SET kind='vertrouwd', kind_source='human', "
            "approved_by='card', approved_at=? "
            "WHERE mailbox=? AND addr=? "
            "AND (COALESCE(kind_source,'') <> 'human' OR approved_by = 'card')",
            (now, mailbox, addr))
        if conn.execute("SELECT 1 FROM contact WHERE mailbox=? AND addr=?",
                        (mailbox, addr)).fetchone() is None:
            conn.execute(
                "INSERT INTO contact(mailbox, addr, dom, kind, kind_source, approved_by, "
                "approved_at, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
                (mailbox, addr, _trust_dom(addr), "vertrouwd", "human", "card",
                 now, now, now))
        _queue_alert_sq(conn, "review", action_alert(
            action="trust", result="trusted", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
        return "trusted"
    if action == "investigate":
        if mid and conn.execute(
                "SELECT 1 FROM escalations WHERE mailbox=? AND message_id=? "
                "AND status IN ('queued','investigated') LIMIT 1", (mailbox, mid)).fetchone() is not None:
            return "queued"
        conn.execute(
            "INSERT INTO escalations(created_at, mailbox, message_id, from_addr, "
            "trigger_reasons, status) VALUES(?,?,?,?,?,'queued')",
            (now, mailbox, mid or None, addr,
             "card:" + EFFECT_TEXT["queued"] + "|" + _compact(payload)))
        return "queued"
    if action == "junk":
        if cards_imap_enabled() and box is not None:
            effect = _mailbox_junk(box, mid, source_folder, junk_folder)
            if not effect.get("moved"):
                return "move_failed"
            conn.execute(
                "UPDATE card_action SET applied_at=? WHERE nonce=? AND applied_at IS NULL",
                (now, payload["nonce"]))
            conn.execute(
                "UPDATE contact SET kind='geblokkeerd', kind_source='human', "
                "approved_by='card', approved_at=? WHERE mailbox=? AND addr=?",
                (now, mailbox, addr))
            if conn.execute("SELECT 1 FROM contact WHERE mailbox=? AND addr=?",
                            (mailbox, addr)).fetchone() is None:
                conn.execute(
                    "INSERT INTO contact(mailbox, addr, dom, kind, kind_source, approved_by, "
                    "approved_at, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
                    (mailbox, addr, _trust_dom(addr), "geblokkeerd", "human", "card",
                     now, now, now))
            _queue_alert_sq(conn, "high", action_alert(
                action="junk", result="junked", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
            return "junked"
        _queue_alert_sq(conn, "card", action_alert(
            action="junk", result="wacht", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
        return "wacht"
    if action == "hold":
        if cards_imap_enabled() and box is not None:
            effect = _mailbox_hold(box, mid, source_folder)
            if not effect.get("flagged"):
                return "flag_failed"
            conn.execute(
                "UPDATE card_action SET applied_at=? WHERE nonce=? AND applied_at IS NULL",
                (now, payload["nonce"]))
            _queue_alert_sq(conn, "review", action_alert(
                action="hold", result="held", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
            return "held"
        _queue_alert_sq(conn, "card", action_alert(
            action="hold", result="wacht", mailbox=mailbox, addr=addr, mid=mid), mailbox=mailbox)
        return "wacht"
    return "wacht"


# --------------------------------------------------------------------------
# the alert-text block
# --------------------------------------------------------------------------

def links_for(*, mailbox, addr, mid, secret=None, store=None, now=None,
              ttl_days=DEFAULT_TTL_DAYS, base_url=DEFAULT_BASE_URL) -> dict:
    """The four answer URLs for one alert, ``{action: url}`` in the ACTIONS order.

    ``store`` (when given) pre-inserts the nonce rows, so the links visibly exist before
    the alert is sent; without one, the claim inserts-and-claims on first use.
    """
    return {action: f"{base_url}/c/"
                    + mint(action, mailbox=mailbox, addr=addr, mid=mid, now=now,
                           ttl_days=ttl_days, secret=secret, store=store)
            for action in ACTIONS}


def decision_link(*, mailbox, addr, mid, text='', secret=None, now=None, store=None,
                  ttl_days=DEFAULT_TTL_DAYS, base_url=DEFAULT_BASE_URL):
    """One signed view, four choices sharing a nonce.

    The inner token uses the existing lazy atomic claim path. Only the review
    POST handler may replace its action with an allowlisted human choice.
    Full context lives in the existing meta registry when a store is supplied;
    no new schema or claim is created until the human answers.
    """
    inner = mint('investigate', mailbox=mailbox, addr=addr, mid=mid,
                 secret=secret, now=now, ttl_days=ttl_days)
    version, context = 'review-v1', notice_context(text)
    if store is not None:
        nonce = verify(inner, secret=secret, now=now)['nonce']
        key = 'review_context:' + nonce
        conn = _conn_of(store)
        if isinstance(conn, psycopg2.extensions.connection):
            with conn.cursor() as cur:
                cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s)', (key, context))
        else:
            conn.execute('INSERT INTO meta(k,v) VALUES(?,?)', (key, context))
        version, context = 'review-v2', ''
    raw = json.dumps([version, inner, context],
                     ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    body = _b64e(raw)
    mac = hmac.new(resolve_secret(secret), body.encode('ascii'), hashlib.sha256).digest()
    token = body + '.' + _b64e(mac)
    if len(token) > 6144:
        raise CardError('malformed')
    return base_url.rstrip('/') + '/review/' + token


def verify_decision(token, *, secret=None, now=None, store=None):
    """Authenticate purpose, context and identity without a database write."""
    try:
        if not isinstance(token, str) or len(token) > 6144:
            raise ValueError('size')
        body, mac = _mac_ok(token, resolve_card_keys(secret))
        if body is None or mac is None:
            return dict(ok=False, reason='bad_mac')
        version, inner, text = json.loads(_b64d(body))
        if version not in ('review-v1', 'review-v2') or not isinstance(text, str):
            raise ValueError('purpose')
        result = verify(inner, secret=secret, now=now)
        if not result.get('ok'):
            return result
        if result['action'] != 'investigate':
            raise ValueError('purpose')
        if version == 'review-v2':
            if store is None:
                result['needs_context'] = True
            else:
                conn = _conn_of(store)
                key = 'review_context:' + result['nonce']
                if isinstance(conn, psycopg2.extensions.connection):
                    with conn.cursor() as cur:
                        cur.execute('SELECT v FROM meta WHERE k=%s', (key,))
                        row = cur.fetchone()
                else:
                    row = conn.execute('SELECT v FROM meta WHERE k=?', (key,)).fetchone()
                if row is None:
                    raise ValueError('unregistered')
                text = row[0]
        result['text'] = text
        return result
    except (CardError, ValueError, TypeError, UnicodeError):
        return dict(ok=False, reason='malformed')


_TWIN_NARRATIVE = 'lijkt het meest op eerder contact van '
_NOTICE_HISTORY_TEMPLATES = (
    # signals.rule_signals renders the cosine to two decimals; also accept the
    # historical short form with just the address.
    re.compile(r'• ' + re.escape(_TWIN_NARRATIVE)
               + r'[^\s<>@]+@[\w.-]*\w(?: \(cosinus -?[0-9]+\.[0-9]{2}\))?'),
)
# Only for display names, never used to discard a line or match model evidence.
_DISPLAY_NARRATIVE = re.compile(
    r'brand[-_ ]history|merkgeschiedenis|(?:we |wij )kennen|'
    r'(?:vergelijkbare|andere) afzender|bekend merk|bekende merk|'
    + re.escape(_TWIN_NARRATIVE), re.IGNORECASE)


def notice_context(text):
    """Omit known cross-sender templates before storing or displaying alert text."""
    lines = []
    for i, line in enumerate(str(text).splitlines()):
        if line.startswith('👤'):
            # alert_text appends the actual address after the untrusted name.
            # Never let a name containing its own <address> replace that anchor.
            display, sep, addr = line.rpartition(' <')
            if sep and addr.endswith('>') and _DISPLAY_NARRATIVE.findall(display):
                line = f'👤 <{addr}'
        elif i and any(template.fullmatch(line) for template in _NOTICE_HISTORY_TEMPLATES):
            continue
        lines.append(line)
    return '\n'.join(lines)


def compact_notice(text):
    """Keep severity, subject and sender; full evidence belongs on the page.

    Unstructured operational/payment alerts remain intact, never silently hidden.
    """
    lines = str(text).splitlines()
    if not any(line.startswith('📧') for line in lines):
        return text
    return '\n'.join(line for i, line in enumerate(lines)
                     if i == 0 or line.startswith(('📧', '👤')))


def render_text(*, mailbox, addr, mid, secret=None, store=None, now=None,
                ttl_days=DEFAULT_TTL_DAYS, base_url=DEFAULT_BASE_URL) -> str:
    """The Dutch block to append to an alert: the four labels, the four URLs and the
    one-time/14-days line."""
    urls = links_for(mailbox=mailbox, addr=addr, mid=mid, secret=secret, store=store,
                     now=now, ttl_days=ttl_days, base_url=base_url)
    from . import i18n
    active = _effective_lang()
    labels = {a: str(i18n.lookup("CARD_ACTION_LABELS", a, ACTION_LABELS[a], lang=active)) for a in ACTIONS}
    head = " · ".join(labels[a] for a in ACTIONS) + "\n"
    body = [f"{labels[a]}: {urls[a]}" for a in ACTIONS]
    tail = i18n.t("card.render.footer", lang=active, days=int(ttl_days))
    return head + "\n".join(body + [tail]) + "\n"


# --------------------------------------------------------------------------
# Fase F3: the answer-card block for one alert row (the lane's hot path)
# --------------------------------------------------------------------------

DEFAULT_ALERT_BASE_URL = ""

# The 👤 line `actions.alert_text` writes is the anchor: `👤 <display> <<addr>>`.
_PERSON_LINE = re.compile(r"^👤.*?<([^<>\n]+)>", re.MULTILINE)
_ANY_ANGLE = re.compile(r"<([^<>\n]*?@[A-Za-z0-9.-]+\.[A-Za-z0-9]+)>")
_BARE_ADDR = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\\-]+@"
                        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                        r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")
_BARE_OK = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\\-]+@[A-Za-z0-9]"
                      r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+")


def alert_addr(alert_text) -> str:
    """The sender's address in an alert text, or '' when the alert names none.

    `alert_text` puts the address on the 👤 line and the IBAN alerts carry it in
    parentheses, so `alert_text` shapes cover it from the same module — the bare
    fallback only runs after the structured shapes miss. Never raises; a malformed
    fragment is simply not an address.
    """
    if not isinstance(alert_text, str):
        return ""
    for match in _PERSON_LINE.finditer(alert_text):
        candidate = match.group(1).strip().strip('\'"')
        if _BARE_OK.fullmatch(candidate):
            return candidate
    for match in _ANY_ANGLE.finditer(alert_text):
        candidate = match.group(1).strip()
        if _BARE_OK.fullmatch(candidate):
            return candidate
    for match in _BARE_ADDR.finditer(alert_text):
        candidate = match.group(0).strip(".").strip()
        if _BARE_OK.fullmatch(candidate):
            return candidate
    return ""


def _row_field(row, key: str, default=None):
    """dict or sqlite3.Row access with one .get shape; IndexError counts as missing."""
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def block_for(alert_row, *, base_url=None, mailbox=None, addr=None,
              mid=None, secret=None, store=None, now=None,
              ttl_days=DEFAULT_TTL_DAYS) -> str:
    """The Dutch answer-card block for one alert row — '' on ANY failure, never an
    exception (the alert lane prints its alert either way).

    ``alert_row`` is whatever the lane hands over (dict or sqlite3.Row): ``text``
    carries the alert, and any ``mailbox``/``addr``/``mid`` keys in the row shortcut
    the lookup. The keyword overrides win when the lane knows better (the flush
    script knows the mailbox and resolves the Message-ID from its own ledger).
    Degrades to '' when the alert names no address, the secret is missing (mint
    raises ``no_secret``) or the store is broken — a dead Postgres connection gets
    caught right here, exactly once, instead of taking an alert down with it.
    """
    try:
        if base_url is None:
            from . import instance as _instance
            if _instance.has_explicit_instance():
                base_url = _instance.current_instance().instance.public_url
                if not base_url:
                    return ""
            else:
                base_url = DEFAULT_ALERT_BASE_URL
        text = _row_field(alert_row, "text", "")
        if not isinstance(text, str):
            return ""
        mb = mailbox if mailbox is not None else _row_field(alert_row, "mailbox")
        mb = "" if mb is None else str(mb)
        a = addr if addr is not None else _row_field(alert_row, "addr")
        a = alert_addr(text) if a is None else str(a)
        mid_out = mid if mid is not None else _row_field(alert_row, "mid")
        mid_out = "" if mid_out is None else str(mid_out)
        if not mb or not a:
            return ""
        from . import i18n
        active = _effective_lang()
        return i18n.t("card.block_prompt", lang=active) + decision_link(
            mailbox=mb, addr=a, mid=mid_out, text=text, secret=secret, store=store,
            now=now, ttl_days=ttl_days, base_url=base_url) + '\n'
    except Exception:
        # the hot path: a missing secret (CardError), a broken store, anything else —
        # the alert still goes out without its links
        return ""
