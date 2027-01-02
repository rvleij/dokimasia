"""IMAP access to the mailbox. No MOVE, no UIDPLUS was true of the client path this module grew up with (COPY +
flags, guarded EXPUNGE). Modern Dovecot/Mailcow servers advertise both; card
moves use UID MOVE when it is advertised (``card_effects``). This module's own
``copy_to`` / ``safe_expunge`` path is unchanged — the daemon still does not MOVE.

Never sets \\Seen: the unread state belongs to the human. Never expunges unless it can prove
that our message is the only one flagged \\Deleted.
"""
from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import imaplib
import logging
import re
import selectors
import socket
import ssl
import sys
import time

log = logging.getLogger(__name__)

_IMAP_MONTHS = (
    "",
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)
_IMAP_MONTH_INDEX = {m.lower(): idx for idx, m in enumerate(_IMAP_MONTHS) if m}
_INTERNALDATE_RE = re.compile(
    r'INTERNALDATE\s+"?\s*(?P<day>\d{1,2})-(?P<mon>[A-Za-z]{3})-(?P<year>\d{4})\s+'
    r'(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})\s+(?P<tz>[+-]\d{4})\s*"?',
    re.IGNORECASE,
)

FLAGS_RE = re.compile(rb"FLAGS \(([^)]*)\)")
_LIST_ROW_RE = re.compile(
    r'^\((?P<flags>[^)]*)\)\s+(?:"(?:\\.|[^"\\])*"|NIL|\S+)\s+(?P<name>.+?)\s*$'
)
_FOLDER_SPLIT_RE = re.compile(r"[/\\.]")
_ALL_MAIL_SEGMENTS = frozenset({
    "all mail",
    "alle berichten",
    "alle nachrichten",
    "tous les messages",
    "todos los mensajes",
    "tutti i messaggi",
    "wszystkie",
    "todos os e-mails",
    "alle e-mails",
})
_ARCHIVE_DISCOVERY_SEGMENTS = frozenset({"archive", "archives", "archief", "archiv"})
_SPAM_DISCOVERY_SEGMENTS = frozenset({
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
    "indésirables",
    "indesirables",
    "courrier indésirable",
    "courrier indesirable",
    "pourriel",
})


def _quote_mailbox(name: str) -> str:
    """Quote an IMAP mailbox wire name cleanly without decoding modified UTF-7."""
    escaped = str(name or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _unquote_wire_mailbox(raw_name: str, *, is_literal: bool = False) -> str:
    name = raw_name.strip("\r\n")
    if is_literal:
        return name
    name = name.strip()
    if len(name) >= 2 and name[0] == '"' and name[-1] == '"':
        inner = name[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return name


def _imap_utf7_encode(text: str) -> str:
    """Encode text as IMAP modified UTF-7 (RFC 3501 §5.1.3)."""
    out: list[str] = []
    pending: list[str] = []

    def flush() -> None:
        if pending:
            raw = "".join(pending).encode("utf-16-be")
            b64 = base64.b64encode(raw).decode("ascii").rstrip("=").replace("/", ",")
            out.append("&" + b64 + "-")
            pending.clear()

    for ch in text:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            pending.append(ch)
    flush()
    return "".join(out)


def _imap_utf7_decode(text: str) -> str:
    """Decode IMAP modified UTF-7; returns the input unchanged when it is malformed."""
    out: list[str] = []
    i = 0
    try:
        while i < len(text):
            ch = text[i]
            if ch != "&":
                out.append(ch)
                i += 1
                continue
            end = text.index("-", i + 1)
            chunk = text[i + 1:end]
            if not chunk:
                out.append("&")
            else:
                b64 = chunk.replace(",", "/")
                b64 += "=" * (-len(b64) % 4)
                out.append(base64.b64decode(b64, validate=True).decode("utf-16-be"))
            i = end + 1
    except (ValueError, UnicodeDecodeError):
        return text
    return "".join(out)


def encode_gmail_label(label: str) -> str:
    """Quote a Gmail label for ``X-GM-LABELS``: modified UTF-7, then ``\\``/``\"`` escaped."""
    wire = _imap_utf7_encode(str(label or ""))
    escaped = wire.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


_GM_LABELS_RE = re.compile(rb"X-GM-LABELS \(")


def _parse_gmail_labels(raw: bytes) -> list[str]:
    """Parse the parenthesised ``X-GM-LABELS (...)`` list from a FETCH response line."""
    m = _GM_LABELS_RE.search(raw)
    if not m:
        return []
    text = raw[m.end():].decode("ascii", "ignore")
    labels: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == ")":
            break
        if ch.isspace():
            i += 1
            continue
        if ch == '"':
            i += 1
            buf: list[str] = []
            while i < len(text) and text[i] != '"':
                if text[i] == "\\" and i + 1 < len(text):
                    i += 1
                buf.append(text[i])
                i += 1
            i += 1
            labels.append(_imap_utf7_decode("".join(buf)))
            continue
        start = i
        while i < len(text) and not text[i].isspace() and text[i] != ")":
            i += 1
        labels.append(_imap_utf7_decode(text[start:i]))
    return labels


def _wire_segments(folder: str) -> list[str]:
    raw = (folder or "").strip().strip('"').strip()
    if not raw:
        return []
    return [" ".join(p.strip().lower().split()) for p in _FOLDER_SPLIT_RE.split(raw) if p.strip()]


@dataclass(frozen=True)
class ProfileProbe:
    digest: str
    flags: tuple[str, ...]
    modseq: int | None
    writable_flags: bool
    writable_deleted: bool = False
    has_condstore: bool | None = None
    has_uidplus: bool | None = None
    supports_custom_keywords: bool | None = None
    supports_gmail_labels: bool = False
    basic_writable_flags: bool | None = None
    basic_writable_deleted: bool | None = None


def _open_imap_via_connect_proxy(proxy_url: str, host: str, port: int, timeout: float | None) -> socket.socket:
    """Open a TCP tunnel to `(host, port)` through an HTTP CONNECT proxy (DOKIMASIA_IMAP_PROXY)."""
    from urllib.parse import unquote, urlsplit

    clean_host = str(host or "").strip()
    if not clean_host or any(ch in clean_host for ch in ("\r", "\n", "\x00", "\t", " ")) or not (1 <= int(port) <= 65535):
        raise OSError("invalid IMAP target host or port for CONNECT proxy")

    parsed = urlsplit(proxy_url.strip())
    if parsed.scheme.lower() not in ("http", ""):
        raise OSError("DOKIMASIA_IMAP_PROXY must use http:// scheme")
    proxy_host = parsed.hostname
    proxy_port = parsed.port or 3128
    if not proxy_host:
        raise OSError("invalid DOKIMASIA_IMAP_PROXY host")

    eff_timeout = 30.0 if timeout is None else float(timeout)
    sock = socket.create_connection((proxy_host, int(proxy_port)), timeout=eff_timeout)
    try:
        authority = f"[{clean_host}]:{int(port)}" if ":" in clean_host else f"{clean_host}:{int(port)}"
        lines = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
            "Proxy-Connection: Keep-Alive",
        ]
        if parsed.username is not None or parsed.password is not None:
            user = unquote(parsed.username or "")
            pw = unquote(parsed.password or "")
            token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        # Read 1 byte at a time until \r\n\r\n so coalesced post-header tunnel bytes are never consumed.
        buf = bytearray()
        while not buf.endswith(b"\r\n\r\n"):
            chunk = sock.recv(1)
            if not chunk:
                raise OSError("IMAP egress proxy closed connection during CONNECT")
            buf.extend(chunk)
            if len(buf) > 32768:
                raise OSError("IMAP egress proxy response headers too large")
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            code = parts[1] if len(parts) >= 2 else "malformed"
            raise OSError(f"IMAP egress proxy rejected CONNECT ({code})")
        if timeout is not None:
            sock.settimeout(timeout)
        return sock
    except BaseException:
        sock.close()
        raise


class DualStackIMAP4SSL(imaplib.IMAP4_SSL):
    """Prefer IPv6 where configured; fall back to IPv4 on TCP failure only.

    When `DOKIMASIA_IMAP_PROXY` is set, tunnels raw TCP via HTTP `CONNECT` through
    the constrained egress proxy and terminates TLS end-to-end with the IMAP server.
    """

    def _create_socket(self, timeout):
        import os

        if timeout == 0:
            raise ValueError('Non-blocking socket (timeout=0) is not supported')
        sys.audit('imaplib.open', self, self.host, self.port)

        proxy_url = os.environ.get('DOKIMASIA_IMAP_PROXY', '').strip()
        if proxy_url:
            sock = _open_imap_via_connect_proxy(proxy_url, self.host, self.port, timeout)
            try:
                return self.ssl_context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise

        last_error = None
        addresses = socket.getaddrinfo(self.host, self.port, socket.AF_UNSPEC,
                                       socket.SOCK_STREAM, 0, socket.AI_ADDRCONFIG)
        has_ipv4 = any(info[0] == socket.AF_INET for info in addresses)
        for family, socktype, proto, _, address in sorted(addresses, key=lambda a: a[0] != socket.AF_INET6):
            try:
                sock = socket.socket(family, socktype, proto)
                try:
                    short_ipv6 = family == socket.AF_INET6 and has_ipv4
                    if short_ipv6:
                        sock.settimeout(3 if timeout is None else min(3, timeout))
                    elif timeout is not None:
                        sock.settimeout(timeout)
                    sock.connect(address)
                    if short_ipv6:
                        sock.settimeout(socket.getdefaulttimeout() if timeout is None else timeout)
                except BaseException:
                    sock.close()
                    raise
            except OSError as exc:
                last_error = exc
                continue
            try:
                tls = self.ssl_context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
            return tls
        if last_error is not None:
            raise last_error
        raise OSError('No usable address for IMAP server')


class Mailbox:
    def __init__(self, host: str, port: int, user: str, password: str, timeout: int = 30):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.timeout = timeout
        self.conn: imaplib.IMAP4_SSL | None = None
        self.selected: str | None = None
        self.supports_custom_keywords: bool = True
        self.supports_gmail_labels: bool = False
        self._subscribed_folders: set[str] = set()
        self._listed_folders_cache: tuple[object, tuple[tuple[frozenset[str], str], ...]] | None = None
        self._special_use_cache: tuple[object, dict[str, str]] | None = None

    # --- connection ------------------------------------------------------
    def connect(self) -> None:
        ctx = ssl.create_default_context()
        self.conn = DualStackIMAP4SSL(self.host, self.port, ssl_context=ctx, timeout=self.timeout)
        try:
            self.conn.login(self.user, self.password)
            # imaplib caches the pre-authentication CAPABILITY response. Dovecot
            # may only advertise UIDPLUS / CONDSTORE after login.
            typ, advertised = self.conn.capability()
            if typ != 'OK' or not advertised or not all(isinstance(row, bytes) and row.strip()
                                                        for row in advertised):
                raise RuntimeError('authenticated IMAP CAPABILITY unavailable')
            views = {frozenset(row.decode('ascii').upper().split()) for row in advertised}
            if len(views) != 1:
                raise RuntimeError('authenticated IMAP CAPABILITY ambiguous')
            self.conn.capabilities = tuple(sorted(views.pop()))
            self.supports_gmail_labels = "X-GM-EXT-1" in self.conn.capabilities
        except Exception:
            self.close()
            raise
        self.selected = None
        self._subscribed_folders = set()
        self._listed_folders_cache = None
        self._special_use_cache = None
        log.info("imap connected %s as %s transport=%s", self.host, self.user,
                 'IPv6' if self.conn.sock.family == socket.AF_INET6 else 'IPv4')

    def close(self, *, force: bool = False) -> None:
        conn = self.conn
        if conn is not None:
            if force:
                with contextlib.suppress(Exception):
                    conn.shutdown()
            else:
                try:
                    conn.logout()
                except Exception:
                    with contextlib.suppress(Exception):
                        conn.shutdown()
        self.conn = None
        self.selected = None
        self.supports_custom_keywords = True
        self.supports_gmail_labels = False
        self._subscribed_folders = set()
        self._listed_folders_cache = None
        self._special_use_cache = None

    def alive(self) -> bool:
        try:
            return self.conn is not None and self.conn.noop()[0] == "OK"
        except Exception:
            return False

    # --- RFC 6154 SPECIAL-USE folder discovery & helpers -----------------
    def list_all_folders(self, *, refresh: bool = False) -> tuple[tuple[frozenset[str], str], ...]:
        """Return cached ``((flags_frozenset, wire_name), ...)`` for all LIST rows including ``\\Noselect``.

        Preserves exact raw IMAP wire names (including modified UTF-7 and localized Gmail/Google Mail
        names) and parses both plain rows and IMAP literal tuples.
        """
        conn = getattr(self, "conn", None)
        if conn is None or not callable(getattr(conn, "list", None)):
            return ()
        cache = getattr(self, "_all_listed_folders_cache", None)
        if not refresh and isinstance(cache, tuple) and len(cache) == 2 and cache[0] is conn:
            return cache[1]
        try:
            typ, rows = conn.list()
        except Exception as exc:
            log.debug("IMAP LIST failed: %s", type(exc).__name__)
            return ()
        if typ != "OK" or not rows:
            return ()

        parsed: list[tuple[frozenset[str], str]] = []
        for row in rows:
            flags_str = ""
            raw_name = ""
            is_literal = False
            if isinstance(row, tuple) and len(row) >= 2:
                head = (
                    row[0].decode("latin-1", "replace")
                    if isinstance(row[0], (bytes, bytearray))
                    else str(row[0])
                )
                tail = (
                    row[1].decode("latin-1", "replace")
                    if isinstance(row[1], (bytes, bytearray))
                    else str(row[1])
                )
                fm = re.search(r"\((?P<flags>[^)]*)\)", head)
                flags_str = fm.group("flags") if fm else ""
                raw_name = tail
                is_literal = True
            elif isinstance(row, (bytes, bytearray, str)):
                line = row.decode("latin-1", "replace") if isinstance(row, (bytes, bytearray)) else str(row)
                stripped = line.strip()
                if not stripped or stripped == ")":
                    continue
                m = _LIST_ROW_RE.match(stripped)
                if not m:
                    continue
                flags_str = m.group("flags") or ""
                raw_name = m.group("name") or ""
            else:
                continue

            flags = frozenset(tok.strip().lower() for tok in flags_str.split() if tok.strip())
            name = _unquote_wire_mailbox(raw_name, is_literal=is_literal)
            if not name:
                continue
            parsed.append((flags, name))

        result = tuple(parsed)
        self._all_listed_folders_cache = (conn, result)
        return result

    def list_folders(self, *, refresh: bool = False) -> tuple[tuple[frozenset[str], str], ...]:
        """Return cached ``((flags_frozenset, wire_name), ...)`` for selectable IMAP folders.

        Skips ``\\Noselect`` and ``\\NonExistent`` entries; call `list_all_folders()` when full
        LIST metadata (including nonselectable containers) is needed.
        """
        conn = getattr(self, "conn", None)
        if conn is None:
            return ()
        cache = getattr(self, "_listed_folders_cache", None)
        if not refresh and isinstance(cache, tuple) and len(cache) == 2 and cache[0] is conn:
            return cache[1]
        all_rows = self.list_all_folders(refresh=refresh)
        result = tuple(
            (flags, name)
            for flags, name in all_rows
            if r"\noselect" not in flags and r"\nonexistent" not in flags
        )
        self._listed_folders_cache = (conn, result)
        return result

    def folder_status(self, folder: str) -> dict[str, int] | None:
        """Read-only IMAP ``STATUS <folder> (MESSAGES UIDNEXT UIDVALIDITY)`` without changing selection or \\Seen."""
        conn = getattr(self, "conn", None)
        clean = str(folder or "")
        if conn is None or not clean or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
            return None
        try:
            typ, data = conn.status(_quote_mailbox(clean), "(MESSAGES UIDNEXT UIDVALIDITY)")
        except Exception:
            return None
        if typ != "OK" or not data:
            return None
        joined = b" ".join(
            entry if isinstance(entry, bytes) else str(entry).encode("ascii", "ignore")
            for entry in data
            if entry is not None
        ).decode("ascii", "ignore")
        m_attrs = re.search(r"\(([^()]*)\)\s*$", joined)
        attrs = m_attrs.group(1) if m_attrs else ""
        if not attrs:
            return None
        out: dict[str, int] = {}
        for key in ("MESSAGES", "UIDNEXT", "UIDVALIDITY"):
            m = re.search(rf"\b{key}\s+(\d+)\b", attrs, re.IGNORECASE)
            if m:
                out[key.lower()] = int(m.group(1))
        return out if out else None

    def discover_special_use(self, *, refresh: bool = False) -> dict[str, str]:
        """Map lowercase RFC 6154 flags (e.g. ``\\sent``, ``\\all``, ``\\junk``) to wire names."""
        conn = getattr(self, "conn", None)
        if conn is None:
            return {}
        cache = getattr(self, "_special_use_cache", None)
        if not refresh and isinstance(cache, tuple) and len(cache) == 2 and cache[0] is conn:
            return dict(cache[1])

        listed = self.list_folders(refresh=refresh)
        mapping: dict[str, str] = {}
        target_flags = (r"\sent", r"\archive", r"\all", r"\junk", r"\trash", r"\drafts")
        for flags, name in listed:
            norm_flags = set(flags)
            if r"\allmail" in norm_flags:
                norm_flags.add(r"\all")
            for tf in target_flags:
                if tf in norm_flags and tf not in mapping:
                    mapping[tf] = name
        self._special_use_cache = (conn, dict(mapping))
        return mapping

    def is_special_use(self, folder: str, flag: str) -> bool:
        """True if `folder` advertises RFC 6154 `flag` (e.g. ``\\trash``, ``\\junk``, ``\\noselect``)."""
        clean = (folder or "").strip().strip('"').strip().lower()
        want = (flag or "").strip().lower()
        if not clean or not want:
            return False
        want_alts = {want}
        if want == r"\all":
            want_alts.add(r"\allmail")
        rows = self.list_all_folders() if want in (r"\noselect", r"\nonexistent") else self.list_folders()
        for flags, name in rows:
            if name.strip().lower() == clean and (flags & want_alts):
                return True
        return False

    def is_all_mail_folder(self, folder: str) -> bool:
        """True for RFC 6154 ``\\All`` folders or known localized All Mail names."""
        if self.is_special_use(folder, r"\all"):
            return True
        segs = _wire_segments(folder)
        if not segs:
            return False
        return segs[-1] in _ALL_MAIL_SEGMENTS

    def resolve_sent_folder(self, configured: str = "") -> str:
        clean = (configured or "").strip()
        if clean and clean.lower() != "auto":
            return clean
        special = self.discover_special_use()
        if r"\sent" in special:
            return special[r"\sent"]
        return "Sent"

    def resolve_archive_folder(self, configured: str = "") -> tuple[str, bool]:
        """Return ``(folder_name, is_all_mail)``.

        Prefers explicit config, then RFC 6154 ``\\Archive``, then named Archive folders, and
        only falls back to RFC 6154 ``\\All`` (e.g. ``[Gmail]/All Mail``) when no dedicated
        Archive exists.
        """
        clean = (configured or "").strip()
        if clean and clean.lower() != "auto":
            return clean, self.is_all_mail_folder(clean)
        special = self.discover_special_use()
        if r"\archive" in special:
            return special[r"\archive"], False
        for flags, name in self.list_folders():
            if r"\trash" in flags or r"\junk" in flags:
                continue
            segs = _wire_segments(name)
            if segs and segs[0] in _ARCHIVE_DISCOVERY_SEGMENTS:
                return name, False
        if r"\all" in special:
            return special[r"\all"], True
        for flags, name in self.list_folders():
            if r"\trash" in flags or r"\junk" in flags:
                continue
            if self.is_all_mail_folder(name):
                return name, True
        return "Archive", False

    def resolve_spam_folder(self, configured: str = "Junk") -> str:
        """Resolve human-triggered spam folder target.

        ``""`` disables Junk moves; ``"auto"`` discovers RFC 6154 ``\\Junk`` or fails closed to ``""``.
        """
        clean = (configured or "").strip()
        if not clean:
            return ""
        if clean.lower() != "auto":
            return clean
        special = self.discover_special_use()
        if r"\junk" in special:
            candidate = special[r"\junk"]
            if not self.is_special_use(candidate, r"\trash"):
                return candidate
        for flags, name in self.list_folders():
            if r"\trash" in flags:
                continue
            segs = _wire_segments(name)
            if segs and segs[-1] in _SPAM_DISCOVERY_SEGMENTS:
                return name
        return ""

    # --- folders ---------------------------------------------------------
    def ensure_folder(self, name: str) -> bool:
        """Create IMAP folder if absent and subscribe to it best-effort so mail clients show it."""
        folder = (name or "").strip()
        if not folder:
            return False
        quoted = _quote_mailbox(folder)
        typ, data = self.conn.create(quoted)
        if typ == "OK":
            log.info("created IMAP folder %s", folder)
            self._subscribe_quiet(folder, quoted)
            self._listed_folders_cache = None
            self._all_listed_folders_cache = None
            self._special_use_cache = None
            return True
        text = b" ".join(d if isinstance(d, bytes) else str(d).encode() for d in (data or []))
        upper = text.upper()
        if b"ALREADYEXISTS" in upper or b"EXISTS" in upper or b"DUPLICATE" in upper:
            self._subscribe_quiet(folder, quoted)
            return True
        try:
            ltyp, ldata = self.conn.list('""', quoted)
            if ltyp == "OK" and any(isinstance(row, bytes) and row.strip() for row in (ldata or ())):
                self._subscribe_quiet(folder, quoted)
                return True
        except Exception:
            pass
        log.error("CREATE %s failed: %s", folder, text[:200])
        return False

    def _subscribe_quiet(self, folder: str, quoted: str) -> None:
        subscribed = getattr(self, "_subscribed_folders", None)
        if subscribed is None:
            subscribed = set()
            self._subscribed_folders = subscribed
        if folder in subscribed:
            return
        try:
            if hasattr(self.conn, "subscribe"):
                self.conn.subscribe(quoted)
        except Exception as exc:
            log.debug("SUBSCRIBE %s ignored: %s", folder, exc)
        subscribed.add(folder)

    def select(self, folder: str, readonly: bool = False) -> int:
        typ, data = self.conn.select(_quote_mailbox(folder), readonly=readonly)
        if typ != "OK":
            raise RuntimeError(f"SELECT {folder} failed: {data}")
        self.selected = folder
        perm = self.conn.untagged_responses.get("PERMANENTFLAGS") or []
        if perm:
            tokens: set[bytes] = set()
            for entry in perm:
                raw = entry if isinstance(entry, bytes) else str(entry).encode("ascii", "ignore")
                tokens.update(raw.replace(b"(", b" ").replace(b")", b" ").lower().split())
            self.supports_custom_keywords = b"\\*" in tokens
        else:
            self.supports_custom_keywords = True
        uv = self.conn.untagged_responses.get("UIDVALIDITY") or [b"0"]
        return int(uv[0])

    # --- reading ---------------------------------------------------------
    def uids_since(self, last_uid: int) -> list[int]:
        """All UIDs above `last_uid`. UID ranges include the highest UID, so filter explicitly."""
        typ, data = self.conn.uid("SEARCH", None, "UID", f"{last_uid + 1}:*")
        if typ != "OK":
            raise RuntimeError(f"SEARCH UID failed: {data}")
        uids = [int(x) for x in (data[0].split() if data and data[0] else [])]
        return sorted(u for u in uids if u > last_uid)

    def uids_before(self, upper_uid: int) -> list[int]:
        """All UIDs strictly below `upper_uid` (1..<upper_uid-1>, filtered explicitly)."""
        if upper_uid <= 1:
            return []
        typ, data = self.conn.uid("SEARCH", None, "UID", f"1:{upper_uid - 1}")
        if typ != "OK":
            raise RuntimeError(f"SEARCH UID failed: {data}")
        uids = [int(x) for x in (data[0].split() if data and data[0] else [])]
        return sorted(u for u in uids if 0 < u < upper_uid)

    def uids_since_date(self, since_dt: datetime) -> list[int]:
        """All UIDs on or after `since_dt`'s date using locale-independent ASCII month names."""
        dt_utc = (
            since_dt.astimezone(timezone.utc)
            if since_dt.tzinfo is not None
            else since_dt.replace(tzinfo=timezone.utc)
        )
        since_str = f"{dt_utc.day:02d}-{_IMAP_MONTHS[dt_utc.month]}-{dt_utc.year:04d}"
        typ, data = self.conn.uid("SEARCH", None, "SINCE", since_str)
        if typ != "OK":
            raise RuntimeError(f"SEARCH SINCE {since_str} failed: {data}")
        uids = [int(x) for x in (data[0].split() if data and data[0] else [])]
        return sorted(u for u in uids if u > 0)

    def fetch_internaldate(self, uid: int) -> datetime | None:
        r"""Metadata-only `UID FETCH <uid> (INTERNALDATE)` — never sets `\Seen`."""
        try:
            typ, data = self.conn.uid("FETCH", str(int(uid)), "(INTERNALDATE)")
        except Exception:
            return None
        if typ != "OK" or not data:
            return None
        chunks: list[bytes] = []
        for item in data:
            if isinstance(item, tuple):
                for part in item:
                    if isinstance(part, bytes):
                        chunks.append(part)
                    elif isinstance(part, str):
                        chunks.append(part.encode("ascii", "ignore"))
            elif isinstance(item, bytes):
                chunks.append(item)
            elif isinstance(item, str):
                chunks.append(item.encode("ascii", "ignore"))
        for raw in chunks:
            text = raw.decode("ascii", "ignore")
            m = _INTERNALDATE_RE.search(text)
            if m:
                mon = _IMAP_MONTH_INDEX.get(m.group("mon").lower())
                if mon:
                    tz_raw = m.group("tz")
                    sign = -1 if tz_raw.startswith("-") else 1
                    off_min = int(tz_raw[1:3]) * 60 + int(tz_raw[3:5])
                    tz = timezone(timedelta(minutes=sign * off_min))
                    try:
                        parsed = datetime(
                            int(m.group("year")), mon, int(m.group("day")),
                            int(m.group("hour")), int(m.group("min")), int(m.group("sec")),
                            tzinfo=tz,
                        )
                        return parsed.astimezone(timezone.utc)
                    except ValueError:
                        pass
            tt = imaplib.Internaldate2tuple(raw)
            if tt is not None:
                try:
                    return datetime.fromtimestamp(time.mktime(tt), tz=timezone.utc)
                except (OverflowError, OSError, ValueError):
                    pass
        return None

    def unseen_uids(self) -> list[int]:
        typ, data = self.conn.uid("SEARCH", None, "UNSEEN")
        if typ != "OK":
            raise RuntimeError(f"SEARCH UNSEEN failed: {data}")
        return sorted(int(x) for x in (data[0].split() if data and data[0] else []))

    def fetch_raw(self, uid: int, *, max_bytes: int | None = None) -> bytes:
        r"""Full message, PEEK only — a plain BODY[] would set \Seen and destroy the unread state."""
        from .features import MAX_MESSAGE_BYTES, InspectionLimit
        limit = MAX_MESSAGE_BYTES if max_bytes is None else min(MAX_MESSAGE_BYTES, max_bytes)
        # A sentinel byte distinguishes a complete message from a partial response.
        typ, data = self.conn.uid("FETCH", str(uid), f"(BODY.PEEK[]<0.{limit + 1}>)")
        if typ != "OK" or not data:
            raise RuntimeError(f"FETCH {uid} failed: {typ}")
        for part in data:
            if isinstance(part, tuple) and len(part) > 1:
                raw = part[1]
                if isinstance(raw, str):
                    raw = raw.encode("utf-8", "surrogateescape")
                if len(raw) > limit:
                    raise InspectionLimit("message size")
                return raw
        raise RuntimeError(f"FETCH {uid} returned no body")

    def count_from(
        self,
        addr: str,
        folders: tuple[str, ...],
        exclude_uid: int | None = None,
        *,
        exclude_message_id: str = "",
        own_mailbox: str = "",
    ) -> int:
        """How many messages this address sent BEFORE the one under judgement.

        `exclude_uid` is not optional in practice: the mail being judged is sitting in the INBOX
        while this runs, so a plain FROM search counts it and every genuine first contact arrives
        with `heard_from >= 1`. Measured 2026-11-14: the "eerste contact" rule had not fired once
        since 2026-11-01, and 31 of the 38 addresses cached at `heard_from=1` had exactly one
        mail in the ledger — the count was the mail itself. Same family as the `thread_level`
        self-match fixed in de0c843, one layer down.
        """
        total = 0
        own_low = (own_mailbox or "").strip().lower()
        addr_low = (addr or "").strip().lower()
        for folder in folders:
            is_all = self.is_all_mail_folder(folder)
            if is_all and own_low and addr_low == own_low:
                continue
            try:
                self.select(folder, readonly=True)
            except RuntimeError:
                continue
            typ, data = self.conn.uid("SEARCH", None, "FROM", f'"{addr}"')
            if typ == "OK" and data and data[0]:
                uids = data[0].split()
                if exclude_uid is not None and folder.strip('"').upper() == "INBOX":
                    uids = [u for u in uids if u != str(exclude_uid).encode()]
                if exclude_message_id and is_all:
                    try:
                        mtyp, mdata = self.conn.uid(
                            "SEARCH", None, "HEADER", "Message-ID", exclude_message_id
                        )
                        if mtyp == "OK" and mdata and mdata[0]:
                            excluded_mids = set(mdata[0].split())
                            uids = [u for u in uids if u not in excluded_mids]
                    except Exception:
                        pass
                total += len(uids)
        self.select("INBOX", readonly=False)
        return total

    def count_sent_to(self, addr: str, folder: str = "") -> int:
        """Did *I* ever write to this address? Proof of a two-way relationship."""
        target = (folder or "").strip() or self.resolve_sent_folder()
        try:
            self.select(target, readonly=True)
        except RuntimeError:
            return 0
        typ, data = self.conn.uid("SEARCH", None, "TO", f'"{addr}"')
        count = len(data[0].split()) if typ == "OK" and data and data[0] else 0
        self.select("INBOX", readonly=False)
        return count

    # --- flags -----------------------------------------------------------
    def current_flags(self, uid: int) -> list[str]:
        typ, data = self.conn.uid("FETCH", str(uid), "(FLAGS)")
        if typ != "OK" or not data or not data[0]:
            return []
        raw = data[0] if isinstance(data[0], bytes) else str(data[0]).encode()
        m = FLAGS_RE.search(raw)
        return [f.decode() for f in m.group(1).split()] if m else []

    def add_flag(self, uid: int, flag: str) -> bool:
        typ, _ = self.conn.uid("STORE", str(uid), "+FLAGS", f"({flag})")
        return typ == "OK"

    def remove_flag(self, uid: int, flag: str) -> bool:
        typ, _ = self.conn.uid("STORE", str(uid), "-FLAGS", f"({flag})")
        return typ == "OK"

    # --- Gmail labels (X-GM-EXT-1) --------------------------------------
    def current_gmail_labels_checked(self, uid: int) -> tuple[bool, list[str]]:
        r"""Read Gmail labels via `UID FETCH (X-GM-LABELS)` returning `(verified_ok, labels)`.

        Metadata-only, never sets `\Seen`. Returns `(False, [])` when `X-GM-EXT-1` is unsupported
        or the FETCH fails, so callers enforcing label exclusions can fail closed.
        """
        if not getattr(self, "supports_gmail_labels", False) or self.conn is None:
            return False, []
        try:
            typ, data = self.conn.uid("FETCH", str(int(uid)), "(X-GM-LABELS)")
        except Exception as exc:
            log.debug("uid=%s X-GM-LABELS fetch failed: %s", uid, type(exc).__name__)
            return False, []
        if typ != "OK" or not data:
            return False, []
        for item in data:
            raw = item[0] if isinstance(item, tuple) and item else item
            if isinstance(raw, str):
                raw = raw.encode("ascii", "ignore")
            if isinstance(raw, bytes) and b"X-GM-LABELS" in raw:
                return True, _parse_gmail_labels(raw)
        return False, []

    def current_gmail_labels(self, uid: int) -> list[str]:
        r"""Read Gmail labels via `UID FETCH (X-GM-LABELS)` — metadata only, never sets `\Seen`."""
        ok, labels = self.current_gmail_labels_checked(uid)
        return labels if ok else []

    def _store_gmail_labels(self, uid: int, op: str, labels) -> bool:
        wanted = [str(lbl) for lbl in (labels or ()) if str(lbl or "").strip()]
        if not wanted or not getattr(self, "supports_gmail_labels", False) or self.conn is None:
            return False
        payload = "(" + " ".join(encode_gmail_label(lbl) for lbl in wanted) + ")"
        typ, _ = self.conn.uid("STORE", str(int(uid)), f"{op}X-GM-LABELS.SILENT", payload)
        return typ == "OK"

    def add_gmail_labels(self, uid: int, labels) -> bool:
        """Add Gmail labels (`+X-GM-LABELS.SILENT`); no-op returning False without X-GM-EXT-1."""
        return self._store_gmail_labels(uid, "+", labels)

    def remove_gmail_labels(self, uid: int, labels) -> bool:
        """Remove Gmail labels (`-X-GM-LABELS.SILENT`); no-op returning False without X-GM-EXT-1."""
        return self._store_gmail_labels(uid, "-", labels)

    def profile_probe(self, folder: str, validity: int, uid: int, *, readonly: bool):
        """Read an exact P1 target, without setting Seen or guessing tagged UID identity."""
        if any(type(n) is not int or not 0 < n < 2**32 for n in (validity, uid)):
            raise ValueError('profile probe requires one exact UID and generation')
        if self.select(folder, readonly=readonly) != validity:
            raise RuntimeError('profile UIDVALIDITY changed')
        conn = self.conn
        if conn is None:
            raise RuntimeError('profile IMAP is disconnected')
        if conn.untagged_responses.get('UIDVALIDITY') != [str(validity).encode()]:
            raise RuntimeError('profile UIDVALIDITY ambiguous')
        caps = {v.decode() if isinstance(v, bytes) else v for v in conn.capabilities}
        condstore = 'CONDSTORE' in caps
        uidplus = 'UIDPLUS' in caps
        permanent = conn.untagged_responses.get('PERMANENTFLAGS') or []
        typ, data = conn.uid('FETCH', str(uid), '(UID FLAGS BODY.PEEK[]' + (' MODSEQ)' if condstore else ')'))
        if typ != 'OK':
            raise RuntimeError('profile FETCH rejected')
        if data == [None]:
            return None
        if (len(data) != 2 or not isinstance(data[0], tuple) or len(data[0]) != 2 or
                not all(isinstance(v, bytes) for v in (*data[0], data[1]))):
            raise RuntimeError('ambiguous profile FETCH')
        prefix, raw = data[0]
        metadata = prefix + b' ' + data[1]
        uids = re.findall(rb'\bUID ([0-9]+)\b', metadata)
        flags = FLAGS_RE.findall(metadata)
        modseq = re.findall(rb'\bMODSEQ \(([0-9]+)\)', metadata)
        if uids != [str(uid).encode()] or len(flags) != 1 or len(modseq) > 1:
            raise RuntimeError('profile FETCH omitted or mismatched identity')
        counter = int(modseq[0]) if modseq else None
        allowed = (set(permanent[0].strip(b'()').lower().split()) if len(permanent) == 1
                   and isinstance(permanent[0], bytes) else set())
        custom_kw = (b'\\*' in allowed) if allowed else bool(getattr(self, 'supports_custom_keywords', True))
        writable = not readonly and condstore and bool(counter)
        basic_flags = (not readonly) and (b'\\flagged' in allowed if allowed else True)
        basic_deleted = (not readonly) and (b'\\deleted' in allowed if allowed else True)
        return ProfileProbe(
            sha256(raw).hexdigest(),
            tuple(v.decode('ascii') for v in flags[0].split()),
            counter,
            writable and {b'\\*', b'\\flagged'} <= allowed,
            writable and b'\\deleted' in allowed,
            has_condstore=condstore,
            has_uidplus=uidplus,
            supports_custom_keywords=custom_kw,
            supports_gmail_labels=bool(getattr(self, 'supports_gmail_labels', False)),
            basic_writable_flags=basic_flags,
            basic_writable_deleted=basic_deleted,
        )

    def profile_flag(self, uid: int, modseq: int, flags: list[str]) -> str:
        """One atomic conditional additive STORE; never replaces any existing flags."""
        conn = self.conn
        if conn is None:
            raise RuntimeError('profile IMAP is disconnected')
        conn.response('MODIFIED')  # clear a response from a previous UID
        # imaplib <=3.13 unpacks STORE into exactly three arguments; the
        # operation token expands verbatim to the two IMAP grammar elements.
        typ, _ = conn.uid('STORE', str(uid), f'(UNCHANGEDSINCE {modseq}) +FLAGS.SILENT',
                          '(' + ' '.join(flags) + ')')
        _, modified = conn.response('MODIFIED')
        if modified and any(modified):
            return 'modified'
        return 'accepted' if typ == 'OK' else 'rejected'

    def profile_unflag(self, uid: int, modseq: int, flags: list[str]) -> str:
        """One atomic conditional subtractive STORE; removes only the listed flags if UNCHANGEDSINCE matches."""
        if not flags:
            return 'accepted'
        conn = self.conn
        if conn is None:
            raise RuntimeError('profile IMAP is disconnected')
        conn.response('MODIFIED')  # clear a response from a previous UID
        # imaplib <=3.13 unpacks STORE into exactly three arguments; the
        # operation token expands verbatim to the two IMAP grammar elements.
        typ, _ = conn.uid('STORE', str(uid), f'(UNCHANGEDSINCE {modseq}) -FLAGS.SILENT',
                          '(' + ' '.join(flags) + ')')
        _, modified = conn.response('MODIFIED')
        if modified and any(modified):
            return 'modified'
        return 'accepted' if typ == 'OK' else 'rejected'

    def _safe_manual_folder(self, folder: str) -> bool:
        if not isinstance(folder, str) or not folder or folder != folder.strip() or len(folder) > 255:
            return False
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in '"\\' for ch in folder):
            return False
        low = folder.lower()
        return low not in ('trash', 'deleted', 'deleted items', 'prullenbak', 'papierkorb', '[gmail]/trash', '[google mail]/trash')

    def profile_manual_target(self, folder: str, mid: str, *, require_condstore_uidplus: bool = True) -> tuple[int, bool]:
        """Return target UIDVALIDITY and absence of a duplicate candidate.

        A header SEARCH may veto COPY but cannot identify an owned occurrence.
        No UID is returned; only a tagged COPYUID or exact digest readback can establish
        ownership. A later COPY must match this generation, and the source must
        be independently proven and reselected for writing before that COPY.
        """
        if not self._safe_manual_folder(folder):
            raise ValueError('manual profile target folder not allowed')
        if (not isinstance(mid, str) or len(mid) > 998
                or not re.fullmatch(r'<[!-~]+@[!-~]+>', mid)
                or any(ch in mid[1:-1] for ch in '<>"\\')):
            raise ValueError('manual profile target requires a safe Message-ID')
        conn = self.conn
        if conn is None:
            raise RuntimeError('manual profile target IMAP is disconnected')
        caps = {v.decode() if isinstance(v, bytes) else v for v in conn.capabilities}
        if require_condstore_uidplus and not {'UIDPLUS', 'CONDSTORE'} <= caps:
            raise RuntimeError('manual profile target requires UIDPLUS and CONDSTORE')
        validity = self.select(folder, readonly=True)
        generations = conn.untagged_responses.get('UIDVALIDITY')
        if not (0 < validity < 2**32 and generations == [str(validity).encode()]):
            raise RuntimeError('manual profile target UIDVALIDITY unavailable or ambiguous')
        typ, rows = conn.uid('SEARCH', 'HEADER', 'Message-ID', f'"{mid}"')
        if typ != 'OK' or len(rows or ()) != 1 or not isinstance(rows[0], bytes):
            raise RuntimeError('manual profile target SEARCH unavailable or ambiguous')
        payload = rows[0]
        if payload:
            if not re.fullmatch(rb'[1-9][0-9]{0,9}(?: [1-9][0-9]{0,9})*', payload):
                raise RuntimeError('manual profile target SEARCH returned malformed UIDs')
            if any(int(uid) >= 2**32 for uid in payload.split()):
                raise RuntimeError('manual profile target SEARCH returned out of range UIDs')
        return validity, not payload

    def profile_copy(self, uid: int, *, destination: str = 'AI Quarantine'):
        """Return the exact UIDPLUS mapping, never infer it from a search.

        For a human direction, the caller must already hold the outbox lock,
        verify source/target preconditions, and commit its pre-COPY journal.
        None is not evidence that the server made no copy.
        """
        if type(uid) is not int or not 0 < uid < 2**32:
            raise ValueError('profile COPY requires one valid source UID')
        if not self._safe_manual_folder(destination):
            raise ValueError('profile COPY destination not allowed')
        is_quarantine = destination in ('AI Quarantine', 'AI Reviewed')
        if not is_quarantine and not (self.selected and self._safe_manual_folder(self.selected) and self.selected != destination):
            raise ValueError('profile COPY direction not allowed')
        conn = self.conn
        if conn is None:
            return None
        caps = {v.decode() if isinstance(v, bytes) else v for v in conn.capabilities}
        if 'UIDPLUS' not in caps:
            return None
        if not is_quarantine and ('CONDSTORE' not in caps or conn.is_readonly):
            raise RuntimeError('human profile COPY requires a writable CONDSTORE selection')
        conn.response('COPYUID')
        tagged = None
        quoted_dest = _quote_mailbox(destination)
        if is_quarantine:
            typ, _ = conn.uid('COPY', str(uid), quoted_dest)
        else:
            if conn.state != 'SELECTED':
                raise RuntimeError('human profile COPY requires a writable selection')
            # uid() discards the tagged completion for COPY. The shared cache
            # also includes untagged OK codes, which alone aren't the COPY ACK.
            typ, tagged = conn._simple_command('UID', 'COPY', str(uid), quoted_dest)
        _, record = conn.response('COPYUID')
        if typ != 'OK' or not record or len(record) != 1 or not isinstance(record[0], bytes):
            return None
        if not is_quarantine and (not tagged or len(tagged) != 1 or not isinstance(tagged[0], bytes)
                or not re.match(rb'\[COPYUID ' + re.escape(record[0]) + rb'\](?:\s|$)', tagged[0])):
            return None
        match = re.fullmatch(rb'([1-9][0-9]{0,9}) ([1-9][0-9]{0,9}) ([1-9][0-9]{0,9})', record[0])
        if not match:
            return None
        validity, source, target = map(int, match.groups())
        if source == uid and max(validity, source, target) <= 2**32 - 1:
            return validity, target
        return None

    def profile_copy_fallback(self, uid: int, *, destination: str, message_id: str, digest: str) -> tuple[int, int] | None:
        """Tier-B COPY for servers lacking UIDPLUS/CONDSTORE: copy, search Message-ID, verify exact SHA-256 digest."""
        if type(uid) is not int or not 0 < uid < 2**32:
            raise ValueError('profile COPY requires one valid source UID')
        if not self._safe_manual_folder(destination):
            raise ValueError('profile COPY destination not allowed')
        if (not isinstance(message_id, str) or len(message_id) > 998
                or not re.fullmatch(r'<[!-~]+@[!-~]+>', message_id)
                or any(ch in message_id[1:-1] for ch in '<>"\\')):
            raise ValueError('profile COPY fallback requires a safe Message-ID')
        conn = self.conn
        if conn is None:
            return None
        prev = self.selected or 'INBOX'
        typ, _ = conn.uid('COPY', str(uid), _quote_mailbox(destination))
        if typ != 'OK':
            return None
        try:
            dest_uv = self.select(destination, readonly=True)
            if not (isinstance(dest_uv, int) and 0 < dest_uv < 2**32):
                return None
            typ, data = conn.uid('SEARCH', None, 'HEADER', 'Message-ID', f'"{message_id}"')
            if typ != 'OK' or not data or not data[0]:
                return None
            cand_uids = [int(tok) for tok in data[0].split() if tok.isdigit()]
            for cand in reversed(cand_uids[-5:]):
                probe = self.profile_probe(destination, dest_uv, cand, readonly=True)
                if probe and probe.digest == digest:
                    return dest_uv, cand
            return None
        finally:
            try:
                self.select(prev, readonly=False)
            except Exception:
                pass

    def profile_uid_expunge(self, uid: int):
        if type(uid) is not int or not 0 < uid < 2**32:
            raise ValueError('profile UID EXPUNGE requires one valid source UID')
        if self.conn is None or 'UIDPLUS' not in self.conn.capabilities:
            raise RuntimeError('UIDPLUS required')
        if self.conn.state != 'SELECTED' or self.conn.is_readonly:
            raise RuntimeError('profile UID EXPUNGE requires a writable selection')
        typ, _ = self.conn.uid('EXPUNGE', str(uid))
        return typ == 'OK'

    # --- moving ----------------------------------------------------------
    def copy_to(self, uid: int, folder: str, message_id: str) -> bool:
        """COPY, then prove it landed (no UIDPLUS here), then restore the prior folder selection."""
        prev = self.selected or "INBOX"
        typ, data = self.conn.uid("COPY", str(uid), _quote_mailbox(folder))
        if typ != "OK":
            log.error("COPY uid=%s -> %s failed: %s", uid, folder, data)
            return False
        self.select(folder, readonly=True)
        typ, data = self.conn.uid("SEARCH", None, "HEADER", "Message-ID", message_id)
        found = typ == "OK" and bool(data and data[0].strip())
        self.select(prev, readonly=False)
        if not found:
            log.warning("COPY uid=%s -> %s not found by Message-ID %s", uid, folder, message_id)
        return found

    def safe_expunge(self, uid: int) -> bool:
        r"""Delete exactly one message.

        When the server advertises UIDPLUS (RFC 4315 — Gmail, Dovecot, Fastmail), uses single-UID
        ``UID STORE +FLAGS (\Deleted)`` followed by ``UID EXPUNGE <uid>`` and verifies absence of
        ``<uid>`` in the selected folder. This handles Gmail's default Auto-Expunge ON as well as
        Auto-Expunge OFF without touching another client's ``\Deleted`` messages.

        Without UIDPLUS, preserves the legacy guarded bare-EXPUNGE path: aborts if any OTHER
        message is already flagged ``\Deleted``.
        """
        raw_caps = getattr(self.conn, "capabilities", None)
        if isinstance(raw_caps, (tuple, list, set, frozenset)):
            caps = {
                (c.decode("ascii", "ignore") if isinstance(c, (bytes, bytearray)) else str(c)).upper()
                for c in raw_caps
            }
        else:
            caps = set()

        if "UIDPLUS" in caps:
            typ, _ = self.conn.uid("STORE", str(uid), "+FLAGS", r"(\Deleted)")
            if typ != "OK":
                return False
            typ, _ = self.conn.uid("EXPUNGE", str(uid))
            if typ != "OK":
                return False
            typ, data = self.conn.uid("SEARCH", None, "UID", str(uid))
            if typ != "OK":
                return False
            raw = data[0] if data and data[0] else b""
            parts = raw.split() if isinstance(raw, (bytes, bytearray)) else str(raw).split()
            remaining = set()
            for part in parts:
                s = part.decode("ascii", "ignore") if isinstance(part, (bytes, bytearray)) else str(part)
                if s.isdigit():
                    remaining.add(int(s))
            if uid in remaining:
                log.error("UID EXPUNGE failed: message still present in selected folder")
                return False
            return True

        typ, _ = self.conn.uid("STORE", str(uid), "+FLAGS", r"(\Deleted)")
        if typ != "OK":
            return False
        typ, data = self.conn.uid("SEARCH", None, "DELETED")
        flagged = {int(x) for x in (data[0].split() if typ == "OK" and data and data[0] else [])}
        if flagged != {uid}:
            log.error("EXPUNGE refused: \\Deleted set is %s, expected {%s}", sorted(flagged), uid)
            self.conn.uid("STORE", str(uid), "-FLAGS", r"(\Deleted)")
            return False
        typ, _ = self.conn.expunge()
        return typ == "OK"

    # --- idle ------------------------------------------------------------
    _MAX_IDLE_DRAIN_LINES = 64

    @staticmethod
    def _is_tagged_ok(line: bytes, tag: bytes) -> bool | None:
        """Return True for '<tag> OK', False for '<tag> NO/BAD/...', None for other lines."""
        prefix = tag + b" "
        if line.startswith(prefix):
            rest = line[len(prefix):].lstrip().upper()
            return rest.startswith(b"OK") and (len(rest) == 2 or rest[2:3] in (b" ", b"\r", b"\n"))
        if line.rstrip(b"\r\n") == tag:
            return False
        return None

    def _drain_idle_done(self, tag: bytes) -> None:
        for _ in range(self._MAX_IDLE_DRAIN_LINES):
            line = self.conn.readline()
            if not line:
                raise ConnectionError("connection closed waiting for IDLE DONE")
            tagged_ok = self._is_tagged_ok(line, tag)
            if tagged_ok is True:
                return
            if tagged_ok is False:
                raise ConnectionError(f"IDLE DONE failed: {line!r}")
            if line.upper().startswith(b"* BYE"):
                raise ConnectionError(f"server closed during IDLE DONE: {line!r}")
        raise ConnectionError("IDLE DONE exceeded untagged response limit")

    def _idle_wait_readable(self, timeout: float) -> bool | None:
        """Wait up to `timeout`s for IDLE data without triggering SocketIO timeout poisoning.

        Returns True when data (or EOF) is ready to read, False on clean timeout, or None when
        the connection has no selectable file descriptor (e.g. unit-test doubles).
        """
        if hasattr(self.conn, "_readbuf"):
            if any(self.conn._readbuf):
                return True
        sock = getattr(self.conn, "sock", None)
        pending = getattr(sock, "pending", None)
        is_ssl = callable(pending)
        if is_ssl and pending() > 0:
            return True
        fileno = getattr(sock, "fileno", None)
        if not callable(fileno):
            return None
        fd = fileno()
        if not isinstance(fd, int) or fd < 0:
            return None
        # Python 3.13 imaplib buffers through io.BufferedReader (`conn.file`), which may
        # already hold bytes coalesced with "+ idling\r\n". Probe non-blockingly without
        # tripping SocketIO._timeout_occurred (only TimeoutError sets that flag).
        if not hasattr(self.conn, "_readbuf"):
            file_obj = getattr(self.conn, "file", None)
            peek = getattr(file_obj, "peek", None)
            if callable(peek):
                gettimeout = getattr(sock, "gettimeout", None)
                prev = gettimeout() if callable(gettimeout) else self.timeout
                try:
                    sock.settimeout(0.0)
                    peeked = peek(1)
                except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
                else:
                    if peeked or is_ssl:
                        return True
                finally:
                    sock.settimeout(prev)
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_READ)
            return bool(sel.select(max(0.0, timeout)))

    def idle_wait(self, timeout: float | None = None) -> bool:
        """Block until the server reports a change; True = something arrived.

        IMAP IDLE is a raw exchange (imaplib has no wrapper). We only need a wake-up signal,
        because the caller re-runs SEARCH UID afterwards — the untagged line itself is not
        parsed. A timeout returns False and the caller simply renews the IDLE.
        """
        timeout = max(0.0, float(timeout or 1500))
        woke = False
        idling = False
        conn_dead = False
        tag: bytes | None = None
        try:
            try:
                self.conn.sock.settimeout(self.timeout)
                tag = self.conn._new_tag()
                self.conn.send(tag + b" IDLE\r\n")
            except Exception:
                conn_dead = True
                raise
            saw_untagged = False
            for _ in range(self._MAX_IDLE_DRAIN_LINES):  # wait for "+ idling" (or a rejection)
                try:
                    line = self.conn.readline()
                except Exception:
                    conn_dead = True
                    raise
                if not line:
                    conn_dead = True
                    raise ConnectionError("connection closed during IDLE")
                if line.startswith(b"+"):
                    idling = True
                    break
                if self._is_tagged_ok(line, tag) is not None:
                    raise ConnectionError(f"IDLE rejected: {line!r}")
                if line.upper().startswith(b"* BYE"):
                    conn_dead = True
                    raise ConnectionError(f"server closed during IDLE: {line!r}")
                if line.startswith(b"*"):
                    saw_untagged = True
            else:
                conn_dead = True
                raise ConnectionError("IDLE continuation exceeded untagged response limit")
            if saw_untagged:
                woke = True
            else:
                ready = None
                try:
                    ready = self._idle_wait_readable(timeout)
                    if ready is False:
                        woke = False
                    else:
                        if ready is None:
                            self.conn.sock.settimeout(timeout)
                        line = self.conn.readline()      # EXISTS / EXPUNGE / FETCH, or a socket timeout
                        if not line:
                            conn_dead = True
                            raise ConnectionError("connection closed during IDLE")
                        if line.upper().startswith(b"* BYE"):
                            conn_dead = True
                            raise ConnectionError(f"server closed during IDLE: {line!r}")
                        tagged_ok = self._is_tagged_ok(line, tag)
                        if tagged_ok is True:
                            idling = False
                            woke = True
                        elif tagged_ok is False:
                            idling = False
                            conn_dead = True
                            raise ConnectionError(f"IDLE terminated by server: {line!r}")
                        else:
                            woke = True
                except (socket.timeout, TimeoutError):
                    woke = False
                    if ready is True:
                        log.warning("IDLE read timed out after socket became readable; resetting IMAP session")
                        conn_dead = True
                except Exception:
                    conn_dead = True
                    raise
        finally:
            if self.conn is not None:
                with contextlib.suppress(Exception):
                    self.conn.sock.settimeout(self.timeout)
            if conn_dead:
                self.close(force=True)
            elif idling and self.conn is not None:
                try:
                    self.conn.send(b"DONE\r\n")
                    self._drain_idle_done(tag)
                except Exception as exc:
                    log.warning("IDLE DONE failed (%s); resetting IMAP session", type(exc).__name__)
                    self.close(force=True)
            if tag is not None and self.conn is not None and hasattr(self.conn, "tagged_commands"):
                self.conn.tagged_commands.pop(tag, None)
        return woke
