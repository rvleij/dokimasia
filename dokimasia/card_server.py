"""Fase E: the localhost-only card action server.

One job: an answer link is clicked, the card is verified and applied exactly once, and the
clicker sees a small Dutch confirmation page. Bound to 127.0.0.1 by default; ``--bind``
moves the edge for publishing behind Traefik (the token stays the only auth — no login
gate in front of it: a login prompt would break every link).

**TWO PHASES — a GET never applies anything.** Link previews (Matrix/mail clients fetch
URLs automatically to build a preview) would otherwise "click" the link on the owner's
behalf, and a preview of a ``trust`` link would mark a fraudster as a trusted sender
without the operator doing anything. So:

* ``GET /c/<token>``  → verify only → a self-contained Dutch confirmation page (no JS,
  one form): the action in plain words ("Dit adres als vertrouwd markeren?"), the sender
  and the expiry date, one button. ``card_action.used_at`` stays NULL.
* ``POST /c/<token>`` → the only route that executes. The token is in the form's own
  address, so the act of forging the POST requires the token itself — CSRF buys nothing.
  The POST claims the nonce atomically, exactly once. ``trust`` applies immediately
  (a database write). ``junk`` and ``hold`` record an intent and leave
  ``applied_at`` NULL — the daemon applies the mailbox effect, even in dark mode.
  The page says the effect is queued, not that it already happened.
* ``GET /healthz``    → ``ok``; ``HEAD`` answers ``/healthz`` only, never routes/claims.
* ``GET /t3/<token>`` → verify the incident-bound registry entry, render three choices;
  ``POST /t3/<token>`` accepts one bounded form action and claims the shared nonce.

Why GET does nothing: the preview fetcher gets a 200 page that proves the link is valid
and burns nothing — after a preview, the real click still works and still applies once.

Hard edges: no directory listing, no path traversal (the handler never touches the
filesystem), no query-string actions (the query is parsed away and ignored), /c POST bodies
are drained but never parsed (the form carries no state — the token in the URL decides),
a >8 KB header/line request is rejected before routing, tokens longer than ``MAX_TOKEN_CHARS``
are rejected (a real one is far shorter), and every rejection — including oversized
requests and unknown paths — returns the same clean HTML page, never a stack trace. One
stdout line per request: action, mailbox, addr-HASH (the address itself never lands in a
log), result, remote IP. Tokens are never logged, and the edge (Traefik) runs no access
log — checked, not assumed. The card secret never passes through argv; the server takes it
from the environment or the 0600 secrets file, exactly like ``dokimasia.cards`` does.

stdlib only (http.server, argparse, urllib); psycopg2 for the database.
"""
from __future__ import annotations

import argparse
import hashlib
import contextlib
import html
import json
import os
import re
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psycopg2

from . import cards, tier3_cards, brand_candidates, decisions, decision_csrf, i18n
from . import cluster_status, decision_pages, decision_read, portal_assets, portal_pages, portal_read
from . import diagnostics_pages
from .decision_access import (
    DecisionAccess,
    ForwardAuthProvider,
    IdentityProvider,
    Permission,
    PinnedProxyIdentity,
    RateLimitError,
    SessionAuthProvider,
    _is_loopback_host_header,
    identity_provider_from_instance,
)
from .store import SCHEMA_FILE, run_schema_startup

DEFAULT_PORT = 8791
DEFAULT_BIND = "127.0.0.1"
MAX_HEADER_BYTES = 8192
MAX_TOKEN_CHARS = 512          # a real minted token is ~370 chars; anything longer is noise
MAX_TIER3_TOKEN_CHARS = 2048
MAX_TIER3_BODY_BYTES = 1024
TIER3_BODY_DEADLINE_SECONDS = 2.0
_TIER3_CHOICES = (
    ('verdict_spam', 'dit was spam'),
    ('trust', 'dit is een legitieme e-mail'),
    ('discuss', 'ik heb vragen, leg iets uit'),
)

# Sent on every response, including every rejection: public surface, never cached, never
# indexed, never framed — the Traefik edge sends the same set back for the route header.
# Use same-origin (never no-referrer) so zero Referer leaks cross-origin or on HTTPS->HTTP
# downgrades while browsers still send the real Origin header on same-origin HTML form
# POSTs (per the WHATWG Fetch Standard) and same-origin Referer for /language.
SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "same-origin"),
    ("X-Robots-Tag", "noindex"),
    ("X-Content-Type-Options", "nosniff"),
    ("Content-Security-Policy", "default-src 'none'; style-src 'self'; "
     "img-src 'self'; manifest-src 'self'; "
     "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
)

# The Dutch pages. Confirmation questions stay questions (GET applies nothing).
# Junk/hold POST headings say the effect is queued, never that it already happened.
# dark governs the daemon's own automatic decisions, not a human click.
_PAGES = {
    "confirm_trust": "Dit adres als vertrouwd markeren?",
    "confirm_junk": "Dit bericht als ongewenst registreren?",
    "confirm_hold": "Dit bericht vasthouden?",
    "confirm_investigate": "Dit bericht aanmelden voor onderzoek?",
    "confirm_dismiss": "Laat maar — niets doen?",
    "already_used": "Al gebruikt",
    "expired": "Verlopen",
    "invalid": "Ongeldig",
    "error": "Ongeldig",
}
_CONFIRM_BUTTON = "Ja, uitvoeren"

# No remote assets, scripts or tracking. Same layout for both decision stages.
CARD_CSS_PATH = "/card.css"
_CARD_CSS = '''\
:root{color-scheme:light dark;font:17px/1.55 system-ui,sans-serif}
body{margin:0;background:#edf2f7;color:#182637;padding:max(24px,env(safe-area-inset-top)) max(24px,env(safe-area-inset-right)) max(24px,env(safe-area-inset-bottom)) max(24px,env(safe-area-inset-left))}
main{max-width:780px;margin:auto;background:white;border-radius:20px;padding:28px;
box-shadow:0 8px 35px #13263a12}h1{font-size:1.7rem;line-height:1.2}
section{border:1px solid #ccd7e2;border-radius:12px;padding:18px;margin:16px 0}
input{font:inherit;font-size:16px;padding:10px 12px;border:1px solid #aebcd0;border-radius:8px;
width:100%;max-width:22rem;min-height:44px;box-sizing:border-box;background:#f8fafd;color:#182637}
button{font:inherit;font-weight:650;background:#174e76;color:white;border:0;
border-radius:8px;padding:12px 18px;min-height:44px;cursor:pointer;max-width:100%;touch-action:manipulation}
a,summary{touch-action:manipulation}
button:focus-visible,input:focus-visible{outline:3px solid #d98a00;outline-offset:3px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}
p,dd{overflow-wrap:anywhere}.muted{color:#526779}small{font-size:.9rem}
@media(prefers-color-scheme:dark){body{background:#101820;color:#e9eff5}
main{background:#1b2835}section{border-color:#526779}.muted{color:#b6c7d8}
input{background:#152030;color:#e9eff5;border-color:#435875}}
@media(max-width:540px){body{padding:max(10px,env(safe-area-inset-top)) max(10px,env(safe-area-inset-right)) max(10px,env(safe-area-inset-bottom)) max(10px,env(safe-area-inset-left))}main{padding:18px}button{width:100%}}
'''
_PAGE_CSS = f'<link rel="stylesheet" href="{CARD_CSS_PATH}">'
_PAGE_STYLE = '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">\n' + _PAGE_CSS

_INITIAL_CHOICES = (
    ('trust', 'Vertrouw deze afzender',
     'Markeert dit exacte e-mailadres als menselijk vertrouwd voor deze mailbox. '
     'Toekomstige afwijkingen van deze afzender worden stiller behandeld; dit is geen '
     'algemene domein-whitelist en geen garantie dat elke toekomstige mail veilig is. '
     'Dit verplaatst dit bericht niet en geeft geen betaling toestemming.'),
    ('junk', 'Dit is ongewenst — naar Junk',
     'Zet een opdracht voor dit bericht in de wachtrij. De maildaemon verplaatst het '
     'naar Junk; pas na een geslaagde verplaatsing volgt de bestaande spamleerroute. '
     'Op deze pagina is het bericht dus nog niet verplaatst of getraind.'),
    ('hold', 'Vasthouden',
     'Zet een markeeropdracht in de wachtrij. Het bericht blijft staan. '
     'Geen vertrouwen, verplaatsing of spamtraining.'),
    ('investigate', 'Laat dit onderzoeken',
     'Meldt dit bericht aan voor tier-3-onderzoek. Je krijgt later de bevindingen '
     'en een nieuwe keuzepagina. Dit is geen toestemming voor verplaatsen of trainen.'),
    ('dismiss', 'Laat maar — niets doen',
     'Er wordt niets verplaatst, niets gemarkeerd, niets verwijderd en niets geblokkeerd. '
     'Het mailsysteem (rspamd) leert hier niets van. Dokimasia onthoudt alleen dat dit '
     'exacte afzenderadres voor deze mailbox 90 dagen bekend is, zodat je niet telkens '
     'alleen wegens een eerste contact een kaart krijgt. Andere veiligheidschecks blijven werken. '
     'Dit is geen vertrouwen of whitelist. Weggooien blijft je eigen actie in je mailclient '
     '— Dokimasia verwijdert niets.'),
)
_TIER3_HELP = {
    'trust': 'Verwerkt je oordeel als legitiem en markeert dit exacte e-mailadres '
             'als menselijk vertrouwd binnen deze mailbox. Dat beïnvloedt toekomstige '
             'beoordelingen; geen algemene domein-whitelist, mailboxverplaatsing of betaling.',
    'verdict_spam': 'Slaat je menselijke spam-oordeel bij deze zaak op voor toekomstige '
                    'beoordelingen. Dit is geen Junk-opdracht en traint rspamd niet; '
                    'het bericht wordt door deze keuze niet verplaatst.',
    'discuss': 'Vraagt om toelichting; zaak en reputatie blijven ongewijzigd. '
               'Ook dit verbruikt dit eenmalige antwoord. Stel je vraag daarna in Matrix '
               'met het zaaknummer.',
}



_DEFAULT_DOSSIER_ROOT = Path('/dossiers')
DOSSIER_ROOT = _DEFAULT_DOSSIER_ROOT


def _dossier_root() -> Path:
    if DOSSIER_ROOT != _DEFAULT_DOSSIER_ROOT:
        return DOSSIER_ROOT
    from . import instance as _instance
    if _instance.has_explicit_instance():
        return Path(os.path.expanduser(_instance.current_instance().instance.dossier_dir))
    return DOSSIER_ROOT


def _page_label(key: str, *, lang: str | None = None) -> str:
    active = cards._effective_lang(lang)
    return str(i18n.lookup("CARD_PAGES", key, _PAGES.get(key, "Invalid"), lang=active))


def _initial_choices(lang: str | None = None) -> tuple[tuple[str, str, str], ...]:
    active = cards._effective_lang(lang)
    table = i18n.catalog(active).get("CARD_INITIAL_CHOICES") or {}
    out = []
    for action, nl_label, nl_help in _INITIAL_CHOICES:
        entry = table.get(action)
        if isinstance(entry, tuple) and len(entry) == 2:
            out.append((action, str(entry[0]), str(entry[1])))
        else:
            out.append((action, nl_label, nl_help))
    return tuple(out)


def _tier3_choices(lang: str | None = None) -> tuple[tuple[str, str, str], ...]:
    active = cards._effective_lang(lang)
    table = i18n.catalog(active).get("CARD_TIER3_CHOICES") or {}
    out = []
    for action, nl_label in _TIER3_CHOICES:
        entry = table.get(action)
        if isinstance(entry, tuple) and len(entry) == 2:
            out.append((action, str(entry[0]), str(entry[1])))
        else:
            out.append((action, nl_label, _TIER3_HELP[action]))
    return tuple(out)


def dossier_text(value):
    """Load only an incident's registered local Markdown dossier, never a URL.

    No bearer-supplied paths; reject traversal/symlink escape and bound reads.
    Inline dossiers stay inline. Missing mounts/files are explicit, not success.
    """
    active = cards._effective_lang()
    value = str(value or '')
    first = value.splitlines()[0] if value else ''
    if not first.startswith('/'):
        return value or i18n.t('card.dossier.unavailable', lang=active)
    try:
        path = Path(first)
        root = _dossier_root().resolve()
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root) or resolved.suffix != '.md':
            raise ValueError('outside dossier root')
        # O_NOFOLLOW closes the final symlink replacement race.
        fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as file:
            import stat
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise ValueError('not regular')
            data = file.read(131073)
        if len(data) > 131072:
            return i18n.t('card.dossier.too_large', lang=active)
        return data.decode('utf-8') + ('\n' + '\n'.join(value.splitlines()[1:]) if '\n' in value else '')
    except (OSError, ValueError, UnicodeError):
        return i18n.t('card.dossier.unreadable', lang=active)


def addr_hash(addr: str) -> str:
    """sha256(addr)[:12] — what a log line may show instead of the address itself."""
    return hashlib.sha256((addr or "").encode("utf-8", "surrogateescape")).hexdigest()[:12]


# --------------------------------------------------------------------------
# Fase H: the server's OWN database role — never the main PG* role
# --------------------------------------------------------------------------
CARDS_DB_USER = "dokimasia_cards"
CARDS_DB_DSN_ENV = "DOKIMASIA_CARDS_DSN"
CARDS_DB_PW_ENV = "DOKIMASIA_CARDS_PGPASSWORD"
CARDS_DB_DB_ENV = "DOKIMASIA_CARDS_PGDATABASE"
CARDS_DB_HOST_ENV = "DOKIMASIA_CARDS_PGHOST"
CARDS_DB_PORT_ENV = "DOKIMASIA_CARDS_PGPORT"
CARDS_DB_HOST = "127.0.0.1"     # the published loopback mapping (compose net: 5432)
CARDS_DB_PORT = 5433
STARTUP_DB_ATTEMPTS = 10
STARTUP_DB_RETRY_S = 2
STARTUP_DB_CONNECT_TIMEOUT_S = 3


def resolve_cards_dsn() -> str | None:
    """The DSN for the card server's least-privilege role, and nothing else.

    Precedence: ``DOKIMASIA_CARDS_DSN`` (a unit or test may hand one complete), then
    ``DOKIMASIA_CARDS_PGPASSWORD`` from the environment, then the same key from the
    0600 secrets file (the file the server already reads the card secret from). The
    role name is fixed by the deployment; the database name comes from
    ``DOKIMASIA_CARDS_PGDATABASE`` or the secrets file's ``PGDATABASE``. Host and
    port default to ``127.0.0.1:5433`` and may be overridden via
    ``DOKIMASIA_CARDS_PGHOST`` / ``DOKIMASIA_CARDS_PGPORT`` (e.g. ``postgres:5432``
    inside Docker Compose bridge networking).

    Deliberately NO fallback to the main ``PG*`` credentials: a silent fallback would
    quietly undo the least privilege this resolver exists for — an unresolvable cards
    password is a loud ``None`` and the server refuses to boot. The DSN (with the
    password inside) is never printed or logged.
    """
    from_env = os.environ.get(CARDS_DB_DSN_ENV, "").strip()
    if from_env:
        return from_env
    password = os.environ.get(CARDS_DB_PW_ENV, "").strip()
    database = os.environ.get(CARDS_DB_DB_ENV, "").strip()
    host = os.environ.get(CARDS_DB_HOST_ENV, "").strip() or CARDS_DB_HOST
    raw_port = os.environ.get(CARDS_DB_PORT_ENV, "").strip()
    if raw_port:
        if not raw_port.isdigit() or not (1 <= int(raw_port) <= 65535):
            return None
        port = int(raw_port)
    else:
        port = CARDS_DB_PORT
    if any(ch in host for ch in " \t\r\n@/?#"):
        return None
    for path in cards._secret_files():
        if not password:
            password = cards._dotenv_value(path, CARDS_DB_PW_ENV)
        if not database:
            database = cards._dotenv_value(path, "PGDATABASE")
        if password and database:
            break
    if not password or not database:
        return None
    return (f"postgresql://{CARDS_DB_USER}:{urllib.parse.quote_plus(password)}"
            f"@{host}:{port}/{urllib.parse.quote_plus(database)}")


P0_SCOPE_PATH = '/__p0/scope'
P0_ORIGIN = ''
P0_GRANTS_FILE = '/run/dokimasia-p0/grants.env'


def _normalize_origin(raw: str) -> str:
    """Return canonical lowercase scheme://host[:port] origin, stripping default ports."""
    raw_str = str(raw or '')
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_str):
        return ''
    text = raw_str.strip()
    if not text or any(c.isspace() for c in text):
        return ''
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return ''
    scheme = (parts.scheme or '').lower()
    if scheme not in ('http', 'https'):
        return ''
    if parts.username is not None or parts.password is not None:
        return ''
    host = (parts.hostname or '').lower()
    if not host:
        return ''
    if port is not None and not (1 <= port <= 65535):
        return ''
    default_port = 443 if scheme == 'https' else 80
    host_fmt = f'[{host}]' if ':' in host else host
    if port is not None and port != default_port:
        return f'{scheme}://{host_fmt}:{port}'
    return f'{scheme}://{host_fmt}'


def _active_p0_origin() -> str:
    from . import instance as _instance
    if _instance.has_explicit_instance():
        raw = _instance.current_instance().instance.public_url
        return _normalize_origin(raw) if raw else ''
    return _normalize_origin(P0_ORIGIN) if P0_ORIGIN else ''


def _portal_secure() -> bool:
    """True when portal cookies must use __Host-* + Secure (HTTPS / Tailscale / ForwardAuth)."""
    from . import instance as _instance
    if not _instance.has_explicit_instance():
        return True
    inst = _instance.current_instance()
    if inst.portal.auth_mode in ('forward_auth', 'tailscale'):
        return True
    return inst.instance.public_url.startswith('https://')


def _secret_lookup(env_name: str) -> str:
    """Resolve an env var from process environment, then instance secrets/env files."""
    name = str(env_name or '').strip()
    if not name:
        return ''
    direct = os.environ.get(name, '').strip()
    if direct:
        return direct
    for path in cards._secret_files():
        val = cards._dotenv_value(path, name)
        if val:
            return val
    from . import instance as _instance
    env_file = _instance.env_file_path()
    if env_file:
        val = cards._dotenv_value(env_file, name)
        if val:
            return val
    return ''


def _pinned_proxy_identity(acl: DecisionAccess) -> PinnedProxyIdentity:
    from . import instance as _instance
    if _instance.has_explicit_instance():
        fa = _instance.current_instance().portal.forward_auth
        return PinnedProxyIdentity(
            issuer=acl.issuer,
            provider=acl.provider,
            trusted_proxy_ips=fa.trusted_proxy_ips,
            uid_header=fa.uid_header,
        )
    return PinnedProxyIdentity(issuer=acl.issuer, provider=acl.provider)


def _configured_identity_provider(acl: DecisionAccess | None) -> IdentityProvider | None:
    if acl is None:
        return None
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        return identity_provider_from_instance(
            inst,
            acl,
            secret_resolver=cards.resolve_portal_session_secret,
            verify_secrets_resolver=cards.resolve_portal_session_keys,
            hash_lookup=_secret_lookup,
            secure=_portal_secure(),
        )
    return None


def _configured_decision_access():
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        if not inst.portal.enabled or inst.portal.auth_mode == 'disabled':
            return None
        return DecisionAccess.from_instance(
            inst,
            lookup=lambda key: cards._dotenv_value(P0_GRANTS_FILE, key) or _secret_lookup(key),
        )
    return None


class CardHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer pinned to 127.0.0.1, with the card store hooks injected.

    ``store_factory`` returns one NEW connection per request (psycopg2 by default), so
    every request gets its own transaction and the DB level stays responsible for the
    atomic one-time claim. Tests inject a sqlite3 factory and skip the DSN entirely.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, *, dsn=None, store_factory=None, ensure_schema=True, decision_access=None,
                 decision_writes=False, retire_legacy=False, identity_provider=None):
        super().__init__(addr, CardHandler)
        self.dsn = dsn
        self.decision_access = decision_access
        self.decision_writes = decision_writes
        self.retire_legacy = retire_legacy
        self.identity_provider = identity_provider

        self.store_factory = store_factory or _psycopg_factory(dsn)
        if ensure_schema and dsn is not None and store_factory is None:
            _apply_schema(dsn)


def _psycopg_factory(dsn: str):
    def factory():
        return psycopg2.connect(dsn)
    return factory


def _connect_startup(dsn: str):
    # Unlike Compose dependencies, this also runs on Docker-managed starts
    # after a host reboot. Never replay schema work or HTTP requests here.
    for failure in range(STARTUP_DB_ATTEMPTS - 1):
        try:
            return psycopg2.connect(dsn, connect_timeout=STARTUP_DB_CONNECT_TIMEOUT_S)
        except psycopg2.OperationalError:
            if failure == 0:
                print("portal: waiting for initial database connection", file=sys.stderr, flush=True)
            time.sleep(STARTUP_DB_RETRY_S)
    return psycopg2.connect(dsn, connect_timeout=STARTUP_DB_CONNECT_TIMEOUT_S)


def _apply_schema(dsn: str) -> None:
    """schema.sql once at boot, idempotently, so card_action always exists to claim.

    Skipped when card_action already exists (resolved over the connection's own
    search_path): the published service runs on a role WITHOUT CREATE (Fase H), so a
    blind re-run of the schema file would turn every boot into a privilege error. A
    missing table still runs the file — a fresh install boots on the owning role —
    and fails loudly when it cannot create it.
    """
    def apply(cur):
        cur.execute("SELECT to_regclass('card_action') IS NOT NULL")
        if not cur.fetchone()[0]:
            cur.execute(SCHEMA_FILE.read_text(encoding="utf-8"))

    conn = _connect_startup(dsn)
    try:
        conn.autocommit = True
        run_schema_startup(conn, apply)
    finally:
        conn.close()


class CardHandler(BaseHTTPRequestHandler):
    server_version = "DokimasiaCard/1.0"

    # ---------------------------------------------------------------- plumbing
    def log_message(self, format, *args):     # noqa: A002 - stdlib signature (kept); the
        pass                                  # stderr line is noise, our stdout line is _log

    def _log(self, action: str, mailbox: str, addr: str, result: str) -> None:
        try:
            remote = self.client_address[0]
        except Exception:
            remote = "-"
        print(f"action={action} mailbox={mailbox or '-'} "
              f"addr={addr_hash(addr) if addr else '-'} result={result} "
              f"remote={remote}", flush=True)

    def _page(self, heading: str, body: str | None = None, *, lang: str | None = None) -> str:
        """Small self-contained page: no JS, no external assets, no echoed input."""
        active = lang or cards._effective_lang()
        heading = html.escape(heading)
        if body is None:
            close_txt = html.escape(i18n.t("card.close_window", lang=active))
            body = f"<p>{close_txt}</p>"
        return (f"<!doctype html>\n<html lang=\"{active}\">\n<head>"
                "<meta charset=\"utf-8\">"
                f"<title>{heading}</title>{_PAGE_STYLE}</head>\n<body><main>\n"
                f"<h1>{heading}</h1>\n"
                f"{body}\n"
                "</main></body>\n</html>\n")

    def _respond(self, code: int, body: str | bytes, ctype: str = "text/html; charset=utf-8", *, headers=(),
                 confirm_script=False, diagnostics_script=False, cache_control: str | None = None) -> None:
        sanitized_headers = []
        for name, value in headers:
            if '\r' in name or '\n' in name or '\r' in value or '\n' in value:
                raise ValueError('invalid response header')
            sanitized_headers.append((
                name.replace('\r', '').replace('\n', ''),
                value.replace('\r', '').replace('\n', ''),
            ))
        raw = body if isinstance(body, (bytes, bytearray)) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for name, value in SECURITY_HEADERS:
            if cache_control is not None and name == 'Cache-Control':
                value = cache_control
            elif name == 'Content-Security-Policy':
                hashes = []
                if confirm_script:
                    hashes.append(f"'{decision_pages.CONFIRM_SCRIPT_HASH}'")
                if diagnostics_script:
                    hashes.append(f"'{diagnostics_pages.COPY_SCRIPT_HASH}'")
                if hashes:
                    value += '; script-src ' + ' '.join(hashes)
            self.send_header(name, value)
        for name, value in sanitized_headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(raw)

    def _safe_request_path(self, raw_path: str | None = None) -> str | None:
        raw = self.path if raw_path is None else raw_path
        try:
            return urllib.parse.urlparse(raw).path
        except ValueError:
            return None

    # HEAD exists for the verification ladder (`curl -sI`): /healthz → 200 with the
    # security headers and no body; every other path answers 404 WITHOUT side effects —
    # a HEAD probe must never verify a token, let alone claim it.
    def do_HEAD(self):
        self._head_only = True
        try:
            with i18n.use_language(self._request_language()):
                path = self._safe_request_path()
                if path is None:
                    self._respond(400, self._page(_page_label("invalid")))
                    self._log("head-malformed-path", "-", "", "invalid")
                    return
                if path == "/healthz":
                    self._respond(200, "ok\n", ctype="text/plain; charset=utf-8")
                    self._log("healthz", "-", "", "ok")
                    return
                self._respond(404, self._page(_page_label("invalid")))
                self._log("head-unknown-path", "-", "", "invalid")
        finally:
            self._head_only = False

    # ---------------------------------------------------------- request limits
    def parse_request(self):                  # noqa: D102 (stdlib hook)
        ok = super().parse_request()
        if not ok:
            return False
        hdr_bytes = len(self.raw_requestline or b"")
        hdr_bytes += sum(len(k) + len(v) + 4 for k, v in self.headers.items())
        if hdr_bytes > MAX_HEADER_BYTES:
            self._respond(400, self._page(_page_label("invalid", lang=self._request_language())))
            self._log("oversized", "-", "", "invalid")
            return False
        return True

    # ----------------------------------------------------------------- routing
    def _retired(self, path):
        if (path.startswith(('/c/', '/review/', '/t3/'))
                and getattr(self.server, 'retire_legacy', False)):
            self.close_connection = True
            self._respond(410, '')
            return True
        return False

    def _auth_provider(self, acl: DecisionAccess | None) -> IdentityProvider | None:
        if acl is None:
            return None
        provider = getattr(self.server, 'identity_provider', None)
        if isinstance(provider, IdentityProvider):
            return provider
        return _configured_identity_provider(acl)

    def _authenticate(self, acl: DecisionAccess | None):
        provider = self._auth_provider(acl)
        if provider is None:
            return None, None
        conn = getattr(self, 'connection', None)
        principal = provider.authenticate(conn, self.client_address, self.headers)
        return provider, principal

    def _cookie_secure(self, provider: IdentityProvider | None) -> bool:
        if isinstance(provider, SessionAuthProvider):
            return provider.secure
        return _portal_secure()

    def _origin_ok(self, *, allow_missing: bool = False) -> bool:
        from . import instance as _instance
        origins = self.headers.get_all('Origin')
        expected = _active_p0_origin()
        if expected:
            if allow_missing:
                return origins in (None, [expected], ['null'])
            return origins == [expected]
        if allow_missing and origins in (None, ['null']):
            return True
        if origins is None or len(origins) != 1:
            return False
        # For explicit LAN/loopback basic_session or local_single_user without public_url,
        # require Origin to match the request's single-valued Host header (and loopback-only for local_single_user).
        if _instance.has_explicit_instance():
            mode = _instance.current_instance().portal.auth_mode
            if mode in ('basic_session', 'local_single_user'):
                if mode == 'local_single_user' and not _is_loopback_host_header(self.headers):
                    return False
                hosts = self.headers.get_all('Host')
                if hosts and len(hosts) == 1:
                    host = hosts[0].strip()
                    if host and not any(
                        c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F or c in '/?#@'
                        for c in host
                    ):
                        scheme = 'https' if _portal_secure() else 'http'
                        host_origin = _normalize_origin(f'{scheme}://{host}')
                        return bool(host_origin) and origins == [host_origin]
        return False

    def _brand_operator(self, *, post=False):
        from . import instance as _instance
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        _provider, principal = self._authenticate(acl) if acl else (None, None)
        if acl is None or principal is None:
            self._respond(401, '')
            return False
        if _instance.has_explicit_instance():
            op_labels = _instance.current_instance().operator_labels
        else:
            op_labels = ()
        if (not any(acl.allows(principal, Permission.ANSWER_DECISIONS, op) for op in op_labels)
                or (post and not self._origin_ok(allow_missing=False))):
            self._respond(403, '')
            return False
        return True

    def _p0_scope(self, permission):
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if acl is None:
            self._respond(403, '')
            return
        _provider, principal = self._authenticate(acl)
        if principal is None:
            self._respond(401, '')
            return
        if permission is Permission.ANSWER_DECISIONS and not self._origin_ok(allow_missing=False):
            self._respond(403, '')
            return
        labels = acl.mailboxes(principal, permission)
        if not labels:
            self._respond(403, '')
            return
        self._respond(200, json.dumps({'logged_in': True, 'mailboxes': sorted(labels)}), 'application/json')

    def _portal_writable(self):
        return isinstance(self.server, CardHTTPServer) and self.server.decision_writes

    def _login_page(self, csrf_token: str, *, error: str = '') -> str:
        from . import i18n
        lang = i18n.active_language()
        err_html = f'<p role="alert">{html.escape(error)}</p>\n' if error else ''
        tok = html.escape(csrf_token, quote=True)
        return (
            f'<!doctype html>\n<html lang="{lang}">\n<head><meta charset="utf-8">'
            f'{portal_assets.APP_HEAD_META}'
            f'<title>{html.escape(i18n.t("card.login_title", lang=lang))}</title>{_PAGE_CSS}</head>\n<body><main>\n'
            f'<h1>{html.escape(i18n.t("card.login_heading", lang=lang))}</h1>\n'
            f'{err_html}'
            '<form method="post" action="/login">\n'
            f'<input type="hidden" name="csrf" value="{tok}">\n'
            f'<p><label>{html.escape(i18n.t("card.login_username", lang=lang))}<br><input name="username" autocomplete="username" required></label></p>\n'
            f'<p><label>{html.escape(i18n.t("card.login_password", lang=lang))}<br><input name="password" type="password" autocomplete="current-password" required></label></p>\n'
            f'<p><button type="submit">{html.escape(i18n.t("card.login_submit", lang=lang))}</button></p>\n'
            '</form>\n</main></body>\n</html>\n'
        )

    def _portal_login_get(self, query: str = ''):
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        provider = self._auth_provider(acl)
        if acl is None or not isinstance(provider, SessionAuthProvider):
            return self._respond(404, '')
        try:
            key = cards.resolve_portal_session_secret()
        except cards.CardError:
            return self._respond(503, self._page(i18n.t('decisions.tile.unavailable_note')))
        secure = provider.secure
        csrf_token = decision_csrf.issue_login(key)
        error = (
            i18n.t('portal.login.invalid_credentials') if query == 'failed'
            else i18n.t('portal.login.too_many_attempts') if query == 'locked' else ''
        )
        return self._respond(
            200,
            self._login_page(csrf_token, error=error),
            headers=(('Set-Cookie', decision_csrf.login_cookie_header(csrf_token, secure=secure)),),
        )

    def _portal_login_post(self):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        provider = self._auth_provider(acl)
        if acl is None or not isinstance(provider, SessionAuthProvider):
            return self._respond(404, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, self._page(i18n.t('decisions.denied_title')))
        pairs = self._bounded_form(3)
        form = dict(pairs or [])
        if len(pairs or []) != 3 or form.keys() != {'username', 'password', 'csrf'}:
            return self._respond(400, '')
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
        except cards.CardError:
            return self._respond(503, self._page(i18n.t('decisions.tile.unavailable_note')))
        secure = provider.secure
        if not decision_csrf.valid_login(keys, self.headers, form['csrf'], secure=secure):
            return self._respond(403, self._page(i18n.t('decisions.denied_title')))
        try:
            principal = provider.authenticate_credentials(
                form['username'], form['password'], peer_ip=self.client_address[0]
            )
        except RateLimitError:
            return self._respond(429, self._page(i18n.t('portal.login.too_many_title')))
        if principal is None or not acl.mailboxes(principal, Permission.READ_DECISIONS):
            csrf_token = decision_csrf.issue_login(key)
            return self._respond(
                401,
                self._login_page(csrf_token, error=i18n.t('portal.login.invalid_credentials')),
                headers=(('Set-Cookie', decision_csrf.login_cookie_header(csrf_token, secure=secure)),),
            )
        token = provider.issue_session(principal.subject)
        return self._respond(
            303,
            '',
            headers=(
                ('Location', '/'),
                ('Set-Cookie', provider.session_cookie_header(token)),
                ('Set-Cookie', decision_csrf.clear_login_cookie_header(secure=secure)),
            ),
        )

    def _portal_logout_post(self):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        provider = self._auth_provider(acl)
        if acl is None or not isinstance(provider, SessionAuthProvider):
            return self._respond(404, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, '')
        return self._respond(
            303,
            '',
            headers=(
                ('Location', '/login'),
                ('Set-Cookie', provider.clear_cookie_header()),
                ('Set-Cookie', decision_csrf.clear_cookie_header(secure=provider.secure)),
                ('Set-Cookie', decision_csrf.clear_login_cookie_header(secure=provider.secure)),
            ),
        )

    def _cookie_value(self, name: str) -> str | None:
        raw_cookie = self.headers.get('Cookie') or ''
        if not raw_cookie:
            return None
        from http.cookies import SimpleCookie
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(name)
        if morsel is None:
            return None
        return (morsel.value or '').strip()

    def _request_language(self) -> str | None:
        val = (self._cookie_value('mg_lang') or '').lower()
        return val if val in i18n.SUPPORTED else None

    def _request_mailbox_cookie(self) -> str | None:
        val = self._cookie_value('mg_mailbox') or ''
        if val and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', val):
            return val
        return None

    def _actor_id_for_principal(self, principal) -> str | None:
        if principal is None:
            return None
        try:
            keys = cards.resolve_portal_session_keys()
            if not keys:
                return None
            return decisions.actor_for(principal, keys[0])
        except Exception:
            return None

    def _load_user_prefs(self, principal, *, conn=None) -> dict[str, str | None]:
        empty: dict[str, str | None] = {'language': None, 'selected_mailbox': None}
        actor = self._actor_id_for_principal(principal)
        if not actor:
            return empty
        if conn is not None:
            return portal_read.get_user_prefs(conn, actor)
        if not isinstance(self.server, CardHTTPServer):
            return empty
        local_conn = None
        try:
            local_conn = self.server.store_factory()
            return portal_read.get_user_prefs(local_conn, actor)
        except Exception:
            return empty
        finally:
            if local_conn is not None:
                try:
                    local_conn.close()
                except Exception:
                    pass

    def _save_user_pref(self, principal, *, language=portal_read._UNSET, selected_mailbox=portal_read._UNSET) -> bool:
        actor = self._actor_id_for_principal(principal)
        if not actor or not isinstance(self.server, CardHTTPServer):
            return False
        local_conn = None
        try:
            local_conn = self.server.store_factory()
            return portal_read.set_user_pref(
                local_conn, actor, language=language, selected_mailbox=selected_mailbox,
            )
        except Exception:
            return False
        finally:
            if local_conn is not None:
                try:
                    local_conn.close()
                except Exception:
                    pass

    def _safe_same_origin_referer(self, default: str = '/', *, exclude_paths=('/language', '/mailbox-scope')) -> str:
        dest = default
        referer = (self.headers.get('Referer') or '').strip()
        if referer and '\\' not in referer and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in referer):
            try:
                parsed = urllib.parse.urlsplit(referer)
            except ValueError:
                parsed = None
            if parsed is not None:
                req_host = (self.headers.get('Host') or '').strip().lower()
                same_origin = (
                    parsed.scheme in ('', 'http', 'https')
                    and (not parsed.netloc or (bool(req_host) and parsed.netloc.lower() == req_host))
                )
                safe_path = (
                    parsed.path.startswith('/')
                    and not parsed.path.startswith('//')
                    and '\\' not in parsed.path
                    and parsed.path not in exclude_paths
                )
                if same_origin and safe_path:
                    candidate = parsed.path + (f'?{parsed.query}' if parsed.query else '')
                    if not any(ord(c) < 0x20 or ord(c) == 0x7F for c in candidate):
                        dest = candidate
        return dest

    def _same_origin_nav_ok(self) -> bool:
        """Verify same-origin navigation via Fetch Metadata and strict same-origin Referer."""
        sfs = (self.headers.get('Sec-Fetch-Site') or '').strip().lower()
        if sfs and sfs != 'same-origin':
            return False
        return bool(self._safe_same_origin_referer(default=''))

    def _apply_mailbox_scope(self, provider, principal, labels, raw_mb: str):
        if len(labels) > 1 and raw_mb in labels:
            target = raw_mb
        elif raw_mb == '' or (raw_mb == 'all' and 'all' not in labels):
            target = ''
        else:
            return self._respond(404, '')
        self._save_user_pref(principal, selected_mailbox=target)
        raw_dest = self._safe_same_origin_referer(default='/')
        parsed = urllib.parse.urlsplit(raw_dest)
        if parsed.path.startswith('/decisions/') or parsed.path.startswith('/mailbox/'):
            dest = '/'
        else:
            q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            q_dict = dict(q_pairs)
            if parsed.path == '/' and q_dict.get('weergave') == 'mail':
                kept = [('weergave', 'mailstroom')]
                for k in ('oordeel', 'q', 'toon'):
                    if q_dict.get(k):
                        kept.append((k, q_dict[k]))
                dest = '/?' + urllib.parse.urlencode(kept)
            else:
                kept = [(k, v) for k, v in q_pairs if k not in ('mailbox', 'pagina') and v != '']
                dest = parsed.path + (('?' + urllib.parse.urlencode(kept)) if kept else '')
        secure_attr = '; Secure' if self._cookie_secure(provider) else ''
        if target:
            cookie = f'mg_mailbox={target}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000{secure_attr}'
        else:
            cookie = f'mg_mailbox=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}'
        return self._respond(303, '', headers=(('Location', dest), ('Set-Cookie', cookie)))

    def _portal_set_language(self, query: str):
        params = dict(urllib.parse.parse_qsl(query, keep_blank_values=False))
        raw_lang = (params.get('lang') or '').strip().lower()
        valid_lang = raw_lang in i18n.SUPPORTED
        lang = next((s for s in i18n.SUPPORTED if s == raw_lang), i18n.active_language())
        provider = None
        if isinstance(self.server, CardHTTPServer) and self.server.decision_access is not None:
            provider = self._auth_provider(self.server.decision_access)
            if valid_lang and self._same_origin_nav_ok():
                provider, principal = self._authenticate(self.server.decision_access)
                if principal is not None:
                    self._save_user_pref(principal, language=lang)
        dest = self._safe_same_origin_referer(default='/')
        secure = self._cookie_secure(provider) if provider is not None else _portal_secure()
        secure_attr = '; Secure' if secure else ''
        cookie = f'mg_lang={lang}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000{secure_attr}'
        return self._respond(303, '', headers=(('Location', dest), ('Set-Cookie', cookie)))

    def _portal_set_language_post(self):
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, '')
        pairs = self._bounded_form(2)
        if pairs is None:
            return self._respond(400, '')
        params = dict(pairs)
        if len(pairs) != len(params) or set(params) != {'lang'}:
            return self._respond(400, '')
        raw_lang = (params.get('lang') or '').strip().lower()
        if raw_lang not in i18n.SUPPORTED:
            return self._respond(400, '')
        provider = None
        if isinstance(self.server, CardHTTPServer) and self.server.decision_access is not None:
            provider, principal = self._authenticate(self.server.decision_access)
            if principal is not None:
                self._save_user_pref(principal, language=raw_lang)
        dest = self._safe_same_origin_referer(default='/')
        secure = self._cookie_secure(provider) if provider is not None else _portal_secure()
        secure_attr = '; Secure' if secure else ''
        cookie = f'mg_lang={raw_lang}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000{secure_attr}'
        return self._respond(303, '', headers=(('Location', dest), ('Set-Cookie', cookie)))

    def _portal_set_mailbox_scope(self, query: str):
        server = self.server
        if not isinstance(server, CardHTTPServer) or server.decision_access is None:
            return self._respond(404, '')
        if not self._same_origin_nav_ok():
            return self._respond(403, '')
        acl = server.decision_access
        provider, principal = self._authenticate(acl)
        if principal is None:
            if provider is not None and provider.allows_login_page:
                return self._respond(303, '', headers=(('Location', '/login'),))
            return self._respond(401, '')
        labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        if not labels:
            return self._respond(404, '')
        try:
            pairs = urllib.parse.parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=2)
        except ValueError:
            return self._respond(404, '')
        params = dict(pairs)
        if len(pairs) != len(params) or set(params) != {'mailbox'}:
            return self._respond(404, '')
        return self._apply_mailbox_scope(provider, principal, labels, (params.get('mailbox') or '').strip())

    def _portal_set_mailbox_scope_post(self):
        server = self.server
        if not isinstance(server, CardHTTPServer) or server.decision_access is None:
            return self._respond(404, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, '')
        acl = server.decision_access
        provider, principal = self._authenticate(acl)
        if principal is None:
            if provider is not None and provider.allows_login_page:
                return self._respond(303, '', headers=(('Location', '/login'),))
            return self._respond(401, '')
        labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        if not labels:
            return self._respond(404, '')
        pairs = self._bounded_form(2)
        if pairs is None:
            return self._respond(400, '')
        params = dict(pairs)
        if len(pairs) != len(params) or set(params) != {'mailbox'}:
            return self._respond(400, '')
        return self._apply_mailbox_scope(provider, principal, labels, (params.get('mailbox') or '').strip())

    def do_GET(self):
        with i18n.use_language(self._request_language()):
            return self._dispatch_get()

    def _dispatch_get(self):
        path, sep, query = self.path.partition('?')
        if path in (decision_pages.PORTAL_CSS_PATH, CARD_CSS_PATH):
            if sep:
                self._respond(404, self._page(_page_label("invalid")))
                return
            css_body = decision_pages.STYLE if path == decision_pages.PORTAL_CSS_PATH else _CARD_CSS
            return self._respond(
                200,
                css_body,
                'text/css; charset=utf-8',
                cache_control=portal_assets.STATIC_CACHE_CONTROL,
            )
        static_asset = portal_assets.STATIC_ASSETS.get(path)
        if static_asset is not None:
            if sep:
                self._respond(404, self._page(_page_label("invalid")))
                return
            payload, ctype = static_asset
            return self._respond(
                200,
                payload,
                ctype,
                cache_control=portal_assets.STATIC_CACHE_CONTROL,
            )
        if path == '/language':
            return self._portal_set_language(query)
        if path == '/mailbox-scope':
            return self._portal_set_mailbox_scope(query)
        if path == '/login':
            return self._portal_login_get(query)
        if path == '/':
            return self._portal_get(query)
        if path == decision_pages.CONFIRM_SCRIPT_PATH and not sep:
            return self._respond(200, decision_pages.CONFIRM_SCRIPT, 'text/javascript; charset=utf-8')
        match = re.fullmatch(r'/decisions/([1-9][0-9]{0,18})', path)
        if match:
            return self._portal_get(query, int(match[1]))
        rec_match = re.fullmatch(r'/mailbox/([A-Za-z0-9._-]{1,64})/recovery', path)
        if rec_match:
            return self._portal_recovery_get(rec_match[1], query)
        path = self._safe_request_path()   # preserve legacy route parsing
        if path is None:
            self._respond(400, self._page(_page_label("invalid")))
            self._log("get-malformed-path", "-", "", "invalid")
            return
        if self._retired(path):
            return
        if path == P0_SCOPE_PATH:
            return self._p0_scope(Permission.READ_DECISIONS)
        if path.startswith('/review/'):
            self._decision_request(path[8:])
            return
        if path.startswith('/brand/'):
            if self._brand_operator():
                self._brand_request(path[7:])
            return
        if path.startswith('/t3/') and len(path) > 4:
            self._tier3_request(path[4:])
            return
        if path == "/healthz":
            self._respond(200, "ok\n", ctype="text/plain; charset=utf-8")
            self._log("healthz", "-", "", "ok")
            return
        if path.startswith("/c/") and len(path) > 3:   # and never used for anything else
            self._confirm_card(path[3:])               # GET proves, never applies
            return
        self._respond(404, self._page(_page_label("invalid")))
        self._log("unknown-path", "-", "", "invalid")

    def do_POST(self):
        with i18n.use_language(self._request_language()):
            return self._dispatch_post()

    def _dispatch_post(self):
        path = self._safe_request_path()   # the query string is dropped
        if path is None:
            self._respond(400, self._page(_page_label("invalid")))
            self._log("post-malformed-path", "-", "", "invalid")
            return
        if path == '/login':
            return self._portal_login_post()
        if path == '/logout':
            return self._portal_logout_post()
        if path == '/language':
            return self._portal_set_language_post()
        if path == '/mailbox-scope':
            return self._portal_set_mailbox_scope_post()
        if self._retired(path):
            return
        match = re.fullmatch(r'/decisions/([1-9][0-9]{0,18})/answer', self.path)
        if match:
            return self._portal_answer(int(match[1]))
        inv_match = re.fullmatch(r'/decisions/([1-9][0-9]{0,18})/investigate', self.path)
        if inv_match:
            return self._portal_deep_investigate(int(inv_match[1]))
        sw_match = re.fullmatch(r'/sent-watch/([1-9][0-9]{0,18})/dismiss', self.path)
        if sw_match:
            return self._portal_dismiss_sent_watch(int(sw_match[1]))
        iban_match = re.fullmatch(r'/iban-receipts/([1-9][0-9]{0,18})', self.path)
        if iban_match:
            return self._portal_iban_receipt(int(iban_match[1]))
        if path == '/payment-anchors/manage':
            return self._portal_manage_payment_anchor()
        lh_revoke_match = re.fullmatch(r'/trusted-link-hosts/([1-9][0-9]{0,18})/revoke', self.path)
        if lh_revoke_match:
            return self._portal_revoke_trust('link_host', int(lh_revoke_match[1]))
        sd_revoke_match = re.fullmatch(r'/trusted-sister-domains/([1-9][0-9]{0,18})/revoke', self.path)
        if sd_revoke_match:
            return self._portal_revoke_trust('sister_domain', int(sd_revoke_match[1]))
        cf_match = re.fullmatch(r'/context-folders/([1-9][0-9]{0,18})/action', self.path)
        if cf_match:
            return self._portal_context_folder_action(int(cf_match[1]))
        catchup_match = re.fullmatch(r'/catchup/([A-Za-z0-9._-]{1,64})', self.path)
        if catchup_match:
            return self._portal_catchup_command(catchup_match[1])
        wp_match = re.fullmatch(r'/mailbox/([A-Za-z0-9._-]{1,64})/write-policy', self.path)
        if wp_match:
            return self._portal_write_policy(wp_match[1])
        rec_post_match = re.fullmatch(r'/mailbox/([A-Za-z0-9._-]{1,64})/recovery', self.path)
        if rec_post_match:
            return self._portal_recovery_post(rec_post_match[1])
        if path == P0_SCOPE_PATH:
            self.close_connection = True
            return self._p0_scope(Permission.ANSWER_DECISIONS)
        if path.startswith('/review/'):
            action = self._tier3_action(choices=cards.ACTIONS)
            if action is not None:
                self._decision_request(path[8:], action)
            return
        if path.startswith('/brand/'):
            if not self._brand_operator(post=True):
                self.close_connection = True
                return
            action = self._tier3_action(choices=('approve', 'reject'))
            if action is not None:
                self._brand_request(path[7:], action)
            return
        if path.startswith('/t3/') and len(path) > 4:
            action = self._tier3_action()
            if action is not None:
                self._tier3_request(path[4:], action)
            return
        if path.startswith("/c/") and len(path) > 3:
            self._drain_post_body()
            self._apply_card(path[3:])                 # POST is the only executor
            return
        self._respond(404, self._page(_page_label("invalid")))
        self._log("unknown-post", "-", "", "invalid")

    def _drain_post_body(self) -> None:
        """Read and discard the form body (never parsed — the URL token decides)."""
        try:
            remaining = int(self.headers.get("Content-Length") or 0)
        except (ValueError, TypeError):
            remaining = 0
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 4096))
            if not chunk:
                break
            remaining -= len(chunk)

    def _choice_form(self, route, token, choices, *, lang: str | None = None):
        active = lang or cards._effective_lang()
        return (f'<form method="post" action="/{route}/{html.escape(token, quote=True)}">'
                + ''.join('<section><h2>' + html.escape(label) + '</h2><p>'
                          + html.escape(help_text) + '</p><button type="submit" '
                          + f'name="action" value="{action}">'
                          + html.escape(label) + '</button></section>'
                          for action, label, help_text in choices)
                + f'</form><p class="muted">{html.escape(i18n.t("card.review.footer_note", lang=active))}</p>')

    def _decision_request(self, token, action=None):
        res = cards.verify_decision(token)
        if not res.get('ok'):
            self._reject(res)
            return
        if res.get('needs_context'):
            conn = None
            try:
                conn = self.server.store_factory()
                res = cards.verify_decision(token, store=conn)
            except Exception:
                self._respond(500, self._page(i18n.lookup('CARD_PAGES', 'invalid', 'Invalid')))
                return
            finally:
                if conn is not None:
                    conn.close()
            if not res.get('ok'):
                self._reject(res)
                return
        if action is None:
            deadline = time.strftime('%d-%m-%Y %H:%M UTC', time.gmtime(res['exp']))
            content = (f'<p>{html.escape(i18n.t("card.tier3.mailbox"))}: {html.escape(res["mailbox"])}</p>'
                       f'<p>{html.escape(i18n.t("card.tier3.sender"))}: {html.escape(res["addr"])}</p>'
                       f'<h2>{html.escape(i18n.t("card.review.why_heading"))}</h2><pre>'
                       + html.escape(cards.notice_context(res['text'])) + '</pre>'
                       + f'<p class="muted">{html.escape(i18n.t("card.review.valid_until", deadline=deadline))}</p>'
                       + self._choice_form('review', token, _initial_choices()))
            self._respond(200, self._page(i18n.t('card.review.page_title'), content))
            self._log('review', res['mailbox'], res['addr'], 'view')
            return
        if action not in cards.ACTION_SET:
            self._respond(400, self._page(_page_label('invalid')))
            return
        conn = None
        try:
            conn = self.server.store_factory()
            result = cards.apply(dict(res, action=action), conn,
                                 remote=self.client_address[0])
            code = 409 if result == 'already_used' else 200
            heading = (
                i18n.t('card.review.already_used', lang=cards._effective_lang())
                if code == 409 else cards.receipt_text(result, res, conn)
            )
        except Exception:
            code, heading = 500, _page_label('error')
        finally:
            if conn is not None:
                conn.close()
        self._respond(code, self._page(heading))
        self._log('review', res['mailbox'], res['addr'], str(code))

    # ---------------------------------------------------------------- tier-3
    def _tier3_action(self, choices=None) -> str | None:
        """One bounded URL-encoded choice, never incident identity from the body.

        Reject ambiguous framing before opening a connection. read1 plus a
        monotonic deadline bounds even a client dripping bytes below the timeout.
        """
        pairs = self._bounded_form(1)
        if (pairs and len(pairs) == 1 and pairs[0][0] == 'action'
                and pairs[0][1] in (choices or {choice[0] for choice in _TIER3_CHOICES})):
            return pairs[0][1]
        self._respond(400, self._page(_page_label('invalid')))
        self._log('tier3-form', '-', '', 'invalid')
        return None

    def _bounded_form(self, max_fields):
        self.close_connection = True
        try:
            lengths = self.headers.get_all('Content-Length', [])
            ctypes = self.headers.get_all('Content-Type', [])
            if (self.headers.get_all('Transfer-Encoding')
                    or len(lengths) != 1 or len(ctypes) != 1
                    or not re.fullmatch(r'[0-9]{1,4}', lengths[0])
                    or not 0 < int(lengths[0]) <= MAX_TIER3_BODY_BYTES
                    or not re.fullmatch(
                        r'application/x-www-form-urlencoded(?:\s*;\s*charset=(?:utf-8|"utf-8"))?\s*',
                        ctypes[0], flags=re.IGNORECASE)):
                raise ValueError('invalid form framing')
            remaining = int(lengths[0])
            deadline = time.monotonic() + TIER3_BODY_DEADLINE_SECONDS
            chunks = []
            previous_timeout = self.connection.gettimeout()
            try:
                while remaining:
                    budget = deadline - time.monotonic()
                    if budget <= 0:
                        raise ValueError('form deadline')
                    self.connection.settimeout(budget)
                    chunk = self.rfile.read1(remaining)
                    if not chunk:
                        raise ValueError('short form')
                    chunks.append(chunk)
                    remaining -= len(chunk)
            finally:
                self.connection.settimeout(previous_timeout)
            body = b''.join(chunks).decode('ascii')
            if re.fullmatch(r'(?:[^%]|%[0-9a-fA-F]{2})*', body) is None:
                raise ValueError('invalid form encoding')
            return urllib.parse.parse_qsl(body, keep_blank_values=True,
                                          strict_parsing=True, errors='strict', max_num_fields=max_fields)
        except (ValueError, UnicodeError, OSError):
            return None

    def _is_portal_operator(self, acl, principal, labels) -> bool:
        from . import instance as _instance
        if _instance.has_explicit_instance():
            inst = _instance.current_instance()
            op_labels = inst.operator_labels
            if op_labels:
                return any(acl.allows(principal, Permission.READ_DECISIONS, op) for op in op_labels)
            return bool(inst.mailbox_labels) and set(inst.mailbox_labels).issubset(set(labels))
        return False

    CATCHUP_NOTICES = frozenset({
        'catchup_started', 'catchup_paused', 'catchup_resumed', 'catchup_cancelled',
        'catchup_dismissed', 'catchup_probed', 'catchup_not_ready',
        'catchup_already_running', 'catchup_not_running', 'catchup_not_paused',
        'catchup_not_active', 'catchup_not_dismissable',
    })

    def _can_manage_catchup(self, acl, principal, labels) -> bool:
        return bool(
            self._portal_writable()
            and acl is not None
            and principal is not None
            and self._is_portal_operator(acl, principal, labels)
            and acl.mailboxes(principal, Permission.ANSWER_DECISIONS)
        )

    def _portal_catchup_command(self, label: str):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=True):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(7)
        form = dict(pairs or [])
        allowed_fields = {'csrf', 'command', 'scope', 'batch_size', 'apply_actions', 'return_to', 'selected'}
        if (not pairs or len(pairs) != len(form)
                or not {'csrf', 'command'}.issubset(form.keys())
                or set(form.keys()) - allowed_fields):
            return self._respond(400, '')
        cmd = form['command'].strip().lower()
        if cmd not in portal_read.CATCHUP_COMMANDS:
            return self._respond(400, '')
        raw_scope = form.get('scope', '').strip().lower()
        if cmd == 'start':
            if raw_scope not in portal_read.CATCHUP_SCOPES:
                return self._respond(400, '')
            scope = raw_scope
        else:
            if raw_scope:
                return self._respond(400, '')
            scope = None
        raw_batch = form.get('batch_size', '').strip()
        if raw_batch:
            if not raw_batch.isdigit() or int(raw_batch) not in portal_read.CATCHUP_BATCH_SIZES:
                return self._respond(400, '')
            batch_size = int(raw_batch)
        else:
            batch_size = None
        raw_apply = form.get('apply_actions', '')
        if cmd != 'start':
            if raw_apply:
                return self._respond(400, '')
            apply_actions = None
        else:
            if raw_apply == '1':
                apply_actions = True
            elif raw_apply in ('', '0'):
                apply_actions = False
            else:
                return self._respond(400, '')

        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
            if (not self._is_portal_operator(acl, principal, read_labels)
                    or label not in read_labels
                    or not acl.allows(principal, Permission.ANSWER_DECISIONS, label)):
                return self._respond(403, '')
            from . import instance as _instance
            try:
                mailbox = _instance.current_instance().address_for(label)
            except (KeyError, RuntimeError):
                return self._respond(404, '')
            if not mailbox:
                return self._respond(404, '')
            actor = decisions.actor_for(principal, key)
            conn = self.server.store_factory()
            result = portal_read.execute_catchup_command(
                conn,
                mailbox=mailbox,
                command=cmd,
                scope=scope,
                batch_size=batch_size,
                apply_actions=apply_actions,
                actor=actor,
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/">{html.escape(i18n.t("nav.overview"))}</a></p>'))
        finally:
            if conn is not None:
                conn.close()

        notice_key = f'catchup_{result}'
        if notice_key not in self.CATCHUP_NOTICES:
            return self._respond(400, '')
        return_to = form.get('return_to', '').strip().lower()
        sel = form.get('selected', '').strip()
        params = []
        if return_to == 'leren':
            params.append('weergave=leren')
        if sel and len(read_labels) > 1 and sel in read_labels:
            params.append(f'mailbox={urllib.parse.quote(sel, safe="")}')
        params.append(f'melding={notice_key}')
        loc = '/?' + '&'.join(params)
        return self._respond(303, '', headers=(('Location', loc),))

    WRITE_POLICY_NOTICES = frozenset({
        'write_policy_paused', 'write_policy_resumed', 'write_policy_blocked_uncertain',
        'write_policy_uncertain_set_changed', 'write_policy_review_expired',
        'write_policy_confirm_required', 'write_policy_busy',
    })

    def _portal_write_policy(self, label: str):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(4)
        form = dict(pairs or [])
        allowed_fields = {'csrf', 'command', 'selected', 'return_to'}
        if (not pairs or len(pairs) != len(form)
                or not {'csrf', 'command'}.issubset(form.keys())
                or set(form.keys()) - allowed_fields):
            return self._respond(400, '')
        cmd = form['command'].strip().lower()
        return_to = form.get('return_to', '').strip().lower()
        if cmd not in portal_read.WRITE_POLICY_COMMANDS or return_to not in {'', 'overview', 'leren', 'status'}:
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
            required_perm = Permission.ANSWER_DECISIONS if cmd == 'pause' else Permission.MANAGE_WRITES
            if label not in read_labels or not acl.allows(principal, required_perm, label):
                return self._respond(403, '')
            from . import instance as _instance
            try:
                mailbox = _instance.current_instance().address_for(label)
            except (KeyError, RuntimeError):
                return self._respond(404, '')
            if not mailbox:
                return self._respond(404, '')
            actor = decisions.actor_for(principal, key)
            conn = self.server.store_factory()
            result = portal_read.execute_mailbox_write_pause(
                conn, mailbox=mailbox, command=cmd, actor=actor,
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/">{html.escape(i18n.t("nav.overview"))}</a></p>'))
        finally:
            if conn is not None:
                conn.close()
        notice_key = {
            'paused': 'write_policy_paused',
            'resumed': 'write_policy_resumed',
            'blocked_uncertain': 'write_policy_blocked_uncertain',
            'uncertain_set_changed': 'write_policy_uncertain_set_changed',
            'busy': 'write_policy_busy',
        }.get(result)
        if not notice_key:
            return self._respond(400, '')
        sel = form.get('selected', '').strip()
        if result == 'blocked_uncertain':
            rec_params = [f'melding={notice_key}']
            if sel and len(read_labels) > 1 and sel in read_labels:
                rec_params.append(f'mailbox={urllib.parse.quote(sel, safe="")}')
            if return_to in ('leren', 'status'):
                rec_params.append(f'return_to={return_to}')
            loc = f'/mailbox/{urllib.parse.quote(label, safe="")}/recovery?' + '&'.join(rec_params)
            return self._respond(303, '', headers=(('Location', loc),))
        params = []
        if return_to in ('leren', 'status'):
            params.append(f'weergave={return_to}')
        if sel and len(read_labels) > 1 and sel in read_labels:
            params.append(f'mailbox={urllib.parse.quote(sel, safe="")}')
        params.append(f'melding={notice_key}')
        loc = '/?' + '&'.join(params)
        return self._respond(303, '', headers=(('Location', loc),))

    def _portal_recovery_get(self, label: str, query: str):
        server = self.server
        if not isinstance(server, CardHTTPServer):
            return self._respond(404, '')
        acl = server.decision_access
        if acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            if provider is not None and provider.allows_login_page:
                return self._respond(303, '', headers=(('Location', '/login'),))
            return self._respond(401, '')
        read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        if label not in read_labels or not acl.allows(principal, Permission.MANAGE_WRITES, label):
            return self._respond(403, '')
        from . import instance as _instance
        try:
            mailbox = _instance.current_instance().address_for(label)
        except (KeyError, RuntimeError):
            return self._respond(404, '')
        if not mailbox:
            return self._respond(404, '')
        qs = urllib.parse.parse_qs(query, keep_blank_values=False)
        notice = (qs.get('melding') or [''])[0].strip()
        if notice not in self.WRITE_POLICY_NOTICES:
            notice = ''
        selected = (qs.get('mailbox') or [''])[0].strip()
        if selected not in read_labels:
            selected = ''
        return_to = (qs.get('return_to') or [''])[0].strip().lower()
        if return_to not in ('', 'overview', 'leren', 'status'):
            return_to = ''
        is_operator = self._is_portal_operator(acl, principal, read_labels)
        conn = None
        headers = []
        try:
            keys = cards.resolve_portal_session_keys()
            csrf_token = decision_csrf.current(
                keys, principal, self.headers, secure=self._cookie_secure(provider)
            )
            if not csrf_token:
                csrf_token = decision_csrf.issue(keys[0], principal)
                headers.append((
                    'Set-Cookie',
                    decision_csrf.cookie_header(csrf_token, secure=self._cookie_secure(provider)),
                ))
            conn = server.store_factory()
            recovery = portal_read.mailbox_recovery_view(conn, mailbox)
            if recovery is None:
                return self._respond(404, '')
            review_token = ''
            if (
                int(recovery.get('uncertain_count') or 0) > 0
                and not recovery.get('exceeds_limit')
                and recovery.get('state_digest')
            ):
                review_token = decision_csrf.mint_recovery_token(
                    keys,
                    principal=principal,
                    mailbox=mailbox,
                    policy_id=int(recovery['policy_id']),
                    count=int(recovery['uncertain_count']),
                    state_digest=str(recovery['state_digest']),
                )
            prefs = self._load_user_prefs(principal, conn=conn)
            eff_lang = prefs.get('language') or self._request_language()
            if not selected:
                pref_mb = prefs.get('selected_mailbox')
                if pref_mb is None:
                    pref_mb = self._request_mailbox_cookie() or ''
                if len(read_labels) > 1 and pref_mb in read_labels:
                    selected = pref_mb
            with i18n.use_language(eff_lang), decision_pages.use_portal_context(
                show_status=is_operator, labels=read_labels,
            ):
                body = decision_pages.mailbox_recovery_page(
                    recovery,
                    mb_label=label,
                    csrf_token=csrf_token,
                    review_token=review_token,
                    notice=notice,
                    selected=selected,
                    return_to=return_to,
                )
            return self._respond(200, body, headers=headers)
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/">{html.escape(i18n.t("nav.overview"))}</a></p>'))
        finally:
            if conn is not None:
                conn.close()

    def _portal_recovery_post(self, label: str):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(5)
        form = dict(pairs or [])
        allowed_fields = {'csrf', 'review_token', 'confirm_reviewed', 'selected', 'return_to'}
        if (not pairs or len(pairs) != len(form)
                or not {'csrf', 'review_token'}.issubset(form.keys())
                or set(form.keys()) - allowed_fields):
            return self._respond(400, '')
        return_to = form.get('return_to', '').strip().lower()
        if return_to not in {'', 'overview', 'leren', 'status'}:
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
            if label not in read_labels or not acl.allows(principal, Permission.MANAGE_WRITES, label):
                return self._respond(403, '')
            from . import instance as _instance
            try:
                mailbox = _instance.current_instance().address_for(label)
            except (KeyError, RuntimeError):
                return self._respond(404, '')
            if not mailbox:
                return self._respond(404, '')

            sel = form.get('selected', '').strip()

            def _recovery_redirect(notice_key: str):
                rec_params = [f'melding={notice_key}']
                if sel and len(read_labels) > 1 and sel in read_labels:
                    rec_params.append(f'mailbox={urllib.parse.quote(sel, safe="")}')
                if return_to in ('leren', 'status'):
                    rec_params.append(f'return_to={return_to}')
                loc = f'/mailbox/{urllib.parse.quote(label, safe="")}/recovery?' + '&'.join(rec_params)
                return self._respond(303, '', headers=(('Location', loc),))

            if form.get('confirm_reviewed', '').strip() != '1':
                return _recovery_redirect('write_policy_confirm_required')

            tok_status, tok_data = decision_csrf.verify_recovery_token(
                keys,
                form['review_token'],
                principal=principal,
                mailbox=mailbox,
            )
            if tok_status != 'ok' or tok_data is None:
                return _recovery_redirect('write_policy_review_expired')

            actor = decisions.actor_for(principal, key)
            conn = self.server.store_factory()
            result = portal_read.execute_mailbox_recovery_ack(
                conn,
                mailbox=mailbox,
                actor=actor,
                policy_id=int(tok_data['policy_id']),
                count=int(tok_data['count']),
                state_digest=str(tok_data['state_digest']),
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/">{html.escape(i18n.t("nav.overview"))}</a></p>'))
        finally:
            if conn is not None:
                conn.close()

        if result == 'resumed':
            params = []
            if return_to in ('leren', 'status'):
                params.append(f'weergave={return_to}')
            if sel and len(read_labels) > 1 and sel in read_labels:
                params.append(f'mailbox={urllib.parse.quote(sel, safe="")}')
            params.append('melding=write_policy_resumed')
            loc = '/?' + '&'.join(params)
            return self._respond(303, '', headers=(('Location', loc),))

        notice_key = {
            'blocked_uncertain': 'write_policy_blocked_uncertain',
            'uncertain_set_changed': 'write_policy_uncertain_set_changed',
            'busy': 'write_policy_busy',
        }.get(result)
        if not notice_key:
            return self._respond(400, '')
        return _recovery_redirect(notice_key)

    def _portal_get(self, query, decision_id=None):
        server = self.server
        if not isinstance(server, CardHTTPServer):
            return self._respond(404, '')
        acl = server.decision_access
        if acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            if provider is not None and provider.allows_login_page:
                return self._respond(303, '', headers=(('Location', '/login'),))
            return self._respond(401, '')
        labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        if not labels or (decision_id is not None and decision_id > decisions.MAX_ID):
            return self._respond(404, '')
        is_operator = self._is_portal_operator(acl, principal, labels)
        prefs = self._load_user_prefs(principal)
        eff_lang = prefs.get('language') or self._request_language()
        pref_mb = prefs.get('selected_mailbox')
        if pref_mb is None:
            pref_mb = self._request_mailbox_cookie() or ''
        if len(labels) <= 1 or pref_mb not in labels:
            pref_mb = ''
        with i18n.use_language(eff_lang), decision_pages.use_portal_context(
            show_status=is_operator, labels=labels,
        ):
            return self._portal_get_authed(
                server, acl, provider, principal, labels, is_operator, query, decision_id,
                pref_mailbox=pref_mb,
            )

    def _portal_get_authed(
        self, server, acl, provider, principal, labels, is_operator, query, decision_id=None,
        *, pref_mailbox: str = '',
    ):
        selected = pref_mailbox
        if decision_id is None and query.startswith('weergave='):
            try:
                pairs = urllib.parse.parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=12)
                filters = dict(pairs)
                view = filters.get('weergave', '')
                if view == 'mail':
                    mail_mb = filters.get('mailbox', '')
                    if len(pairs) != len(filters) or (mail_mb and mail_mb not in labels):
                        return self._respond(404, '')
                    selected = pref_mailbox
                else:
                    if 'mailbox' in filters:
                        selected = filters.get('mailbox', '')
                    else:
                        selected = pref_mailbox
                    if len(pairs) != len(filters) or (selected and selected not in labels):
                        return self._respond(404, '')
                scoped = [selected] if selected else labels
                if view == 'status':
                    melding = filters.get('melding', '')
                    if (set(filters) - {'weergave', 'mailbox', 'case', 'melding'}
                            or (melding and melding not in self.WRITE_POLICY_NOTICES)):
                        return self._respond(404, '')
                    if not is_operator:
                        return self._respond(
                            403,
                            decision_pages.page(
                                i18n.t('status.denied_title'),
                                f'<section class="panel"><p>{html.escape(i18n.t("status.denied_body"))}</p></section>',
                                selected=selected,
                                show_status=False,
                            ),
                        )
                    if 'case' in filters:
                        reference = filters['case'].strip().upper()
                        if not re.fullmatch(r'(?:M-|#)?[1-9][0-9]{0,18}', reference):
                            return self._respond(400, portal_pages.status_case_report(selected, '', None, invalid=True))
                        from . import diagnostics
                        with contextlib.closing(server.store_factory()) as conn:
                            analysis = diagnostics.lookup(conn, scoped, reference)
                        return self._respond(
                            200, portal_pages.status_case_report(selected, reference, analysis),
                            diagnostics_script=diagnostics_pages.has_report(analysis),
                        )
                    with contextlib.closing(server.store_factory()) as conn:
                        data = cluster_status.build_status_snapshot(conn, labels)
                        mb_rows = data.get('mailboxes') or []
                        scope_addrs = [str(r.get('mailbox') or '') for r in mb_rows if r.get('mailbox')]
                        action_rows: list[dict] = []
                        if scope_addrs:
                            try:
                                from psycopg2.extras import RealDictCursor
                                with conn.cursor(cursor_factory=RealDictCursor) as acur:
                                    action_rows = portal_read._mailbox_action_status_rows(acur, scope_addrs)
                            except Exception:
                                action_rows = []
                        action_by_mb = {str(r.get('mailbox') or ''): r for r in action_rows}
                        for r in mb_rows:
                            r['action_status'] = action_by_mb.get(str(r.get('mailbox') or ''))
                        data['mailbox_action_status'] = action_rows
                    status_headers = ()
                    status_csrf = ''
                    status_writable: set[str] = set()
                    status_write_manageable: set[str] = set()
                    if self._portal_writable() and data.get('mailbox_action_status'):
                        writable_labels = acl.mailboxes(principal, Permission.ANSWER_DECISIONS)
                        manageable_labels = acl.mailboxes(principal, Permission.MANAGE_WRITES)
                        if writable_labels or manageable_labels:
                            from . import instance as _instance
                            status_writable = {a.lower() for a in _instance.scope_addresses(writable_labels)}
                            status_write_manageable = {a.lower() for a in _instance.scope_addresses(manageable_labels)}
                            try:
                                keys = cards.resolve_portal_session_keys()
                                key = keys[0]
                                secure = self._cookie_secure(provider)
                                status_csrf = decision_csrf.current(keys, principal, self.headers, secure=secure)
                                if not status_csrf:
                                    status_csrf = decision_csrf.issue(key, principal)
                                    status_headers = (('Set-Cookie', decision_csrf.cookie_header(status_csrf, secure=secure)),)
                            except Exception:
                                status_csrf = ''
                    return self._respond(
                        200,
                        portal_pages.status_dashboard(
                            data, labels, selected,
                            writable_mailboxes=status_writable,
                            write_manageable_mailboxes=status_write_manageable,
                            csrf_token=status_csrf, notice=melding,
                        ),
                        headers=status_headers,
                    )
                if view == 'mailstroom':
                    verdict = filters.get('oordeel', '')
                    q = filters.get('q', '')
                    number = filters.get('pagina', '0')
                    toon = filters.get('toon', '')
                    if (set(filters) - {'weergave', 'mailbox', 'oordeel', 'q', 'pagina', 'toon'}
                            or verdict not in portal_read.VERDICT_FILTER_VALUES
                            or (toon and toon not in portal_read.PORTAL_PAGE_LIMIT_STRS)
                            or len(q) > 80 or not re.fullmatch('[0-9]{1,5}', number)):
                        return self._respond(404, '')
                    limit = int(toon) if toon else portal_read.MAIL_STREAM_DEFAULT_LIMIT
                    with contextlib.closing(server.store_factory()) as conn:
                        data = portal_read.mail_stream(
                            conn, scoped, verdict=verdict, query=q,
                            offset=limit * int(number), limit=limit,
                        )
                    return self._respond(
                        200,
                        portal_pages.mail_stream(
                            data, labels, selected,
                            verdict=verdict, query=q, page_num=int(number), limit=limit,
                        ),
                    )
                if view == 'mail':
                    uv = filters.get('uv', '')
                    uid = filters.get('uid', '')
                    verdict = filters.get('oordeel', '')
                    q = filters.get('q', '')
                    number = filters.get('pagina', '0')
                    toon = filters.get('toon', '')
                    scope_param = filters.get('scope', '')
                    if (set(filters) - {'weergave', 'mailbox', 'uv', 'uid', 'oordeel', 'q', 'pagina', 'toon', 'scope'}
                            or not mail_mb or not re.fullmatch('[0-9]{1,12}', uv)
                            or not re.fullmatch('[0-9]{1,12}', uid)
                            or (scope_param and scope_param != 'all' and scope_param not in labels)
                            or verdict not in portal_read.VERDICT_FILTER_VALUES
                            or (toon and toon not in portal_read.PORTAL_PAGE_LIMIT_STRS)
                            or len(q) > 80 or not re.fullmatch('[0-9]{1,5}', number)):
                        return self._respond(404, '')
                    if scope_param == 'all':
                        stream_scope = ''
                    elif scope_param:
                        stream_scope = scope_param
                    else:
                        stream_scope = pref_mailbox if len(labels) > 1 else selected
                    neighbor_labels = [stream_scope] if stream_scope else labels
                    with contextlib.closing(server.store_factory()) as conn:
                        row = portal_read.mail_detail(conn, labels, mail_mb, int(uv), int(uid))
                        if not row:
                            return self._respond(404, '')
                        neighbors = portal_read.mail_detail_neighbors(
                            conn,
                            neighbor_labels,
                            first_seen=float(row.get('first_seen') or 0),
                            uid=int(row['uid']),
                            verdict=verdict,
                            query=q,
                        )
                    stream_ctx = {
                        'oordeel': verdict,
                        'q': q,
                        'pagina': number if number != '0' else '',
                        'toon': toon,
                        'scope': scope_param,
                    }
                    return self._respond(
                        200,
                        portal_pages.mail_detail(
                            row,
                            labels,
                            stream_scope,
                            is_operator=is_operator,
                            stream_context=stream_ctx,
                            neighbors=neighbors,
                        ),
                        diagnostics_script=diagnostics_pages.has_report(row.get('analysis')),
                    )
                if view == 'leren':
                    kind = filters.get('soort', '')
                    q = filters.get('q', '')
                    number = filters.get('pagina', '0')
                    toon = filters.get('toon', '')
                    melding = filters.get('melding', '')
                    if (set(filters) - {'weergave', 'mailbox', 'soort', 'q', 'pagina', 'toon', 'melding'}
                            or kind not in portal_read.KIND_FILTER_VALUES
                            or (toon and toon not in portal_read.PORTAL_PAGE_LIMIT_STRS)
                            or (melding and melding not in (self.CATCHUP_NOTICES | self.WRITE_POLICY_NOTICES))
                            or len(q) > 80 or not re.fullmatch('[0-9]{1,5}', number)):
                        return self._respond(404, '')
                    limit = int(toon) if toon else portal_read.LEARNING_DEFAULT_LIMIT
                    with contextlib.closing(server.store_factory()) as conn:
                        data = portal_read.learning_overview(
                            conn, scoped, query=q, kind=kind,
                            offset=limit * int(number), limit=limit,
                        )
                    leren_headers = ()
                    csrf_token = None
                    writable_addrs: set[str] = set()
                    write_manageable_addrs: set[str] = set()
                    if self._portal_writable():
                        writable_labels = acl.mailboxes(principal, Permission.ANSWER_DECISIONS)
                        manageable_labels = acl.mailboxes(principal, Permission.MANAGE_WRITES)
                        if writable_labels or manageable_labels:
                            from . import instance as _instance
                            writable_addrs = {a.lower() for a in _instance.scope_addresses(writable_labels)}
                            write_manageable_addrs = {a.lower() for a in _instance.scope_addresses(manageable_labels)}
                            keys = cards.resolve_portal_session_keys()
                            key = keys[0]
                            secure = self._cookie_secure(provider)
                            csrf_token = decision_csrf.current(keys, principal, self.headers, secure=secure)
                            if not csrf_token:
                                csrf_token = decision_csrf.issue(key, principal)
                                leren_headers = (('Set-Cookie', decision_csrf.cookie_header(csrf_token, secure=secure)),)
                    can_manage_catchup = self._can_manage_catchup(acl, principal, labels)
                    return self._respond(
                        200,
                        portal_pages.learning(
                            data, labels, selected, query=q, kind=kind, page_num=int(number), limit=limit,
                            writable_mailboxes=writable_addrs,
                            write_manageable_mailboxes=write_manageable_addrs,
                            csrf_token=csrf_token,
                            can_manage_catchup=can_manage_catchup, notice=melding,
                        ),
                        headers=leren_headers,
                    )
                if view == 'statistiek':
                    periode = filters.get('periode', '')
                    if set(filters) - {'weergave', 'mailbox', 'periode'} or periode not in ('', '7d', '30d'):
                        return self._respond(404, '')
                    period_days = 7 if periode == '7d' else 30
                    with contextlib.closing(server.store_factory()) as conn:
                        data = portal_read.statistics_overview(conn, scoped, days=period_days)
                    return self._respond(
                        200,
                        portal_pages.statistics(data, labels, selected, period_days=period_days),
                    )
                if view == 'onderzocht':
                    tab = filters.get('tab', '')
                    outcome = filters.get('uitkomst', '')
                    number = filters.get('pagina', '0')
                    toon = filters.get('toon', '')
                    notice = filters.get('melding', '')
                    if (set(filters) - {'weergave', 'mailbox', 'tab', 'uitkomst', 'pagina', 'toon', 'melding'}
                            or tab not in ('', 'ai', 'iban')
                            or (tab == 'iban' and ('uitkomst' in filters or 'pagina' in filters or 'toon' in filters))
                            or (toon and toon not in portal_read.PORTAL_PAGE_LIMIT_STRS)
                            or outcome not in portal_read.INVESTIGATOR_OUTCOME_FILTERS
                            or not re.fullmatch('[0-9]{1,5}', number)
                            or notice not in ('', 'anchored', 'dismissed', 'flagged',
                                              'already_resolved', 'not_found', 'invalid_iban')):
                        return self._respond(404, '')
                    limit = int(toon) if toon else portal_read.INVESTIGATED_DEFAULT_LIMIT
                    with contextlib.closing(server.store_factory()) as conn:
                        data = portal_read.investigated_overview(
                            conn, scoped, outcome=outcome,
                            offset=limit * int(number), limit=limit,
                        )
                    answer_labels = acl.mailboxes(principal, Permission.ANSWER_DECISIONS)
                    writable = self._portal_writable() and bool(
                        answer_labels and any(lbl in answer_labels for lbl in scoped)
                    )
                    csrf_token = ''
                    resp_headers = ()
                    if writable:
                        keys = cards.resolve_portal_session_keys()
                        key = keys[0]
                        secure = self._cookie_secure(provider)
                        csrf_token = decision_csrf.current(keys, principal, self.headers, secure=secure)
                        if not csrf_token:
                            csrf_token = decision_csrf.issue(key, principal)
                            resp_headers = (('Set-Cookie', decision_csrf.cookie_header(csrf_token, secure=secure)),)
                    body = portal_pages.investigated(
                        data, labels, selected, subtab=('iban' if tab == 'iban' else 'ai'),
                        outcome=outcome, page_num=int(number), limit=limit,
                        csrf_token=csrf_token, writable=writable,
                        writable_mailboxes=frozenset(portal_read._scope(answer_labels)) if writable else frozenset(),
                        notice=notice,
                    )
                    return self._respond(200, body, headers=resp_headers)
                return self._respond(404, '')
            except Exception:
                return self._respond(503, decision_pages.page(i18n.t('card.overview_unavailable'), '',
                                                              wide=True, selected=selected if selected in labels else ''))
        if decision_id is None and query.startswith('onderzoek=1'):
            try:
                pairs = urllib.parse.parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=5)
                filters = dict(pairs)
                selected = filters.get('mailbox', '') if 'mailbox' in filters else pref_mailbox
                rule = filters.get('regel', '')
                lowered = filters.get('onterecht', '')
                number = filters.get('pagina', '0')
                if (len(pairs) != len(filters) or filters.get('onderzoek') != '1'
                        or set(filters) - {'onderzoek', 'mailbox', 'regel', 'onterecht', 'pagina'}
                        or (selected and selected not in labels) or lowered not in ('', '1')
                        or (rule and not re.fullmatch('[a-z_]{1,48}', rule))
                        or not re.fullmatch('[0-9]{1,6}', number)):
                    return self._respond(404, '')
                scoped = [selected] if selected else labels
                with contextlib.closing(server.store_factory()) as conn:
                    rows, rules = decision_read.investigations(conn, scoped,
                                    rule=rule, lowered=bool(lowered), offset=100 * int(number))
                    pending_iban = portal_read.pending_iban_receipt_count(conn, scoped) if rows is not None else 0
                return self._respond(503 if rows is None else 200,
                                     decision_pages.investigations(rows, rules, labels, selected,
                                                                   rule, lowered, int(number),
                                                                   pending_iban=pending_iban))
            except Exception:
                return self._respond(503, decision_pages.page(i18n.t('card.investigations_unavailable'), '',
                                                              wide=True, research=True,
                                                              selected=selected if selected in labels else ''))
        melding = ''
        if decision_id is None and query:
            try:
                pairs = urllib.parse.parse_qsl(
                    query, strict_parsing=True, keep_blank_values=False, max_num_fields=4,
                )
            except ValueError:
                return self._respond(404, '')
            if len(dict(pairs)) != len(pairs):
                return self._respond(404, '')
            qparams = dict(pairs)
            if set(qparams) - {'mailbox', 'melding'}:
                return self._respond(404, '')
            if 'mailbox' in qparams:
                mb_q = qparams['mailbox']
                if len(labels) <= 1 or mb_q not in labels:
                    return self._respond(404, '')
                selected = mb_q
            if 'melding' in qparams:
                m_q = qparams['melding']
                if m_q not in (self.CATCHUP_NOTICES | self.WRITE_POLICY_NOTICES):
                    return self._respond(404, '')
                melding = m_q
        conn = None
        headers = ()
        code = 200
        confirm_script = False
        diagnostics_options = {}
        try:
            conn = server.store_factory()
            if decision_id is None:
                scoped = [selected] if selected else labels
                try:
                    keys = cards.resolve_portal_session_keys()
                    key = keys[0]
                    actor = decisions.actor_for(principal, key)
                except Exception:
                    keys = ()
                    key = None
                    actor = None
                rows, recent, running, stats = decision_read.inbox(conn, scoped, actor=actor)
                harness = stats.get('agent_harness') or {}
                writable = frozenset()
                write_manageable = frozenset()
                if self._portal_writable() and (
                    (harness.get('sent_watch_dismissible') and harness.get('sent_watch_alerts'))
                    or harness.get('mailbox_action_status')
                ):
                    writable = frozenset(portal_read._scope(
                        set(scoped) & acl.mailboxes(principal, Permission.ANSWER_DECISIONS)))
                    write_manageable = frozenset(portal_read._scope(
                        set(scoped) & acl.mailboxes(principal, Permission.MANAGE_WRITES)))
                au_status = cluster_status.read_auto_update_status() if is_operator else None
                can_manage_catchup = self._can_manage_catchup(acl, principal, labels)
                csrf_token = ''
                if actor and (can_manage_catchup or writable or write_manageable):
                    try:
                        secure = self._cookie_secure(provider)
                        csrf_token = decision_csrf.current(keys, principal, self.headers, secure=secure)
                        if not csrf_token:
                            csrf_token = decision_csrf.issue(key, principal)
                            headers = (('Set-Cookie', decision_csrf.cookie_header(csrf_token, secure=secure)),)
                    except Exception:
                        can_manage_catchup = False
                        csrf_token = ''
                body = decision_pages.inbox(
                    rows, recent, labels, selected, running, stats,
                    auto_update=au_status,
                    writable_mailboxes=writable,
                    write_manageable_mailboxes=write_manageable,
                    can_manage_catchup=can_manage_catchup,
                    csrf_token=csrf_token,
                    notice=melding,
                )
            else:
                d = decision_read.detail(conn, acl, principal, decision_id)
                if not d:
                    return self._respond(404, '')
                if d.get('canonical'):
                    return self._respond(303, '', headers=(('Location', f'/decisions/{d["canonical"]}'),))
                from . import instance as _instance
                try:
                    d_label = _instance.label_for_mailbox(d['mailbox'])
                except KeyError:
                    d_label = ''
                may_answer = self._portal_writable() and acl.allows(
                    principal, Permission.ANSWER_DECISIONS, d_label)
                params = {}
                if query and query != 'unavailable':
                    try:
                        pairs = urllib.parse.parse_qsl(query, strict_parsing=True, keep_blank_values=True,
                                                       max_num_fields=6)
                        if len(dict(pairs)) == len(pairs):
                            params = dict(pairs)
                    except ValueError:
                        pass
                confirm = params.pop('confirm', None)
                if confirm is None and query.partition('=')[0] == 'confirm':
                    confirm = ''  # Keep malformed confirmation links on the error page.
                # Navigation hints do not participate in lookup or authorization.
                origin = params.get('from')
                context = {'from': origin} if origin in ('pending', 'running', 'receipts', 'investigations') else {}
                mailbox = params.get('mailbox', '')
                if (mailbox in labels and len(labels) > 1
                        and mailbox == d_label):
                    context['mailbox'] = mailbox
                elif not mailbox and pref_mailbox and pref_mailbox in labels:
                    context['mailbox'] = pref_mailbox
                if origin == 'investigations':
                    for field, pattern in (('regel', '[a-z_]{1,48}'), ('onterecht', '1'), ('pagina', '[0-9]{1,6}')):
                        if re.fullmatch(pattern, params.get(field, '')):
                            context[field] = params[field]
                if confirm is not None and confirm not in decision_pages.actions_for(d):
                    return self._respond(400, decision_pages.unknown_choice(decision_id, context))
                token = None
                if d['status'] == 'open' and d['expired']:
                    code = 410
                elif may_answer and ((d['status'] == 'open' and d['source_current'] and d.get('review_ready'))
                                     or (d['status'] == 'answered' and 'restore_inbox' in d.get('choices', {}))):
                    keys = cards.resolve_portal_session_keys()
                    key = keys[0]
                    if (not d['choices'] or not d['choices'].keys() <= decisions.PORTAL_CHOICES
                            or (d.get('answer_contract') != decisions.review_feedback.REVIEW_V4
                                and not d.get('profile_answer_context') and
                                tuple(k for k in d['choices'] if k not in decisions.review_feedback.CONTEXTUAL_VALID_CHOICES)
                                != tuple(decisions.review_feedback.CHOICES))):
                        raise ValueError('incomplete decision preview')
                    d['choice_bases'] = {a: decisions.review_feedback.basis(
                        key, d, a, actor=decisions.actor_for(principal, key))
                                         for a in d['choices']}
                    if not all(re.fullmatch('[0-9a-f]{64}', b) for b in d['choice_bases'].values()):
                        raise ValueError('invalid decision basis')
                    secure = self._cookie_secure(provider)
                    token = decision_csrf.current(keys, principal, self.headers, secure=secure)
                    if not token:
                        token = decision_csrf.issue(key, principal)
                        headers = (('Set-Cookie', decision_csrf.cookie_header(token, secure=secure)),)
                    confirm_script = confirm is None and d['status'] == 'open'
                next_open_id = None
                open_remaining = None
                if d['status'] == 'answered':
                    active_scope_mb = context.get('mailbox', '')
                    queue_labels = [active_scope_mb] if active_scope_mb else labels
                    try:
                        next_open_id, open_remaining = decision_read.next_open_decision(
                            conn, queue_labels, exclude_id=decision_id,
                        )
                    except Exception:
                        next_open_id, open_remaining = None, None
                inv_notice = params.get('inv', '') if params.get('inv') in ('queued', 'exists') else ''
                body = decision_pages.detail(
                    d,
                    may_answer=may_answer,
                    confirm=confirm,
                    token=token,
                    conflict=query == 'unavailable',
                    context=context,
                    inv_notice=inv_notice,
                    next_open_id=next_open_id,
                    open_remaining=open_remaining,
                )
                if d['kind'] == 'mail' and diagnostics_pages.has_report(d.get('analysis')):
                    diagnostics_options['diagnostics_script'] = True
        except Exception:
            # Query errors can embed private values. No exception/log rendering.
            return self._respond(503, decision_pages.page(i18n.t('decisions.tile.unavailable_note'), '', selected=selected,
                                                          wide=decision_id is None))
        finally:
            if conn is not None:
                conn.close()
        return self._respond(code, body, headers=headers, confirm_script=confirm_script, **diagnostics_options)

    def _portal_answer(self, decision_id):
        self.close_connection = True
        acl = self.server.decision_access
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        # Some webviews omit Origin or send literal null. Both still require
        # full signed double-submit validation below, just like same-origin POSTs.
        if not self._origin_ok(allow_missing=True):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(4)
        form = dict(pairs or [])
        if (len(pairs or []) != 4 or form.keys() != {'version', 'action', 'csrf', 'review_basis'}
                or not re.fullmatch(r'[1-9][0-9]{0,9}', form['version'])
                or int(form['version']) > decisions.MAX_VERSION or decision_id > decisions.MAX_ID
                or not re.fullmatch('[0-9a-f]{64}', form['review_basis'])):
            return self._respond(400, '')
        if form['action'] not in decisions.PORTAL_CHOICES:
            return self._respond(400, decision_pages.unknown_choice(decision_id, {}))
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            conn = self.server.store_factory()
            if (form['action'] not in decisions.review_feedback.CHOICES
                    and form['action'] not in ('restore_inbox', *decisions.review_feedback.CONTEXTUAL_VALID_CHOICES)):
                preview = decision_read.detail(conn, acl, principal, decision_id)
                if (not preview or not preview.get('profile_answer_context')
                        or preview.get('answer_contract') != decisions.review_feedback.REVIEW_V2
                        or form['action'] not in preview.get('choices', {})):
                    return self._respond(400, decision_pages.unknown_choice(decision_id, {}))
            result = decisions.answer(conn, acl=acl, principal=principal, key=key,
                                      decision_id=decision_id, version=int(form['version']),
                                      action=form['action'], review_basis=form['review_basis'])
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/decisions/{decision_id}">{i18n.t("decisions.reopen_case")}</a>.</p>'))
        finally:
            if conn is not None:
                conn.close()
        if result is None:
            return self._respond(404, '')
        if result['state'] == 'invalid_action':
            return self._respond(400, '')
        suffix = '?unavailable' if result['state'] == 'stale' else ''
        return self._respond(303, '', headers=(('Location', f'/decisions/{decision_id}{suffix}'),))

    def _portal_revoke_trust(self, kind: str, entry_id: int):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=True):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(3)
        form = dict(pairs or [])
        if (not pairs or len(pairs) != len(form)
                or not {'csrf', 'mailbox'}.issubset(form.keys())
                or set(form.keys()) - {'csrf', 'mailbox', 'selected'}
                or entry_id > decisions.MAX_ID):
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            conn = self.server.store_factory()
            result = decisions.revoke_trusted_domain(
                conn, acl=acl, principal=principal, key=key,
                kind=kind, entry_id=entry_id, mailbox=form['mailbox'],
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/?weergave=leren">{i18n.t("nav.learning")}</a></p>'))
        finally:
            if conn is not None:
                conn.close()
        if result is None:
            return self._respond(404, '')
        read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        sel = form.get('selected', '')
        loc = '/?weergave=leren' + (f'&mailbox={urllib.parse.quote(sel, safe="")}' if sel and sel in read_labels else '')
        return self._respond(303, '', headers=(('Location', loc),))

    def _portal_context_folder_action(self, folder_id: int):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=True):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(6)
        form = dict(pairs or [])
        required = {'csrf', 'mailbox', 'folder_name', 'revision', 'action'}
        if (not pairs or len(pairs) != len(form)
                or not required.issubset(form.keys())
                or set(form.keys()) - (required | {'selected'})
                or folder_id > decisions.MAX_ID):
            return self._respond(400, '')
        action = str(form.get('action') or '').strip()
        if action not in decisions.CONTEXT_FOLDER_ACTIONS:
            return self._respond(400, '')
        try:
            expected_rev = int(str(form.get('revision') or '').strip())
        except (TypeError, ValueError):
            return self._respond(400, '')
        if expected_rev < 1:
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            conn = self.server.store_factory()
            result = decisions.set_context_folder_status(
                conn,
                acl=acl,
                principal=principal,
                key=key,
                folder_id=folder_id,
                mailbox=form['mailbox'],
                folder_name=form['folder_name'],
                expected_revision=expected_rev,
                action=action,
            )
        except ValueError:
            return self._respond(400, '')
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/?weergave=leren">{i18n.t("nav.learning")}</a></p>'))
        finally:
            if conn is not None:
                conn.close()
        if result is None:
            return self._respond(404, '')
        if not result.get('ok'):
            reason = str(result.get('reason') or '')
            if reason == 'revision_conflict':
                return self._respond(409, decision_pages.page(
                    i18n.t('portal.learning.context_folders.conflict_title'),
                    f'<p>{html.escape(i18n.t("portal.learning.context_folders.conflict_body"))}</p>'
                    f'<p><a href="/?weergave=leren#context-folders">{html.escape(i18n.t("nav.learning"))}</a></p>',
                ))
            return self._respond(404, '')
        read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        sel = form.get('selected', '')
        loc = (
            '/?weergave=leren'
            + (f'&mailbox={urllib.parse.quote(sel, safe="")}' if sel and sel in read_labels else '')
            + '#context-folders'
        )
        return self._respond(303, '', headers=(('Location', loc),))

    def _portal_deep_investigate(self, decision_id: int):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=True):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'),
                f'<p>{i18n.t("decisions.denied_origin")}</p>',
            ))
        pairs = self._bounded_form(2)
        form = dict(pairs or [])
        if len(pairs or []) != 1 or form.keys() != {'csrf'} or decision_id > decisions.MAX_ID:
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'),
                    f'<p>{i18n.t("decisions.denied_csrf")}</p>',
                ))
            conn = self.server.store_factory()
            res = decisions.request_deep_investigation(
                conn, acl=acl, principal=principal, key=key, decision_id=decision_id,
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/decisions/{decision_id}">{i18n.t("decisions.reopen_case")}</a>.</p>',
            ))
        finally:
            if conn is not None:
                conn.close()
        if res is None:
            return self._respond(404, '')
        if res['state'] == 'unavailable':
            suffix = '?unavailable'
        elif res['state'] == 'queued':
            suffix = '?inv=queued'
        else:
            suffix = '?inv=exists'
        return self._respond(303, '', headers=(('Location', f'/decisions/{decision_id}{suffix}'),))

    def _portal_dismiss_sent_watch(self, alert_id: int):
        self.close_connection = True
        if not self._portal_writable() or self.server.decision_access is None:
            return self._respond(404, '')
        acl = self.server.decision_access
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=True):
            return self._respond(403, '')
        pairs = self._bounded_form(2)
        form = dict(pairs or [])
        if alert_id > decisions.MAX_ID or form.keys() != {'csrf', 'mailbox'}:
            return self._respond(400, '')
        selected = form['mailbox']
        labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        writable = labels & acl.mailboxes(principal, Permission.ANSWER_DECISIONS)
        if not writable or (selected and selected not in writable):
            return self._respond(403, '')
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, '')
            with contextlib.closing(self.server.store_factory()) as conn:
                if not portal_read.dismiss_sent_watch_alert(
                    conn, [selected] if selected else writable, alert_id, decisions.actor_for(principal, key),
                ):
                    return self._respond(404, '')
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/">{html.escape(i18n.t("nav.overview"))}</a></p>'))
        location = '/' + ('?' + urllib.parse.urlencode({'mailbox': selected}) if selected and len(labels) > 1 else '')
        return self._respond(303, '', headers=(('Location', location),))

    def _portal_iban_receipt(self, receipt_id: int):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(2)
        form = dict(pairs or [])
        if (len(pairs or []) != 2 or form.keys() != {'action', 'csrf'}
                or receipt_id > decisions.MAX_ID
                or form['action'] not in portal_read.IBAN_RECEIPT_ACTIONS):
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            answer_labels = acl.mailboxes(principal, Permission.ANSWER_DECISIONS)
            if not answer_labels:
                return self._respond(403, '')
            conn = self.server.store_factory()
            mailbox = portal_read.iban_receipt_mailbox(conn, answer_labels, receipt_id)
            if not mailbox:
                return self._respond(404, '')
            from . import instance as _instance
            try:
                mb_label = _instance.label_for_mailbox(mailbox)
            except KeyError:
                return self._respond(403, '')
            if not acl.allows(principal, Permission.ANSWER_DECISIONS, mb_label):
                return self._respond(403, '')
            actor = decisions.actor_for(principal, key)
            result = portal_read.resolve_iban_receipt(
                conn, mailbox=mailbox, receipt_id=receipt_id, action=form['action'], actor=actor,
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/?weergave=onderzocht&amp;tab=iban">{html.escape(i18n.t("card.back_to_investigated"))}</a>.</p>'))
        finally:
            if conn is not None:
                conn.close()
        if result == 'not_found':
            return self._respond(404, '')
        safe_notice = (
            result if result in ('anchored', 'dismissed', 'flagged', 'revoked', 'already_resolved', 'invalid_iban')
            else 'not_found'
        )
        return self._respond(
            303,
            '',
            headers=(('Location', f'/?weergave=onderzocht&tab=iban&melding={safe_notice}'),),
        )

    def _portal_manage_payment_anchor(self):
        self.close_connection = True
        acl = self.server.decision_access if isinstance(self.server, CardHTTPServer) else None
        if not self._portal_writable() or acl is None:
            return self._respond(404, '')
        provider, principal = self._authenticate(acl)
        if principal is None:
            return self._respond(401, '')
        if not self._origin_ok(allow_missing=False):
            return self._respond(403, decision_pages.page(
                i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_origin")}</p>'))
        pairs = self._bounded_form(6)
        form = dict(pairs or [])
        req = {'csrf', 'mailbox', 'from_addr', 'iban', 'action'}
        if (not pairs or len(pairs) != len(form)
                or not req.issubset(form.keys())
                or set(form.keys()) - (req | {'selected'})
                or form['action'] not in portal_read.PAYMENT_ANCHOR_ACTIONS):
            return self._respond(400, '')
        conn = None
        try:
            keys = cards.resolve_portal_session_keys()
            key = keys[0]
            if not decision_csrf.valid(keys, principal, self.headers, form['csrf'], secure=self._cookie_secure(provider)):
                return self._respond(403, decision_pages.page(
                    i18n.t('decisions.denied_title'), f'<p>{i18n.t("decisions.denied_csrf")}</p>'))
            from . import instance as _instance
            mailbox = form['mailbox'].strip().lower()
            try:
                mb_label = _instance.label_for_mailbox(mailbox)
            except KeyError:
                return self._respond(403, '')
            if not acl.allows(principal, Permission.ANSWER_DECISIONS, mb_label):
                return self._respond(403, '')
            actor = decisions.actor_for(principal, key)
            conn = self.server.store_factory()
            result = portal_read.manage_payment_anchor(
                conn,
                mailbox=mailbox,
                from_addr=form['from_addr'],
                iban=form['iban'],
                action=form['action'],
                actor=actor,
            )
        except Exception:
            return self._respond(500, decision_pages.page(
                i18n.t('decisions.save_failed_title'),
                f'<p><a href="/?weergave=leren#approvals">{html.escape(i18n.t("nav.learning"))}</a>.</p>'))
        finally:
            if conn is not None:
                conn.close()
        if result == 'not_found':
            return self._respond(404, '')
        if result == 'invalid':
            return self._respond(400, '')
        read_labels = acl.mailboxes(principal, Permission.READ_DECISIONS)
        sel = form.get('selected', '')
        loc = '/?weergave=leren' + (f'&mailbox={urllib.parse.quote(sel, safe="")}' if sel and sel in read_labels else '') + '#approvals'
        return self._respond(303, '', headers=(('Location', loc),))

    def _brand_request(self, token, action=None):
        if len(token) > MAX_TIER3_TOKEN_CHARS:
            self._respond(403, self._page(i18n.lookup('CARD_PAGES', 'invalid', 'Invalid')))
            return
        conn = None
        try:
            conn = self.server.store_factory()
            if action is None:
                result = brand_candidates.view(conn, token)
                conn.rollback()
                code = 200 if result else 400
                body = self._page(i18n.t('card.brand.confirm_title') if result else i18n.t('card.brand.invalid'))
                if result:
                    evidence = {k: result[k] for k in ('brand', 'domain', 'mailbox', 'sender', 'dmarc', 'vt', 'history_hits', 'first_seen')}
                    details = html.escape(str(evidence))
                    form = (f'<pre>{details}</pre><p>{html.escape(i18n.t("card.brand.vt_note"))}</p>'
                            f'<form method="post" action="/brand/{html.escape(token, quote=True)}">'
                            f'<button name="action" value="approve">{html.escape(i18n.t("card.brand.approve_btn"))}</button>'
                            f'<button name="action" value="reject">{html.escape(i18n.t("card.brand.reject_btn"))}</button></form>')
                    body = body.replace('</body>', form + '</body>')
            else:
                outcome = brand_candidates.apply(conn, token, action)
                code = 200 if outcome in ('approved', 'rejected') else 409 if outcome == 'already_used' else 400
                body = self._page({'approved': i18n.t('card.brand.approved'),
                                   'rejected': i18n.t('card.brand.rejected'),
                                   'already_used': i18n.t('card.brand.already_used')}.get(outcome, i18n.t('card.brand.invalid')))
        except Exception:
            code, body = 500, self._page(i18n.lookup('CARD_PAGES', 'invalid', 'Invalid'))
        finally:
            if conn is not None:
                conn.close()
        self._respond(code, body)
        self._log('brand', '-', '', str(code))

    def _tier3_request(self, token: str, action: str | None = None) -> None:
        if len(token) > MAX_TIER3_TOKEN_CHARS:
            self._respond(403, self._page(_page_label('invalid')))
            self._log('tier3', '-', '', 'invalid')
            return
        conn = None
        try:
            conn = self.server.store_factory()
            if action is None:
                result = tier3_cards.verify_question(conn, token)
                if result.get('ok'):
                    code, body = 200, self._tier3_page(result, token)
                else:
                    reason = result.get('reason')
                    code = {'expired': 410, 'bad_mac': 403}.get(reason, 400)
                    body = self._page(_page_label('expired' if reason == 'expired' else 'invalid'))
            else:
                result = tier3_cards.apply_question(conn, token, action,
                                                    remote=self.client_address[0])
                outcome = result.get('result')
                code = {'already_used': 409, 'expired': 410,
                        'trusted': 200, 'verdict_spam': 200, 'discuss': 200}.get(outcome, 400)
                heading = {409: _page_label('already_used'),
                           410: _page_label('expired'),
                           200: i18n.t('card.tier3.answer_received')}.get(code, _page_label('invalid'))
                body = self._page(heading)
                if code == 200:
                    receipt = html.escape(result['receipt'])
                    body = body.replace('</body>', f'<pre>{receipt}</pre>\n</body>')
        except Exception:
            # Neither exception text/type nor any untrusted token/body is logged.
            code, body = 500, self._page(_page_label('error'))
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        self._respond(code, body)
        self._log('tier3', '-', '', str(code))

    def _tier3_page(self, result: dict, token: str) -> str:
        lang = cards._effective_lang()
        def escaped(value):
            return html.escape(str(value), quote=True)
        deadline = time.strftime('%d-%m-%Y %H:%M UTC', time.gmtime(result['exp']))
        details = (f"<p>{escaped(i18n.t('card.tier3.case', lang=lang))}: {escaped(result['case'])}</p>\n"
                   f"<p>{escaped(i18n.t('card.tier3.mailbox', lang=lang))}: {escaped(result['mailbox'])}</p>\n"
                   f"<p>{escaped(i18n.t('card.tier3.sender', lang=lang))}: {escaped(result['addr'])}</p>\n"
                   f"<p>{escaped(i18n.t('card.tier3.subject', lang=lang))}: {escaped(result['subject'])}</p>\n"
                   f"<p>{escaped(i18n.t('card.tier3.expires', lang=lang, deadline=deadline))}</p>\n")
        dossier = dossier_text(result.get('dossier'))
        details += (f'<h2>{escaped(i18n.t("card.tier3.findings_heading", lang=lang))}</h2><pre>'
                    + escaped(dossier) + '</pre>')
        form = self._choice_form('t3', token, _tier3_choices(lang), lang=lang)
        return self._page(i18n.t('card.tier3.prompt_title', lang=lang), details + form, lang=lang)

    # ------------------------------------------------------------------- cards
    def _reject(self, verify_result: dict) -> None:
        """Every failed verify: one clean page, distinct status, token never echoed."""
        reason = verify_result.get("reason") or "malformed"
        code = {"expired": 410, "bad_mac": 403}.get(reason, 400)
        heading = i18n.lookup("CARD_PAGES", reason, i18n.lookup("CARD_PAGES", "invalid", _PAGES["invalid"]))
        self._respond(code, self._page(heading))
        self._log(reason, verify_result.get("mailbox", ""),
                  verify_result.get("addr", ""), reason)

    def _confirm_card(self, token: str) -> None:
        """GET /c/<token>: prove the link is valid, change NOTHING."""
        if len(token) > MAX_TOKEN_CHARS:
            self._respond(403, self._page(i18n.lookup("CARD_PAGES", "invalid", _PAGES["invalid"])))
            self._log("too-long-token", "-", "", "invalid")
            return
        res = cards.verify(token)
        if not res.get("ok"):
            self._reject(res)
            return
        self._log(f"confirm {res['action']}", res["mailbox"], res["addr"], "confirm")
        self._respond(200, self._confirm_page(res, token))

    def _confirm_page(self, res: dict, token: str) -> str:
        """Self-contained confirmation page: no JS, one form, the token as its address."""
        lang = cards._effective_lang()
        question = i18n.lookup("CARD_PAGES", f"confirm_{res['action']}", _PAGES[f"confirm_{res['action']}"], lang=lang)
        q = html.escape(question)
        raw_addr = res.get("addr") or ""
        raw_mailbox = res.get("mailbox") or ""
        exp = int(res.get("exp") or 0)
        deadline = time.strftime("%d-%m-%Y %H:%M UTC", time.gmtime(exp))
        hours_left = max(0, int(exp - time.time())) // 3600
        form_token = html.escape(token, quote=True)
        queued = ""
        if res.get('action') == 'dismiss':
            queued = '<p>' + html.escape(_initial_choices(lang)[-1][2]) + '</p>\n'
        if res.get("action") in ("junk", "hold"):
            # dark governs automatic decisions, not this click. The effect is
            # queued; the page must not say the mail already moved.
            note = str(i18n.lookup("CARD_EFFECTS", "wacht", cards.QUEUED_EFFECT, lang=lang))
            queued = f"<p>{html.escape(i18n.t('card.confirm.dark_mode_note', lang=lang, note=note))}</p>\n"
            if res.get("action") == "junk":
                queued += f"<p>{html.escape(i18n.t('card.confirm.rspamd_junk_note', lang=lang))}</p>\n"
        confirm_btn = html.escape(i18n.t("card.confirm_button", lang=lang))
        return (f'<!doctype html>\n<html lang="{lang}">\n<head>'
                "<meta charset=\"utf-8\">"
                f"<title>{q}</title></head>\n<body>\n"
                f"<h1>{q}</h1>\n"
                f"<p>{html.escape(i18n.t('card.confirm.addressed_to', lang=lang, mailbox=raw_mailbox))}</p>\n"
                f"<p>{html.escape(i18n.t('card.confirm.sender', lang=lang, addr=raw_addr))}</p>\n"
                f"<p>{html.escape(i18n.t('card.confirm.expires_hours', lang=lang, deadline=deadline, hours=hours_left))}</p>\n"
                f"{queued}"
                f'<form method="post" action="/c/{form_token}">\n'
                f'<button type="submit">{confirm_btn}</button>\n'
                "</form>\n"
                f"<p>{html.escape(i18n.t('card.confirm.single_use', lang=lang))}</p>\n"
                "</body>\n</html>\n")

    def _apply_card(self, token: str) -> None:
        """POST /c/<token>: verify and apply exactly once — the atomic claim lives here."""
        if len(token) > MAX_TOKEN_CHARS:
            self._respond(403, self._page(_page_label("invalid")))
            self._log("too-long-token", "-", "", "invalid")
            return
        res = cards.verify(token)
        if not res.get("ok"):
            self._reject(res)
            return

        action, store = res["action"], None
        try:
            store = self.server.store_factory()
            result = cards.apply(res, store, remote=self.client_address[0])
            receipt = cards.receipt_text(result, res, store)
        except Exception as exc:               # a DB hiccup must stay a clean page
            self._log(f"{action} error={type(exc).__name__}", res.get("mailbox", ""),
                      res.get("addr", ""), "error")
            self._respond(500, self._page(_page_label("error")))
            return
        finally:
            if store is not None:
                try:
                    store.close()
                except Exception:
                    pass

        known_effects = i18n.catalog(cards._effective_lang()).get("CARD_EFFECTS") or cards.EFFECT_TEXT
        if result == "already_used":
            heading, code = _page_label("already_used"), 409
        elif result in known_effects:
            heading, code = receipt, 200
        else:
            heading, code = _page_label("invalid"), 400
        self._log(action, res["mailbox"], res["addr"], result)
        self._respond(code, self._page(heading))


def build_server(port: int, *, bind: str = DEFAULT_BIND, dsn=None, store_factory=None,
                 decision_access=None, decision_writes=False, retire_legacy=False,
                 identity_provider=None) -> CardHTTPServer:
    """The one place the bind address exists: 127.0.0.1 by default; ``--bind 0.0.0.0``
    only for the published (Traefik-routed) edge."""
    return CardHTTPServer((bind, port), dsn=dsn, store_factory=store_factory,
                          decision_access=decision_access, decision_writes=decision_writes,
                          retire_legacy=retire_legacy, identity_provider=identity_provider)


def main(argv=None) -> int:
    from . import instance as _instance
    default_bind = DEFAULT_BIND
    default_port = DEFAULT_PORT
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        default_bind = inst.portal.bind
        default_port = inst.portal.port
    parser = argparse.ArgumentParser(
        description="dokimasia card server (127.0.0.1 by default)")
    parser.add_argument("--bind", default=default_bind,
                        help=f"listen address (default {default_bind}; "
                             "0.0.0.0 only for the published edge)")
    parser.add_argument("--port", type=int, default=default_port,
                        help=f"TCP port (default {default_port})")
    args = parser.parse_args(argv)

    try:
        cards.resolve_secret()
    except cards.CardError:
        print("missing DOKIMASIA_CARD_SECRET (set it in your environment or .env)", file=sys.stderr)
        return 2

    dsn = resolve_cards_dsn()
    if dsn is None:
        print("missing portal DSN (set DOKIMASIA_CARDS_DSN or DOKIMASIA_CARDS_PGPASSWORD)",
              file=sys.stderr)
        return 2
    try:
        decision_access = _configured_decision_access()
        identity_provider = _configured_identity_provider(decision_access)
    except (OSError, ValueError):
        print('P0: invalid ACL configuration; scope disabled', file=sys.stderr)
        decision_access = None
        identity_provider = None
    try:
        server = build_server(args.port, bind=args.bind, dsn=dsn, decision_access=decision_access,
                              decision_writes=True, retire_legacy=True,
                              identity_provider=identity_provider)
    except OSError as exc:
        print(f"cannot bind port {args.port} on {args.bind}: {exc}", file=sys.stderr)
        return 2
    except psycopg2.Error as exc:          # e.g. role lacks schema privileges
        print(f"portal: database unavailable for role {CARDS_DB_USER}: "
              f"{type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"portal listening on {args.bind}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
