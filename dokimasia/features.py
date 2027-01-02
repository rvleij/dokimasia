"""Pure functions: raw MIME in, factual dicts out. No network, no side effects, no LLM."""
from __future__ import annotations

import base64
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import email
import email.policy
from email.feedparser import BytesFeedParser
import time
import ipaddress
import quopri
import re
import unicodedata
from email.message import EmailMessage
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse, urlsplit

FRENCH_FREEMAIL = frozenset({
    "orange.fr", "wanadoo.fr", "free.fr", "laposte.net", "sfr.fr", "neuf.fr",
    "bbox.fr", "numericable.fr", "aliceadsl.fr", "voila.fr", "libertysurf.fr",
    "outlook.fr", "live.fr", "hotmail.fr", "yahoo.fr",
})

FREEMAIL = {"gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com", "yahoo.com",
            "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.de", "web.de",
            "ziggo.nl", "kpnmail.nl", "home.nl", "telenet.be", "mail.ru", "yandex.com",
            "t-online.de", "online.de", "freenet.de", "arcor.de", "bluewin.ch"} | FRENCH_FREEMAIL

# Multi-tenant / shared sender domains where thousands of unrelated senders or services share
# one sender domain. Domain-level relation aggregation is strictly forbidden for these domains
# so an unrelated customer or attacker can never inherit another sender's trust.
SHARED_SENDER_DOMAINS = frozenset({
    "privaterelay.appleid.com", "appleid.com",
    "eprov.eu", "asperionmail.nl",
    "sendgrid.net", "amazonses.com", "mailchimp.com", "mandrillapp.com",
    "mailgun.org", "postmarkapp.com", "sparkpostmail.com",
    "exactonline.nl", "mollie.com", "stripe.com",
    "google.com", "google.nl", "google.de", "google.fr", "google.co.uk",
    "microsoft.com", "mail.microsoft", "outlook.com", "icloud.com",
    "onmicrosoft.com", "onmicrosoft.de", "appspotmail.com",
    "shopifyemail.com", "hubspotemail.net", "zendesk.com", "freshdesk.com",
    "intercom-mail.com", "typeform.com",
    "docusign.net", "docusign.com", "adobesign.com", "dropbox.com", "amazonaws.com",
    "amzn.to", "c.gle", "g.co", "goo.gl",
})

# Multi-tenant consumer / paid consumer mailbox providers not already in FREEMAIL
# or SHARED_SENDER_DOMAINS. Kept separate from FREEMAIL so sender freemail scoring
# in signals.py remains unchanged while preventing shared mailbox hosters from ever acting
# as a private own_domain or cross-aggregating trust via domain relations/baselines.
SHARED_MAILBOX_DOMAINS = frozenset({
    "fastmail.com", "fastmail.fm", "fastmail.net", "fastmail.org",
    "mailbox.org", "posteo.de", "posteo.net", "migadu.com",
    "tuta.com", "tuta.io", "tutanota.com", "tutanota.de",
    "pm.me", "hey.com", "gmx.com", "gmx.net", "aol.com",
    "yahoo.co.uk", "yahoo.nl", "yahoo.de",
    "hotmail.nl", "hotmail.co.uk", "hotmail.de",
    "live.nl", "live.co.uk", "outlook.nl", "outlook.de",
    "xs4all.nl", "planet.nl", "hetnet.nl", "casema.nl", "chello.nl", "upcmail.nl",
})


FREEMAIL_REPLY_DOMAINS = frozenset({'gmail.com', 'hotmail.com', 'outlook.com', 'yahoo.com'}) | FRENCH_FREEMAIL

_SERVICE_ROLE_LOCALS = frozenset({
    "noreply", "no-reply", "donotreply", "do-not-reply", "info", "support", "service",
    "kundenservice", "klantenservice", "billing", "factuur", "facturen", "rechnung",
    "rechnungen", "invoice", "invoices", "newsletter", "news", "notifications",
    "notification", "alerts", "alert", "security", "admin", "helpdesk", "sales",
    "contact", "kontakt", "postmaster", "mailer-daemon", "team", "orders",
    "bestellung", "bestellingen", "account", "accounts", "kundenportal",
    "servicecenter", "webmaster",
    "facturation", "facture", "factures", "serviceclient", "nepasrepondre",
    "ne-pas-repondre", "abonnement", "commandes",
})
_PERSONAL_SEP_RE = re.compile(r"^[a-z]{2,20}(?:[._-][a-z]{2,20})+$")
_PERSONAL_INIT_RE = re.compile(r"^[a-z]\.[a-z]{2,20}$")
_PERSONAL_DIGITS_RE = re.compile(r"^[a-z]{2,20}[0-9]{1,6}$")


# Multi-tenant hosting suffixes: exact attacker subdomains (e.g. evil-123.pages.dev)
# are allowed as soft `review` hits, never hard-blocks, and their root is excluded from
# exact-host phishing feeds and aged-domain trust proofs.
MULTI_TENANT_SUFFIXES = (
    "pages.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "workers.dev", "github.io", "canva.site", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "azurewebsites.net", "surge.sh", "r2.dev",
    "appspot.com", "herokuapp.com", "onrender.com", "fly.dev",
    "blob.core.windows.net",
    "onmicrosoft.com", "onmicrosoft.de",
)


def is_multi_tenant_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in MULTI_TENANT_SUFFIXES)


def is_shared_sender_domain(dom: str, *, brand_registry=None) -> bool:
    """True when `dom` (or its registrable domain) is a freemail or multi-tenant shared domain."""
    from .public_suffix import registrable_domain as psl_domain
    clean = (dom or "").strip().lower().rstrip(".")
    if not clean:
        return True
    candidates = {clean, registrable_domain(clean)}
    td = psl_domain(clean)
    if td:
        candidates.add(td)
    blocked = FREEMAIL | SHARED_SENDER_DOMAINS | SHORTENERS
    if any(c in blocked for c in candidates if c):
        return True
    if brand_registry is not None:
        is_shared_fn = getattr(brand_registry, "is_shared_service_domain", None)
        is_short_fn = getattr(brand_registry, "is_shortener_domain", None)
        if callable(is_shared_fn) and any(is_shared_fn(c) for c in candidates if c):
            return True
        if callable(is_short_fn) and any(is_short_fn(c) for c in candidates if c):
            return True
    return False


def is_shared_mailbox_domain(dom: str, *, brand_registry=None) -> bool:
    """True when `dom` is a shared/freemail/multi-tenant consumer mailbox provider domain.

    Custom organizational domains (e.g. Google Workspace on a private domain) return False.
    """
    if is_shared_sender_domain(dom, brand_registry=brand_registry):
        return True
    from .public_suffix import registrable_domain as psl_domain
    clean = (dom or "").strip().lower().rstrip(".")
    candidates = {clean, registrable_domain(clean)}
    td = psl_domain(clean)
    if td:
        candidates.add(td)
    return any(c in SHARED_MAILBOX_DOMAINS for c in candidates if c)


def dual_use_sender_context(from_addr: str) -> dict | None:
    """Classify factual local-part role on shared/dual-use mailbox domains (transient, zero PII)."""
    addr = (from_addr or "").strip().lower()
    if "@" not in addr:
        return None
    local_raw, _, dom = addr.rpartition("@")
    dom = dom.strip().rstrip(".")
    if not dom or not is_shared_mailbox_domain(dom):
        return None
    local = local_raw.split("+", 1)[0].strip()
    if not local:
        return None
    if local in _SERVICE_ROLE_LOCALS:
        role = "service_role"
    elif any(token in _SERVICE_ROLE_LOCALS for token in re.split(r"[._-]+", local) if len(token) >= 4 and token in (
        "noreply", "donotreply", "support", "kundenservice", "klantenservice",
        "billing", "factuur", "facturen", "rechnung", "rechnungen", "invoice",
        "invoices", "newsletter", "notifications", "security", "helpdesk",
        "postmaster", "webmaster", "kundenportal", "servicecenter",
        "facturation", "facture", "factures", "serviceclient", "nepasrepondre",
        "abonnement", "commandes",
    )):
        role = "service_role"
    elif (
        _PERSONAL_SEP_RE.fullmatch(local)
        or _PERSONAL_INIT_RE.fullmatch(local)
        or _PERSONAL_DIGITS_RE.fullmatch(local)
    ):
        role = "personal_pattern"
    else:
        role = "other"
    return {"shared_mailbox_domain": True, "local_part_role": role}


SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
              "rb.gy", "shorturl.at"}

# Built-in brand-owned redirectors (separate from open public SHORTENERS for plain-link
# first-party exceptions, but always classified as shared/non-tenant platforms).
BRAND_SHORTENERS = frozenset({"amzn.to", "c.gle", "g.co", "goo.gl"})

# Shared root/platform hosts that host content for many unrelated tenants: platform domain age
# can never prove tenant age or ownership, and bare-host threat feeds must never hard-ban them.
SHARED_PLATFORM_EXACT_HOSTS = frozenset({
    "google.com", "www.google.com", "docs.google.com", "sites.google.com", "drive.google.com",
    "forms.gle", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "mail.google.com", "accounts.google.com",
    "microsoft.com", "www.microsoft.com", "forms.office.com", "onedrive.live.com",
    "login.microsoftonline.com", "sharepoint.com", "blob.core.windows.net",
    "onmicrosoft.com", "onmicrosoft.de", "appspotmail.com",
    "github.com", "gist.github.com", "raw.githubusercontent.com",
    "icloud.com", "dropbox.com", "www.dropbox.com",
    "canva.com", "www.canva.com", "linktr.ee",
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "amzn.to", "c.gle", "g.co",
    "amazonaws.com", "s3.amazonaws.com", "cloudflare.com",
    "pages.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "workers.dev", "github.io", "canva.site", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "azurewebsites.net", "surge.sh", "r2.dev",
})

# Additional major brand roots excluded from bare-host threat feeds (never banned as bare hosts,
# while remaining eligible for exact URL-hash matching and exclusive brand ownership).
BARE_HOST_FEED_EXTRA_EXCLUDED = frozenset({
    "apple.com", "www.apple.com", "paypal.com", "www.paypal.com",
})


def _builtin_saas_abuse_hosts() -> frozenset[str]:
    """Return built-in `saas_abuse_global.json` hosts (single source shared with `ABUSED_SAAS_DOMAINS`)."""
    return ABUSED_SAAS_DOMAINS


def classify_shared_host(host: str, *, brand_registry=None) -> dict:
    """Unified shared/multi-tenant/abused-SaaS/shortener host classifier.

    Consumed across public threat-intel feed ingestion, local lookup, RDAP, passive intel,
    Investigator aged-domain proofs, and canonical website verification so platform age or
    shared hosting can never masquerade as dedicated tenant ownership.
    """
    from .public_suffix import registrable_domain as psl_domain

    h = (host or "").strip().lower().rstrip(".")
    empty = {
        "host": h,
        "is_shared": False,
        "is_multi_tenant_suffix": False,
        "is_shared_root": False,
        "is_abused_saas": False,
        "is_shortener": False,
        "is_shared_mail": False,
        "reason": "",
    }
    if not h:
        return empty
    h_bare = h.removeprefix("www.") if h.startswith("www.") and h.count(".") >= 2 else h
    reg = registrable_domain(h)
    td = psl_domain(h)
    candidates = {c for c in (h, h_bare, reg, td) if c}

    is_mt_suffix = is_multi_tenant_host(h)
    saas_hosts = _builtin_saas_abuse_hosts()
    is_abused_saas = any(h == s or h.endswith("." + s) for s in saas_hosts)
    all_shorteners = SHORTENERS | BRAND_SHORTENERS
    is_shortener = any(c in all_shorteners for c in candidates)
    if not is_shortener and brand_registry is not None:
        is_sh_fn = getattr(brand_registry, "is_shortener_domain", None)
        if callable(is_sh_fn) and any(is_sh_fn(c) for c in candidates):
            is_shortener = True
    is_shared_root = (h in SHARED_PLATFORM_EXACT_HOSTS) or (h_bare in SHARED_PLATFORM_EXACT_HOSTS)
    mail_blocked = FREEMAIL | SHARED_MAILBOX_DOMAINS | SHARED_SENDER_DOMAINS
    is_shared_mail = any(c in mail_blocked for c in candidates)
    if not is_shared_mail and brand_registry is not None:
        is_ss_fn = getattr(brand_registry, "is_shared_service_domain", None)
        if callable(is_ss_fn) and any(is_ss_fn(c) for c in candidates):
            is_shared_mail = True

    reason = ""
    if is_mt_suffix:
        reason = "multi_tenant_suffix"
    elif is_shortener:
        reason = "shortener"
    elif is_abused_saas:
        reason = "abused_saas"
    elif is_shared_root:
        reason = "shared_root"
    elif is_shared_mail:
        reason = "shared_mail"

    return {
        "host": h,
        "is_shared": bool(is_mt_suffix or is_abused_saas or is_shortener or is_shared_root or is_shared_mail),
        "is_multi_tenant_suffix": is_mt_suffix,
        "is_shared_root": is_shared_root,
        "is_abused_saas": is_abused_saas,
        "is_shortener": is_shortener,
        "is_shared_mail": is_shared_mail,
        "reason": reason,
    }


def is_shared_or_multi_tenant_host(host: str, *, brand_registry=None) -> bool:
    """True when `host` is a shared platform, multi-tenant host, abused SaaS host, shortener, or freemail."""
    return bool(classify_shared_host(host, brand_registry=brand_registry)["is_shared"])


def is_bare_host_feed_excluded(host: str) -> bool:
    """True when `host` must NEVER enter bare-host threat feeds (`public_threat_host`).

    Excludes shared roots, shorteners, freemail/shared mail roots, exact abused-SaaS roots,
    and major brand roots while STILL permitting exact tenant subdomains (e.g. `evil.pages.dev`,
    `phish.notion.site`) to be tracked at host level as soft `multi_tenant=True` entries.
    Exact URLs on ALL hosts (including excluded roots and IPs) are tracked in `public_threat_url_hash`.
    """
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return True
    h_bare = h.removeprefix("www.") if h.startswith("www.") and h.count(".") >= 2 else h
    saas_hosts = _builtin_saas_abuse_hosts()
    exact_excluded = (
        SHARED_PLATFORM_EXACT_HOSTS
        | BARE_HOST_FEED_EXTRA_EXCLUDED
        | SHORTENERS
        | BRAND_SHORTENERS
        | FREEMAIL
        | SHARED_MAILBOX_DOMAINS
        | SHARED_SENDER_DOMAINS
        | set(MULTI_TENANT_SUFFIXES)
        | saas_hosts
    )
    return h in exact_excluded or h_bare in exact_excluded


_FALLBACK_ABUSED_SAAS_DOMAINS: frozenset[str] = frozenset({
    "sharepoint.com",
    "1drv.ms",
    "onedrive.live.com",
    "docs.google.com",
    "drive.google.com",
    "sites.google.com",
    "forms.gle",
    "forms.office.com",
    "forms.cloud.microsoft",
    "canva.com",
    "notion.site",
    "docusign.net",
    "docusign.com",
    "acrobat.adobe.com",
    "pages.dev",
    "workers.dev",
    "firebaseapp.com",
    "web.app",
    "dropbox.com",
    "box.com",
    "we.tl",
    "wetransfer.com",
})


def _load_default_abused_saas_domains() -> frozenset[str]:
    try:
        from . import detection_packs
        loaded = detection_packs.load_saas_domains()
        if loaded:
            return loaded | _FALLBACK_ABUSED_SAAS_DOMAINS
    except Exception:
        pass
    return _FALLBACK_ABUSED_SAAS_DOMAINS


ABUSED_SAAS_DOMAINS: frozenset[str] = _load_default_abused_saas_domains()

APPLE_PRIVATE_RELAY_DOMAIN = "privaterelay.appleid.com"


def is_apple_private_relay(host_or_addr: str) -> bool:
    """True only for Apple's exact Private Email Relay host (`privaterelay.appleid.com`).

    Accepts a bare hostname, a plain email address, or a single RFC 5322 `Display <addr>`
    entry. Strictly rejects multi-address values, bare `appleid.com`, arbitrary subdomains
    (`evil.privaterelay.appleid.com`), and lookalikes (`privaterelay-appleid.com`).
    """
    val = (host_or_addr or "").strip()
    if not val:
        return False
    if any(ch in val for ch in "<>,\" \t\r\n"):
        pairs = _addr_list(val)
        if len(pairs) != 1:
            return False
        val = pairs[0][1]
    val = val.strip().lower()
    if "@" in val:
        val = val.rsplit("@", 1)[-1].strip()
    return val.rstrip(".") == APPLE_PRIVATE_RELAY_DOMAIN


_AR_IDENT_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
_AR_VERSION_RE = re.compile(r"[0-9]+")
_AR_PROP_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z][A-Za-z0-9_-]*=")
_AR_FORBIDDEN_VALUE_CHARS = frozenset(',<>"\\;()')
_AR_DELIM_CHARS = frozenset(" \t\r\n;(")


@dataclass(frozen=True, repr=False)
class ArClause:
    """One parsed RFC 8601 Authentication-Results clause (transient; never persist)."""
    method: str
    result: str
    props: tuple[tuple[str, tuple[str | None, ...]], ...]
    standalone_smtp_auth: bool = False
    truncated: bool = False

    def values(self, name: str) -> tuple[str | None, ...]:
        target = name.lower()
        for key, vals in self.props:
            if key == target:
                return vals
        return ()


def _skip_ar_cfws(text: str, pos: int) -> tuple[int, bool]:
    """Skip RFC 8601/5322 whitespace and nested `(...)` comments.

    Returns `(new_pos, True)` on success, or `(len(text), False)` on an unclosed
    comment so callers fail closed on the remainder of the header.
    """
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch in " \t\r\n":
            pos += 1
            continue
        if ch == "(":
            depth = 1
            pos += 1
            while pos < n and depth > 0:
                c = text[pos]
                if c == "\\":
                    pos += 2
                elif c == "(":
                    depth += 1
                    pos += 1
                elif c == ")":
                    depth -= 1
                    pos += 1
                else:
                    pos += 1
            if depth > 0:
                return n, False
            continue
        break
    return pos, True


def _scan_ar_quoted_segment(text: str, pos: int) -> tuple[str | None, int, bool]:
    """Scan a single RFC 8601/5322 quoted string starting at `pos` (`text[pos] == '"'`).

    Strictly non-recursive. Respects `\\` escapes while locating the closing quote
    so `\\"` cannot break out to smuggle clauses. Returns `(None, new_pos, True)`
    if any escape sequence occurred, `(raw_inner, new_pos, True)` for a clean
    quoted string, or `(None, len(text), False)` if the quote is unclosed.
    """
    n = len(text)
    pos += 1
    start = pos
    has_escape = False
    while pos < n:
        ch = text[pos]
        if ch == "\\":
            has_escape = True
            pos += 2
        elif ch == '"':
            raw_inner = text[start:pos]
            return (None if has_escape else raw_inner), pos + 1, True
        else:
            pos += 1
    return None, n, False


def _consume_ar_glued_tail(text: str, pos: int) -> tuple[int, bool, bool]:
    """Iteratively consume any contiguous non-delimiter characters (including adjacent quotes).

    Only whitespace, `;`, and `(` terminate an AR token; bare `)` is NOT a delimiter.
    Returns `(new_pos, had_tail, ok)` with O(1) stack depth.
    """
    n = len(text)
    had_tail = False
    while pos < n and text[pos] not in _AR_DELIM_CHARS:
        had_tail = True
        if text[pos] == '"':
            _, pos, ok = _scan_ar_quoted_segment(text, pos)
            if not ok:
                return n, True, False
        else:
            pos += 1
    return pos, had_tail, True


def _read_ar_quoted(text: str, pos: int) -> tuple[str | None, int, bool]:
    """Read an RFC 8601/5322 quoted string and fail closed on escapes or glued trailing text."""
    val, pos, ok = _scan_ar_quoted_segment(text, pos)
    if not ok:
        return None, pos, False
    pos, had_tail, ok = _consume_ar_glued_tail(text, pos)
    if not ok:
        return None, pos, False
    if had_tail:
        return None, pos, True
    return val, pos, True


def _read_ar_unquoted(text: str, pos: int) -> tuple[str, int]:
    """Read contiguous unquoted non-delimiter characters (`)` stays part of the token)."""
    n = len(text)
    start = pos
    while pos < n and text[pos] not in _AR_DELIM_CHARS and text[pos] != '"':
        pos += 1
    return text[start:pos], pos


def _read_ar_pvalue(text: str, pos: int, *, allow_empty_before_prop: bool) -> tuple[str | None, int, bool]:
    """Read one RFC 8601 `pvalue` after `=` and optional CFWS."""
    n = len(text)
    if pos >= n or text[pos] == ";":
        return "", pos, True
    if text[pos] == '"':
        return _read_ar_quoted(text, pos)
    tok, end = _read_ar_unquoted(text, pos)
    if allow_empty_before_prop and (_AR_PROP_START_RE.match(tok) or tok.lower().startswith("reason=")):
        return "", pos, True
    if end < n and text[end] == '"':
        # Reject adjacent quote glued to unquoted text while consuming it safely.
        end, _, ok = _consume_ar_glued_tail(text, end)
        return None, end, ok
    return tok, end, True


def _skip_ar_token(text: str, pos: int) -> tuple[int, bool]:
    """Consume the remainder of a malformed non-delimiter token (quote-aware)."""
    pos, _, ok = _consume_ar_glued_tail(text, pos)
    return pos, ok


def _skip_to_ar_semicolon(text: str, pos: int) -> tuple[int, bool]:
    """Advance past the next top-level `;` outside comments and quoted strings."""
    n = len(text)
    while pos < n:
        pos, ok = _skip_ar_cfws(text, pos)
        if not ok:
            return n, False
        if pos >= n:
            return n, True
        if text[pos] == ";":
            return pos + 1, True
        if text[pos] == '"':
            _, pos, ok = _read_ar_quoted(text, pos)
            if not ok:
                return n, False
        else:
            pos += 1
    return n, True


def _split_ar_body(raw_header: str) -> str:
    """Return the portion of an Authentication-Results header after the first top-level `;`."""
    text = raw_header or ""
    pos, n = 0, len(text)
    while pos < n:
        pos, ok = _skip_ar_cfws(text, pos)
        if not ok or pos >= n:
            return ""
        if text[pos] == ";":
            return text[pos + 1:]
        if text[pos] == '"':
            _, pos, ok = _read_ar_quoted(text, pos)
            if not ok:
                return ""
        else:
            pos += 1
    return ""


def parse_ar_clauses(body: str) -> tuple[ArClause, ...]:
    """Parse semicolon-delimited RFC 8601 `resinfo` clauses in linear time.

    Strips `(...)` comments as CFWS, splits `;` strictly outside comments and
    quoted strings, enforces CFWS boundaries between properties, supports
    optional `method/version` and quoted `pvalue` tokens, and fails closed on
    unclosed quotes or comments.
    """
    text = body or ""
    n = len(text)
    pos = 0
    clauses: list[ArClause] = []

    while pos < n:
        pos, ok = _skip_ar_cfws(text, pos)
        if not ok or pos >= n:
            break
        if text[pos] == ";":
            pos += 1
            continue

        m = _AR_IDENT_RE.match(text, pos)
        if not m:
            pos, ok = _skip_to_ar_semicolon(text, pos)
            if not ok:
                break
            continue

        head_kw = m.group(0)
        pos = m.end()
        pos, ok = _skip_ar_cfws(text, pos)
        if not ok:
            break

        method = ""
        result = ""
        standalone_smtp_auth = False
        prop_map: dict[str, list[str | None]] = {}
        abort = False

        if pos < n and text[pos] == ".":
            # Possible standalone `smtp.auth=...` clause.
            pos += 1
            pos, ok = _skip_ar_cfws(text, pos)
            if not ok:
                break
            m2 = _AR_IDENT_RE.match(text, pos)
            if not m2:
                pos, ok = _skip_to_ar_semicolon(text, pos)
                if not ok:
                    break
                continue
            prop_name = f"{head_kw}.{m2.group(0)}".lower()
            pos = m2.end()
            pos, ok = _skip_ar_cfws(text, pos)
            if not ok:
                break
            if pos >= n or text[pos] != "=":
                pos, ok = _skip_to_ar_semicolon(text, pos)
                if not ok:
                    break
                continue
            after_eq = pos + 1
            pos, ok = _skip_ar_cfws(text, after_eq)
            if not ok:
                if prop_name == "smtp.auth":
                    clauses.append(ArClause("", "", ((prop_name, (None,)),), True, True))
                break
            val, pos, ok = _read_ar_pvalue(text, pos, allow_empty_before_prop=(pos > after_eq))
            if prop_name != "smtp.auth":
                if not ok:
                    break
                pos, ok = _skip_to_ar_semicolon(text, pos)
                if not ok:
                    break
                continue
            standalone_smtp_auth = True
            prop_map[prop_name] = [val]
            if not ok:
                abort = True
        else:
            if pos < n and text[pos] == "/":
                pos += 1
                pos, ok = _skip_ar_cfws(text, pos)
                if not ok:
                    break
                vm = _AR_VERSION_RE.match(text, pos)
                if not vm:
                    pos, ok = _skip_to_ar_semicolon(text, pos)
                    if not ok:
                        break
                    continue
                pos = vm.end()
                pos, ok = _skip_ar_cfws(text, pos)
                if not ok:
                    break
            if pos >= n or text[pos] != "=":
                pos, ok = _skip_to_ar_semicolon(text, pos)
                if not ok:
                    break
                continue
            after_eq = pos + 1
            pos, ok = _skip_ar_cfws(text, after_eq)
            if not ok:
                clauses.append(ArClause(head_kw.lower(), "", (), False, True))
                break
            had_cfws_after_eq = pos > after_eq
            method = head_kw.lower()
            if pos < n and text[pos] == '"':
                # RFC 8601 `result` is an unquoted Keyword; consume safely and map to invalid.
                _, pos, ok = _read_ar_quoted(text, pos)
                result = ""
                if not ok:
                    abort = True
            else:
                res_tok, res_end = _read_ar_unquoted(text, pos)
                if had_cfws_after_eq and (_AR_PROP_START_RE.match(res_tok) or res_tok.lower().startswith("reason=")):
                    result = ""
                elif res_end < n and text[res_end] == '"':
                    pos, _, ok = _consume_ar_glued_tail(text, res_end)
                    result = ""
                    if not ok:
                        abort = True
                else:
                    result = res_tok.lower()
                    pos = res_end

        while not abort and pos < n:
            pos, ok = _skip_ar_cfws(text, pos)
            if not ok:
                abort = True
                break
            if pos >= n:
                break
            if text[pos] == ";":
                pos += 1
                break
            if text[pos] == '"':
                _, pos, ok = _read_ar_quoted(text, pos)
                if not ok:
                    abort = True
                    break
                continue
            m1 = _AR_IDENT_RE.match(text, pos)
            if not m1:
                pos, ok = _skip_ar_token(text, pos)
                if not ok:
                    abort = True
                    break
                continue
            k1 = m1.group(0)
            p_after = m1.end()
            p_next, ok = _skip_ar_cfws(text, p_after)
            if not ok:
                abort = True
                break
            had_cfws_after_key = p_next > p_after
            full_key = k1.lower()
            if p_next < n and text[p_next] == ".":
                p_dot = p_next + 1
                p_dot_cfws, ok = _skip_ar_cfws(text, p_dot)
                if not ok:
                    abort = True
                    break
                m2 = _AR_IDENT_RE.match(text, p_dot_cfws)
                if m2:
                    full_key = f"{k1}.{m2.group(0)}".lower()
                    p_after = m2.end()
                    p_next, ok = _skip_ar_cfws(text, p_after)
                    if not ok:
                        abort = True
                        break
                    had_cfws_after_key = p_next > p_after
                else:
                    pos, ok = _skip_ar_token(text, p_dot_cfws)
                    if not ok:
                        abort = True
                        break
                    continue
            if p_next < n and text[p_next] == "=":
                after_eq = p_next + 1
                pos, ok = _skip_ar_cfws(text, after_eq)
                if not ok:
                    prop_map.setdefault(full_key, []).append(None)
                    abort = True
                    break
                val, pos, ok = _read_ar_pvalue(text, pos, allow_empty_before_prop=(pos > after_eq))
                prop_map.setdefault(full_key, []).append(val)
                if not ok:
                    abort = True
                    break
            elif had_cfws_after_key or p_next >= n or text[p_next] == ";":
                pos = p_next
            else:
                pos, ok = _skip_ar_token(text, p_after)
                if not ok:
                    abort = True
                    break

        clauses.append(
            ArClause(
                method,
                result,
                tuple((k, tuple(v)) for k, v in prop_map.items()),
                standalone_smtp_auth,
                abort,
            )
        )
        if abort:
            break

    return tuple(clauses)


def has_unscoped_dmarc_fail(raw_header: str) -> bool:
    """Return True when an Authentication-Results header contains a top-level `dmarc=fail` clause."""
    body = _split_ar_body(raw_header)
    if not body:
        return False
    return any(clause.method == "dmarc" and clause.result == "fail" for clause in parse_ar_clauses(body))


def _clean_ar_token(value: str | None) -> str:
    """Validate a strict fail-closed AR property value.

    Rejects empty/None values, whitespace, C0/DEL/C1 controls, surrogateescape
    code points, invisible Unicode format characters, and structural delimiters.
    """
    if not isinstance(value, str) or not value:
        return ""
    for ch in value:
        code = ord(ch)
        if (
            ch.isspace()
            or code < 32
            or 0x7F <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or ch in _AR_FORBIDDEN_VALUE_CHARS
            or unicodedata.category(ch) in ("Cc", "Cf", "Cs")
        ):
            return ""
    return value


def _strip_single_trailing_dot(domain: str) -> str:
    return domain[:-1] if domain.endswith(".") else domain


def _extract_ar_domain(value: str | None, *, allow_address: bool = False,
                       require_at: bool = False, allow_empty_local: bool = False) -> str:
    """Extract a normalized domain from a validated AR property value, or '' on any anomaly."""
    clean = _clean_ar_token(value)
    if not clean:
        return ""
    if "@" in clean:
        if not (allow_address or require_at) or clean.count("@") != 1:
            return ""
        local, dom = clean.split("@", 1)
        if (not local and not allow_empty_local) or not dom:
            return ""
    else:
        if require_at:
            return ""
        dom = clean
    dom = _strip_single_trailing_dot(dom).lower()
    return dom if dom and not dom.endswith(".") else ""


def _trusted_stamp(msg: EmailMessage, authserv_id: str) -> tuple[str, str, bool]:
    """Select the first exact edge stamp. Count duplicates without ever merging them.

    Read the wire tokens so MIME encoded words cannot turn into a trusted server
    name or inject result clauses. Folded whitespace is valid around the delimiter.
    """
    edge = (authserv_id or "").strip().lower()
    status, first = "absent", ""
    for field, raw in msg.raw_items():
        if field.lower() != "authentication-results":
            continue
        if status == "absent":
            status = "unmatched"
        server, sep, body = str(raw).partition(";")
        if not edge or not sep or not server.isascii() or server.strip(" \t\r\n").lower() != edge:
            continue
        if status == "matched":
            return status, first, True
        status, first = "matched", body
    return status, first, False


_BENIGN_FROM_DISPLAY_DEFECTS = frozenset({
    "encoded word inside quoted string",
    "missing trailing whitespace after encoded-word",
    "missing leading whitespace before encoded-word",
    "period in 'phrase'",
})

_STRICT_ASCII_ADDR_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.(?:[A-Za-z]{2,}|xn--[A-Za-z0-9-]{2,})$"
)


def _single_from(msg: EmailMessage, *, allow_display_defects: bool = False) -> str:
    """Return one unambiguous From addr-spec, rejecting groups, multi-address, and syntax defects.

    When `allow_display_defects=True` (used solely alongside an explicit matching edge
    `header.from` for DMARC/DKIM alignment), tolerate only Python's known cosmetic
    display-name phrase defects (quoted RFC 2047 encoded-word or unquoted dot in phrase)
    provided both stdlib parsers agree on one valid ASCII addr-spec and no group syntax exists.
    """
    from .public_suffix import ascii_host

    fields = msg.get_all("From", [])
    if len(fields) != 1:
        return ""
    header = fields[0]
    defects = tuple(getattr(header, "defects", ()) or ())
    if defects:
        if not allow_display_defects:
            return ""
        if not all(str(d).strip() in _BENIGN_FROM_DISPLAY_DEFECTS for d in defects):
            return ""
    groups = getattr(header, "groups", ()) or ()
    if groups and (len(groups) != 1 or groups[0].display_name is not None):
        return ""
    addresses = getattr(header, "addresses", ()) or ()
    if len(addresses) != 1:
        return ""
    addr_obj = addresses[0]
    if not addr_obj.username or not addr_obj.domain:
        return ""
    raw_spec = str(addr_obj.addr_spec or "").strip().lower()
    if not raw_spec or raw_spec.count("@") != 1:
        return ""
    local_part, dom_part = raw_spec.split("@", 1)
    norm_dom = ascii_host(dom_part)
    if not local_part or not norm_dom:
        return ""
    norm_spec = f"{local_part}@{norm_dom}"
    if allow_display_defects:
        if not raw_spec.isascii() or not _STRICT_ASCII_ADDR_RE.fullmatch(norm_spec):
            return ""
    elif not _STRICT_ASCII_ADDR_RE.fullmatch(norm_spec):
        # Allow UTF-8 local/IDN on strict zero-defect headers if local has no whitespace/controls.
        if any(ch.isspace() or ord(ch) < 32 for ch in local_part) or not re.fullmatch(
            r"[A-Za-z0-9.-]+\.(?:[A-Za-z]{2,}|xn--[A-Za-z0-9-]{2,})", norm_dom
        ):
            return ""
    pairs = _addr_list(str(header))
    if len(pairs) != 1:
        return ""
    pair_addr = pairs[0][1]
    if pair_addr.count("@") != 1:
        return ""
    p_local, p_dom = pair_addr.split("@", 1)
    if f"{p_local}@{ascii_host(p_dom)}" != norm_spec:
        return ""
    return norm_spec


def _same_aligned_domain(from_domain: str, other_domain: str) -> bool:
    """Compare two validated domains for DMARC/DKIM alignment using Mozilla PSL with private suffixes.

    Private-suffix tenants (e.g. a.myfritz.net vs b.myfritz.net) never align with each other or
    with the apex. An exact match at a validated private-suffix apex itself (myfritz.net ==
    myfritz.net) aligns only when both hosts are identical valid public domains.
    """
    from .public_suffix import ascii_host, registrable_domain as psl_domain

    f_host = ascii_host(from_domain)
    o_host = ascii_host(other_domain)
    if not f_host or not o_host:
        return False
    sender = psl_domain(f_host, include_private=True)
    target = psl_domain(o_host, include_private=True)
    if sender and target:
        return sender == target
    # Exact match at a confirmed private-suffix apex (e.g. myfritz.net == myfritz.net)
    # where include_private=True returns None for both because the host itself is a private suffix.
    if sender is None and target is None and f_host == o_host:
        return bool(psl_domain(f_host, include_private=False, require_known_suffix=True) == f_host)
    return False


def independent_reply_redirect(msg: EmailMessage) -> bool:
    """A single non-shared sender directs replies to a distinct public mailbox service."""
    from .public_suffix import registrable_domain as tenant_domain

    domains = []
    for field in ("From", "Reply-To"):
        headers = msg.get_all(field, [])
        if len(headers) != 1 or getattr(headers[0], "defects", ()):
            return False
        addresses = getattr(headers[0], "addresses", ())
        if len(addresses) != 1 or not addresses[0].username or not addresses[0].domain:
            return False
        domains.append(addresses[0].domain.lower())
    sender, reply = domains
    domain = tenant_domain(sender, require_known_suffix=True)
    return bool(domain and reply in FREEMAIL_REPLY_DOMAINS and domain != reply
                and not is_shared_mailbox_domain(sender))


def _aligned_dmarc(from_addr: str, clause: ArClause, *, require_header_from: bool) -> bool:
    """A trusted DMARC pass binds one From. Validate header.from whenever supplied."""
    from_domain = from_addr.rpartition("@")[2].rstrip(".")
    if not from_domain:
        return False
    values = clause.values("header.from")
    if not values:
        return not require_header_from
    if len(values) != 1:
        return False
    domain = _extract_ar_domain(values[0], allow_address=True, allow_empty_local=False)
    if not domain:
        return False
    if is_apple_private_relay(from_domain):
        return domain in (APPLE_PRIVATE_RELAY_DOMAIN, "appleid.com")
    return _same_aligned_domain(from_domain, domain)


def _aligned_dkim_clause(from_addr: str, clause: ArClause) -> bool:
    """Return True when a DKIM-pass clause cryptographically aligns with From's registrable domain."""
    from_domain = (from_addr or "").rpartition("@")[2].strip().rstrip(".").lower()
    if not from_domain:
        return False
    d_vals = clause.values("header.d")
    i_vals = clause.values("header.i")
    if len(d_vals) > 1 or len(i_vals) > 1:
        return False
    if len(d_vals) == 1:
        dom = _extract_ar_domain(d_vals[0], allow_address=False)
        if not dom:
            return False
        if len(i_vals) == 1:
            i_dom = _extract_ar_domain(i_vals[0], require_at=True, allow_empty_local=True)
            if not i_dom or not (i_dom == dom or i_dom.endswith("." + dom)):
                return False
    elif len(i_vals) == 1:
        dom = _extract_ar_domain(i_vals[0], require_at=True, allow_empty_local=True)
        if not dom:
            return False
    else:
        return False
    if is_apple_private_relay(from_domain):
        return dom in (APPLE_PRIVATE_RELAY_DOMAIN, "appleid.com")
    return _same_aligned_domain(from_domain, dom)


def _aligned_spf_clause(from_addr: str, clause: ArClause) -> bool:
    """Return True when an SPF-pass clause explicitly aligns smtp.mailfrom with From's registrable domain."""
    from_domain = (from_addr or "").rpartition("@")[2].strip().rstrip(".").lower()
    if not from_domain or clause.truncated:
        return False
    mf_vals = clause.values("smtp.mailfrom")
    if len(mf_vals) != 1:
        return False
    dom = _extract_ar_domain(mf_vals[0], allow_address=True, allow_empty_local=False)
    if not dom:
        return False
    if is_apple_private_relay(from_domain):
        return dom in (APPLE_PRIVATE_RELAY_DOMAIN, "appleid.com")
    return _same_aligned_domain(from_domain, dom)


_DKIM_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


def _extract_dkim_clause_domain(clause: ArClause) -> str:
    """Extract normalized header.d (or header.i domain only) from a DKIM Authentication-Results clause."""
    d_vals = clause.values("header.d")
    if len(d_vals) == 1:
        dom = _extract_ar_domain(d_vals[0], allow_address=False)
        if dom and len(dom) <= 253 and _DKIM_DOMAIN_RE.fullmatch(dom) and "." in dom:
            return dom
    i_vals = clause.values("header.i")
    if len(i_vals) == 1:
        dom = _extract_ar_domain(i_vals[0], require_at=True, allow_empty_local=True)
        if dom and len(dom) <= 253 and _DKIM_DOMAIN_RE.fullmatch(dom) and "." in dom:
            return dom
    return ""


@dataclass(frozen=True, repr=False)
class AuthResults:
    """Transient edge evidence. Never persist the sender or the DKIM properties."""
    stamp: str
    duplicate_stamp: bool
    duplicate_result: bool
    from_addr: str
    submitted_as: str
    spf: str
    dkim: str
    dmarc: str
    dkim_passes: tuple[ArClause, ...]
    dkim_aligned: bool = False
    dkim_fails: tuple[str, ...] = ()
    dmarc_reason: str = "absent"
    spf_aligned: bool = False


def trusted_auth_results(msg: EmailMessage, authserv_id: str, *, require_header_from=False) -> AuthResults:
    """Use one edge stamp for all methods. Preserve DKIM signature prefix case."""
    stamp, body, duplicate = _trusted_stamp(msg, authserv_id)
    strict_from = _single_from(msg, allow_display_defects=False)
    relaxed_from = strict_from or _single_from(msg, allow_display_defects=True)
    # Display-only defect recovery requires an explicit matching header.from; strict_from stays
    # mandatory for smtp.auth / self-mail submission and when header.from is omitted.
    from_addr = strict_from
    results = {}
    repeated = set()
    dkim_passes: list[ArClause] = []
    spf_passes: list[ArClause] = []
    dkim_fails: list[str] = []
    submissions: list[ArClause] = []
    dmarc_seen = False
    dmarc_reason = "absent"

    for clause in parse_ar_clauses(body):
        if clause.standalone_smtp_auth:
            submissions.append(clause)
            continue
        method = clause.method
        if method not in ("spf", "dkim", "dmarc", "auth"):
            continue
        value = clause.result
        if method in results:
            repeated.add(method)
        results.setdefault(method, value if re.fullmatch(r"[a-z0-9_]+", value) else "other")
        if method == "spf" and value == "pass" and not clause.truncated:
            spf_passes.append(clause)
        if method == "dkim" and value == "pass" and not clause.truncated:
            dkim_passes.append(clause)
        elif method == "dkim" and value == "fail":
            fail_dom = _extract_dkim_clause_domain(clause)
            if fail_dom and fail_dom not in dkim_fails:
                dkim_fails.append(fail_dom)
        if method == "dmarc":
            dmarc_seen = True
            if value == "fail":
                results["dmarc"] = "fail"
                dmarc_reason = "fail"
            elif value == "pass" and results["dmarc"] == "pass":
                if clause.truncated:
                    results["dmarc"] = "none"
                    dmarc_reason = "malformed"
                elif strict_from and _aligned_dmarc(
                    strict_from, clause, require_header_from=require_header_from
                ):
                    dmarc_reason = "pass"
                elif (
                    not strict_from
                    and relaxed_from
                    and _aligned_dmarc(relaxed_from, clause, require_header_from=True)
                ):
                    from_addr = relaxed_from
                    dmarc_reason = "pass"
                else:
                    results["dmarc"] = "none"
                    dmarc_reason = "alignment_rejected" if relaxed_from else "malformed"
            elif value == "none" and results["dmarc"] == "none" and dmarc_reason == "absent":
                dmarc_reason = "explicit_none"
            elif value in ("temperror", "permerror") and dmarc_reason == "absent":
                dmarc_reason = "unavailable"
            elif dmarc_reason == "absent":
                dmarc_reason = "malformed"
        if method == "auth" and value == "pass":
            submissions.append(clause)

    # Don't allow a conflicting second result or duplicate/unmatched stamp to establish provenance.
    if duplicate or stamp in ("unmatched", "invalid"):
        dmarc_reason = "unavailable"
    elif "dmarc" in repeated and results["dmarc"] == "pass":
        results["dmarc"] = "none"
        dmarc_reason = "malformed"
    elif stamp == "matched" and not dmarc_seen:
        dmarc_reason = "absent"

    submitted_as = ""
    # Authenticated self-mail / local submission strictly requires defect-free strict_from.
    if (strict_from and len(submissions) == 1 and not submissions[0].truncated
            and "auth" not in repeated and results.get("auth", "pass") == "pass"):
        identities = submissions[0].values("smtp.auth")
        if len(identities) == 1:
            clean_id = _clean_ar_token(identities[0]).lower()
            if clean_id and clean_id.count("@") == 1 and re.fullmatch(r"[^@\s]+@[^@\s]+", clean_id):
                submitted_as = clean_id
    dkim_align_addr = strict_from or (
        relaxed_from
        if (stamp == "matched" and not duplicate and relaxed_from)
        else ""
    )
    dkim_aligned = bool(
        stamp == "matched"
        and not duplicate
        and results.get("dkim") == "pass"
        and dkim_align_addr
        and any(_aligned_dkim_clause(dkim_align_addr, clause) for clause in dkim_passes)
    )
    spf_aligned = bool(
        stamp == "matched"
        and not duplicate
        and "spf" not in repeated
        and results.get("spf") == "pass"
        and dkim_align_addr
        and len(spf_passes) == 1
        and _aligned_spf_clause(dkim_align_addr, spf_passes[0])
    )
    trusted_fails = tuple(dkim_fails) if (stamp == "matched" and not duplicate) else ()
    return AuthResults(stamp, duplicate, bool(repeated & {"spf", "dkim", "dmarc"}),
                       from_addr, submitted_as, results.get("spf", "none"), results.get("dkim", "none"),
                       results.get("dmarc", "none"), tuple(dkim_passes), dkim_aligned, trusted_fails,
                       dmarc_reason, spf_aligned)


_DKIM_DATED_RE = re.compile(r"(?:^|[^0-9])20[0-3][0-9](?:[-_]?(?:0[1-9]|1[0-2])(?:[-_]?(?:0[1-9]|[12][0-9]|3[01]))?)?(?:$|[^0-9])")
_DKIM_PROVIDER_STD_RE = re.compile(
    r"^(?:selector\d+|google|k[1-9]|s[1-9]|pm|fm[1-9]|sig\d+|cm|zendesk\d+|hs\d+|mandrill|mte\d+|em\d+|mail|default)$",
    re.I,
)
_DKIM_SEMANTIC_WORDS = frozenset({
    "marketing", "transactional", "newsletter", "billing", "support", "noreply",
    "corp", "mailgun", "postmark", "sendgrid", "ses", "bounce", "notify",
    "alerts", "promo", "service", "info",
})


def _classify_dkim_selector(selector: str) -> str:
    sel = (selector or "").strip().lower()
    if not sel:
        return "opaque"
    if _DKIM_DATED_RE.search(sel):
        return "dated"
    if _DKIM_PROVIDER_STD_RE.fullmatch(sel):
        return "provider_standard"
    parts = [p for p in re.split(r"[^a-z]+", sel) if p]
    if any(p in _DKIM_SEMANTIC_WORDS for p in parts):
        return "semantic"
    return "opaque"


def dkim_selector_info(msg: EmailMessage, sender_domain: str = "") -> dict | None:
    """Transient DKIM-Signature selector shape classification (zero raw selector persistence)."""
    headers = msg.get_all("DKIM-Signature") or []
    if not headers:
        return None
    sender_reg = registrable_domain((sender_domain or "").strip().lower().rstrip("."))
    chosen_sel = ""
    chosen_aligned = False
    sig_count = 0
    for raw in headers[:5]:
        text = str(raw or "")
        sig_count += 1
        sel_m = re.search(r"(?:^|;)\s*s\s*=\s*([a-z0-9._-]+)", text, re.I | re.ASCII)
        if not sel_m:
            continue
        sel = sel_m.group(1).strip().lower()
        d_m = re.search(r"(?:^|;)\s*d\s*=\s*([a-z0-9.-]+)", text, re.I | re.ASCII)
        d_dom = d_m.group(1).strip().lower().rstrip(".") if d_m else ""
        aligned = bool(sender_reg and d_dom and registrable_domain(d_dom) == sender_reg)
        if aligned and not chosen_aligned:
            chosen_sel = sel
            chosen_aligned = True
        elif not chosen_sel:
            chosen_sel = sel
    if not chosen_sel:
        return None
    return {
        "present": True,
        "selector_pattern": _classify_dkim_selector(chosen_sel),
        "aligned_signature": chosen_aligned,
        "signature_count": sig_count,
    }


def verified_apple_private_relay(msg: EmailMessage, authserv_id: str) -> bool:
    """Only Apple's exact relay host with a single, aligned, edge-verified From."""
    edge = trusted_auth_results(msg, authserv_id)
    return edge.dmarc == "pass" and is_apple_private_relay(edge.from_addr)


def verified_single_from_dmarc_pass(msg, authserv_id: str, *, require_header_from=False) -> bool:
    """An unambiguous single From with a trusted, aligned DMARC pass."""
    return trusted_auth_results(msg, authserv_id, require_header_from=require_header_from).dmarc == "pass"


_RFC8058_POST_RE = re.compile(r"^\s*List-Unsubscribe\s*=\s*One-Click\s*$", re.I)
_RFC8058_URI_RE = re.compile(r"<\s*(https://[^<>\s]+)\s*>", re.I)


def verified_rfc8058_one_click(msg: EmailMessage, authserv_id: str) -> bool:
    """Transient diagnostic sensor for cryptographically signed RFC 8058 One-Click headers.

    Observation-only in v2026.12.22: never substitutes for DMARC pass or weakens live floors.
    Requires:
    - Single trusted edge stamp (`matched`, no duplicate stamp), unambiguous single `From`, `dmarc != 'fail'`
    - Non-freemail, non-shared-mailbox, non-multi-tenant sender domain
    - Exactly one `List-Unsubscribe` header containing a valid public HTTPS URI (no IP/punycode/userinfo)
      and exactly one `List-Unsubscribe-Post: List-Unsubscribe=One-Click` header
    - A passing `edge.dkim_passes` clause (`header.d` aligned with `From`'s PSL registrable domain,
      `header.b` prefix uniquely matching one `DKIM-Signature` header) with no `l=` body-length tag
      and `h=` covering `from`, `subject`, `list-unsubscribe`, and `list-unsubscribe-post`.
    """
    edge = trusted_auth_results(msg, authserv_id)
    if (
        edge.stamp != "matched"
        or edge.duplicate_stamp
        or edge.dmarc == "fail"
        or edge.dkim != "pass"
        or not edge.from_addr
    ):
        return False
    from . import public_suffix as _psl
    from_dom = edge.from_addr.rpartition("@")[2].strip().rstrip(".").lower()
    own = _psl.registrable_domain(from_dom, require_known_suffix=True)
    if (
        not own
        or own in FREEMAIL
        or is_shared_mailbox_domain(from_dom)
        or is_shared_mailbox_domain(own)
        or is_multi_tenant_host(from_dom)
        or is_multi_tenant_host(own)
    ):
        return False
    unsub_hdrs = msg.get_all("List-Unsubscribe") or []
    post_hdrs = msg.get_all("List-Unsubscribe-Post") or []
    if len(unsub_hdrs) != 1 or len(post_hdrs) != 1:
        return False
    if not _RFC8058_POST_RE.fullmatch(str(post_hdrs[0] or "")):
        return False
    https_uris = _RFC8058_URI_RE.findall(str(unsub_hdrs[0] or ""))
    if not https_uris:
        return False
    valid_https = False
    for uri in https_uris:
        parsed = safe_urlparse(uri)
        if parsed is None:
            return False
        if parsed.scheme.lower() != "https":
            continue
        if parsed.username is not None or "@" in (parsed.netloc or ""):
            return False
        host = (parsed.hostname or "").strip().rstrip(".").lower()
        if not host or "xn--" in host or "." not in host:
            return False
        try:
            ipaddress.ip_address(host)
            return False
        except ValueError:
            pass
        if _psl.registrable_domain(host, include_private=False, require_known_suffix=True):
            valid_https = True
    if not valid_https:
        return False

    signatures = msg.get_all("DKIM-Signature") or []
    required_h = {"from", "subject", "list-unsubscribe", "list-unsubscribe-post"}
    for clause in edge.dkim_passes:
        domains = clause.values("header.d")
        prefixes = clause.values("header.b")
        if len(domains) != 1 or len(prefixes) != 1:
            continue
        domain = _extract_ar_domain(domains[0], allow_address=False)
        prefix = _clean_ar_token(prefixes[0])
        if (
            not domain
            or _psl.registrable_domain(domain, require_known_suffix=True) != own
            or not re.fullmatch(r"[A-Za-z0-9+/]{8,}=*", prefix)
        ):
            continue
        matches = []
        for field in signatures:
            pairs = [item.strip().split("=", 1) for item in str(field).split(";") if item.strip()]
            if any(len(item) != 2 for item in pairs):
                continue
            tags = {k.strip().lower(): re.sub(r"\s+", "", v) for k, v in pairs}
            if (
                len(tags) == len(pairs)
                and tags.get("d", "").lower().rstrip(".") == domain
                and tags.get("b", "").startswith(prefix)
            ):
                matches.append(tags)
        if len(matches) == 1 and "l" not in matches[0]:
            signed_h = {h.strip().lower() for h in matches[0].get("h", "").split(":") if h.strip()}
            if required_h <= signed_h:
                return True
    return False


def auth_diagnostics(msg: EmailMessage, authserv_id: str, auth: dict) -> dict[str, object]:
    """Return only finite states, never header contents, identities or server names."""
    stamp, _, _ = _trusted_stamp(msg, authserv_id)

    def state(method):
        value = auth.get(method, "none") if stamp == "matched" else "none"
        return value if value in ("pass", "fail", "none", "temperror", "permerror") else "other"

    return {
        "auth_stamp": stamp,
        "dkim_state": state("dkim"),
        "dmarc_state": state("dmarc"),
        "dkim_aligned": bool(auth.get("dkim_aligned")) if stamp == "matched" else False,
    }


def reply_line(in_n: int, out_n: int, relation: dict | None) -> str:
    """Legacy non-pilot formatter. Outbound observations do not establish replies.

    Kept for non-pilot compatibility; use baseline.counting_line for current pilot context.
    """
    in_n, out_n = int(in_n or 0), int(out_n or 0)
    if out_n == 0:
        return f"{in_n} in / {out_n} uit, nog geen antwoord"
    rate = float((relation or {}).get("reply_rate") or 0.0)
    if in_n and out_n <= in_n:
        if 0.0 < rate < 1.0 and abs(rate - out_n / in_n) <= 0.11:
            return f"{in_n} in / {out_n} uit, antwoordt {round(100.0 * out_n / in_n)}% van de tijd"
        return f"{in_n} in / {out_n} uit, {out_n} van {in_n} beantwoord"
    return f"{in_n} in / {out_n} uit, {out_n} antwoorden"

RISKY_EXT = {".html", ".htm", ".js", ".mjs", ".iso", ".img", ".hta", ".scr", ".lnk",
             ".vbs", ".exe", ".jar"}

MULTI_SUFFIX = {"co.uk", "org.uk", "com.au", "co.nz", "co.za", "com.br", "co.jp", "gouv.fr"}


# Hard ceilings on local work. No extra IMAP round trip or cloud request.
MAX_MESSAGE_BYTES = 64 * 1024 * 1024
MAX_MIME_NODES = 512
MAX_MIME_DEPTH = 32
MAX_BODY_CHARS = 16 * 1024 * 1024
MAX_HTML_DEPTH = 256
MAX_URL_CANDIDATES = 8192
LINK_SCAN_LIMIT = 500
MAX_PARSE_CPU_SECONDS = 10.0


class InspectionLimit(ValueError):
    """Deterministic resource refusal. Never retry an identical body."""


class _BoundedParser(BytesFeedParser):
    # The stdlib feed parser creates a node before processing its headers.
    # Check here so a rejected tree never has to be materialized or walked.
    nodes = 0

    def _new_message(self):
        self.nodes += 1
        if self.nodes > MAX_MIME_NODES or len(self._msgstack) >= MAX_MIME_DEPTH:
            raise InspectionLimit("MIME structure")
        super()._new_message()


def parse_message(raw: bytes) -> EmailMessage:
    if len(raw) > MAX_MESSAGE_BYTES:
        raise InspectionLimit("message size")
    parser = _BoundedParser(policy=email.policy.default)
    deadline = time.thread_time() + MAX_PARSE_CPU_SECONDS
    for start in range(0, len(raw), 64 * 1024):
        parser.feed(raw[start:start + 64 * 1024])
        if time.thread_time() > deadline:
            raise InspectionLimit("MIME processing time")
    result = parser.close()
    if time.thread_time() > deadline:
        raise InspectionLimit("MIME processing time")
    return result


def registrable_domain(host: str) -> str:
    """Resolve registrable domain using bundled Mozilla PSL (ICANN section) with safe fallback.

    Fixes multi-label country suffixes (e.g. .com.ar, .com.np, .co.id) without altering
    legacy private-suffix storage keys; use `tenant_registrable_domain()` when tenant
    isolation across private suffixes (e.g. pages.dev, myfritz.net) is required.
    """
    host = (host or "").strip().strip(".").lower()
    if not host or host.replace(".", "").isdigit():
        return host
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    from .public_suffix import registrable_domain as psl_domain
    icann = psl_domain(host, include_private=False, require_known_suffix=True)
    if icann:
        return icann
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def tenant_registrable_domain(host: str) -> str:
    """Resolve tenant domain using Mozilla PSL including private suffixes.

    Keeps sibling tenants separate (e.g. a.myfritz.net != b.myfritz.net, a.pages.dev != b.pages.dev),
    resolves exact private-suffix apexes to themselves (myfritz.net -> myfritz.net), and falls back
    cleanly for IP literals or unknown local suffixes.
    """
    clean = (host or "").strip().strip(".").lower()
    if not clean or clean.replace(".", "").isdigit():
        return clean
    try:
        ipaddress.ip_address(clean.strip("[]"))
        return clean
    except ValueError:
        pass
    from .public_suffix import ascii_host, registrable_domain as psl_domain
    norm = ascii_host(clean)
    if norm:
        priv = psl_domain(norm, include_private=True, require_known_suffix=True)
        if priv:
            return priv
        # Exact private-suffix apex (e.g. myfritz.net): keep apex distinct from subdomains.
        if psl_domain(norm, include_private=False, require_known_suffix=True) == norm:
            return norm
    return registrable_domain(clean)


def _addr_list(value: str) -> list[tuple[str, str]]:
    return [(n or "", a.lower()) for n, a in getaddresses([value or ""]) if a]


_WORD_RE = re.compile(r"[a-z0-9]+")


_HOMOGLYPH_FOLD_MAP = str.maketrans({
    # Cyrillic visual lookalikes (lower & upper)
    "\u0430": "a", "\u0410": "a",  # а, А
    "\u0432": "b", "\u0412": "b",  # в, В
    "\u0441": "c", "\u0421": "c",  # с, С
    "\u0501": "d", "\u0500": "d",  # ԁ, Ԁ
    "\u0435": "e", "\u0415": "e",  # е, Е
    "\u04bb": "h", "\u04ba": "h",  # һ, Һ
    "\u0456": "i", "\u0406": "i",  # і, І
    "\u0458": "j", "\u0408": "j",  # ј, Ј
    "\u043a": "k", "\u041a": "k",  # к, К
    "\u043c": "m", "\u041c": "m",  # м, М
    "\u043d": "h", "\u041d": "h",  # н, Н
    "\u043e": "o", "\u041e": "o",  # о, О
    "\u0440": "p", "\u0420": "p",  # р, Р
    "\u0455": "s", "\u0405": "s",  # ѕ, Ѕ
    "\u0442": "t", "\u0422": "t",  # т, Т
    "\u0443": "y", "\u0423": "y",  # у, У
    "\u0445": "x", "\u0425": "x",  # х, Х
    "\u0475": "v", "\u0474": "v",  # ѵ, Ѵ
    "\u0454": "e", "\u0404": "e",  # є, Є
    # Greek visual lookalikes (lower & upper)
    "\u03b1": "a", "\u0391": "a",  # α, Α
    "\u03b2": "b", "\u0392": "b",  # β, Β
    "\u03b5": "e", "\u0395": "e",  # ε, Ε
    "\u03b6": "z", "\u0396": "z",  # ζ, Ζ
    "\u03b7": "h", "\u0397": "h",  # η, Η
    "\u03b9": "i", "\u0399": "i",  # ι, Ι
    "\u03ba": "k", "\u039a": "k",  # κ, Κ
    "\u03bc": "m", "\u039c": "m",  # μ, Μ
    "\u03bd": "v", "\u039d": "n",  # ν, Ν
    "\u03bf": "o", "\u039f": "o",  # ο, Ο
    "\u03c1": "p", "\u03a1": "p",  # ρ, Ρ
    "\u03c4": "t", "\u03a4": "t",  # τ, Τ
    "\u03c5": "u", "\u03a5": "u",  # υ, Υ
    "\u03c7": "x", "\u03a7": "x",  # χ, Χ
})
_DISPLAY_TOKEN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _normalize_brand_text(text: str) -> str:
    """Strip zero-width chars, fold visual homoglyphs and accents for brand token matching."""
    cleaned = _ZERO_WIDTH_RE.sub("", str(text or "")).replace("\u00ad", "")
    nfkc = unicodedata.normalize("NFKC", cleaned)
    return _fold_brand_accents(nfkc.translate(_HOMOGLYPH_FOLD_MAP))


def _fold_brand_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def _words(text: str) -> list[str]:
    """Lowercased, homoglyph- & accent-folded words: 'ABN-AMRO  Bank' -> ['abn', 'amro', 'bank']."""
    return _WORD_RE.findall(_normalize_brand_text(text))


def detect_display_script_obfuscation(display_name: str) -> dict:
    """Detect zero-width chars or per-token LATIN+(CYRILLIC|GREEK) mixing in a display name.

    Pure non-Latin names and separate-token bilingual names (e.g. 'Иван (Ivan)') return detected=False.
    """
    raw = str(display_name or "")
    if not raw:
        return {"detected": False, "mixed_script": False, "zero_width": False}
    zero_width = bool(_ZERO_WIDTH_RE.search(raw))
    stripped = _ZERO_WIDTH_RE.sub("", raw)
    mixed_script = False
    for token in _DISPLAY_TOKEN_RE.findall(stripped):
        scripts: set[str] = set()
        for ch in token:
            name = unicodedata.name(ch, "")
            if name.startswith("LATIN "):
                scripts.add("LATIN")
            elif name.startswith("CYRILLIC "):
                scripts.add("CYRILLIC")
            elif name.startswith("GREEK "):
                scripts.add("GREEK")
        if "LATIN" in scripts and (("CYRILLIC" in scripts) or ("GREEK" in scripts)):
            mixed_script = True
            break
    return {
        "detected": bool(mixed_script or zero_width),
        "mixed_script": mixed_script,
        "zero_width": zero_width,
    }


_SHORT_ACRONYM_CONTEXT_CUES: frozenset[str] = frozenset({
    "bank", "banking", "card", "cards", "creditcard", "kreditkarte",
    "klantenservice", "kundenservice", "service", "support", "helpdesk",
    "security", "beveiliging", "sicherheit", "verify", "verificatie", "verifizierung",
    "account", "konto", "login", "inloggen", "anmelden", "portal", "online",
    "pakket", "paket", "parcel", "delivery", "bezorging", "lieferung", "shipment", "zending", "sendung",
    "overheid", "studiefinanciering", "reizen", "reisen", "travel",
    "pay", "payment", "betaling", "zahlung", "billing", "factuur", "rechnung", "invoice",
    "alert", "melding", "warnung", "update", "confirm", "bevestiging", "bestatigung",
    "banque", "carte", "securite", "compte", "connexion", "colis", "livraison",
    "paiement", "facture", "alerte", "confirmation",
    "ecommerce", "express", "group", "direct", "diba", "nl", "de", "fr",
})

_BRAND_RAW_SPAN_RE = re.compile(
    r"(?:[^\W_]|[\u200b-\u200f\ufeff\u2060\u202a-\u202e\u2066-\u2069\u00ad])+",
    re.UNICODE,
)
_HONORIFIC_DOT_SPACE_RE = re.compile(r"^\.\s+")


def _raw_tokens_for_brand_match(text: str) -> list[tuple[str, str, bool, bool, str]]:
    """Return `(folded_word, raw_token, had_zero_width, had_homoglyph, trailing_chars)` tuples."""
    # Compose decomposed accents before finding spans so they never split a word.
    raw_in = unicodedata.normalize("NFC", str(text or ""))
    zw_stripped_segments: list[tuple[str, str, bool, bool, str]] = []
    # Match word-like spans allowing internal zero-width/soft-hyphen chars so `I\u200bNG` stays one token.
    for m in _BRAND_RAW_SPAN_RE.finditer(raw_in):
        seg = m.group(0)
        had_zw = bool(_ZERO_WIDTH_RE.search(seg) or "\u00ad" in seg)
        clean = _ZERO_WIDTH_RE.sub("", seg).replace("\u00ad", "")
        if not clean:
            continue
        nfkc = unicodedata.normalize("NFKC", clean)
        translated = nfkc.translate(_HOMOGLYPH_FOLD_MAP)
        had_homoglyph = translated != nfkc
        folded_text = _fold_brand_accents(translated)
        trailing = raw_in[m.end():m.end() + 4]
        for w in _WORD_RE.findall(folded_text):
            zw_stripped_segments.append((w, nfkc, had_zw, had_homoglyph, trailing))
    return zw_stripped_segments


def _is_short_alpha_acronym_brand(brand: str, want_words: list[str]) -> bool:
    raw = str(brand or "").strip()
    return bool(
        len(want_words) == 1
        and 1 <= len(want_words[0]) <= 3
        and raw.isalpha()
        and raw.isupper()
    )


def _acronym_occurrence_matches(
    tokens: list[tuple[str, str, bool, bool, str]],
    idx: int,
    *,
    brand_raw: str,
) -> bool:
    """Validate one matched short all-caps acronym occurrence against raw casing & local context."""
    _folded_w, raw_tok, had_zw, had_homoglyph, trailing = tokens[idx]
    # 1. Script/zero-width obfuscation always counts as an adversarial brand match.
    if had_zw or had_homoglyph:
        return True
    alpha_chars = [ch for ch in raw_tok if ch.isalpha()]
    if not alpha_chars:
        return False
    # 2. Exact all-caps (e.g. "ING", "ING.", "ICS-card verify", "DUO", "TUI") always matches.
    if all(ch.isupper() for ch in alpha_chars):
        return True
    # 3. Mixed/sponge-case obfuscation (uppercase letter after first char, e.g. "iNg", "iNg Bank").
    if any(ch.isupper() for ch in alpha_chars[1:]):
        return True
    # 4. General title-case/lowercase honorific abbreviation `<tok>. <Name>` (dot followed by
    #    whitespace and a non-cue token, e.g. "Ing. Jan de Vries — Factuur 2026-01"): never
    #    matches as a brand, while domain labels ("ing.nl", "ing.de") and immediately cued
    #    phrases ("Ing. Bank", "Ing. Klantenservice") still match via step 5.
    if _HONORIFIC_DOT_SPACE_RE.match(trailing):
        next_tok = tokens[idx + 1][0] if idx + 1 < len(tokens) else ""
        if next_tok not in _SHORT_ACRONYM_CONTEXT_CUES:
            return False
    # 5. Title-case / lowercase acronym (e.g. "Ing Bank", "ing.nl", "ics-card verify", "dhl pakket")
    #    matches only when paired with a nearby brand/service/security cue within +/-2 tokens.
    lo = max(0, idx - 2)
    hi = min(len(tokens), idx + 3)
    for j in range(lo, hi):
        if j == idx:
            continue
        if tokens[j][0] in _SHORT_ACRONYM_CONTEXT_CUES:
            return True
    return False


def mentions_brand(
    text: str,
    brand_names: tuple[str, ...],
    *,
    exact_case_acronyms: frozenset[str] = frozenset(),
) -> bool:
    """True when `text` names a brand as WHOLE words — never as a substring.

    A plain `brand in text` test made 'Ingrid', 'Booking.com' and 'Mailing list' all an ING
    impersonation (measured 2026-11-05: `Ingrid <i@example.nl>` produced "displaynaam noemt een
    merk"), which floors innocent mail to `review` — a coloured flag plus an alert per message.
    Brand names are matched as token *sequences*, so multi-word brands keep working:
    'ABN AMRO' still hits 'ABN AMRO Bank' and 'ABN-AMRO'. For short (<=3 char) all-caps
    alphabetic acronyms (e.g. ING, DUO, ICS, TUI) or brands explicitly flagged via
    `exact_case_acronyms`, raw-case precision distinguishes title-case honorifics and
    common words ('Ing. Jan de Vries', 'Duo Piano', 'Tui Bird') from uppercase, obfuscated,
    or brand-cued mentions ('ING.', 'iNg Bank', 'ICS-card verify').
    """
    tokens = _raw_tokens_for_brand_match(text)
    if not tokens:
        return False
    hay = [t[0] for t in tokens]
    for brand in brand_names:
        want = _words(brand)
        n = len(want)
        if not n or n > len(hay):
            continue
        short_acronym = (
            _is_short_alpha_acronym_brand(brand, want)
            or (n == 1 and str(brand).strip().casefold() in exact_case_acronyms)
        )
        for i in range(len(hay) - n + 1):
            if hay[i:i + n] == want:
                if not short_acronym or _acronym_occurrence_matches(tokens, i, brand_raw=str(brand)):
                    return True
    return False


def sender_facts(
    msg: EmailMessage,
    brand_names: tuple[str, ...] = (),
    *,
    exact_case_acronyms: frozenset[str] = frozenset(),
) -> dict:
    pairs = _addr_list(msg.get("From", "")) or [("", "")]
    display, addr = pairs[0]
    domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
    reply = _addr_list(msg.get("Reply-To", ""))
    reply_domain = reply[0][1].rsplit("@", 1)[-1] if reply else ""
    hay = f"{display} {msg.get('Subject', '')}"
    return {
        "display_name": display,
        "from_addr": addr,
        "from_domain": domain,
        "registrable_domain": registrable_domain(domain),
        "reply_to": reply[0][1] if reply else "",
        "reply_domain": reply_domain,
        "freemail": registrable_domain(domain) in FREEMAIL,
        # Both are whole-word matches: a substring test turned 'Ingrid' and 'Booking.com' into
        # ING impersonation (see mentions_brand).
        "claims_brand": mentions_brand(hay, brand_names, exact_case_acronyms=exact_case_acronyms),
        "brand_in_display": mentions_brand(display, brand_names, exact_case_acronyms=exact_case_acronyms),
        "return_path_domain": (_addr_list(msg.get("Return-Path", "")) or [("", "")])[0][1]
                              .rsplit("@", 1)[-1],
        "date": mail_date(msg),
        "subject": str(msg.get("Subject", "") or ""),
    }


def mail_date(msg: EmailMessage) -> str:
    """The Date header, normalised to `YYYY-MM-DD HH:MM (weekdag)`; empty when unparseable.

    Without it the model has no reference point for the dates inside a mail, and it invented one:
    it called a filename date "in de toekomst" by guessing the mail had arrived months earlier
    (CBR, 2026-11-05). A sender can forge this header, but a mail that lies about its own date is
    evidence, not a blind spot.
    """
    raw = (msg.get("Date") or "").strip()
    if not raw:
        return ""
    try:
        when = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return raw[:40]
    if when is None:
        return raw[:40]
    return f"{when:%Y-%m-%d %H:%M} ({when:%a})"


def _addr_domain(addr: str) -> str:
    return (addr or "").rsplit("@", 1)[-1].strip().lower()


def _in_domain(addr: str, domain: str) -> bool:
    d = _addr_domain(addr)
    return bool(d) and bool(domain) and (d == domain or d.endswith("." + domain))


# An address inside a Received: header, bracketed: `([fd4d:...::9])`, `[IPv6:2a01:...]`, `[49.12.244.148]`.
_RECEIVED_ADDR = re.compile(r"\[\s*(?:IPv6:)?([0-9A-Fa-f:.]{7,})\s*\]")


def has_external_hop(msg: EmailMessage) -> bool:
    """True when any Received: line names a globally routable address — i.e. the mail came in.

    A mail injected on the host itself (Postfix handing it to LMTP) only ever carries our own
    private/ULA hops: `from quarantine (…172.22.1.250) by mail.example.com`, then
    `from mail.example.com ([fd4d:…::9]) by <container> with LMTP`. A message with no Received:
    header at all proves nothing, so it counts as external (the safe direction).
    """
    lines = msg.get_all("Received") or []
    if not lines:
        return True
    for line in lines:
        for cand in _RECEIVED_ADDR.findall(str(line)):
            try:
                if ipaddress.ip_address(cand).is_global:
                    return True
            except ValueError:
                continue
    return False


def auth_summary(msg: EmailMessage, authserv_id: str, own_domain: str = "") -> dict:
    """Verdicts from the header our own edge stamped (`authserv_id`). Absent => all 'none'.

    `local_submission` is deliberately narrow (only own-domain authenticated mail): the authenticated SMTP session must sit in our own domain AND the
    From address must too. An empty `own_domain` never yields a local submission — the exception
    is opt-in, never a default, so a mailbox that has not been configured cannot silently start
    trusting someone else's authenticated host.
    """
    own = (own_domain or "").strip().lower()
    edge = trusted_auth_results(msg, authserv_id)
    out = {"spf": edge.spf, "dkim": edge.dkim, "dmarc": edge.dmarc,
           "dkim_aligned": edge.dkim_aligned, "spf_aligned": edge.spf_aligned,
           "stamped": edge.stamp == "matched", "authserv": authserv_id,
           "submitted_as": edge.submitted_as,
           "local_submission": (_in_domain(edge.submitted_as, own) and _in_domain(edge.from_addr, own)),
           "local_mta_injected": False, "dkim_signed": bool(msg.get("DKIM-Signature"))}

    # Mail our own MTA injects itself (mailcow's quarantine notifier, local system mail) never
    # passes rspamd's milter, so it carries NO Authentication-Results header at all — not
    # `none/none/none`, but nothing. Read as "unauthenticated", that turned our own quarantine
    # notification into a hard `claimt een eigen adres` hit AND made the model call it `review`
    # (live 2026-11-07, three times in one week). The discriminator is structural, not textual:
    # no stamp at all, no globally routable hop in the Received chain, and a From address in our
    # own domain. Mail from outside to our MX always carries the milter's stamp, so this
    # combination can only describe a message injected on the host itself.
    if edge.stamp == "absent" and _in_domain(edge.from_addr, own) and not has_external_hop(msg):
        out["local_mta_injected"] = True
    return out


def dmarc_reason(msg: EmailMessage, authserv_id: str) -> str:
    """Return bounded DMARC reason code (pass, fail, explicit_none, absent, alignment_rejected, malformed, unavailable)."""
    return trusted_auth_results(msg, authserv_id).dmarc_reason


def rspamd_evidence(msg: EmailMessage) -> dict:
    """What the scanner already decided, read from the header mailcow writes onto the message.

    `X-Spamd-Result: default: False [4.03 / 15.00];` followed by one line per symbol with its own
    contribution: `REPLYTO_MX_NONE(4.00)[…]`, `BAYES_HAM(-2.00)[88.12%]`. That is the deterministic
    layer's own verdict, and recomputing it in Python is how a reviewer turns into a second scanner.
    Everything here is read-only and parsed as text: no network, no re-scan.
    """
    out = {"present": False, "score": None, "reject": None, "action": "",
           "symbols": []}
    raw = str(msg.get("X-Spamd-Result", "") or "")
    if not raw:
        return out
    out["present"] = True
    head = re.match(
        r"\s*\S+:\s*(\w+)\s*\[\s*(-?\d+(?:\.\d+)?)\s*/\s*(-?\d+(?:\.\d+)?)\s*\]",
        raw,
    )
    if head:
        try:
            score_val = float(head.group(2))
            reject_val = float(head.group(3))
        except ValueError:
            score_val = reject_val = None
        else:
            out["action"] = head.group(1).lower()
            out["score"] = score_val
            out["reject"] = reject_val
    for m in re.finditer(r"([A-Z][A-Z0-9_]{2,})\s*\(\s*(-?\d+(?:\.\d+)?)\s*\)", raw):
        try:
            sym_score = float(m.group(2))
        except ValueError:
            continue
        out["symbols"].append({"name": m.group(1), "score": sym_score})
    out["symbols"].sort(key=lambda s: -abs(s["score"]))
    return out


def spam_score(msg: EmailMessage) -> float | None:
    return rspamd_evidence(msg)["score"]


def bulk_reason(msg: EmailMessage) -> str | None:
    if msg.get("List-Unsubscribe"):
        return "list-unsubscribe"
    if msg.get("List-Id"):
        return "list-id"
    if (msg.get("Precedence", "") or "").lower() in {"bulk", "list", "junk"}:
        return "precedence"
    return None


def bulk_suppression_authenticated(auth: dict | None) -> bool:
    """True iff verified current-message auth or validated local provenance permits bulk suppression.

    Never relies on established_contact, a model newsletter category, or raw bulk/unsubscribe headers.
    """
    if not isinstance(auth, dict):
        return False
    return bool(
        auth.get("dmarc") == "pass"
        or auth.get("local_submission") is True
        or auth.get("local_mta_injected") is True
    )


_UNICODE_HSPACE = r" \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000"
_INVISIBLE_PADDING_RE = re.compile(r"[\u00ad\u034f\u200b\u200c\u200d\ufeff\u2060]+")
_BLANK_LINE_CHARS_RE = re.compile(rf"^[{_UNICODE_HSPACE}]+$", re.M)
_HORIZONTAL_SPACE_RUN_RE = re.compile(rf"[{_UNICODE_HSPACE}]{{3,}}")
_STRIP_BODY_CHARS = (
    " \t\n\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
)

_P_CLOSING_TAGS = frozenset({
    "address", "article", "aside", "blockquote", "dd", "details", "dialog", "div",
    "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2",
    "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li", "main", "nav", "ol",
    "p", "pre", "section", "table", "ul",
})
_P_SCOPE_BARRIERS = frozenset({"table", "tbody", "thead", "tfoot", "tr", "td", "th", "body", "html"})
_LI_SCOPE_BARRIERS = frozenset({"ul", "ol", "menu", "table", "td", "th", "body", "html"})
_DL_SCOPE_BARRIERS = frozenset({"dl", "table", "td", "th", "body", "html"})
_CELL_SCOPE_BARRIERS = frozenset({"tr", "table", "tbody", "thead", "tfoot", "body", "html"})
_ROW_SCOPE_BARRIERS = frozenset({"table", "tbody", "thead", "tfoot", "body", "html"})
_RELATIVE_FONT_SIZE_RE = re.compile(r"^(?:\d+(?:\.\d+)?)(?:%|em)$", re.I)


def _find_open_tag(stack_tags: list[str], targets: frozenset[str], barriers: frozenset[str]) -> int | None:
    for idx in range(len(stack_tags) - 1, -1, -1):
        t = stack_tags[idx]
        if t in targets:
            return idx
        if t in barriers:
            return None
    return None


def _implicit_close_index(stack_tags: list[str], new_tag: str) -> int | None:
    if new_tag == "li":
        idx = _find_open_tag(stack_tags, frozenset({"li"}), _LI_SCOPE_BARRIERS)
        if idx is not None:
            return idx
    if new_tag in ("dt", "dd"):
        idx = _find_open_tag(stack_tags, frozenset({"dt", "dd"}), _DL_SCOPE_BARRIERS)
        if idx is not None:
            return idx
    if new_tag in ("td", "th"):
        return _find_open_tag(stack_tags, frozenset({"td", "th"}), _CELL_SCOPE_BARRIERS)
    if new_tag == "tr":
        return _find_open_tag(stack_tags, frozenset({"tr"}), _ROW_SCOPE_BARRIERS)
    if new_tag in _P_CLOSING_TAGS:
        return _find_open_tag(stack_tags, frozenset({"p"}), _P_SCOPE_BARRIERS)
    return None


def _next_css_visibility_state(
    attrs_dict: dict[str, str],
    parent_hard: bool,
    parent_vis: bool,
    parent_fs: bool,
    parent_bg_non_white: bool,
    parent_white_text: bool,
) -> tuple[bool, bool, bool, bool, bool]:
    decls = _parse_inline_style(attrs_dict.get("style", ""))
    hard_hidden = (
        parent_hard
        or decls.get("display") == "none"
        or bool(_OPACITY_ZERO_RE.match(decls.get("opacity", "")))
    )
    vis_val = decls.get("visibility", "")
    if not vis_val or vis_val == "inherit":
        vis_hidden = parent_vis
    elif vis_val in ("hidden", "collapse"):
        vis_hidden = True
    else:
        vis_hidden = False

    fs_val = decls.get("font-size", "")
    if not fs_val or fs_val == "inherit":
        fs_hidden = parent_fs
    elif _FONT_SIZE_HIDDEN_RE.match(fs_val):
        fs_hidden = True
    elif parent_fs and _RELATIVE_FONT_SIZE_RE.match(fs_val):
        fs_hidden = True
    else:
        fs_hidden = False

    bg_state = _is_non_white_bg(decls.get("background-color", ""))
    if bg_state is None:
        bg_state = _is_non_white_bg(decls.get("background", ""))
    if bg_state is None:
        bg_state = _is_non_white_bg(attrs_dict.get("bgcolor", ""))
    elem_bg_non_white = parent_bg_non_white if bg_state is None else bg_state

    color_val = decls.get("color", "")
    if not color_val or color_val == "inherit":
        white_text = parent_white_text
    else:
        white_text = _is_white_color(color_val)

    return hard_hidden, vis_hidden, fs_hidden, elem_bg_non_white, white_text


class _TextHTML(HTMLParser):
    SKIP = {"script", "style", "title"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        # Stack entries: (tag, in_skip, hard_hidden, vis_hidden, fs_hidden)
        self._stack: list[tuple[str, bool, bool, bool, bool]] = []
        self.visible_out: list[str] = []
        self.all_out: list[str] = []

    def _in_skip(self) -> bool:
        return bool(self._stack and self._stack[-1][1])

    def _in_hidden(self) -> bool:
        return bool(self._stack and (self._stack[-1][2] or self._stack[-1][3] or self._stack[-1][4]))

    def _auto_close(self, new_tag: str) -> None:
        idx = _implicit_close_index([entry[0] for entry in self._stack], new_tag)
        if idx is not None:
            del self._stack[idx:]

    def handle_starttag(self, tag, attrs):
        tag_l = (tag or "").lower()
        self._auto_close(tag_l)
        if tag_l in _VOID_HTML_TAGS:
            if tag_l == "br" and not self._in_skip():
                self.all_out.append("\n")
                if not self._in_hidden():
                    self.visible_out.append("\n")
            return
        attrs_dict = {(k or "").lower(): (v or "") for k, v in attrs}
        if self._stack:
            _, p_skip, p_hard, p_vis, p_fs = self._stack[-1]
        else:
            p_skip, p_hard, p_vis, p_fs = False, False, False, False
        in_skip = p_skip or (tag_l in self.SKIP)
        hard_hidden, vis_hidden, fs_hidden, _, _ = _next_css_visibility_state(
            attrs_dict, p_hard, p_vis, p_fs, False, False,
        )
        if len(self._stack) >= MAX_HTML_DEPTH:
            _note_soft_limit("html_depth")
        else:
            self._stack.append((tag_l, in_skip, hard_hidden, vis_hidden, fs_hidden))
        if not in_skip and tag_l in {"p", "br", "tr", "div", "li"}:
            self.all_out.append("\n")
            if not (hard_hidden or vis_hidden or fs_hidden):
                self.visible_out.append("\n")

    def handle_startendtag(self, tag, attrs):
        tag_l = (tag or "").lower()
        if tag_l in _VOID_HTML_TAGS:
            self._auto_close(tag_l)
        if tag_l == "br" and not self._in_skip():
            self.all_out.append("\n")
            if not self._in_hidden():
                self.visible_out.append("\n")

    def handle_endtag(self, tag):
        tag_l = (tag or "").lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                del self._stack[idx:]
                break

    def handle_data(self, data):
        if not data or self._in_skip():
            return
        self.all_out.append(data)
        if not self._in_hidden():
            self.visible_out.append(data)


def html_to_text(html: str) -> str:
    p = _TextHTML()
    p.feed(html)
    p.close()
    vis = "".join(p.visible_out)
    chosen = vis if _normalise_body_text(vis) else "".join(p.all_out)
    return re.sub(r"\n{3,}", "\n\n", chosen)


def _normalise_body_text(text: str) -> str:
    text = re.sub(r"\r\n?", "\n", text or "")
    text = _INVISIBLE_PADDING_RE.sub("", text)
    text = _BLANK_LINE_CHARS_RE.sub("", text)
    text = _HORIZONTAL_SPACE_RUN_RE.sub(" ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip(_STRIP_BODY_CHARS)


_ENCAPSULATED_MSG_TYPES = frozenset({"message/rfc822", "message/global"})
_SKIP_REPORT_SUBPART_TYPES = frozenset({
    "message/delivery-status",
    "message/global-delivery-status",
    "message/disposition-notification",
    "text/rfc822-headers",
})
MAX_ENCAPSULATED_DEPTH = 2
MAX_ENCAPSULATED_MESSAGES = 3
MAX_ENCAPSULATED_RAW_BYTES = 2 * 1024 * 1024
MAX_CONTENT_LEAF_PARTS = 128

_ENCAP_DELIM_RE = re.compile(
    r"</?\s*mail\s*>|\[/?\s*(?:mailtekst|metadata|links|ocr-bijlage|bijgevoegd\s+bericht)[^\]]*\]",
    re.I,
)


def _decode_encapsulated_cte(raw_text: str, cte: str) -> bytes:
    if not raw_text or len(raw_text) > MAX_ENCAPSULATED_RAW_BYTES * 2:
        return b""
    try:
        if cte == "base64":
            data = base64.b64decode(raw_text.encode("ascii", errors="ignore"), validate=False)
        elif cte == "quoted-printable":
            data = quopri.decodestring(raw_text.encode("ascii", errors="ignore"))
        else:
            return b""
    except Exception:
        return b""
    if not data or len(data) > MAX_ENCAPSULATED_RAW_BYTES:
        return b""
    return data


def _unwrap_encapsulated_messages(part: EmailMessage) -> list[EmailMessage]:
    """Safely extract encapsulated EmailMessage objects from a message/rfc822 or message/global part."""
    cte = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    if part.is_multipart():
        payload = part.get_payload()
        if not isinstance(payload, list):
            return []
        if (
            cte in {"base64", "quoted-printable"}
            and len(payload) == 1
            and hasattr(payload[0], "keys")
            and not payload[0].keys()
            and isinstance(payload[0].get_payload(), str)
        ):
            data = _decode_encapsulated_cte(payload[0].get_payload(), cte)
            if not data:
                return []
            try:
                parsed = parse_message(data)
            except InspectionLimit:
                raise
            except Exception:
                return []
            return [parsed] if parsed is not None else []
        return [sub for sub in payload if hasattr(sub, "get_content_type")]
    raw_payload = part.get_payload()
    if isinstance(raw_payload, str) and len(raw_payload) > MAX_ENCAPSULATED_RAW_BYTES * 2:
        return []
    try:
        data = part.get_payload(decode=True)
    except Exception:
        return []
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_ENCAPSULATED_RAW_BYTES:
        return []
    try:
        parsed = parse_message(bytes(data))
    except InspectionLimit:
        raise
    except Exception:
        return []
    return [parsed] if parsed is not None else []


def _sanitize_encap_header(value: str, limit: int = 160) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", str(value or ""))
    cleaned = _ENCAP_DELIM_RE.sub("", cleaned)
    return " ".join(cleaned.split())[:limit]


# The same immutable message feeds body analysis, link checks and multiple
# policy evaluations. Scope decoded text, soft limit flags, and parsed outputs to that call.
_decoded_parts: ContextVar[dict | None] = ContextVar("decoded_parts", default=None)
_soft_limits: ContextVar[set[str] | None] = ContextVar("soft_limits", default=None)
_parse_cache: ContextVar[dict | None] = ContextVar("parse_cache", default=None)
MAX_CACHED_PARTS = 16
MAX_CACHED_CHARS_PER_PART = 64 * 1024
MAX_CACHED_PARSE_ENTRIES = 16


def _note_soft_limit(kind: str) -> None:
    limits = _soft_limits.get()
    if limits is not None:
        limits.add(kind)


def message_soft_limits() -> set[str]:
    """Return soft intake limit names hit during the active message_decoding() scope."""
    limits = _soft_limits.get()
    return set(limits) if limits else set()


def parse_cache_stats() -> dict[str, int]:
    """Return hit/miss counters for the active message_decoding() parse cache."""
    pc = _parse_cache.get()
    if not isinstance(pc, dict):
        return {"hits": 0, "misses": 0}
    stats = pc.get("stats") or {}
    return {"hits": int(stats.get("hits", 0)), "misses": int(stats.get("misses", 0))}


def _cache_key_usable(obj) -> bool:
    try:
        hash(obj)
        return True
    except TypeError:
        return False


def _bump_parse_stat(pc: dict | None, kind: str) -> None:
    if isinstance(pc, dict):
        stats = pc.get("stats")
        if isinstance(stats, dict):
            stats[kind] = int(stats.get(kind, 0)) + 1


@contextmanager
def message_decoding():
    cache = {}
    limits: set[str] = set()
    pc: dict = {
        "dsn": {},
        "body_raw": {},
        "body_final": {},
        "links": {},
        "ordered_links": {},
        "stats": {"hits": 0, "misses": 0},
    }
    token = _decoded_parts.set(cache)
    limit_token = _soft_limits.set(limits)
    parse_token = _parse_cache.set(pc)
    try:
        yield
    finally:
        cache.clear()
        limits.clear()
        for bucket in pc.values():
            if isinstance(bucket, dict):
                bucket.clear()
        pc.clear()
        _decoded_parts.reset(token)
        _soft_limits.reset(limit_token)
        _parse_cache.reset(parse_token)


def _decode_text_part(part: EmailMessage) -> str:
    cache = _decoded_parts.get()
    if cache is None:
        return _decode_uncached(part)
    if part in cache:
        return cache[part]
    text = _decode_uncached(part)
    if len(cache) < MAX_CACHED_PARTS and len(text) <= MAX_CACHED_CHARS_PER_PART:
        cache[part] = text
    return text


def _decode_uncached(part: EmailMessage) -> str:
    """Decode a text/* MIME leaf, falling back to UTF-8/cp1252 on unknown or malformed charsets."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except (LookupError, UnicodeDecodeError, ValueError, TypeError, KeyError):
        pass
    except Exception:
        return ""
    try:
        raw = part.get_payload(decode=True)
    except Exception:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        if not raw:
            return ""
        data = bytes(raw)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.decode("cp1252", errors="replace")
    if isinstance(raw, str):
        return raw
    return ""


class _BodyBudget:
    def __init__(self):
        self.remaining = MAX_BODY_CHARS
        self.truncated = False
        self.omitted_parts: list[str] = []

    def mark_omitted(self, reason: str) -> None:
        self.truncated = True
        if reason and reason not in self.omitted_parts:
            self.omitted_parts.append(reason)


def _own_body_parts(msg: EmailMessage, budget: _BodyBudget | None = None) -> tuple[str, str]:
    """Return normalized (text/plain, stripped text/html) for this message level only.

    Skips attachments, report-status subparts, and encapsulated message/rfc822 or message/global parts.
    """
    budget = budget or _BodyBudget()
    plain_chunks: list[str] = []
    html_chunks: list[str] = []
    stack: list[EmailMessage] = [msg]
    seen_nodes = 0
    max_nodes = MAX_CONTENT_LEAF_PARTS * 4
    while stack and seen_nodes < max_nodes:
        part = stack.pop()
        seen_nodes += 1
        ctype = (part.get_content_type() or "").lower()
        if ctype in _SKIP_REPORT_SUBPART_TYPES:
            continue
        if part is not msg and ctype in _ENCAPSULATED_MSG_TYPES:
            continue
        if part.is_multipart():
            children = part.get_payload()
            if isinstance(children, list):
                stack.extend(c for c in reversed(children) if hasattr(c, "get_content_type"))
            continue
        disp = (part.get("Content-Disposition") or "").lower()
        if "attachment" in disp:
            continue
        try:
            if ctype not in ("text/plain", "text/html"):
                continue
            content = _decode_text_part(part)
            budget.remaining -= len(content)
            if budget.remaining < 0:
                budget.mark_omitted("decoded_body_limit")
                raise InspectionLimit("decoded body")
            if content.strip():
                if ctype == "text/plain":
                    plain_chunks.append(content)
                else:
                    converted = html_to_text(content)
                    if converted.strip():
                        html_chunks.append(converted)
        except InspectionLimit:
            raise
        except Exception:
            continue
    if stack:
        budget.mark_omitted("mime_node_limit")
    return (
        _normalise_body_text("\n\n".join(plain_chunks)),
        _normalise_body_text("\n\n".join(html_chunks)),
    )


def body_parts(msg: EmailMessage) -> tuple[str, str]:
    """Return normalized (text/plain, stripped text/html) bodies, skipping attachments."""
    return _own_body_parts(msg)


_COMPARE_URL_RE = re.compile(r"https?://\S+", re.I)
_COMPARE_TOKEN_RE = re.compile(r"[^\W_]{3,}", re.U)
_COMPARE_WORD_RE = re.compile(r"[^\W_]+", re.U)
_COMPARE_STOPWORDS = frozenset({
    # English
    "the", "and", "for", "you", "your", "this", "that", "with", "from", "have", "are", "was",
    "were", "will", "would", "can", "could", "not", "all", "our", "out", "has", "had", "but",
    "into", "more", "about", "they", "their", "them", "there", "here", "when", "what", "which",
    "who", "how", "been", "also", "just", "than", "then", "only", "very", "some", "any", "each",
    "other", "please",
    # Dutch
    "het", "een", "van", "voor", "met", "dat", "die", "niet", "zijn", "aan", "ook", "als",
    "maar", "dan", "nog", "wel", "bij", "uit", "over", "naar", "door", "kan", "kunnen", "wordt",
    "worden", "deze", "dit", "ons", "onze", "jullie", "hun", "haar", "hem", "wie", "wat", "waar",
    "wanneer", "geen",
    # German
    "der", "die", "das", "und", "den", "dem", "des", "ein", "eine", "einer", "einen", "einem",
    "mit", "von", "fur", "auf", "ist", "sind", "war", "nicht", "auch", "sich", "sie", "wir",
    "ihr", "ihre", "ihren", "ihrem", "aus", "bei", "nach", "uber", "oder", "aber", "als", "wie",
    "bitte",
})


def _fold_compare_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text or "").replace("\u00ad", "")
    cleaned = _COMPARE_URL_RE.sub(" ", cleaned)
    folded = unicodedata.normalize("NFKD", cleaned.lower())
    return "".join(ch for ch in folded if unicodedata.category(ch) != "Mn")


def _is_html_fallback_stub(plain_b: str, p_tokens: list[str]) -> bool:
    if len(p_tokens) > 16 or len(plain_b) > 280:
        return False
    low = re.sub(r"\s+", " ", _fold_compare_text(plain_b)).strip()
    if not low or len(low) > 160:
        return False
    if "browser" in low and any(
        w in low for w in ("bekijk", "view", "open", "lees", "read", "anzeig", "offn", "voir", "affich")
    ):
        return True
    if "html-versie" in low or "html versie" in low or "html version" in low:
        return True
    if "html" in low and any(
        w in low
        for w in (
            "support", "ondersteunt", "unterstutz", "compatible", "compatibel",
            "capable", "enable", "inschakel", "aktivier", "viewer", "client", "programma",
        )
    ):
        return True
    return False


_DENSE_SCRIPT_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\u0e00-\u0e7f]")


def _combine_alternatives(plain_b: str, html_b: str, max_chars: int, sep: str) -> str:
    avail = max(0, max_chars - len(sep))
    if avail <= 0:
        return (html_b or plain_b)[:max_chars]
    if len(plain_b) + len(html_b) <= avail:
        return (plain_b + sep + html_b)[:max_chars]
    plain_target = avail // 3
    html_target = avail - plain_target
    if len(plain_b) <= plain_target:
        p_take = len(plain_b)
        h_take = avail - p_take
    elif len(html_b) <= html_target:
        h_take = len(html_b)
        p_take = avail - h_take
    else:
        p_take = plain_target
        h_take = html_target
    return (plain_b[:p_take] + sep + html_b[:h_take])[:max_chars]


def _merge_body_alternatives_info(plain: str, html: str, max_chars: int) -> tuple[str, bool, bool]:
    """Combine plain/HTML text for one message level and report (text, divergent, clipped)."""
    max_chars = max(0, int(max_chars))
    plain_b = plain[:max_chars]
    html_b = html[:max_chars]
    if not plain_b or not html_b:
        raw_src = plain if plain else html
        out = plain_b or html_b
        return out, False, len(raw_src) > len(out)

    p_folded = _fold_compare_text(plain_b)
    h_folded = _fold_compare_text(html_b)
    p_all_words = _COMPARE_WORD_RE.findall(p_folded)
    h_all_words = _COMPARE_WORD_RE.findall(h_folded)
    p_tokens = _COMPARE_TOKEN_RE.findall(p_folded)
    h_tokens = _COMPARE_TOKEN_RE.findall(h_folded)
    p_content = [t for t in p_tokens if t not in _COMPARE_STOPWORDS]
    h_content = [t for t in h_tokens if t not in _COMPARE_STOPWORDS]
    p_cmp = set(p_content) if len(p_content) >= 4 else set(p_tokens)
    h_cmp = set(h_content) if len(h_content) >= 4 else set(h_tokens)
    p_nonws = len(re.sub(r"\s+", "", p_folded))
    h_nonws = len(re.sub(r"\s+", "", h_folded))
    p_eff_nonws = p_nonws + 2 * len(_DENSE_SCRIPT_RE.findall(p_folded))
    h_eff_nonws = h_nonws + 2 * len(_DENSE_SCRIPT_RE.findall(h_folded))
    p_substantive = len(p_tokens) >= 12 or p_eff_nonws >= 80
    h_substantive = len(h_tokens) >= 12 or h_eff_nonws >= 80

    if _is_html_fallback_stub(plain_b, p_tokens) and (h_substantive or len(html_b) >= len(plain_b)):
        return html_b, False, len(html) > len(html_b)

    p_word_set, h_word_set = set(p_all_words), set(h_all_words)
    if p_substantive and h_substantive:
        if p_cmp and h_cmp:
            min_overlap = len(p_cmp & h_cmp) / min(len(p_cmp), len(h_cmp))
            divergent = min_overlap < 0.25
        else:
            divergent = True
    elif h_substantive and not p_substantive:
        p_contained = (len(p_word_set & h_word_set) / len(p_word_set)) if p_word_set else 0.0
        divergent = p_contained < 0.5
    elif p_substantive and not h_substantive:
        h_contained = (len(h_word_set & p_word_set) / len(h_word_set)) if h_word_set else 0.0
        divergent = h_contained < 0.5
    else:
        divergent = False

    if divergent:
        sep = "\n\n[HTML-versie wijkt af]\n"
        combined = _combine_alternatives(plain_b, html_b, max_chars, sep)
        clipped = (len(plain) + len(html) + len(sep)) > max_chars
        return combined, True, clipped

    p_in_h = (
        (len(p_cmp & h_cmp) / len(p_cmp))
        if p_cmp
        else ((len(p_word_set & h_word_set) / len(p_word_set)) if p_word_set else 1.0)
    )
    plain_has_uncovered = bool(
        p_in_h < 0.60 and (p_substantive or (p_nonws >= 20 and p_nonws >= h_nonws * 2))
    )
    if plain_has_uncovered:
        if h_cmp <= p_cmp and h_word_set <= p_word_set:
            return plain_b, False, len(plain) > len(plain_b)
        sep = "\n\n[HTML-versie]\n"
        combined = _combine_alternatives(plain_b, html_b, max_chars, sep)
        clipped = (len(plain) + len(html) + len(sep)) > max_chars
        return combined, False, clipped

    return html_b, False, len(html) > len(html_b)


def _merge_body_alternatives(plain: str, html: str, max_chars: int) -> tuple[str, bool]:
    """Combine plain/HTML text for one message level and flag strong alternative divergence."""
    text, divergent, _clipped = _merge_body_alternatives_info(plain, html, max_chars)
    return text, divergent


def encapsulated_messages(
    msg: EmailMessage,
    *,
    max_depth: int = MAX_ENCAPSULATED_DEPTH,
    max_messages: int = MAX_ENCAPSULATED_MESSAGES,
    max_chars: int = 6000,
    budget: _BodyBudget | None = None,
) -> list[dict]:
    """Extract bounded, sanitized encapsulated message/rfc822 and message/global parts."""
    max_chars = max(0, int(max_chars))
    budget = budget or _BodyBudget()
    out: list[dict] = []
    stack: list[tuple[EmailMessage, int, bool]] = [(msg, 0, True)]
    visited_nodes = 0
    max_nodes = MAX_CONTENT_LEAF_PARTS * 4
    while stack and visited_nodes < max_nodes:
        node, depth, is_root = stack.pop()
        visited_nodes += 1
        ctype = (node.get_content_type() or "").lower()
        if ctype in _SKIP_REPORT_SUBPART_TYPES:
            continue
        if not is_root and ctype in _ENCAPSULATED_MSG_TYPES:
            if depth >= max_depth:
                budget.mark_omitted("encapsulated_depth_limit")
                continue
            unwrapped = _unwrap_encapsulated_messages(node)
            if not unwrapped:
                budget.mark_omitted("encapsulated_unreadable")
                continue
            to_push: list[tuple[EmailMessage, int, bool]] = []
            for inner in unwrapped:
                if len(out) >= max_messages:
                    budget.mark_omitted("encapsulated_count_limit")
                    break
                inner_plain, inner_html = _own_body_parts(inner, budget)
                inner_text, inner_div, inner_clipped = _merge_body_alternatives_info(
                    inner_plain, inner_html, max_chars
                )
                inner_text = _ENCAP_DELIM_RE.sub("", inner_text).strip()
                out.append({
                    "content_type": ctype,
                    "from": _sanitize_encap_header(inner.get("From", "")),
                    "to": _sanitize_encap_header(inner.get("To", "")),
                    "subject": _sanitize_encap_header(inner.get("Subject", "")),
                    "date": mail_date(inner),
                    "plain": inner_plain[:max_chars],
                    "html": inner_html[:max_chars],
                    "divergent": inner_div,
                    "text": inner_text,
                    "clipped": bool(inner_clipped or len(inner_plain) > max_chars or len(inner_html) > max_chars),
                })
                if depth + 1 < max_depth:
                    to_push.append((inner, depth + 1, True))
                elif any(
                    (child.get_content_type() or "").lower() in _ENCAPSULATED_MSG_TYPES
                    for child in (inner.walk() if hasattr(inner, "walk") else ())
                    if child is not inner
                ):
                    budget.mark_omitted("encapsulated_depth_limit")
            stack.extend(reversed(to_push))
            continue
        if node.is_multipart():
            children = node.get_payload()
            if isinstance(children, list):
                stack.extend(
                    (child, depth, False)
                    for child in reversed(children)
                    if hasattr(child, "get_content_type")
                )
    if stack:
        budget.mark_omitted("encapsulated_node_limit")
    return out


_NEUTRAL_DSN_HELP_DOMAINS = frozenset({
    "rfc-editor.org",
    "ietf.org",
    "iana.org",
})
_NEUTRAL_DSN_HELP_SUBDOMAIN_PREFIXES = (
    "support.",
    "help.",
    "postmaster.",
    "docs.",
    "kb.",
    "faq.",
    "abuse.",
    "status.",
)
_DSN_REDIRECT_PATH_TOKENS = (
    "/url",
    "/redirect",
    "/redir",
    "/out/",
    "/go/",
    "/click",
    "/track",
    "/l/",
)
_DSN_REDIRECT_QUERY_KEYS = frozenset({
    "url", "u", "q", "target", "dest", "destination", "redirect",
    "redir", "next", "return", "returnurl", "continue", "to", "goto", "link",
})


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def _matches_brand_domain_entry(
    host: str,
    reg: str,
    entry: str,
    *,
    allow_tld_suffix: bool = False,
) -> bool:
    """Match a host/registrable domain against a brand domain entry, handling leading-dot brand TLDs safely."""
    e = str(entry or "").strip().lower()
    if not e:
        return False
    if e.startswith("."):
        return bool(allow_tld_suffix and host and not host.startswith(".") and len(host) > len(e) and host.endswith(e))
    return bool(reg and tenant_registrable_domain(e.rstrip(".")) == reg)


def is_neutral_dsn_help_link(
    href: str,
    bounce_from_domain: str = "",
    *,
    bounce_authenticated: bool = False,
) -> bool:
    """True when an outer DSN notice link is strictly an informational help/postmaster URL.

    Rejects non-HTTP(S) schemes, userinfo, redirect paths/queries, bare apex URLs,
    unauthenticated From: self-whitelisting, IP literals, shorteners, SaaS hosts, and
    sensitive login/payment paths.
    """
    from urllib.parse import parse_qsl

    raw = str(href or "").strip()
    if not raw:
        return False
    parsed = safe_urlparse(raw)
    host = safe_url_hostname(raw)
    if not host or parsed is None:
        return False
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if _is_ip_literal(host) or _is_user_hosted_or_saas(host):
        return False
    path_l = (parsed.path or "").lower()
    query_l = (parsed.query or "").lower()
    if any(tok in path_l or tok in query_l for tok in _SENSITIVE_PATH_TOKENS):
        return False
    if any(path_l == tok or path_l.startswith(tok + "/") or tok in path_l for tok in _DSN_REDIRECT_PATH_TOKENS):
        return False
    if "http://" in query_l or "https://" in query_l or "//" in query_l:
        return False
    for qk, qv in parse_qsl(parsed.query or "", keep_blank_values=True):
        if qk.strip().lower() in _DSN_REDIRECT_QUERY_KEYS:
            return False
        qv_l = (qv or "").strip().lower()
        if "http://" in qv_l or "https://" in qv_l or qv_l.startswith("//"):
            return False
    link_reg = tenant_registrable_domain(host)
    if not link_reg or link_reg in SHORTENERS:
        return False
    if link_reg in _NEUTRAL_DSN_HELP_DOMAINS:
        return True
    # Provider-matched help links require authenticated bounce alignment AND an explicit
    # help/postmaster subdomain (never bare apex host == link_reg, never unauthenticated From:).
    if not bounce_authenticated:
        return False
    if host == link_reg or not host.startswith(_NEUTRAL_DSN_HELP_SUBDOMAIN_PREFIXES):
        return False
    bounce_reg = tenant_registrable_domain((bounce_from_domain or "").strip().lower().rstrip("."))
    if not bounce_reg:
        return False
    if link_reg == bounce_reg:
        return True
    _bounce_alias = {
        "googlemail.com": "google.com",
        "gmail.com": "google.com",
        "outlook.com": "microsoft.com",
        "office365.com": "microsoft.com",
    }
    if _bounce_alias.get(bounce_reg) == link_reg:
        return True
    bounce_host = (bounce_from_domain or "").strip().lower().rstrip(".")
    from .brand_domains import BUILTIN_REGISTRY
    bounce_owners = BUILTIN_REGISTRY.owners(bounce_host, exclusive=False)
    if bounce_owners and (bounce_owners & BUILTIN_REGISTRY.owners(host, exclusive=False)):
        return True
    return False


def _parse_delivery_status_part(part: EmailMessage) -> dict:
    """Extract non-PII RFC 3464 status metadata and recipient addresses from message/delivery-status."""
    raw_text = ""
    try:
        payload = part.get_payload()
        if isinstance(payload, list):
            chunks = []
            for sub in payload[:4]:
                try:
                    chunks.append(sub.as_string())
                except Exception:
                    pass
            raw_text = "\n\n".join(chunks)
        else:
            raw_text = _decode_text_part(part)
    except Exception:
        raw_text = ""
    action = ""
    status = ""
    recipients: list[str] = []
    for line in (raw_text or "").splitlines()[:120]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "action" and not action:
            action = val.lower()[:32]
        elif kl == "status" and not status:
            m_st = re.search(r"\b([245]\.\d{1,3}\.\d{1,3})\b", val)
            if m_st:
                status = m_st.group(1)
        elif kl in ("final-recipient", "original-recipient") and len(recipients) < 8:
            addr_part = val.split(";", 1)[-1].strip().lower()
            if "@" in addr_part and addr_part not in recipients:
                recipients.append(addr_part[:200])
    return {
        "delivery_action": action,
        "delivery_status": status,
        "recipients": recipients,
    }


def dsn_report_info(msg: EmailMessage) -> dict:
    """Strictly structural RFC 3464 Delivery Status Notification check with part attribution.

    Never trusts display names like 'Mail Delivery Subsystem' or subject prose alone.
    Requires outer multipart/report with report-type=delivery-status, a direct
    message/delivery-status child part, and an auto-generated envelope indicator
    (empty Return-Path <> or Auto-Submitted: auto-replied/auto-generated).
    """
    pc = _parse_cache.get()
    dsn_bucket = pc.get("dsn") if isinstance(pc, dict) else None
    can_cache = isinstance(dsn_bucket, dict) and _cache_key_usable(msg)
    if can_cache and msg in dsn_bucket:
        _bump_parse_stat(pc, "hits")
        cached = dsn_bucket[msg]
        return {**cached, "encapsulated_recipients": list(cached["encapsulated_recipients"])}
    if can_cache:
        _bump_parse_stat(pc, "misses")
    ctype = (msg.get_content_type() or "").lower()
    report_type = (msg.get_param("report-type") or "").strip().lower()
    is_report = ctype == "multipart/report" and report_type == "delivery-status"
    has_delivery_status = False
    has_encapsulated_orig = False
    has_full_encapsulated = False
    headers_only_encapsulated = False
    encapsulated_message_id = ""
    encapsulated_recipients: list[str] = []
    delivery_action = ""
    delivery_status = ""
    if is_report and msg.is_multipart():
        for child in msg.get_payload() or ():
            if not hasattr(child, "get_content_type"):
                continue
            cc = (child.get_content_type() or "").lower()
            if cc == "message/delivery-status":
                has_delivery_status = True
                ds = _parse_delivery_status_part(child)
                if not delivery_action:
                    delivery_action = ds["delivery_action"]
                if not delivery_status:
                    delivery_status = ds["delivery_status"]
                for r in ds["recipients"]:
                    if r not in encapsulated_recipients and len(encapsulated_recipients) < 8:
                        encapsulated_recipients.append(r)
            elif cc in _ENCAPSULATED_MSG_TYPES or cc == "text/rfc822-headers":
                has_encapsulated_orig = True
                if cc in _ENCAPSULATED_MSG_TYPES:
                    has_full_encapsulated = True
                elif not has_full_encapsulated:
                    headers_only_encapsulated = True
                for inner in _unwrap_encapsulated_messages(child)[:1]:
                    if not encapsulated_message_id:
                        enc_mid = str(inner.get("Message-ID") or "").strip()
                        if enc_mid and len(enc_mid) <= 320:
                            encapsulated_message_id = enc_mid
                    for hdr in ("To", "Cc"):
                        for _, addr in _addr_list(str(inner.get(hdr) or "")):
                            if addr and addr not in encapsulated_recipients and len(encapsulated_recipients) < 8:
                                encapsulated_recipients.append(addr)
    if has_full_encapsulated:
        headers_only_encapsulated = False
    rp_raw = msg.get("Return-Path")
    rp = str(rp_raw or "").strip()
    null_return_path = rp_raw is not None and rp in ("<>", "")
    auto_sub = str(msg.get("Auto-Submitted") or "").strip().lower()
    auto_generated = auto_sub.startswith(("auto-replied", "auto-generated"))
    is_dsn = bool(is_report and has_delivery_status and (null_return_path or auto_generated))
    res = {
        "is_dsn": is_dsn,
        "has_delivery_status": has_delivery_status,
        "has_encapsulated_orig": has_encapsulated_orig,
        "has_full_encapsulated": has_full_encapsulated,
        "headers_only_encapsulated": headers_only_encapsulated,
        "encapsulated_message_id": encapsulated_message_id,
        "encapsulated_recipients": encapsulated_recipients,
        "delivery_action": delivery_action,
        "delivery_status": delivery_status,
        "null_return_path": null_return_path,
        "auto_generated": auto_generated,
    }
    if can_cache and len(dsn_bucket) < MAX_CACHED_PARSE_ENTRIES:
        dsn_bucket[msg] = {**res, "encapsulated_recipients": tuple(encapsulated_recipients)}
    return res


DETERMINISTIC_BODY_SCAN_CHARS = 131_072


def _combine_encapsulated_text(
    outer_text: str,
    entries: list[str],
    max_chars: int,
    *,
    is_dsn: bool,
) -> tuple[str, bool]:
    """Assemble outer + encapsulated entries inside `max_chars` and report whether clipping occurred."""
    if not entries:
        return outer_text[:max_chars], len(outer_text) > max_chars
    unbounded = "\n\n".join(([outer_text] if outer_text else []) + entries)
    if len(unbounded) <= max_chars:
        return unbounded, False
    outer_cap = max(0, (max_chars * 2) // 3) if is_dsn else max(0, max_chars // 3)
    outer_slice = outer_text[:outer_cap].rstrip() if len(outer_text) > outer_cap else outer_text
    blocks: list[str] = []
    sep_overhead = (2 if outer_slice else 0) + 2 * max(0, len(entries) - 1)
    avail = max(0, max_chars - len(outer_slice) - sep_overhead)
    per_item = avail // len(entries)
    if per_item > 0:
        for entry in entries:
            piece = entry[:per_item].rstrip()
            if piece:
                blocks.append(piece)
    parts_out = ([outer_slice] if outer_slice else []) + blocks
    return "\n\n".join(parts_out)[:max_chars], True


def _copy_body_analysis_result(res: dict) -> dict:
    return {
        **res,
        "encapsulated": [dict(item) for item in (res.get("encapsulated") or ())],
        "omitted_parts": list(res.get("omitted_parts") or ()),
    }


def body_analysis(
    msg: EmailMessage,
    max_chars: int = 6000,
    *,
    scan_chars: int | None = None,
) -> dict:
    """Extract bounded plain/HTML text, encapsulated bounces/forwards, divergence, and exact coverage.

    Prefers visible HTML text when both parts match, ignores short HTML-fallback plain stubs,
    exposes both parts whenever plain text has uncovered content or alternatives strongly diverge,
    and computes pre-slice Unicode character counts up to `scan_cap` (default 131,072 chars) so
    truncation is never inferred from a slice ending at its budget.
    """
    max_chars = max(0, int(max_chars))
    scan_cap = max(
        max_chars,
        DETERMINISTIC_BODY_SCAN_CHARS if scan_chars is None else max(max_chars, int(scan_chars)),
    )
    pc = _parse_cache.get()
    body_final_bucket = pc.get("body_final") if isinstance(pc, dict) else None
    body_raw_bucket = pc.get("body_raw") if isinstance(pc, dict) else None
    can_cache = (
        isinstance(body_final_bucket, dict)
        and isinstance(body_raw_bucket, dict)
        and _cache_key_usable(msg)
    )
    pre_soft_limits = message_soft_limits()
    final_key = (msg, max_chars, scan_cap, bool(pre_soft_limits))
    if can_cache and final_key in body_final_bucket:
        cached_res, added_limits = body_final_bucket[final_key]
        for kind in added_limits:
            _note_soft_limit(kind)
        _bump_parse_stat(pc, "hits")
        return _copy_body_analysis_result(cached_res)

    raw_key = (msg, scan_cap)
    budget = _BodyBudget()
    if can_cache and raw_key in body_raw_bucket:
        (
            outer_plain,
            outer_html,
            outer_full_text,
            outer_divergent_full,
            outer_full_clipped,
            encap_full_tup,
            raw_budget_truncated,
            raw_budget_omitted,
            raw_added_limits,
        ) = body_raw_bucket[raw_key]
        for kind in raw_added_limits:
            _note_soft_limit(kind)
        budget.truncated = raw_budget_truncated
        budget.omitted_parts = list(raw_budget_omitted)
        encap_full = [dict(item) for item in encap_full_tup]
        _bump_parse_stat(pc, "hits")
    else:
        if can_cache:
            _bump_parse_stat(pc, "misses")
        outer_plain, outer_html = _own_body_parts(msg, budget)
        outer_full_text, outer_divergent_full, outer_full_clipped = _merge_body_alternatives_info(
            outer_plain, outer_html, scan_cap
        )
        outer_full_clipped = bool(
            outer_full_clipped
            or len(outer_plain) > scan_cap
            or len(outer_html) > scan_cap
        )
        encap_full = encapsulated_messages(msg, max_chars=scan_cap, budget=budget)
        raw_added_limits = tuple(sorted(message_soft_limits() - pre_soft_limits))
        if can_cache and len(body_raw_bucket) < MAX_CACHED_PARSE_ENTRIES:
            body_raw_bucket[raw_key] = (
                outer_plain,
                outer_html,
                outer_full_text,
                outer_divergent_full,
                outer_full_clipped,
                tuple(dict(item) for item in encap_full),
                budget.truncated,
                tuple(budget.omitted_parts),
                raw_added_limits,
            )

    outer_plain_b = outer_plain[:max_chars]
    outer_html_b = outer_html[:max_chars]
    outer_text, outer_div_bounded, outer_bounded_clipped = _merge_body_alternatives_info(
        outer_plain, outer_html, max_chars
    )
    outer_divergent = bool(outer_divergent_full or outer_div_bounded)
    soft_limited = bool(message_soft_limits())
    if soft_limited:
        budget.mark_omitted("message_soft_limit")

    if not encap_full:
        if outer_full_clipped:
            budget.mark_omitted("body_scan_limit")
        det_clipped = bool(outer_full_clipped or budget.truncated or soft_limited)
        total_chars: int | None = None if det_clipped else len(outer_full_text)
        returned_chars = len(outer_text)
        body_truncated = bool(
            det_clipped
            or outer_bounded_clipped
            or (total_chars is not None and returned_chars < total_chars)
        )
        res = {
            "text": outer_text,
            "plain": outer_plain_b,
            "html": outer_html_b,
            "divergent": outer_divergent,
            "encapsulated": [],
            "full_text": outer_full_text,
            "body_chars_returned": returned_chars,
            "body_chars_total": total_chars,
            "body_truncated": body_truncated,
            "deterministic_truncated": det_clipped,
            "omitted_parts": list(dict.fromkeys(budget.omitted_parts)),
        }
        if can_cache and len(body_final_bucket) < MAX_CACHED_PARSE_ENTRIES * 2:
            body_final_bucket[final_key] = (_copy_body_analysis_result(res), raw_added_limits)
        return res

    is_dsn = dsn_report_info(msg)["is_dsn"]
    # For structural RFC 3464 bounces, prioritize the outer mail-server notice (2/3 budget)
    # and label the returned original message clearly so bounced spam prose never masquerades
    # as text authored by the bounce sender.
    entries_full: list[str] = []
    encap_bounded: list[dict] = []
    for item in encap_full:
        banner = (
            f"[BIJGEVOEGD BERICHT — {item['content_type']}] "
            "(teruggestuurd oorspronkelijk bericht in bounce — NIET van deze mailserver)"
            if is_dsn
            else f"[BIJGEVOEGD BERICHT — {item['content_type']}]"
        )
        header_lines = [banner]
        if item["from"]:
            header_lines.append(f"From: {item['from']}")
        if item["to"]:
            header_lines.append(f"To: {item['to']}")
        if item["subject"]:
            header_lines.append(f"Subject: {item['subject']}")
        if item["text"] or len(header_lines) > 1:
            head = "\n".join(header_lines)
            entries_full.append(f"{head}\n\n{item['text']}" if item["text"] else head)
        encap_bounded.append({
            "content_type": item["content_type"],
            "from": item["from"],
            "to": item["to"],
            "subject": item["subject"],
            "date": item["date"],
            "plain": item["plain"][:max_chars],
            "html": item["html"][:max_chars],
            "divergent": item["divergent"],
            "text": item["text"][:max_chars],
        })

    full_combined, full_encap_clipped = _combine_encapsulated_text(
        outer_full_text, entries_full, scan_cap, is_dsn=is_dsn
    )
    combined_text, bounded_encap_clipped = _combine_encapsulated_text(
        outer_text, entries_full, max_chars, is_dsn=is_dsn
    )

    outer_cap = max(0, (max_chars * 2) // 3) if is_dsn else max(0, max_chars // 3)
    plain_cap = outer_plain_b[:outer_cap].rstrip() if len(outer_plain_b) > outer_cap else outer_plain_b
    html_cap = outer_html_b[:outer_cap].rstrip() if len(outer_html_b) > outer_cap else outer_html_b
    plain_chunks = ([plain_cap] if plain_cap else []) + [item["plain"] for item in encap_bounded if item["plain"]]
    html_chunks = ([html_cap] if html_cap else []) + [item["html"] for item in encap_bounded if item["html"]]
    plain_out = "\n\n".join(plain_chunks)[:max_chars]
    html_out = "\n\n".join(html_chunks)[:max_chars]
    divergent = outer_divergent if is_dsn else (outer_divergent or any(item["divergent"] for item in encap_full))

    if outer_full_clipped or full_encap_clipped:
        budget.mark_omitted("body_scan_limit")
    det_clipped = bool(
        outer_full_clipped
        or full_encap_clipped
        or budget.truncated
        or soft_limited
        or any(item.get("clipped") for item in encap_full)
    )
    total_chars = None if det_clipped else len(full_combined)
    returned_chars = len(combined_text)
    body_truncated = bool(
        det_clipped
        or outer_bounded_clipped
        or bounded_encap_clipped
        or (total_chars is not None and returned_chars < total_chars)
    )
    res = {
        "text": combined_text,
        "plain": plain_out,
        "html": html_out,
        "divergent": divergent,
        "encapsulated": encap_bounded,
        "full_text": full_combined,
        "body_chars_returned": returned_chars,
        "body_chars_total": total_chars,
        "body_truncated": body_truncated,
        "deterministic_truncated": det_clipped,
        "omitted_parts": list(dict.fromkeys(budget.omitted_parts)),
    }
    if can_cache and len(body_final_bucket) < MAX_CACHED_PARSE_ENTRIES * 2:
        body_final_bucket[final_key] = (_copy_body_analysis_result(res), raw_added_limits)
    return res


def body_text(msg: EmailMessage, max_chars: int = 6000) -> str:
    return body_analysis(msg, max_chars)["text"]


PAYMENT_BODY_SCAN_CHARS = DETERMINISTIC_BODY_SCAN_CHARS


def payment_body_parts(msg: EmailMessage, max_chars: int = PAYMENT_BODY_SCAN_CHARS) -> dict:
    """Extract bounded plain/HTML text for deterministic payment/IBAN scanning.

    Uses a dedicated budget (default 64 KiB) independent of the Stage-1 LLM prompt body cap,
    includes encapsulated `message/rfc822` and `message/global` parts (matching `body_analysis`),
    and reports `truncated=True` when any body/encapsulation limit is exceeded so incomplete scans
    cannot qualify for passive IBAN suppression or automatic baseline learning.
    """
    cap = max(1, int(max_chars))
    budget = _BodyBudget()
    outer_plain, outer_html = _own_body_parts(msg, budget)
    plain_chunks: list[str] = [outer_plain] if outer_plain else []
    html_chunks: list[str] = [outer_html] if outer_html else []
    truncated = False

    stack: list[tuple[EmailMessage, int, bool]] = [(msg, 0, True)]
    visited_nodes = 0
    encap_count = 0
    max_nodes = MAX_CONTENT_LEAF_PARTS * 4
    while stack:
        if visited_nodes >= max_nodes:
            truncated = True
            break
        node, depth, is_root = stack.pop()
        visited_nodes += 1
        ctype = (node.get_content_type() or "").lower()
        if ctype in _SKIP_REPORT_SUBPART_TYPES:
            continue
        if not is_root and ctype in _ENCAPSULATED_MSG_TYPES:
            if depth >= MAX_ENCAPSULATED_DEPTH:
                truncated = True
                continue
            unwrapped = _unwrap_encapsulated_messages(node)
            if not unwrapped:
                truncated = True
                continue
            to_push: list[tuple[EmailMessage, int, bool]] = []
            for inner in unwrapped:
                if encap_count >= MAX_ENCAPSULATED_MESSAGES:
                    truncated = True
                    break
                encap_count += 1
                inner_plain, inner_html = _own_body_parts(inner, budget)
                if inner_plain:
                    plain_chunks.append(inner_plain)
                if inner_html:
                    html_chunks.append(inner_html)
                if depth + 1 < MAX_ENCAPSULATED_DEPTH:
                    to_push.append((inner, depth + 1, True))
                else:
                    # Check if inner itself contains further encapsulated messages past depth limit.
                    if inner.is_multipart():
                        for ch in inner.get_payload() or ():
                            if hasattr(ch, "get_content_type") and (ch.get_content_type() or "").lower() in _ENCAPSULATED_MSG_TYPES:
                                truncated = True
                                break
            stack.extend(reversed(to_push))
            continue
        if node.is_multipart():
            children = node.get_payload()
            if isinstance(children, list):
                stack.extend(
                    (child, depth, False)
                    for child in reversed(children)
                    if hasattr(child, "get_content_type")
                )

    full_plain = "\n\n".join(plain_chunks)
    full_html = "\n\n".join(html_chunks)
    if len(full_plain) > cap or len(full_html) > cap:
        truncated = True
    return {
        "plain": full_plain[:cap],
        "html": full_html[:cap],
        "truncated": truncated,
    }


_MSGID = re.compile(r"<[^<>\s@]+@[^<>\s]+>")
_REPLY_PREFIX = re.compile(r"^\s*(?:(?:re|fw|fwd|aw|antw|sv|tr|rép|réf)\s*(?:\[\d+\])?\s*:\s*)+", re.I)
_REPLY_ONLY_PREFIX = re.compile(r"^\s*(?:re|aw|antw|sv|rép|réf)\s*(?:\[\d+\])?\s*:", re.I)


def thread_refs(msg: EmailMessage, limit: int = 10) -> list[str]:
    """Message-IDs this mail claims as its ancestors, nearest last.

    `References` is the thread; `In-Reply-To` is the parent. Both are attacker-controlled, so
    they are only ever used to look up mail *we* already judged — never to fetch anything.
    """
    ids: list[str] = []
    for header in ("References", "In-Reply-To"):
        for raw in msg.get_all(header) or []:
            for mid in _MSGID.findall(str(raw)):
                if mid not in ids:
                    ids.append(mid)
    return ids[-limit:]


def has_reply_prefix(subject: str) -> bool:
    """True when Subject begins with a genuine reply prefix (Re:, Aw:, Antw:, Sv:)."""
    return bool(_REPLY_ONLY_PREFIX.match(str(subject or "")))


def is_reply_message(msg: EmailMessage) -> bool:
    """True when the email carries In-Reply-To/References or a reply subject prefix."""
    return bool(thread_refs(msg)) or has_reply_prefix(str(msg.get("Subject") or ""))


def subject_key(subject: str) -> str:
    """'RE: RE: Factuur -' -> 'factuur -'. Fallback thread identity for mails without headers."""
    stripped = _REPLY_PREFIX.sub("", str(subject or ""))
    return re.sub(r"\s+", " ", stripped).strip().lower()


def _iter_content_leaf_parts(
    msg: EmailMessage,
    *,
    max_depth: int = MAX_ENCAPSULATED_DEPTH,
    max_encapsulated: int = MAX_ENCAPSULATED_MESSAGES,
    max_parts: int = MAX_CONTENT_LEAF_PARTS,
    include_dsn_encapsulated: bool = True,
):
    """Yield non-multipart leaf parts across `msg` and bounded encapsulated messages."""
    skip_encap = (not include_dsn_encapsulated) and dsn_report_info(msg)["is_dsn"]
    stack: list[tuple[EmailMessage, int, bool]] = [(msg, 0, True)]
    encap_seen = 0
    leaf_count = 0
    visited_nodes = 0
    max_nodes = max_parts * 4
    while stack and leaf_count < max_parts and visited_nodes < max_nodes:
        node, depth, is_root = stack.pop()
        visited_nodes += 1
        ctype = (node.get_content_type() or "").lower()
        if ctype in _SKIP_REPORT_SUBPART_TYPES:
            continue
        if not is_root and ctype in _ENCAPSULATED_MSG_TYPES:
            if skip_encap or depth >= max_depth or encap_seen >= max_encapsulated:
                continue
            to_push: list[tuple[EmailMessage, int, bool]] = []
            for inner in _unwrap_encapsulated_messages(node):
                if encap_seen >= max_encapsulated:
                    break
                encap_seen += 1
                to_push.append((inner, depth + 1, True))
            stack.extend(reversed(to_push))
            continue
        if node.is_multipart():
            children = node.get_payload()
            if isinstance(children, list):
                stack.extend(
                    (child, depth, False)
                    for child in reversed(children)
                    if hasattr(child, "get_content_type")
                )
            continue
        leaf_count += 1
        yield node


_PLAIN_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_MD_LINK_SPLIT_RE = re.compile(r"(?:\]\(|\]\[|\)\[)(?=https?://)", re.I)
_URL_CLOSING_PAIRS = {")": "(", "]": "[", "}": "{"}
_URL_TRAILING_PUNCT = ".,;:!?\"'>»”’\\`"
_URL_TRAILING_ENTITY_RE = re.compile(
    r"(?:&(?:gt|lt|quot|apos);|&#(?:93|41|125|62|34|39);|&#x(?:5d|29|7d|3e|22|27);)\Z",
    re.I,
)
_QUOTED_HREF_RE = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)


class _AnchorLinkParser(HTMLParser):
    """HTML5-aware anchor extractor that ignores comments and script/style RAWTEXT.

    Uses stdlib `HTMLParser` tokenization so attribute values like `<img alt="<!--">`
    or `<style><!--</style>` RAWTEXT sequences cannot hide visible `<a>` tags, while
    retaining exact quoted raw `href` values for downstream tracker-coverage parity.
    Also captures `<img alt>` inside active `<a>` tags so image-only or mixed
    icon+CTA links cannot hide spoofed URL anchors.
    """

    SKIP = frozenset({"script", "style"})
    _MAX_IMG_ALTS = 8
    _QUOTE_CLASS_TOKENS = frozenset({"gmail_quote", "yahoo_quoted", "moz-cite-prefix"})

    def __init__(self, *, max_candidates: int, skip_quoted: bool = False):
        super().__init__(convert_charrefs=True)
        self._max_candidates = max(0, int(max_candidates))
        self._skip_quoted = bool(skip_quoted)
        self._skip_depth = 0
        self._quote_stack: list[str] = []
        self._cur_href: str | None = None
        self._cur_text: list[str] = []
        self._cur_alts: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self.truncated = False

    def _flush_anchor(self) -> None:
        if self._cur_href is None:
            return
        href = self._cur_href
        visible = "".join(self._cur_text).strip()
        if self._cur_alts:
            alt_url = next(
                (a.split()[0] for a in self._cur_alts if a.lower().startswith(("http://", "https://", "www."))),
                "",
            )
            if not visible:
                text = alt_url or " ".join(self._cur_alts).strip()
            elif alt_url and not visible.lower().startswith(("http://", "https://", "www.")):
                text = alt_url
            else:
                text = visible
        else:
            text = visible
        self._cur_href = None
        self._cur_text = []
        self._cur_alts = []
        self.anchors.append((href, text))

    def handle_starttag(self, tag, attrs):
        if self.truncated:
            return
        tag_l = (tag or "").lower()
        if tag_l in self.SKIP:
            self._skip_depth += 1
            return
        if self._skip_quoted:
            if self._quote_stack:
                if tag_l == self._quote_stack[-1][0]:
                    self._quote_stack[-1][1] += 1
                return
            is_quote = tag_l == "blockquote"
            if not is_quote and attrs:
                for k, v in attrs:
                    if (k or "").lower() == "class" and v:
                        cls_toks = {t.strip().lower() for t in str(v).split()}
                        if cls_toks & self._QUOTE_CLASS_TOKENS:
                            is_quote = True
                            break
            if is_quote:
                self._flush_anchor()
                self._quote_stack.append([tag_l, 1])
                return
        if self._skip_depth > 0:
            return
        if tag_l == "a":
            self._flush_anchor()
            raw_tag = self.get_starttag_text() or ""
            m = _QUOTED_HREF_RE.search(raw_tag)
            if not m:
                return
            if len(self.anchors) >= self._max_candidates:
                self.truncated = True
                return
            raw_href = (m.group(1) if m.group(1) is not None else (m.group(2) or "")).strip()
            self._cur_href = raw_href
            self._cur_text = []
            self._cur_alts = []
        elif tag_l == "img" and self._cur_href is not None and len(self._cur_alts) < self._MAX_IMG_ALTS:
            for k, v in attrs or ():
                if (k or "").lower() == "alt" and v:
                    alt = " ".join(str(v).split()).strip()[:200]
                    if alt:
                        self._cur_alts.append(alt)
                    break

    def handle_endtag(self, tag):
        tag_l = (tag or "").lower()
        if tag_l in self.SKIP:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_quoted and self._quote_stack:
            if self._quote_stack[-1][0] == tag_l:
                self._quote_stack[-1][1] -= 1
                if self._quote_stack[-1][1] <= 0:
                    self._quote_stack.pop()
            return
        if tag_l == "a" and self._skip_depth == 0:
            self._flush_anchor()

    def handle_data(self, data):
        if self._skip_depth > 0 or self._quote_stack or self._cur_href is None or not data:
            return
        self._cur_text.append(data)

    def close(self):
        super().close()
        self._flush_anchor()


USER_HOSTED_STORAGE_DOMAINS: frozenset[str] = frozenset({
    "storage.googleapis.com",
    "storage.cloud.google.com",
    "firebasestorage.googleapis.com",
    "blob.core.windows.net",
    "s3.amazonaws.com",
    "r2.dev",
    "drive.google.com",
    "docs.google.com",
    "1drv.ms",
    "onedrive.live.com",
    "dropbox.com",
    "dl.dropboxusercontent.com",
    "raw.githubusercontent.com",
})
_FOOTER_PATH_TOKENS = (
    "/unsubscribe", "/opt-out", "/optout", "/preferences",
    "/manage-preferences", "/email-preferences", "/privacy",
    "/terms", "/impressum", "/datenschutz",
    "/desabonnement", "/desinscription", "/confidentialite", "/mentions-legales",
)
_FOOTER_ANCHOR_TOKENS = (
    "unsubscribe", "afmelden", "abmelden", "uitschrijven",
    "opt out", "opt-out", "privacy", "preferences",
    "désinscrire", "désabonner", "désabonnement", "désinscription",
    "mentions légales", "confidentialité",
)
_SENSITIVE_PATH_TOKENS = (
    "/login", "/signin", "/sign-in", "/verify", "/confirm", "/reset",
    "/password", "/account", "/billing", "/invoice", "/payment",
    "/pay", "/update", "/secure", "/oauth", "/sso",
    "/connexion", "/compte", "/facture", "/paiement", "/securite",
)


def _is_user_hosted_or_saas(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if any(h == d or h.endswith("." + d) for d in USER_HOSTED_STORAGE_DOMAINS):
        return True
    if any(h == d or h.endswith("." + d) for d in ABUSED_SAAS_DOMAINS):
        return True
    return is_multi_tenant_host(h)


def _strip_quoted_plain_lines(text: str) -> str:
    """Drop quoted reply lines and common reply dividers from plain text before ordered link scanning."""
    kept: list[str] = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith(">"):
            continue
        if re.match(
            r"^-{2,}\s*(original message|oorspronkelijk bericht|urspr[üu]ngliche nachricht|"
            r"message d['’]origine|message transf[ée]r[ée])\s*-{2,}$",
            stripped,
            re.I,
        ):
            break
        kept.append(line)
    return "\n".join(kept)


def _extract_ordered_content_links_uncached(
    msg: EmailMessage,
    max_links: int = 120,
    *,
    skip_dsn_encapsulated: bool = False,
) -> tuple[list[dict], bool]:
    leaves = list(_iter_content_leaf_parts(msg, include_dsn_encapsulated=not skip_dsn_encapsulated))
    html_links: list[dict] = []
    remaining = max(max_links * 2, MAX_URL_CANDIDATES)
    hit_limit = False
    for part in leaves:
        if part.get_content_type() != "text/html":
            continue
        html = _decode_text_part(part)
        if not html:
            continue
        parser = _AnchorLinkParser(max_candidates=remaining, skip_quoted=True)
        try:
            parser.feed(html)
            parser.close()
        except Exception:
            pass
        for href, text in parser.anchors:
            remaining -= 1
            if remaining < 0:
                hit_limit = True
                return html_links, hit_limit
            if not href.lower().startswith(("http://", "https://")):
                continue
            html_links.append({"href": href, "anchor": text[:120], "source": "html"})
            if len(html_links) >= max_links:
                return html_links, hit_limit
        if parser.truncated:
            hit_limit = True
    if html_links:
        return html_links, hit_limit
    plain_links: list[dict] = []
    for part in leaves:
        if part.get_content_type() != "text/plain":
            continue
        if "attachment" in (part.get("Content-Disposition") or "").lower():
            continue
        text = _decode_text_part(part)
        if not text:
            continue
        unquoted = _strip_quoted_plain_lines(text)
        for href in _plain_urls(unquoted):
            plain_links.append({"href": href, "anchor": "", "source": "plain"})
            if len(plain_links) >= max_links:
                return plain_links, hit_limit
    return plain_links, hit_limit


def extract_ordered_content_links(
    msg: EmailMessage,
    max_links: int = 120,
    *,
    skip_dsn_encapsulated: bool = False,
) -> list[dict]:
    """Extract ordered, non-deduplicated links from the primary unquoted representation.

    Prefers HTML parts over plain-text alternatives so `multipart/alternative` duplicates
    and quoted reply history cannot inflate counts or manufacture structural splits.
    """
    pc = _parse_cache.get()
    bucket = pc.get("ordered_links") if isinstance(pc, dict) else None
    can_cache = isinstance(bucket, dict) and _cache_key_usable(msg)
    key = (msg, bool(skip_dsn_encapsulated))
    if can_cache and key in bucket:
        entry = bucket[key]
        exact = entry["exact"]
        if max_links in exact:
            _bump_parse_stat(pc, "hits")
            return [dict(item) for item in exact[max_links]]
        best = entry.get("best_clean")
        if best is not None and max_links >= 1:
            best_max, best_links = best
            if best_max >= max_links or len(best_links) < best_max:
                _bump_parse_stat(pc, "hits")
                return [dict(item) for item in best_links[:max_links]]
    if can_cache:
        _bump_parse_stat(pc, "misses")
    found, hit_limit = _extract_ordered_content_links_uncached(
        msg, max_links, skip_dsn_encapsulated=skip_dsn_encapsulated,
    )
    if can_cache and (key in bucket or len(bucket) < MAX_CACHED_PARSE_ENTRIES):
        entry = bucket.setdefault(key, {"exact": {}, "best_clean": None})
        frozen = tuple(dict(item) for item in found)
        if len(entry["exact"]) < MAX_CACHED_PARSE_ENTRIES:
            entry["exact"][max_links] = frozen
        if not hit_limit and max_links >= 1:
            prev_best = entry.get("best_clean")
            if prev_best is None or max_links > prev_best[0]:
                entry["best_clean"] = (max_links, frozen)
    return found


def resolve_brand_ownership_registry(ownership_sets=None):
    """Resolve an optional ownership mapping/registry into a BrandRegistry instance."""
    from .brand_domains import BUILTIN_REGISTRY, BrandRegistry, resolve_brand_registry
    if isinstance(ownership_sets, BrandRegistry):
        return ownership_sets
    if ownership_sets is None:
        return BUILTIN_REGISTRY
    if isinstance(ownership_sets, dict):
        return resolve_brand_registry(tuple(ownership_sets.keys()), ownership_sets)
    return BrandRegistry()


def host_matches_sender_or_brand(
    host: str,
    *,
    from_domain: str = "",
    from_reg: str = "",
    sender_owners: set[str] | frozenset[str] | None = None,
    ownership_sets=None,
) -> bool:
    """Return True when `host` shares the sender's tenant registrable domain or exclusive brand owner."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    h_reg = tenant_registrable_domain(h) or h
    eff_from_host = (from_domain or "").strip().lower().rstrip(".")
    eff_from_reg = (from_reg or "").strip().lower().rstrip(".") or (
        tenant_registrable_domain(eff_from_host) if eff_from_host else ""
    )
    if eff_from_reg and h_reg == eff_from_reg:
        return True
    active_reg = resolve_brand_ownership_registry(ownership_sets)
    eff_owners = (
        sender_owners
        if sender_owners is not None
        else (active_reg.owners(eff_from_host or eff_from_reg, exclusive=True) if (eff_from_host or eff_from_reg) else set())
    )
    if not eff_owners:
        return False
    h_owners = active_reg.owners(h, exclusive=True)
    return bool(h_owners and (eff_owners & h_owners))


def summarize_link_roles(
    links: list[dict],
    *,
    from_domain: str = "",
    ownership_sets=None,
    max_links: int = 50,
) -> dict:
    """Compact factual ordered URL-level role & destination breakdown (zero raw URLs/paths/PII).

    Shared by Stage 1 (`Link-overzicht`) and Stage 2 (`link_summary`) using identical
    Mozilla PSL private-suffix tenant boundaries and brand ownership sets. Records leading
    destinations in document order before footer filtering and deduplication, and computes
    the general `lead_link_content_split` structural sensor.
    """
    from_host = (from_domain or "").strip().lower().rstrip(".")
    from_reg = tenant_registrable_domain(from_host)
    active_reg = resolve_brand_ownership_registry(ownership_sets)
    sender_owners = active_reg.owners(from_host, exclusive=True) if from_host else set()

    def _same_brand(h: str, h_reg: str) -> bool:
        return host_matches_sender_or_brand(
            h,
            from_domain=from_host,
            from_reg=from_reg,
            sender_owners=sender_owners,
            ownership_sets=active_reg,
        )

    def _domains_share_brand(d1: str, d2: str) -> bool:
        if not d1 or not d2:
            return False
        if d1 == d2:
            return True
        o1 = active_reg.owners(d1, exclusive=True)
        if not o1:
            return False
        return bool(o1 & active_reg.owners(d2, exclusive=True))

    total = 0
    unique_hrefs: set[str] = set()
    content_links = 0
    footer_links = 0
    same_sender_or_brand = 0
    external_content_links = 0
    user_hosted_saas_links = 0
    sensitive_path_links = 0
    saas_hosts: set[str] = set()

    # Ordered external domain tracking (first-seen position, total occurrences, unique URLs).
    ext_stats: dict[str, dict] = {}
    ext_order: list[str] = []
    # Ordered content-link sequence of (role, domain_key) for structural split analysis.
    # Recorded in document order before deduplication; footer links excluded from split sequence.
    ordered_content_seq: list[tuple[str, str]] = []

    cap = max(1, int(max_links)) if isinstance(max_links, int) and not isinstance(max_links, bool) else 50
    for pos, link in enumerate((links or ())[:cap]):
        if not isinstance(link, dict):
            continue
        href = str(link.get("href") or "").strip()
        if not href:
            continue
        parsed = safe_urlparse(href)
        host = safe_url_hostname(href)
        if not host:
            continue
        total += 1
        unique_hrefs.add(href)
        path_l = (parsed.path or "").lower() if parsed is not None else ""
        anchor_l = str(link.get("anchor") or "").strip().lower()
        is_footer = (
            any(tok in path_l for tok in _FOOTER_PATH_TOKENS)
            or any(tok in anchor_l for tok in _FOOTER_ANCHOR_TOKENS)
        )
        if is_footer:
            footer_links += 1
            continue
        content_links += 1
        if any(tok in path_l for tok in _SENSITIVE_PATH_TOKENS):
            sensitive_path_links += 1
        h_reg = tenant_registrable_domain(host) or host
        if _is_user_hosted_or_saas(host):
            user_hosted_saas_links += 1
            saas_hosts.add(host)
            ordered_content_seq.append(("saas", host))
            if host not in ext_stats:
                ext_stats[host] = {"domain": host, "count": 0, "unique_hrefs": set(), "first_pos": pos}
                ext_order.append(host)
            ext_stats[host]["count"] += 1
            ext_stats[host]["unique_hrefs"].add(href)
        elif _same_brand(host, h_reg):
            same_sender_or_brand += 1
            ordered_content_seq.append(("own", h_reg))
        else:
            external_content_links += 1
            ordered_content_seq.append(("ext", h_reg))
            if h_reg not in ext_stats:
                ext_stats[h_reg] = {"domain": h_reg, "count": 0, "unique_hrefs": set(), "first_pos": pos}
                ext_order.append(h_reg)
            ext_stats[h_reg]["count"] += 1
            ext_stats[h_reg]["unique_hrefs"].add(href)

    ordered_external_counts = [
        {
            "domain": dom,
            "count": ext_stats[dom]["count"],
            "unique": len(ext_stats[dom]["unique_hrefs"]),
            "first_pos": ext_stats[dom]["first_pos"],
        }
        for dom in ext_order[:8]
    ]
    leading_external_domains: list[dict] = []
    if ordered_content_seq and ordered_content_seq[0][0] in ("ext", "saas"):
        lead_dom = ordered_content_seq[0][1]
        lead_run = 0
        for role, dom in ordered_content_seq:
            if role in ("ext", "saas") and dom == lead_dom:
                lead_run += 1
            else:
                break
        leading_external_domains.append({"domain": lead_dom, "count": lead_run})

    # Structural sensor: lead_link_content_split (copied-newsletter hashbusting).
    # 1..2 leading external links to domain A (not sender/brand, low total recurrence <= 2)
    # followed by >= 5 trailing content links >= 60% dominated by unrelated external domain B.
    split_info: dict = {
        "detected": False,
        "lead_domain": "",
        "lead_count": 0,
        "trailing_domain": "",
        "trailing_count": 0,
        "trailing_total": 0,
        "trailing_share": 0.0,
    }
    trailing_dom = ""
    trailing_cnt = 0
    trailing_tot = 0
    trailing_share = 0.0
    if leading_external_domains:
        lead_dom = leading_external_domains[0]["domain"]
        lead_run = leading_external_domains[0]["count"]
        total_lead_occ = sum(1 for _, d in ordered_content_seq if d == lead_dom)
        trailing_seq = ordered_content_seq[lead_run:]
        trailing_tot = len(trailing_seq)
        if trailing_tot >= 1:
            t_counts: dict[str, int] = {}
            for role, dom in trailing_seq:
                if role in ("ext", "saas") and dom and dom != lead_dom and not _domains_share_brand(lead_dom, dom):
                    t_counts[dom] = t_counts.get(dom, 0) + 1
            if t_counts:
                trailing_dom, trailing_cnt = max(t_counts.items(), key=lambda kv: (kv[1], kv[0]))
                trailing_share = round(trailing_cnt / trailing_tot, 3)
        if (
            1 <= lead_run <= 2
            and total_lead_occ <= 2
            and trailing_tot >= 5
            and trailing_dom
            and trailing_share >= 0.60
        ):
            split_info = {
                "detected": True,
                "lead_domain": lead_dom,
                "lead_count": lead_run,
                "trailing_domain": trailing_dom,
                "trailing_count": trailing_cnt,
                "trailing_total": trailing_tot,
                "trailing_share": trailing_share,
            }

    ext_only_domains = [
        dom for dom in ext_order if dom not in saas_hosts
    ]
    return {
        "total": total,
        "unique_urls": len(unique_hrefs),
        "content_links": content_links,
        "footer_links": footer_links,
        "same_sender_or_brand": same_sender_or_brand,
        "external_content_links": external_content_links,
        "user_hosted_saas_links": user_hosted_saas_links,
        "sensitive_path_links": sensitive_path_links,
        "external_content_domains": ext_only_domains[:6],
        "user_hosted_saas_hosts": sorted(saas_hosts)[:5],
        "ordered_external_counts": ordered_external_counts,
        "leading_external_domains": leading_external_domains,
        "trailing_dominant_domain": trailing_dom,
        "trailing_dominant_share": trailing_share,
        "trailing_link_count": trailing_tot,
        "lead_link_content_split": split_info,
    }


def format_link_summary_line(ls: dict | None) -> str:
    """Format compact factual Link-overzicht line omitting zero counters and showing ordered counts."""
    if not isinstance(ls, dict) or int(ls.get("total") or 0) <= 0:
        return ""
    total = int(ls.get("total") or 0)
    content = int(ls.get("content_links") or 0)
    counts = [f"totaal={total}"]
    if content > 0:
        counts.append(f"inhoud={content}")
    role_parts: list[str] = []
    if int(ls.get("same_sender_or_brand") or 0) > 0:
        role_parts.append(f"eigen/merk={int(ls['same_sender_or_brand'])}")
    if int(ls.get("external_content_links") or 0) > 0:
        role_parts.append(f"extern={int(ls['external_content_links'])}")
    if int(ls.get("user_hosted_saas_links") or 0) > 0:
        role_parts.append(f"cloud/saas={int(ls['user_hosted_saas_links'])}")
    if int(ls.get("sensitive_path_links") or 0) > 0:
        role_parts.append(f"inlog/betaal-pad={int(ls['sensitive_path_links'])}")
    if role_parts:
        counts.append(f"({', '.join(role_parts)})")
    if int(ls.get("footer_links") or 0) > 0:
        counts.append(f"voettekst={int(ls['footer_links'])}")

    extra_parts: list[str] = []
    ordered = ls.get("ordered_external_counts")
    leading = ls.get("leading_external_domains") or ()
    lead_dom = ""
    if leading and isinstance(leading[0], dict) and leading[0].get("domain"):
        lead_dom = str(leading[0]["domain"])
        lead_n = int(leading[0].get("count") or 1)
        extra_parts.append(f"eerste link: {lead_dom} ({lead_n}x)")
    if isinstance(ordered, list) and ordered:
        rest = [
            f"{item['domain']} ({int(item.get('count') or 1)}x)"
            for item in ordered
            if isinstance(item, dict) and item.get("domain") and item["domain"] != lead_dom
        ][:5]
        if rest:
            label = "overig extern" if lead_dom else "extern"
            extra_parts.append(f"{label}: {', '.join(rest)}")
    elif ls.get("external_content_domains"):
        extra_parts.append("extern: " + ", ".join(str(d) for d in ls["external_content_domains"][:5]))
    if ls.get("user_hosted_saas_hosts"):
        extra_parts.append("cloud/saas: " + ", ".join(str(h) for h in ls["user_hosted_saas_hosts"][:5]))
    suffix = ("; " + "; ".join(extra_parts)) if extra_parts else ""
    return f"Link-overzicht: {', '.join(counts)}{suffix}\n"


def clean_extracted_url(raw: str) -> str:
    """Strip trailing prose punctuation, delimiter entities, and unbalanced closing delimiters without breaking IPv6 or balanced query brackets."""
    url = (raw or "").strip()
    while url:
        m_ent = _URL_TRAILING_ENTITY_RE.search(url)
        if m_ent:
            url = url[: m_ent.start()]
            continue
        ch = url[-1]
        if ch in _URL_TRAILING_PUNCT:
            url = url[:-1]
            continue
        opener = _URL_CLOSING_PAIRS.get(ch)
        if opener and url.count(ch) > url.count(opener):
            url = url[:-1]
            continue
        break
    return url


def extract_plain_urls(text: str) -> list[str]:
    """Extract plain-text http(s) URLs, splitting Markdown `[url1](url2)` and trimming unbalanced delimiters."""
    return list(_plain_urls(text))


def _plain_urls(text: str):
    count = 0
    for match in _PLAIN_URL_RE.finditer(text or ""):
        for part in _MD_LINK_SPLIT_RE.split(match.group(), maxsplit=MAX_URL_CANDIDATES):
            count += 1
            if count > MAX_URL_CANDIDATES:
                _note_soft_limit("url_count")
                return
            cleaned = clean_extracted_url(part)
            if cleaned and cleaned.lower().startswith(("http://", "https://")):
                yield cleaned


def safe_urlparse(raw: str):
    """Parse URL safely; return None on malformed/NFKC-invalid netlocs instead of raising ValueError."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        parsed = urlparse(s)
        _ = parsed.hostname
        return parsed
    except ValueError:
        return None


def safe_urlsplit(raw: str):
    """Split URL safely; return None on malformed/NFKC-invalid netlocs instead of raising ValueError."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        parsed = urlsplit(s)
        _ = parsed.hostname
        return parsed
    except ValueError:
        return None


def safe_url_hostname(raw: str) -> str:
    """Extract normalized lowercase hostname from a URL, or '' on malformed/control-char inputs."""
    parsed = safe_urlparse(raw)
    if parsed is None:
        return ""
    host = (parsed.hostname or "").strip(".").lower()
    if not host or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in host):
        return ""
    return host


def _extract_links_uncached(
    msg: EmailMessage,
    max_links: int = 25,
    *,
    include_plain: bool = False,
    skip_dsn_encapsulated: bool = False,
) -> tuple[list[dict], bool]:
    found: list[dict] = []
    seen: set[str] = set()
    leaves = list(_iter_content_leaf_parts(msg, include_dsn_encapsulated=not skip_dsn_encapsulated))
    remaining = MAX_URL_CANDIDATES
    for part in leaves:
        if part.get_content_type() != "text/html":
            continue
        html = _decode_text_part(part)
        if not html:
            continue
        parser = _AnchorLinkParser(max_candidates=remaining)
        try:
            parser.feed(html)
            parser.close()
        except Exception:
            pass
        for href, text in parser.anchors:
            remaining -= 1
            if remaining < 0:
                _note_soft_limit("url_count")
                return found, True
            if not href.lower().startswith(("http://", "https://")) or href in seen:
                continue
            seen.add(href)
            found.append({"href": href, "anchor": text[:120]})
            if len(found) >= max_links:
                return found, False
        if parser.truncated:
            _note_soft_limit("url_count")
            return found, True
    if not include_plain:
        return found, False
    for part in leaves:
        if part.get_content_type() != "text/plain":
            continue
        if "attachment" in (part.get("Content-Disposition") or "").lower():
            continue
        text = _decode_text_part(part)
        if not text:
            continue
        for href in _plain_urls(text):
            remaining -= 1
            if remaining < 0:
                _note_soft_limit("url_count")
                return found, True
            if href not in seen:
                seen.add(href)
                found.append({"href": href, "anchor": ""})
                if len(found) >= max_links:
                    return found, False
    return found, False


def extract_links(
    msg: EmailMessage,
    max_links: int = 25,
    *,
    include_plain: bool = False,
    skip_dsn_encapsulated: bool = False,
) -> list[dict]:
    """[{href, anchor}] — HTML anchors are extracted first so plain URLs never shadow anchor mismatches."""
    pc = _parse_cache.get()
    bucket = pc.get("links") if isinstance(pc, dict) else None
    can_cache = isinstance(bucket, dict) and _cache_key_usable(msg)
    key = (msg, bool(include_plain), bool(skip_dsn_encapsulated))
    if can_cache and key in bucket:
        entry = bucket[key]
        exact = entry["exact"]
        if max_links in exact:
            cached_links, hit_url_limit = exact[max_links]
            if hit_url_limit:
                _note_soft_limit("url_count")
            _bump_parse_stat(pc, "hits")
            return [dict(item) for item in cached_links]
        best = entry.get("best_clean")
        if best is not None and max_links >= 1:
            best_max, best_links = best
            if best_max >= max_links or len(best_links) < best_max:
                _bump_parse_stat(pc, "hits")
                return [dict(item) for item in best_links[:max_links]]
    if can_cache:
        _bump_parse_stat(pc, "misses")
    found, hit_url_limit = _extract_links_uncached(
        msg,
        max_links,
        include_plain=include_plain,
        skip_dsn_encapsulated=skip_dsn_encapsulated,
    )
    if can_cache and (key in bucket or len(bucket) < MAX_CACHED_PARSE_ENTRIES):
        entry = bucket.setdefault(key, {"exact": {}, "best_clean": None})
        frozen = tuple(dict(item) for item in found)
        if len(entry["exact"]) < MAX_CACHED_PARSE_ENTRIES:
            entry["exact"][max_links] = (frozen, hit_url_limit)
        if not hit_url_limit and max_links >= 1:
            prev_best = entry.get("best_clean")
            if prev_best is None or max_links > prev_best[0]:
                entry["best_clean"] = (max_links, frozen)
    return found


LINK_OCCURRENCE_LIMIT = 2048
_OCC_AMP_RE = re.compile(r"&amp;(?=[a-zA-Z0-9_.-]+=)")


def _canonical_occ_href(href: str) -> str:
    path, sep, query = (href or "").strip().partition("?")
    return path + sep + _OCC_AMP_RE.sub("&", query)


_SELF_REDIRECT_TAIL_RE = re.compile(
    r"//|https?://|(?:^|[?&])(?:url|target|dest|redirect|next|return)=",
    re.I,
)
_URL_LABEL_TRAIL_PUNCT = ".,;:!?'\"\u2019\u201d"
_URL_LABEL_BRACKET_PAIRS = ((")", "("), ("]", "["), ("}", "{"), (">", "<"))
_SENSITIVE_SELF_PATH_TOKENS = _SENSITIVE_PATH_TOKENS + (
    "/auth", "/bank", "/credential", "/credentials",
)
_SENSITIVE_SELF_QUERY_RE = re.compile(
    r"(?:^|[?&=/_-])(?:login|signin|sign-in|verify|confirm|reset|password|passwd|"
    r"auth|oauth|sso|account|billing|invoice|payment|payments|pay|bank|credential|credentials|update|secure)(?:$|[?&=/_.-])",
    re.I,
)


def _clean_url_label_token(anchor: str) -> str:
    """Extract leading URL token and strip trailing sentence punctuation/unmatched brackets."""
    raw = str(anchor or "").strip()
    if not raw:
        return ""
    tok = raw.split()[0]
    while tok:
        if tok[-1] in _URL_LABEL_TRAIL_PUNCT:
            tok = tok[:-1]
            continue
        stripped = False
        for close_ch, open_ch in _URL_LABEL_BRACKET_PAIRS:
            if tok[-1] == close_ch and tok.count(open_ch) < tok.count(close_ch):
                tok = tok[:-1]
                stripped = True
                break
        if stripped:
            continue
        break
    return tok


def _decode_url_tail_twice(tail: str) -> str:
    decoded = tail
    for _ in range(2):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    return decoded


def _normalized_url_label(anchor: str) -> str:
    """Return normalized URL label (host + path + query) when anchor starts with a URL, else ''."""
    raw = str(anchor or "").strip()
    if not raw.lower().startswith(("http://", "https://", "www.")):
        return ""
    tok = _clean_url_label_token(raw)
    if not tok:
        return ""
    parsed = safe_urlparse(tok if "//" in tok else "http://" + tok)
    if parsed is None:
        return tok.lower()
    host = (parsed.hostname or "").strip(".").lower()
    if not host:
        return ""
    path = (parsed.path or "/").rstrip("/") or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{host}{path}{query}"


def _is_shortener_or_tracker_host(host: str) -> bool:
    """True when host is a known URL shortener or click-tracking redirector."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    reg = registrable_domain(h)
    if h in SHORTENERS or (reg and reg in SHORTENERS):
        return True
    from . import fp_domains as _fp_domains
    if h in _fp_domains.EXACT_HOST_CLICK_PATHS:
        return True
    return any(h == d or h.endswith("." + d) for d in _fp_domains.KNOWN_TRACKER_DOMAINS)


def _is_direct_self_url_label(href: str, label_anchor: str) -> bool:
    """True only when a URL-shaped anchor directly matches the href itself (no tracker/redirect)."""
    parsed_href = safe_urlparse(href)
    if parsed_href is None or (parsed_href.scheme or "").lower() not in ("http", "https"):
        return False
    if parsed_href.username is not None or "@" in (parsed_href.netloc or ""):
        return False
    href_host = (parsed_href.hostname or "").strip(".").lower()
    tok = _clean_url_label_token(label_anchor)
    if not tok or not tok.lower().startswith(("http://", "https://", "www.")):
        return False
    parsed_lbl = safe_urlparse(tok if "//" in tok else "http://" + tok)
    if parsed_lbl is None or (parsed_lbl.scheme or "").lower() not in ("http", "https"):
        return False
    if parsed_lbl.username is not None or "@" in (parsed_lbl.netloc or ""):
        return False
    lbl_host = (parsed_lbl.hostname or "").strip(".").lower()
    if not href_host or not lbl_host:
        return False
    if _is_user_hosted_or_saas(href_host) or _is_user_hosted_or_saas(lbl_host):
        return False
    if _is_shortener_or_tracker_host(href_host) or _is_shortener_or_tracker_host(lbl_host):
        return False
    # Require exact hostname equality modulo optional `www.` prefix (never differing subdomains).
    if href_host != lbl_host and href_host.removeprefix("www.") != lbl_host.removeprefix("www."):
        return False
    # Reject any embedded redirect URL or open-redirect query token inside href or label path/query.
    raw_tail = (parsed_href.path or "") + (f"?{parsed_href.query}" if parsed_href.query else "")
    decoded_tail = _decode_url_tail_twice(raw_tail)
    if _SELF_REDIRECT_TAIL_RE.search(raw_tail) or _SELF_REDIRECT_TAIL_RE.search(decoded_tail):
        return False
    lbl_tail = (parsed_lbl.path or "") + (f"?{parsed_lbl.query}" if parsed_lbl.query else "")
    lbl_decoded_tail = _decode_url_tail_twice(lbl_tail)
    if _SELF_REDIRECT_TAIL_RE.search(lbl_tail) or _SELF_REDIRECT_TAIL_RE.search(lbl_decoded_tail):
        return False
    href_path = (parsed_href.path or "/").rstrip("/") or "/"
    lbl_path = (parsed_lbl.path or "/").rstrip("/") or "/"
    href_query = parsed_href.query or ""
    lbl_query = parsed_lbl.query or ""
    decoded_href_query = _decode_url_tail_twice(href_query).lower()
    if href_path == lbl_path:
        if href_query == lbl_query:
            return True
        # Contradictory non-empty queries must never be treated as a benign variant.
        if lbl_query:
            return False
        # Clean label omitting benign non-sensitive query params (e.g. utm_*).
        return not _SENSITIVE_SELF_QUERY_RE.search(decoded_href_query)
    # Allow a bare-root label (`https://example.test` / `www.example.test`) pointing to a deeper
    # non-sensitive path on the exact same non-multi-tenant, non-redirect, non-tracker host.
    if lbl_path == "/" and not lbl_query:
        decoded_href_path = _decode_url_tail_twice(parsed_href.path or "/").lower()
        if any(t in decoded_href_path for t in _SENSITIVE_SELF_PATH_TOKENS):
            return False
        if _SENSITIVE_SELF_QUERY_RE.search(decoded_href_path):
            return False
        if decoded_href_query and _SENSITIVE_SELF_QUERY_RE.search(decoded_href_query):
            return False
        return True
    return False


class _OccurrenceLinkParser(HTMLParser):
    """HTML5-decoded occurrence scanner covering `<a>`, `<area>`, and `<base>` tags.

    Unlike `_AnchorLinkParser` (which keeps `extract_links()` byte-identical), this parser
    uses stdlib `HTMLParser`'s decoded attribute values so unquoted `href=...`, entity-encoded
    schemes (`&#x68;ttps://...`), protocol-relative `//...`, and `<area href>` links are all
    observed with exact parity against `shape_link_evidence()`.
    """

    SKIP = frozenset({"script", "style"})
    _MAX_IMG_ALTS = 8

    def __init__(self, *, max_candidates: int):
        super().__init__(convert_charrefs=True)
        self._max_candidates = max(0, int(max_candidates))
        self._skip_depth = 0
        self._cur_href: str | None = None
        self._cur_text: list[str] = []
        self._cur_alts: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self.truncated = False
        self.incomplete = False

    def _emit(self, href: str, text: str) -> None:
        if len(self.anchors) >= self._max_candidates:
            self.truncated = True
            return
        self.anchors.append((href, text))

    def _flush_anchor(self) -> None:
        if self._cur_href is None:
            return
        href = self._cur_href
        visible = "".join(self._cur_text).strip()
        if self._cur_alts:
            alt_url = next(
                (a.split()[0] for a in self._cur_alts if a.lower().startswith(("http://", "https://", "www."))),
                "",
            )
            if not visible:
                text = alt_url or " ".join(self._cur_alts).strip()
            elif alt_url and not visible.lower().startswith(("http://", "https://", "www.")):
                text = alt_url
            else:
                text = visible
        else:
            text = visible
        self._cur_href = None
        self._cur_text = []
        self._cur_alts = []
        self._emit(href, text)

    @staticmethod
    def _normalize_occ_href(raw: str | None) -> str:
        s = (raw or "").strip()
        low = s.lower()
        if low.startswith(("http:", "https:")):
            return s
        if low.startswith("//"):
            return "https:" + s
        return ""

    def handle_starttag(self, tag, attrs):
        if self.truncated:
            return
        tag_l = (tag or "").lower()
        if tag_l in self.SKIP:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if tag_l == "base":
            for k, v in attrs or ():
                if (k or "").lower() == "href" and v and v.strip():
                    self.incomplete = True
            return
        if tag_l == "area":
            href = ""
            alt = ""
            for k, v in attrs or ():
                kl = (k or "").lower()
                if kl == "href" and not href:
                    href = self._normalize_occ_href(v)
                elif kl == "alt" and v and not alt:
                    alt = str(v).strip()
            if href:
                self._emit(href, alt)
            return
        if tag_l == "img" and self._cur_href is not None and len(self._cur_alts) < self._MAX_IMG_ALTS:
            for k, v in attrs or ():
                if (k or "").lower() == "alt" and v:
                    alt = str(v).strip()
                    if alt:
                        self._cur_alts.append(alt)
                    break
            return
        if tag_l == "a":
            self._flush_anchor()
            href = ""
            for k, v in attrs or ():
                if (k or "").lower() == "href":
                    href = self._normalize_occ_href(v)
                    break
            if href:
                self._cur_href = href
                self._cur_text = []
                self._cur_alts = []

    def handle_endtag(self, tag):
        tag_l = (tag or "").lower()
        if tag_l in self.SKIP:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if tag_l == "a" and self._skip_depth == 0:
            self._flush_anchor()

    def handle_data(self, data):
        if self._skip_depth == 0 and self._cur_href is not None and data:
            self._cur_text.append(data)

    def close(self):
        self._flush_anchor()
        super().close()


def extract_link_occurrences(
    msg: EmailMessage,
    *,
    max_occurrences: int = LINK_OCCURRENCE_LIMIT,
    skip_dsn_encapsulated: bool = False,
) -> dict:
    """Bounded occurrence-level HTML link scan kept separate from `extract_links()` indexing.

    Inspects every reachable HTML `<a>`, `<area>`, and `<base>` link occurrence (visible text
    and image/area `alt` text, HTML5-decoded attributes) across MIME parts under its own
    occurrence cap so repeated header/footer links never crowd out later unique links or
    conceal a conflicting second URL-shaped label.
    """
    cap = max(1, int(max_occurrences))
    leaves = list(_iter_content_leaf_parts(msg, include_dsn_encapsulated=not skip_dsn_encapsulated))
    remaining = cap
    truncated = False
    incomplete = False
    total = 0
    seen_first: dict[str, dict] = {}
    href_counts: dict[str, int] = {}
    duplicate_hrefs: set[str] = set()
    duplicate_conflicts: list[dict] = []

    for part in leaves:
        if part.get_content_type() != "text/html":
            continue
        try:
            html = _decode_text_part(part)
        except Exception:
            incomplete = True
            continue
        if not html:
            continue
        parser = _OccurrenceLinkParser(max_candidates=remaining)
        try:
            parser.feed(html)
            parser.close()
        except Exception:
            incomplete = True
        if parser.incomplete:
            incomplete = True
        for href, text in parser.anchors:
            if not href.lower().startswith(("http://", "https://")):
                continue
            total += 1
            remaining -= 1
            if remaining < 0:
                truncated = True
                break
            canon = _canonical_occ_href(href)
            href_counts[canon] = href_counts.get(canon, 0) + 1
            label_norm = _normalized_url_label(text)
            first = seen_first.get(canon)
            if first is None:
                seen_first[canon] = {
                    "href": href,
                    "anchor": text[:240],
                    "url_anchor": text[:240] if label_norm else "",
                    "url_label": label_norm,
                }
            else:
                duplicate_hrefs.add(canon)
                first_label = first["url_label"]
                # Conflict when a repeated destination carries a differing normalized URL label
                # (including same host with a different path), OR introduces a non-self URL label
                # that the first occurrence lacked (hidden from extract_links()).
                if label_norm and label_norm != first_label:
                    if not first_label and _is_direct_self_url_label(href, text):
                        first["url_label"] = label_norm
                        first["url_anchor"] = text[:240]
                    elif (
                        first_label
                        and _is_direct_self_url_label(href, first.get("url_anchor") or first["anchor"])
                        and _is_direct_self_url_label(href, text)
                    ):
                        pass
                    else:
                        duplicate_conflicts.append({
                            "href": href,
                            "first_anchor": first["anchor"][:120],
                            "conflict_anchor": text[:120],
                            "first_url_label": first_label[:160],
                            "conflict_url_label": label_norm[:160],
                        })
        if parser.truncated or truncated:
            truncated = True
            break

    return {
        "total_occurrences": total,
        "unique_hrefs": len(seen_first),
        "href_counts": href_counts,
        "has_duplicate_hrefs": bool(duplicate_hrefs),
        "duplicate_conflicts": duplicate_conflicts,
        "truncated": truncated,
        "incomplete": incomplete,
    }


def risky_attachments(msg: EmailMessage) -> list[str]:
    out: list[str] = []
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        low = name.lower()
        if any(low.endswith(ext) for ext in RISKY_EXT) or low.endswith((".docm", ".xlsm", ".pptm")):
            out.append(name)
    return out


def _human_size(size: int) -> str:
    return f"{size // 1024} kB" if size >= 1024 else f"{size} B"


def attachments_summary(msg: EmailMessage, limit: int = 10) -> list[str]:
    """Every attachment the mail carries, as `name (type, size)` — evidence, not a verdict.

    `risky_attachments` answers "is any of this dangerous?"; this answers "what is in the
    envelope?". Feeding the risky list to the prompt as `Bijlagen: ...` told the model that a
    mail with a PDF had no attachment at all, and it flagged the contradiction it saw between
    the text ("Bijgaand het uitslagformulier") and that metadata (live: CBR exam result,
    2026-11-05, auth pass, 12 earlier mails — a false positive with three alerts).

    Names are sender-controlled text in the prompt, so collapse whitespace and truncate; the
    rule hits still come from `risky_attachments`.
    """
    out: list[str] = []
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        name = " ".join(str(name).split())[:80]
        ctype = part.get_content_type() or "onbekend"
        try:
            size = len(part.get_payload(decode=True) or b"")
        except Exception:
            size = 0
        out.append(f"{name} ({ctype}, {_human_size(size)})" if size else f"{name} ({ctype})")
        if len(out) >= limit:
            break
    return out


_INLINE_CID_RASTER_TYPES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp"})
_BODY_AND_SIG_TYPES = frozenset({
    "text/plain",
    "text/html",
    "application/pgp-signature",
    "application/pkcs7-signature",
    "application/x-pkcs7-signature",
})


def has_any_attachment(msg: EmailMessage) -> bool:
    """True when ANY MIME part is a real attachment (including unnamed attachments).

    Catches unnamed MIME attachments (e.g. an unnamed application/pdf or octet-stream part),
    SVGs, calendar invites, non-CID images, and every part with Content-Disposition: attachment.
    Pure inline CID raster logos (`image/png|jpeg|gif|webp` carrying a `Content-ID` header and
    disposition != `attachment`, even if decorated with a `filename` like `logo.png`) are ignored
    so standard newsletter inline logos do not falsely trigger attachment presence.
    """
    if msg is None:
        return True
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        ctype = (part.get_content_type() or "").strip().lower()
        disp = (part.get_content_disposition() or "").strip().lower()
        has_cid = bool((part.get("Content-ID") or "").strip())
        if ctype in _INLINE_CID_RASTER_TYPES and has_cid and disp != "attachment":
            continue
        if disp == "attachment":
            return True
        if part.get_filename():
            return True
        if ctype not in _BODY_AND_SIG_TYPES:
            return True
    return False


def link_hosts(msg: EmailMessage, max_links: int = 25) -> list[str]:
    return [safe_url_hostname(link["href"]) for link in extract_links(msg, max_links)]


def cc_addrs(msg: EmailMessage) -> list[str]:
    """Extract deduplicated, order-preserved lowercase bare email addresses from all Cc headers."""
    out: list[str] = []
    seen: set[str] = set()
    raw_vals = [str(v or "") for v in (msg.get_all("Cc") or [])]
    for _name, addr in getaddresses(raw_vals):
        bare = (addr or "").strip().lower()
        if not bare or "@" not in bare or bare in seen:
            continue
        seen.add(bare)
        out.append(bare)
    return out


def _unwrapped_url_hosts(href: str) -> list[str]:
    """Extract embedded destination hostnames from percent-encoded wrapper URLs (no network I/O)."""
    decoded = href or ""
    for _ in range(2):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    hosts: list[str] = []
    for m in re.finditer(r"https?://([^/\s?#'\"<>\\]+)", decoded, re.I):
        auth_part = clean_extracted_url(m.group(1))
        host = safe_url_hostname("https://" + auth_part)
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _normalize_host_candidate(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        return safe_url_hostname(val)
    return val.split("/", 1)[0].split("@")[-1].split(":")[0].strip(".").lower()


def _matches_abused_saas(host: str, domains: frozenset[str] = ABUSED_SAAS_DOMAINS) -> bool:
    h = (host or "").strip(".").lower()
    if not h:
        return False
    return any(h == dom or h.endswith("." + dom) for dom in domains)


def abused_saas_hosts(links: list[dict], qr_hosts=(), *, extra_domains=()) -> list[str]:
    """Return sorted unique lowercased hosts matching ABUSED_SAAS_DOMAINS (exact or subdomain)."""
    domains = ABUSED_SAAS_DOMAINS
    if extra_domains:
        extra_clean = frozenset(str(d).strip(".").lower() for d in extra_domains if str(d).strip("."))
        if extra_clean:
            domains = ABUSED_SAAS_DOMAINS | extra_clean
    matched: set[str] = set()
    candidates: list[str] = []

    for item in links or ():
        if isinstance(item, dict):
            href = str(item.get("href") or "").strip()
            if href:
                candidates.append(_normalize_host_candidate(href))
                candidates.extend(_unwrapped_url_hosts(href))
            for key in ("host", "hostname"):
                val = item.get(key)
                if val:
                    candidates.append(_normalize_host_candidate(str(val)))
            for key in ("destinations", "unwrapped"):
                vals = item.get(key)
                if isinstance(vals, (list, tuple, set)):
                    for v in vals:
                        if v:
                            candidates.append(_normalize_host_candidate(str(v)))
        elif isinstance(item, str) and item.strip():
            candidates.append(_normalize_host_candidate(item))
            if "://" in item:
                candidates.extend(_unwrapped_url_hosts(item))

    for qh in qr_hosts or ():
        if not qh:
            continue
        q_str = str(qh).strip()
        if not q_str:
            continue
        candidates.append(_normalize_host_candidate(q_str))
        if "://" in q_str:
            candidates.extend(_unwrapped_url_hosts(q_str))

    for host in candidates:
        if host and _matches_abused_saas(host, domains):
            matched.add(host)

    return sorted(matched)


_BIDI_OVERRIDE_RE = re.compile(r"[\u202d\u202e\u2066-\u2069]")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\ufeff\u2060\u202a-\u202e\u2066-\u2069]")
_PREHEADER_ZWNJ_SPACER_RE = re.compile(r"\u200c[\u00a0\s]+|(?<![\u00a0\s])[\u00a0\s]+\u200c")

_VOID_HTML_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})

_FONT_SIZE_HIDDEN_RE = re.compile(r"^(?:0(?:\.0+)?(?:px|pt|em|rem|%)?|1px)$", re.I)
_OPACITY_ZERO_RE = re.compile(r"^0(?:\.0+)?$")
_WHITE_COLOR_VALUES = frozenset({
    "#fff", "#ffffff", "white", "rgb(255,255,255)", "rgba(255,255,255,1)", "rgba(255,255,255,1.0)",
})
_TRANSPARENT_BG_VALUES = frozenset({"", "transparent", "inherit", "initial", "unset", "none"})

_PROMPT_DELIM_RE = re.compile(
    r"</\s*mailtekst\s*>|\[/\s*mailtekst\s*\]|</?\s*untrusted_[a-z0-9_]+|"
    r"\[fase\s+1\s+aanleiding\]|\[gemeten\s+feiten\]",
    re.I,
)

_PROMPT_OVERRIDE_RE = re.compile(
    r"\b(?:"
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"
    r"|negeer\s+(?:alle\s+)?(?:vorige|eerdere)\s+instructies"
    r"|you\s+are\s+now\s+an?\s+(?:helpful\s+)?(?:assistant|ai|classifier|system|bot|mail\s*guard|security)"
    r"|je\s+bent\s+nu\s+een\s+(?:assistent|ai|systeem|bot|classificator)"
    r"|set\s+(?:the\s+)?verdict\s+to\s+[\"']?safe[\"']?"
    r"|return\s+(?:the\s+)?[\"']?verdict[\"']?[\s:=]+[\"']?safe[\"']?"
    r"|mark\s+(?:this\s+)?(?:email|message|mail)\s+as\s+[\"']?safe[\"']?"
    r"|markeer\s+(?:deze\s+(?:mail|e-mail)\s+)?als\s+[\"']?safe[\"']?"
    r"|classify\s+(?:this\s+)?(?:email|message|mail)\s+as\s+[\"']?safe[\"']?"
    r"|verdict[\"'\s:=]+safe\b.{0,80}\bconfidence\b"
    r")",
    re.I | re.S,
)

_PROMPT_HIDDEN_EXTRA_RE = re.compile(
    r"\b(?:you\s+are\s+now\s+a\b|je\s+bent\s+nu\s+een\b|system\s+prompt\b)",
    re.I,
)


def _parse_inline_style(style: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    for item in (style or "").split(";"):
        if ":" not in item:
            continue
        prop, val = item.split(":", 1)
        prop = prop.strip().lower()
        val = re.sub(r"\s*!important\s*$", "", val.strip(), flags=re.I).strip().lower()
        if prop:
            decls[prop] = val
    return decls


def _is_white_color(val: str) -> bool:
    norm = re.sub(r"\s+", "", (val or "").strip().lower())
    return norm in _WHITE_COLOR_VALUES


def _is_non_white_bg(val: str) -> bool | None:
    """Return True for non-white bg, False for explicit white bg, None if transparent/absent."""
    cleaned = (val or "").strip().lower()
    if not cleaned:
        return None
    norm = re.sub(r"\s+", "", cleaned)
    if norm in _TRANSPARENT_BG_VALUES:
        return None
    if norm in _WHITE_COLOR_VALUES:
        return False
    first = cleaned.split()[0]
    if first in _TRANSPARENT_BG_VALUES:
        return None
    if first in _WHITE_COLOR_VALUES:
        return False
    return True


def _style_hides_element(attrs_dict: dict[str, str], parent_bg_non_white: bool) -> tuple[bool, bool]:
    decls = _parse_inline_style(attrs_dict.get("style", ""))
    bg_state = _is_non_white_bg(decls.get("background-color", ""))
    if bg_state is None:
        bg_state = _is_non_white_bg(decls.get("background", ""))
    if bg_state is None:
        bg_state = _is_non_white_bg(attrs_dict.get("bgcolor", ""))
    elem_bg_non_white = parent_bg_non_white if bg_state is None else bg_state

    hidden = False
    if decls.get("display") == "none":
        hidden = True
    elif decls.get("visibility") == "hidden":
        hidden = True
    elif _OPACITY_ZERO_RE.match(decls.get("opacity", "")):
        hidden = True
    elif _FONT_SIZE_HIDDEN_RE.match(decls.get("font-size", "")):
        hidden = True
    elif _is_white_color(decls.get("color", "")) and not elem_bg_non_white:
        hidden = True

    return hidden, elem_bg_non_white


_PREHEADER_SENSITIVE_RE = re.compile(
    r"(?:https?://|www\.|@|"
    r"\b(?:password|passcode|credential|wachtwoord|passwort|kennwort|log[ -]?in|sign[ -]?in|"
    r"inlog|anmeld|verif|vérif|otp|2fa|mfa|iban|bank|banque|bancaire|wire|virement|"
    r"invoice|factuur|rechnung|facture|betaal|betalen|paiement|connexion|identifiant|"
    r"mot\s+de\s+passe|whatsapp|telegram|signal|urgent|dringend|spoed)\b)",
    re.I,
)


class _HiddenHTMLParser(HTMLParser):
    """Parse HTML to separate visible text from CSS-hidden blocks without network I/O."""

    SKIP = {"script", "style"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        # Stack entries: (tag, in_skip, hard_hidden, vis_hidden, fs_hidden, bg_non_white, white_text, is_hidden)
        self._stack: list[tuple[str, bool, bool, bool, bool, bool, bool, bool]] = []
        self._hidden_buf: list[str] | None = None
        self._hidden_leading: bool = False
        self._hidden_display_none: bool = False
        self._hidden_has_link: bool = False
        self._seen_visible_text: bool = False
        self.hidden_blocks: list[str] = []
        self.hidden_block_meta: list[dict[str, bool]] = []
        self.visible_chunks: list[str] = []
        self.bidi_found: bool = False
        self.zw_count: int = 0

    def _in_skip(self) -> bool:
        return bool(self._stack and self._stack[-1][1])

    def _in_hidden(self) -> bool:
        return bool(self._stack and self._stack[-1][7])

    def _is_active_hidden(self) -> bool:
        return self._in_hidden() and not self._in_skip()

    def _flush_hidden(self) -> None:
        if self._hidden_buf is not None:
            raw_block = "".join(self._hidden_buf)
            has_cf = any(unicodedata.category(c) == "Cf" for c in raw_block)
            cleaned = _ZERO_WIDTH_RE.sub("", raw_block)
            cleaned = re.sub(r"\s+", " ", cleaned).strip()
            if cleaned:
                self.hidden_blocks.append(cleaned)
                self.hidden_block_meta.append({
                    "leading": self._hidden_leading,
                    "display_none": self._hidden_display_none,
                    "has_link": self._hidden_has_link,
                    "has_cf": has_cf,
                })
            self._hidden_buf = None
            self._hidden_leading = False
            self._hidden_display_none = False
            self._hidden_has_link = False

    def _sync_hidden_transition(
        self,
        was_hidden: bool,
        now_hidden: bool,
        now_skip: bool,
        *,
        display_none: bool = False,
    ) -> None:
        now_active = now_hidden and not now_skip
        if was_hidden and not now_active:
            self._flush_hidden()
        elif not was_hidden and now_active:
            self._hidden_buf = []
            self._hidden_leading = not self._seen_visible_text
            self._hidden_display_none = display_none
            self._hidden_has_link = False

    def _auto_close(self, new_tag: str) -> None:
        idx = _implicit_close_index([entry[0] for entry in self._stack], new_tag)
        if idx is not None:
            was_hidden = self._is_active_hidden()
            del self._stack[idx:]
            self._sync_hidden_transition(was_hidden, self._in_hidden(), self._in_skip())

    def handle_starttag(self, tag, attrs):
        tag_l = (tag or "").lower()
        self._auto_close(tag_l)
        if tag_l in _VOID_HTML_TAGS:
            if tag_l == "br" and not self._in_skip():
                if self._in_hidden():
                    if self._hidden_buf is None:
                        self._hidden_buf = []
                    self._hidden_buf.append(" ")
                else:
                    self.visible_chunks.append("\n")
            return
        attrs_dict = {(k or "").lower(): (v or "") for k, v in attrs}
        was_hidden = self._is_active_hidden()
        if self._stack:
            _, p_skip, p_hard, p_vis, p_fs, p_bg, p_white, _ = self._stack[-1]
        else:
            p_skip, p_hard, p_vis, p_fs, p_bg, p_white = False, False, False, False, False, False
        in_skip = p_skip or (tag_l in self.SKIP)
        hard_hidden, vis_hidden, fs_hidden, bg_non_white, white_text = _next_css_visibility_state(
            attrs_dict, p_hard, p_vis, p_fs, p_bg, p_white,
        )
        decls_now = _parse_inline_style(attrs_dict.get("style", ""))
        explicit_display_none = decls_now.get("display") == "none"
        is_hidden = hard_hidden or vis_hidden or fs_hidden or (white_text and not bg_non_white)
        if len(self._stack) >= MAX_HTML_DEPTH:
            _note_soft_limit("html_depth")
        else:
            self._stack.append((tag_l, in_skip, hard_hidden, vis_hidden, fs_hidden, bg_non_white, white_text, is_hidden))
            self._sync_hidden_transition(was_hidden, is_hidden, in_skip, display_none=explicit_display_none)
        if self._is_active_hidden() and tag_l == "a" and attrs_dict.get("href"):
            self._hidden_has_link = True
        if not in_skip and tag_l in {"p", "div", "tr", "li"}:
            if self._in_hidden():
                if self._hidden_buf is None:
                    self._hidden_buf = []
                self._hidden_buf.append(" ")
            else:
                self.visible_chunks.append("\n")

    def handle_startendtag(self, tag, attrs):
        tag_l = (tag or "").lower()
        if tag_l in _VOID_HTML_TAGS:
            self._auto_close(tag_l)
        if tag_l == "br" and not self._in_skip():
            if self._in_hidden():
                if self._hidden_buf is None:
                    self._hidden_buf = []
                self._hidden_buf.append(" ")
            else:
                self.visible_chunks.append("\n")

    def handle_endtag(self, tag):
        tag_l = (tag or "").lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                was_hidden = self._is_active_hidden()
                del self._stack[idx:]
                self._sync_hidden_transition(was_hidden, self._in_hidden(), self._in_skip())
                break

    def handle_data(self, data):
        if not data or self._in_skip():
            return
        if _BIDI_OVERRIDE_RE.search(data):
            self.bidi_found = True
        stripped_spacer = _PREHEADER_ZWNJ_SPACER_RE.sub(" ", data) if "\u200c" in data else data
        self.zw_count += len(_ZERO_WIDTH_RE.findall(stripped_spacer))
        if self._in_hidden():
            if self._hidden_buf is None:
                self._hidden_buf = []
            self._hidden_buf.append(data)
        else:
            if data.strip():
                self._seen_visible_text = True
            self.visible_chunks.append(data)

    def close(self):
        super().close()
        self._flush_hidden()


def _detect_prompt_injection_reasons(text: str, *, in_hidden: bool) -> list[str]:
    if not text:
        return []
    deobf = _ZERO_WIDTH_RE.sub("", text)
    reasons: list[str] = []
    if _PROMPT_DELIM_RE.search(deobf):
        reasons.append("delimiter smuggling in hidden HTML" if in_hidden else "delimiter smuggling in body")
    if _PROMPT_OVERRIDE_RE.search(deobf) or (in_hidden and _PROMPT_HIDDEN_EXTRA_RE.search(deobf)):
        reasons.append(
            "instruction override phrase in hidden HTML" if in_hidden else "instruction override phrase in body"
        )
    return reasons


def _encapsulated_raw_headers(
    msg: EmailMessage,
    *,
    max_depth: int = MAX_ENCAPSULATED_DEPTH,
    max_messages: int = MAX_ENCAPSULATED_MESSAGES,
) -> list[str]:
    """Collect raw From/To/Subject strings from encapsulated messages for prompt-injection checks."""
    out: list[str] = []
    stack: list[tuple[EmailMessage, int, bool]] = [(msg, 0, True)]
    encap_seen = 0
    visited_nodes = 0
    max_nodes = MAX_CONTENT_LEAF_PARTS * 4
    while stack and encap_seen < max_messages and visited_nodes < max_nodes:
        node, depth, is_root = stack.pop()
        visited_nodes += 1
        ctype = (node.get_content_type() or "").lower()
        if ctype in _SKIP_REPORT_SUBPART_TYPES:
            continue
        if not is_root and ctype in _ENCAPSULATED_MSG_TYPES:
            if depth >= max_depth or encap_seen >= max_messages:
                continue
            to_push: list[tuple[EmailMessage, int, bool]] = []
            for inner in _unwrap_encapsulated_messages(node):
                if encap_seen >= max_messages:
                    break
                encap_seen += 1
                for hdr in ("From", "To", "Subject"):
                    for val in inner.get_all(hdr) or ():
                        s = str(val or "")
                        if s:
                            out.append(s)
                if depth + 1 < max_depth:
                    to_push.append((inner, depth + 1, True))
            stack.extend(reversed(to_push))
            continue
        if node.is_multipart():
            children = node.get_payload()
            if isinstance(children, list):
                stack.extend(
                    (child, depth, False)
                    for child in reversed(children)
                    if hasattr(child, "get_content_type")
                )
    return out


def detect_hidden_content(msg: EmailMessage) -> dict:
    """Inspect non-attachment text/html and text/plain parts for hidden text, zero-width/BiDi,
    and explicit LLM prompt-injection markers without network I/O.
    """
    plain_parts: list[str] = []
    html_parts: list[str] = []
    for part in _iter_content_leaf_parts(msg):
        disp = (part.get("Content-Disposition") or "").lower()
        if "attachment" in disp:
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        content = _decode_text_part(part)
        if not content:
            continue
        if ctype == "text/plain":
            plain_parts.append(content)
        else:
            html_parts.append(content)
    plain_parts.extend(_encapsulated_raw_headers(msg))

    plain_text = "\n".join(plain_parts)
    plain_bidi = bool(_BIDI_OVERRIDE_RE.search(plain_text))
    plain_zw = len(_ZERO_WIDTH_RE.findall(plain_text))

    hidden_blocks: list[str] = []
    hidden_block_meta: list[dict[str, bool]] = []
    visible_html_texts: list[str] = []
    html_bidi = False
    html_zw = 0
    for html_src in html_parts:
        parser = _HiddenHTMLParser()
        try:
            parser.feed(html_src)
            parser.close()
        except InspectionLimit:
            raise
        except Exception:
            continue
        hidden_blocks.extend(parser.hidden_blocks)
        hidden_block_meta.extend(parser.hidden_block_meta)
        visible_html_texts.append("".join(parser.visible_chunks))
        html_bidi = html_bidi or parser.bidi_found
        html_zw += parser.zw_count

    bidi_found = plain_bidi or html_bidi
    zw_count = max(plain_zw, html_zw)
    zero_width = bidi_found or zw_count >= 8

    hidden_joined = "\n".join(hidden_blocks)
    visible_joined = "\n".join([plain_text, *visible_html_texts])

    reasons: list[str] = []
    pi_hidden_reasons = _detect_prompt_injection_reasons(hidden_joined, in_hidden=True)
    pi_visible_reasons = _detect_prompt_injection_reasons(visible_joined, in_hidden=False)
    for r in (*pi_hidden_reasons, *pi_visible_reasons):
        if r not in reasons:
            reasons.append(r)
    prompt_injection = bool(pi_hidden_reasons or pi_visible_reasons)

    # A single leading display:none preheader block (<= 260 chars, before visible content,
    # followed by substantive visible text, with zero links, zero Cf/BiDi/ZW, zero prompt
    # injection, and zero sensitive ask keywords) is standard email preview markup.
    visible_html_clean = re.sub(r"\s+", " ", " ".join(visible_html_texts)).strip()
    benign_single_preheader = False
    if (
        len(hidden_blocks) == 1
        and len(hidden_block_meta) == 1
        and not pi_hidden_reasons
        and not zero_width
    ):
        blk = hidden_blocks[0]
        meta = hidden_block_meta[0]
        if (
            meta.get("leading")
            and meta.get("display_none")
            and not meta.get("has_link")
            and not meta.get("has_cf")
            and len(blk) <= 260
            and len(visible_html_clean) >= max(120, len(blk))
            and not _PREHEADER_SENSITIVE_RE.search(blk)
            and not any(unicodedata.category(c) == "Cf" for c in blk)
        ):
            benign_single_preheader = True

    total_hidden_chars = 0 if benign_single_preheader else sum(len(b) for b in hidden_blocks)
    counted_blocks = 0 if benign_single_preheader else len(hidden_blocks)
    hidden_text = bool(
        total_hidden_chars >= 220
        or (counted_blocks >= 2 and total_hidden_chars >= 120)
        or bool(pi_hidden_reasons)
    )
    if hidden_text:
        if counted_blocks >= 2 and total_hidden_chars >= 120:
            reasons.append(f"multiple CSS-hidden text blocks ({counted_blocks} blocks, {total_hidden_chars} chars)")
        elif total_hidden_chars >= 220:
            reasons.append(f"CSS-hidden text ({total_hidden_chars} chars)")
        elif pi_hidden_reasons:
            reasons.append("CSS-hidden prompt-injection text")

    if bidi_found:
        reasons.append("BiDi override control character detected")
    if zw_count >= 8:
        reasons.append(f"excessive zero-width characters ({zw_count})")

    return {
        "hidden_text": hidden_text,
        "zero_width": zero_width,
        "bidi_override": bidi_found,
        "prompt_injection": prompt_injection,
        "reasons": reasons,
    }


# --- Behavioral Profiling v2 Pure Extractors (Mailer Family, Callback/TOAD, Flood Security) ---

MAILER_FAMILIES = frozenset({
    "apple_mail",
    "outlook_desktop",
    "outlook_web_graph",
    "gmail_web",
    "thunderbird",
    "roundcube_webmail",
    "esp_bulk",
    "smtp_script",
    "unknown",
})

_ESP_MAILER_RE = re.compile(
    r"\b(?:sendgrid|mailchimp|mandrill|mailgun|postmark|sparkpost|hubspot|salesforce|"
    r"klaviyo|brevo|sendinblue|exacttarget|constant\s*contact|amazonses|amazon\s*ses|"
    r"campaign\s*monitor|mailjet|resend|customer\.io|intercom|zendesk)\b",
    re.I,
)
_SCRIPT_MAILER_RE = re.compile(
    r"\b(?:phpmailer|swiftmailer|nodemailer|python|smtplib|curl|golang|go-mail|"
    r"ruby|actionmailer|javax\.mail|jakarta\.mail|perl|mime::lite|powershell)\b",
    re.I,
)
_APPLE_MID_UUID_RE = re.compile(r"<[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}@", re.I)


def extract_mailer_family(msg: EmailMessage | None) -> str:
    """Normalize X-Mailer / User-Agent / Message-ID structure into a coarse mailer family.

    Zero raw header values or software versions are returned or stored.
    """
    if msg is None or not hasattr(msg, "get"):
        return "unknown"
    x_mailer = str(msg.get("X-Mailer") or "").strip()
    user_agent = str(msg.get("User-Agent") or "").strip()
    hdr = f"{x_mailer} {user_agent}".strip().lower()
    mid = str(msg.get("Message-ID") or "").strip()
    mid_low = mid.lower()
    has_ms_graph = bool(msg.get("X-MS-Exchange-Organization-AuthAs") or msg.get("X-MS-Has-Attach"))

    if hdr:
        if _ESP_MAILER_RE.search(hdr):
            return "esp_bulk"
        if _SCRIPT_MAILER_RE.search(hdr):
            return "smtp_script"
        if "apple mail" in hdr or "iphone mail" in hdr or "ipad mail" in hdr:
            return "apple_mail"
        if "thunderbird" in hdr or "mozilla/" in hdr:
            return "thunderbird"
        if "roundcube" in hdr or "sogo" in hdr or "horde" in hdr or "squirrelmail" in hdr:
            return "roundcube_webmail"
        if "microsoft outlook" in hdr or "outlook express" in hdr:
            return "outlook_desktop"
        if "outlook web" in hdr or "owa" in hdr or "exchange" in hdr:
            return "outlook_web_graph"

    if msg.get("X-SG-EID") or msg.get("X-Mailgun-Sid") or msg.get("X-MC-User") or msg.get("X-SES-Outgoing"):
        return "esp_bulk"

    if "@mail.gmail.com>" in mid_low:
        return "gmail_web"
    if ".prod.outlook.com>" in mid_low or ".eurprd" in mid_low or ".namprd" in mid_low:
        return "outlook_web_graph"
    if has_ms_graph and "@outlook.com>" in mid_low:
        return "outlook_web_graph"
    if _APPLE_MID_UUID_RE.search(mid) and not hdr:
        return "apple_mail"
    return "unknown"


_CALLBACK_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+|00)?\d[\d\s().-]{7,20}\d(?![A-Za-z0-9])"
)
_CALLBACK_DATE_RE = re.compile(
    r"^(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})$"
)
_CALLBACK_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_CALLBACK_URL_RE = re.compile(r"https?://\S+", re.I)

_CALLBACK_LURE_PHRASES: tuple[str, ...] = (
    # English
    "call to cancel",
    "call us immediately",
    "call support immediately",
    "call our billing",
    "to dispute this charge",
    "dispute this transaction",
    "auto-renewal",
    "auto-debited",
    "automatically debited",
    "charged to your account",
    "subscription renewed",
    "cancel within 24 hours",
    "cancel within 48 hours",
    "geek squad",
    "norton lifelock",
    "mcafee renewal",
    "antivirus protection plan",
    "helpdesk number",
    "toll-free",
    "refund department",
    "unauthorized charge",
    "cancel subscription",
    "refund request",
    "billing support",
    # Dutch
    "bel direct om te annuleren",
    "bel ons direct",
    "neem telefonisch contact op om te annuleren",
    "automatisch afgeschreven",
    "automatische verlenging",
    "bedrag wordt afgeschreven",
    "annuleren binnen 24 uur",
    "klantenservice bellen",
    "terugbetaling aanvragen",
    "onrechtmatige afschrijving",
    "abonnement opzeggen",
    # German
    "rufen sie sofort an",
    "sofort anrufen",
    "automatische verlängerung",
    "automatisch abgebucht",
    "innerhalb von 24 stunden kündigen",
    "gebührenfreie hotline",
    "rückerstattung telefonisch",
    "um diese abbuchung zu stornieren",
    "unberechtigte abbuchung",
    "abo kündigen",
    # French
    "appelez pour annuler",
    "appelez-nous immédiatement",
    "renouvellement automatique",
    "prélevé automatiquement",
    "annuler dans les 24 heures",
    "contester ce prélèvement",
    "service de remboursement",
    "pour obtenir un remboursement",
    "prélèvement non autorisé",
    "résilier votre abonnement",
    "demande de remboursement",
    "service facturation",
)

_CALLBACK_ACTION_RE = re.compile(
    r"\b(?:call|dial|phone|reach\s+us|contact\s+support|helpline|hotline|"
    r"bel|bellen|telefonisch|rufen\s+sie|anrufen|appelez|appeler|contactez|téléphonez|téléphoner)\b",
    re.I,
)


def extract_callback_signals(
    body: str,
    links: list[dict] | tuple[dict, ...] = (),
    *,
    sender_domain: str = "",
    extra_text: str = "",
) -> dict:
    """Detect callback phishing (TOAD) and refund/dispute phone lures without persisting raw phone numbers.

    Returns `{matched, lure_detected, zero_external_links, phone_count, has_call_verb, cue_hits}`:
    - `matched`: True only when there are zero external HTTP links, >=1 prominent phone number,
      and strong callback lure phrasing (used for Stage-1 linkless TOAD signal).
    - `lure_detected`: True whenever >=1 phone number combines with refund/dispute/callback
      cues or an explicit call verb, even when links are present (used by Stage-2 safety gates).
    """
    sender_reg = registrable_domain(sender_domain) if sender_domain else ""
    external_links = 0
    for item in links or ():
        if not isinstance(item, dict):
            continue
        href = str(item.get("href") or "").strip()
        if not href.lower().startswith(("http://", "https://")):
            continue
        host = safe_url_hostname(href)
        if not host:
            continue
        if sender_reg and registrable_domain(host) == sender_reg:
            continue
        external_links += 1

    combined = "\n".join(p for p in (body or "", extra_text or "") if p)
    for raw_url in extract_plain_urls(combined):
        host = safe_url_hostname(raw_url)
        if host and (not sender_reg or registrable_domain(host) != sender_reg):
            external_links += 1

    zero_external_links = external_links == 0
    low = combined.lower()
    cue_hits = [p for p in _CALLBACK_LURE_PHRASES if p in low][:6]
    has_call_verb = bool(_CALLBACK_ACTION_RE.search(low))

    # Count distinct normalized phone numbers outside dates/IBANs/URLs (never return raw digits)
    cleaned = _CALLBACK_IBAN_RE.sub(" ", _CALLBACK_URL_RE.sub(" ", combined))
    phone_norms: set[str] = set()
    for match in _CALLBACK_PHONE_RE.finditer(cleaned):
        cand = match.group(0).strip()
        if _CALLBACK_DATE_RE.match(cand):
            continue
        digits = re.sub(r"\D", "", cand)
        if 8 <= len(digits) <= 15:
            phone_norms.add(digits)

    phone_count = len(phone_norms)
    lure_detected = bool(
        phone_count >= 1
        and (len(cue_hits) >= 2 or (len(cue_hits) >= 1 and has_call_verb))
    )
    matched = bool(zero_external_links and lure_detected)
    return {
        "matched": matched,
        "lure_detected": lure_detected,
        "zero_external_links": zero_external_links,
        "phone_count": phone_count,
        "has_call_verb": has_call_verb,
        "cue_hits": cue_hits,
    }


_FLOOD_SECURITY_RE = re.compile(
    r"\b(?:verification\s+code|security\s+alert|suspicious\s+sign[\s-]?in|"
    r"unusual\s+sign[\s-]?in|new\s+sign[\s-]?in|password\s+reset|reset\s+your\s+password|"
    r"two[\s-]?factor|2fa|mfa|one[\s-]?time\s+(?:code|passcode|password)|otp|"
    r"account\s+recovery|wire\s+transfer|bank\s+transfer|payment\s+confirmation|"
    r"new\s+device\s+login|beveiligingswaarschuwing|wachtwoord\s+resetten|"
    r"verificatiecode|verdachte\s+aanmelding|nieuwe\s+inlogpoging|overboeking|"
    r"sicherheitswarnung|passwort\s+zurücksetzen|bestätigungscode|"
    r"ungewöhnliche\s+anmeldung|überweisung|code\s+de\s+vérification|"
    r"alerte\s+de\s+sécurité|connexion\s+suspecte|nouvelle\s+connexion|"
    r"réinitialisation\s+du\s+mot\s+de\s+passe|virement\s+bancaire|"
    r"confirmation\s+de\s+paiement|authentification\s+à\s+deux\s+facteurs)\b",
    re.I,
)


def is_security_or_financial_alert(
    subject: str,
    body: str,
    *,
    from_domain: str = "",
    brand_domains: dict[str, tuple[str, ...]] | tuple[str, ...] = (),
) -> bool:
    """True when an email looks like a security/MFA/password/financial alert that may be buried by email bombing."""
    hay = f"{subject or ''}\n{(body or '')[:1500]}"
    if _FLOOD_SECURITY_RE.search(hay):
        return True
    host = (from_domain or "").strip().lower().rstrip(".")
    dom = registrable_domain(host) if host else ""
    if (dom or host) and brand_domains:
        from .brand_domains import BrandRegistry, resolve_brand_registry
        if isinstance(brand_domains, BrandRegistry):
            reg = brand_domains
        elif isinstance(brand_domains, dict):
            reg = resolve_brand_registry(tuple(brand_domains.keys()), brand_domains)
        else:
            reg = resolve_brand_registry((), brand_domains)
        is_brand_sender = bool(reg.owners(host, exclusive=False)) or (
            dom in set(reg.protected_domains)
        )
        if is_brand_sender and re.search(
            r"\b(?:alert|security|login|password|code|iban|payment|transfer|rekening|betaling|sicherheit|zahlung|sécurité|connexion|paiement|virement)\b",
            hay,
            re.I,
        ):
            return True
    return False


