"""Deterministic rules. Each hit can only RAISE the verdict floor, never lower it.

The model sees `hits` as context; policy.decide() takes max(model, floor), so a prompt-injected
model cannot argue its way down from a hard signal.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Mapping
from urllib.parse import unquote, urlparse

from . import attachment_channel, fp_domains
from .features import (FREEMAIL_REPLY_DOMAINS, SHORTENERS, abused_saas_hosts, auth_summary, body_analysis, bulk_reason,
                       bulk_suppression_authenticated, clean_extracted_url, detect_display_script_obfuscation,
                       dsn_report_info, extract_link_occurrences, extract_links,
                       extract_ordered_content_links, independent_reply_redirect, is_multi_tenant_host,
                       is_neutral_dsn_help_link, is_shared_mailbox_domain, mentions_brand, message_soft_limits,
                       registrable_domain, reply_line, risky_attachments, rspamd_evidence, safe_url_hostname,
                       safe_urlparse, sender_facts, summarize_link_roles, trusted_auth_results,
                       verified_apple_private_relay, verified_single_from_dmarc_pass)

from .baseline import (RAISING_DEVS, blocked_notice, human_blocked,
                       is_shared_sender_domain, own_domain_status, raising_devs,
                       human_trusted, live_shape)
from .decision_explanation import add_raise, deviation_delta, link_hosts
from .brand_domains import (
    BUILTIN_REGISTRY,
    BrandRegistry,
    VERIFIED,
    claimed,
    domain_sets,
    flatten,
    resolve_brand_registry,
)
from .detection_packs import BRAND_TIER_PRIORITY
from .public_suffix import ascii_host, registrable_domain as tenant_domain

ORDER = {"safe": 0, "review": 1, "suspicious": 2, "phishing": 3}
VT_MIN_MALICIOUS = 5
VT_MIN_PERCENT = 10


def credible_vt_count(malicious, total):
    return (type(malicious) is int and type(total) is int
            and VT_MIN_MALICIOUS <= malicious <= total
            and 100 * malicious >= VT_MIN_PERCENT * total)


def brand_owners(host, sets, *, exclusive: bool = False, include_verified: bool = False):
    """Match ownership by DNS boundary, not by name or lookalike.

    Only the built-in verified registry can assert an entire ICANN `.brand` TLD.
    - `exclusive=False`: identity ownership (`domains`, `shared_service_domains`,
      and built-in `brand_tlds`) — used for authenticated `brand_mismatch`,
      `brand_dmarc_fail`, and `_contradictory_claim`. Shorteners NEVER match.
    - `exclusive=True`: exclusive brand ownership (`domains` and built-in
      `brand_tlds`, strictly rejecting shared/freemail/shortener/multi-tenant/SaaS
      hosts) — used for `same_vt_brand`, `link_summary`, and same-brand link trust.
    When active brand `sets` (a `BrandRegistry` or non-empty mapping) are provided,
    ownership is strictly scoped to those active brands so unconfigured regional packs
    never leak across mailboxes; empty `sets` falls back to `BUILTIN_REGISTRY` for
    zero-config callers. Pass `include_verified=True` only for symmetric foreign-brand
    anchor vetoes and verified exclusive VT comparisons.
    """
    if isinstance(sets, BrandRegistry):
        reg = sets if sets else BUILTIN_REGISTRY
    elif sets:
        reg = resolve_brand_registry(tuple(sets.keys()), sets)
    else:
        reg = BUILTIN_REGISTRY
    return reg.owners(host, exclusive=exclusive, include_builtin_veto=include_verified)


def same_vt_brand(sender, host, sets):
    """True only when sender and host belong exclusively to the same verified brand.

    Never suppresses VirusTotal hits on `shared_service_domains` (google.com,
    microsoft.com, stripe.com, ziggo.nl, docusign.*, dropbox.com), `shortener_domains`
    (c.gle, g.co, goo.gl, amzn.to), freemail, or multi-tenant SaaS infrastructure.
    """
    sender_owners = brand_owners(sender, sets, exclusive=True, include_verified=True)
    return len(sender_owners) == 1 and sender_owners == brand_owners(
        host, sets, exclusive=True, include_verified=True,
    )

# The deviation texts (Fase D1): each names the observable it rests on, so a dossier or
# a card can be checked. None of these is a rule over the mail itself — the deviation was
# measured in the baseline; the mail only carries it.
DEV_TEXTS = {
    "nieuwe_vorm": "eerste keer deze vorm bij deze afzender",
    "intentie_verschuiving": "intentie nieuw voor deze afzender",
    "antwoordpatroon_gebroken": "antwoordpatroon gebroken",
    "slapend": "relatie was slapend geworden",
    "eerste_contact": "eerste contact van deze afzender",
}

# The compact forms for the ≤90-token relation block in the prompt (classify.relation_block).
# The full texts above are the checkable observations — they ride along in the rule-hits
# line and in escalation reasons, so the prompt block names each deviation once, shortly.
DEV_SHORT = {
    "nieuwe_vorm": "nieuwe vorm",
    "intentie_verschuiving": "nieuwe intentie",
    "antwoordpatroon_gebroken": "antwoordpatroon gebroken",
    "eerste_contact": "eerste contact",
    "slapend": "slapend geweest",
}

# Click-tracker hosts that hide the real destination behind an opaque token. This list decides how
# a linktekst/href MISMATCH is worded; it never lowers anything on its own. An opaque link on one of
# these domains is not evidence of deception, but only when the anchor sits on the sender's OWN
# registrable domain: a phisher rents an ESP account under its own domain, so facts["registrable
# _domain"] is then the attacker's host and the mismatch stays hard. Without that anchor test this
# would be a hole big enough to drive ESP abuse through.
TRACKER_DOMAINS = set(fp_domains.TRACKER_DOMAINS)


def _fold(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.lower())
    return "".join(c for c in s if c.isalnum())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _label_tokens(label: str) -> set[str]:
    """Whole words in a domain label: 'dhl-pakket-track2' -> {dhl, pakket, track, 2}."""
    return {t for t in re.findall(r"[a-z]+|[0-9]+", label.lower()) if t}


def _same_sld_different_tld(domain_a: str, domain_b: str) -> bool:
    """True when two registrable domains have the exact same ASCII SLD and strictly different suffixes.

    Never strips hyphens via `_fold()`, so hyphen-insertion typosquats (`my-vendor.nl` vs
    `myvendor.nl` or `ac-me.com` vs `acme.nl`) return False and remain hard lookalikes.
    """
    reg_a = registrable_domain(domain_a)
    reg_b = registrable_domain(domain_b)
    if not reg_a or not reg_b or reg_a == reg_b:
        return False
    if "." not in reg_a or "." not in reg_b:
        return False
    sld_a, tld_a = reg_a.split(".", 1)
    sld_b, tld_b = reg_b.split(".", 1)
    return bool(sld_a) and sld_a == sld_b and tld_a != tld_b


REVIEWED_ESTABLISHED_TLDS: frozenset[str] = frozenset({
    "com", "net", "org", "eu", "nl", "de", "be", "at", "ch", "fr", "it", "es",
    "uk", "co.uk", "dk", "se", "no", "fi", "pl", "cz", "ie", "pt", "lu",
    "ca", "au", "nz", "jp", "us", "info", "biz", "io", "ai", "app", "dev",
    "tech", "cloud", "co",
})

_LOOKALIKE_KIND_PRIORITY: dict[str, int] = {
    "exact_sld": 4,
    "dist1": 3,
    "token": 2,
    "dist2": 1,
}


def _has_reviewed_established_tld(domain: str) -> bool:
    """True only when `domain` sits on an established public ccTLD/gTLD (never private/multi-tenant/high-abuse)."""
    from .public_suffix import registrable_domain as _psl_reg

    ah = ascii_host(domain)
    if not ah or "xn--" in ah or is_multi_tenant_host(ah):
        return False
    icann_reg = _psl_reg(ah, include_private=False, require_known_suffix=True)
    priv_reg = _psl_reg(ah, include_private=True, require_known_suffix=True)
    if not icann_reg or not priv_reg or icann_reg != priv_reg or "." not in icann_reg:
        return False
    suffix = icann_reg.split(".", 1)[1]
    return suffix in REVIEWED_ESTABLISHED_TLDS


def lookalike_candidates(
    domain: str,
    brand_domains: tuple[str, ...],
    *,
    personal_vendor: bool = False,
    min_token_len: int = 3,
) -> list[tuple[str, str]]:
    """Return all `(matched_brand_domain, match_kind)` candidates for `domain` (order-independent)."""
    host = registrable_domain(domain)
    if not host or host in brand_domains:
        return []
    label = host.split(".")[0]
    flabel = _fold(label)
    tokens = {_fold(t) for t in _label_tokens(label)}
    req_token_len = 4 if personal_vendor else max(1, int(min_token_len))
    matches: list[tuple[str, str]] = []
    for brand in brand_domains:
        blabel = brand.split(".")[0]
        fblabel = _fold(blabel)
        if not fblabel:
            continue
        if flabel == fblabel:
            matches.append((brand, "exact_sld"))
            continue
        min_len = min(len(label), len(blabel))
        max_len = max(len(label), len(blabel))
        dist: int | None = None
        if min_len >= 4:
            dist = levenshtein(label, blabel)
            if dist == 1:
                matches.append((brand, "dist1"))
                continue
        if len(fblabel) >= req_token_len and fblabel in tokens:
            matches.append((brand, "token"))
            continue
        if (
            dist == 2
            and (min_len >= 6 if personal_vendor else (min_len >= 5 and max_len >= 6))
        ):
            matches.append((brand, "dist2"))
    return matches


def lookalike_detail(
    domain: str,
    brand_domains: tuple[str, ...],
    *,
    personal_vendor: bool = False,
    min_token_len: int = 3,
    registry: BrandRegistry | None = None,
) -> tuple[str, str] | None:
    """Return strongest `(matched_brand_domain, match_kind)` for a confusable domain, or None.

    Evaluates ALL candidate brand domains so selection is completely independent of
    pack/list ordering. When `registry` is provided, higher protection tiers
    (`critical` > `high` > `standard`) always take precedence over weaker tiers.
    """
    candidates = lookalike_candidates(
        domain,
        brand_domains,
        personal_vendor=personal_vendor,
        min_token_len=min_token_len,
    )
    if not candidates:
        return None
    if isinstance(registry, BrandRegistry):
        def _rank(item: tuple[str, str]) -> tuple[int, int, str]:
            bdom, kind = item
            tier_pri = BRAND_TIER_PRIORITY.get(registry.tier_for_domain(bdom), 1)
            return (-tier_pri, -_LOOKALIKE_KIND_PRIORITY.get(kind, 0), bdom)
    else:
        def _rank(item: tuple[str, str]) -> tuple[int, int, str]:
            bdom, kind = item
            return (0, -_LOOKALIKE_KIND_PRIORITY.get(kind, 0), bdom)
    return min(candidates, key=_rank)


def lookalike(
    domain: str,
    brand_domains: tuple[str, ...],
    *,
    personal_vendor: bool = False,
    min_token_len: int = 3,
    registry: BrandRegistry | None = None,
) -> str | None:
    """A domain that is not the brand's own but is confusable with it."""
    match = lookalike_detail(
        domain,
        brand_domains,
        personal_vendor=personal_vendor,
        min_token_len=min_token_len,
        registry=registry,
    )
    return match[0] if match is not None else None


_LEET_TABLE_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
_LEET_TABLE_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def _visual_skeleton(label: str, *, one_as: str = "l") -> str:
    table = _LEET_TABLE_I if one_as == "i" else _LEET_TABLE_L
    out = label.lower().translate(table)
    return out.replace("rn", "m").replace("vv", "w").replace("cl", "d")


def _is_confusable_dist2_spoof(sender_domain: str, target_brand: str) -> bool:
    """True when a distance-2 match has homoglyph, digit, punycode, or provider-SLD spoof cues.

    Such domains MUST stay `hard=True` (`lookalike_domain`) and never route to `lookalike_domain_soft`.
    """
    from .features import FREEMAIL, SHARED_MAILBOX_DOMAINS, SHARED_SENDER_DOMAINS

    raw = (sender_domain or "").strip().lower().rstrip(".")
    if "xn--" in raw:
        return True
    s_reg = registrable_domain(raw)
    b_reg = registrable_domain(target_brand)
    if not s_reg or not b_reg:
        return True
    s_sld = s_reg.split(".", 1)[0]
    b_sld = b_reg.split(".", 1)[0]
    if not s_sld or not b_sld:
        return True
    # Digit substitution against an alphabetic brand label (e.g. g00gle.com, poste0.de).
    if any(ch.isdigit() for ch in s_sld) and not any(ch.isdigit() for ch in b_sld):
        return True
    # Visual/leet confusables and l<->i folding collapsing distance 2 -> <= 1 (e.g. rnicrosoft.com, vvise.com, aiilanz.de).
    for one_as in ("l", "i"):
        if levenshtein(_visual_skeleton(s_sld, one_as=one_as), _visual_skeleton(b_sld, one_as=one_as)) <= 1:
            return True
    if levenshtein(s_sld.replace("l", "i"), b_sld.replace("l", "i")) <= 1:
        return True
    # Unreviewed TLD variants of consumer/provider/shared SLDs (e.g. posteo.org) stay hard.
    protected_slds = {
        registrable_domain(d).split(".", 1)[0]
        for d in (
            *(p for p, _ in fp_domains.PROVIDER_COLLISIONS),
            *FREEMAIL,
            *SHARED_MAILBOX_DOMAINS,
            *SHARED_SENDER_DOMAINS,
        )
        if d
    }
    return s_sld in protected_slds


def _is_visual_confusable_lookalike(sender_domain: str, target_domain: str) -> bool:
    """True for punycode, hyphen-insertion, digit-substitution, or visual-homoglyph spoofs.

    Used to keep high-risk visual/typosquat lookalikes against personal contacts strictly
    `hard=True`, while allowing ordinary non-confusable authenticated domain collisions
    to route to soft `review` (`hard=False`) for Investigator evaluation.
    """
    raw = (sender_domain or "").strip().lower().rstrip(".")
    if "xn--" in raw:
        return True
    s_reg = registrable_domain(raw)
    b_reg = registrable_domain(target_domain)
    if not s_reg or not b_reg:
        return True
    s_sld = s_reg.split(".", 1)[0]
    b_sld = b_reg.split(".", 1)[0]
    if not s_sld or not b_sld:
        return True
    # Hyphen-insertion/deletion spoof collapsing to the exact same folded label (my-vendor.nl vs myvendor.nl).
    if s_sld != b_sld and _fold(s_sld) == _fold(b_sld):
        return True
    # Digit substitution against an alphabetic contact label (e.g. vend0r.nl vs vendor.nl).
    if any(ch.isdigit() for ch in s_sld) and not any(ch.isdigit() for ch in b_sld):
        return True
    # Symmetric l <-> i visual homoglyph (e.g. suppller.nl vs supplier.nl, mijnhulss.nl vs mijnhuis.nl).
    raw_dist = levenshtein(s_sld, b_sld)
    s_li = s_sld.replace("l", "i")
    b_li = b_sld.replace("l", "i")
    if (s_li != s_sld or b_li != b_sld) and levenshtein(s_li, b_li) < raw_dist:
        return True
    # Symmetric visual homoglyph substitution (rn->m, vv->w, cl->d, leet digits) strictly reducing distance
    # on either sender or target side (e.g. rnicrosoft vs microsoft, amhem vs arnhem, darion vs clarion).
    for one_as in ("l", "i"):
        s_skel = _visual_skeleton(s_sld, one_as=one_as)
        b_skel = _visual_skeleton(b_sld, one_as=one_as)
        if (s_skel != s_sld or b_skel != b_sld) and levenshtein(s_skel, b_skel) < raw_dist:
            return True
    return False


_LURE_DOMAIN_TOKENS = frozenset({
    "verify", "verification", "verified", "login", "signin", "logon", "secure",
    "security", "account", "accounts", "passwd", "password", "auth", "oauth",
    "reset", "confirm", "confirmation", "billing", "pay", "payment", "payments",
    "wallet", "recover", "recovery", "unlock", "suspend", "suspended", "update",
    "alert", "alerts", "bank", "banking", "support", "helpdesk", "validation",
    "validate", "check", "webmail", "portal", "id", "kyc", "refund", "invoice",
    "claim", "prize", "bonus", "gift", "track", "tracking", "parcel", "pakket",
    "privaterelay", "relay",
    "inloggen", "veilig", "verificatie", "bevestigen", "betalen", "betaal",
    "factuur", "rekening", "bezorging", "klantenservice",
    "anmelden", "anmeldung", "sicherheit", "zahlung", "rechnung", "konto",
    "paket", "lieferung", "kundenservice",
    "paiement", "facture", "virement", "remboursement", "banque", "compte",
    "connexion", "securite", "securise", "confirmer", "colis", "livraison", "suivi",
})


def _has_lure_domain_token(sender_domain: str, target_brand: str) -> bool:
    """True when a `<brand>-<word>` domain pairs the brand with a lure or 1-2 char spoof token."""
    s_reg = registrable_domain((sender_domain or "").strip().lower().rstrip("."))
    b_reg = registrable_domain((target_brand or "").strip().lower().rstrip("."))
    if not s_reg or not b_reg:
        return True
    s_sld = s_reg.split(".", 1)[0]
    b_sld = b_reg.split(".", 1)[0]
    b_fold = _fold(b_sld)
    other_tokens = {_fold(t) for t in _label_tokens(s_sld) if _fold(t) and _fold(t) != b_fold}
    if not other_tokens:
        return True
    return any(len(t) <= 2 for t in other_tokens) or bool(other_tokens & _LURE_DOMAIN_TOKENS)


def _has_subdomain_lure_token(sender_domain: str) -> bool:
    """True when any subdomain label before the registrable domain carries a lure token."""
    raw = (sender_domain or "").strip().lower().rstrip(".")
    s_reg = registrable_domain(raw)
    if not raw or not s_reg or raw == s_reg:
        return False
    suffix = "." + s_reg
    if not raw.endswith(suffix):
        return True
    sub_prefix = raw[:-len(suffix)]
    sub_tokens = {
        _fold(t)
        for lbl in sub_prefix.split(".")
        for t in _label_tokens(lbl)
        if _fold(t)
    }
    return bool(sub_tokens & _LURE_DOMAIN_TOKENS)


def _is_authenticated_shared_mailbox(msg, facts: Mapping, auth: Mapping, authserv: str) -> bool:
    """True when an email comes from an exact known shared consumer mailbox provider with unambiguous auth.

    Strictly checks consumer mailbox providers (`FREEMAIL | SHARED_MAILBOX_DOMAINS`), NEVER
    multi-tenant relay/SaaS domains such as bare `appleid.com`, `sendgrid.net`, or `onmicrosoft.com`.
    Stops domain-typosquat collisions (e.g. `posteo.de` ~ `postnl.nl`) without ever exempting
    content/display impersonation (`brand_mismatch`, `personal_display_impersonation`, AI, asks,
    links, attachments), typosquats of providers (`posteo.org`, `poste0.de`), subdomains
    (`mail.posteo.de`), unauthenticated mail, or multi-From headers.
    """
    from email.utils import getaddresses as _getaddresses
    from .features import FREEMAIL, SHARED_MAILBOX_DOMAINS

    from_dom = (facts.get("from_domain") or "").strip().lower().rstrip(".")
    reg_dom = (facts.get("registrable_domain") or "").strip().lower().rstrip(".")
    if not from_dom or not reg_dom or from_dom != reg_dom:
        return False
    if from_dom not in FREEMAIL and from_dom not in SHARED_MAILBOX_DOMAINS:
        return False
    raw_froms = msg.get_all("From", ()) if msg is not None else ()
    if len(raw_froms) != 1:
        return False
    parsed_froms = [a for _, a in _getaddresses(raw_froms) if "@" in (a or "")]
    if len(parsed_froms) != 1:
        return False
    if auth.get("dkim") == "fail" or auth.get("spf") == "fail" or auth.get("dmarc") == "fail":
        return False
    edge_strict = trusted_auth_results(msg, authserv, require_header_from=True)
    if not edge_strict.from_addr or edge_strict.duplicate_stamp or edge_strict.duplicate_result:
        return False
    if edge_strict.dmarc == "pass":
        return True
    return bool(auth.get("dkim") == "pass" and auth.get("dkim_aligned") is True)


_KNOWN_TRACKER_DOMAINS_ALL = frozenset({
    *fp_domains.CLICK_PATHS,
    *fp_domains.LEGACY_CLICK_PATHS,
    *TRACKER_DOMAINS,
})


def _is_spoofed_tracker_host(host: str, href_dom: str) -> bool:
    """True when a link host embeds or imitates a known ESP click-tracker domain.

    Examples: `news.sendibt2.com.evil.org`, `news.sendibt23.com`, `tenant.list-manage3.com`.
    Such hosts must stay hard `link_text_mismatch`, never soft `opaque_click_wrapper`.
    """
    h = (host or "").strip().lower().rstrip(".")
    d = (href_dom or "").strip().lower().rstrip(".")
    if not h or not d:
        return True
    if d in _KNOWN_TRACKER_DOMAINS_ALL:
        return False
    # Embedded known tracker domain as non-terminal prefix/subdomain (e.g. sendibt2.com.evil.org).
    for td in _KNOWN_TRACKER_DOMAINS_ALL:
        if f".{td}." in f".{h}." and not h.endswith(f".{td}") and h != td:
            return True
    # Lookalike SLD against known ESP tracker domains (e.g. sendibt23.com, list-manage3.com).
    return bool(lookalike(d, tuple(_KNOWN_TRACKER_DOMAINS_ALL)))


def unwrapped_destinations(href: str, limit: int | None = 4, *, mixed_case=False) -> list[str]:
    """Hosts embedded in a click URL, e.g. `awstrack.me/L0/https:%2F%2Faws.amazon.com%2Fsupport/…`.

    Comparing the anchor with the wrapper's REAL target is what the mismatch rule was always trying
    to compare; the tracker host was only ever the postman. Trackers commonly double-encode, hence
    the second unquote. The href's own host is dropped: it is the postman, not the destination.
    """
    decoded = href
    for _ in range(2):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    own = safe_url_hostname(href)
    hosts: list[str] = []
    for m in re.finditer(r"https?://([^/\s?#'\"<>\\]+)", decoded, re.I if mixed_case else 0):
        auth_part = clean_extracted_url(m.group(1))
        host = safe_url_hostname("https://" + auth_part)
        if host and host != own and host not in hosts:
            hosts.append(host)
    return hosts[:limit]


SHAPE_REQUESTS = ('payment', 'credentials', 'personal_data', 'attachment_open')
SHAPE_LINK_LIMIT = 256


def _is_budget_deferred_vt(entry) -> bool:
    """True only for an explicit per-mail live_budget deferral (still unknown, never clean)."""
    return (
        isinstance(entry, Mapping)
        and entry.get('status') == 'unknown'
        and entry.get('reason') == 'live_budget'
    )


def _vt_clean_hosts(vt) -> set[str]:
    """Hosts with an explicit clean VT result (status=='ok', 0 malicious/suspicious, total>0)."""
    return {
        h for h in (
            ascii_host(v.get('host'))
            for v in (vt or ())
            if isinstance(v, Mapping)
            and v.get('status') == 'ok'
            and v.get('malicious') == 0
            and v.get('suspicious') == 0
            and type(v.get('total')) is int
            and v['total'] > 0
        )
        if h
    }


def shape_link_evidence(msg, vt, *, include_destinations=False) -> dict:
    """Bounded, host-only evidence; never follow a link or perform another VT lookup."""
    from html.parser import HTMLParser

    hrefs = dict.fromkeys(link['href'] for link in
                         extract_links(msg, SHAPE_LINK_LIMIT + 1, include_plain=True))
    incomplete = False
    html_hrefs = []

    class LinkCoverage(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag in ('a', 'area', 'base'):
                for key, value in attrs:
                    if key == 'href' and value and value.strip().lower().startswith(
                            ('http:', 'https:', '//')):
                        href = value.strip()
                        if include_destinations and len(html_hrefs) <= SHAPE_LINK_LIMIT:
                            html_hrefs.append(href)
                        if len(hrefs) <= SHAPE_LINK_LIMIT:
                            hrefs['https:' + href if href.startswith('//') else href] = None

    # The legacy scanner intentionally stays unchanged. Do not treat HTML
    # links it did not parse (unquoted, entity-encoded, etc.) as absent.
    for part in msg.walk():
        if part.get_content_type() == 'text/html' and len(hrefs) <= SHAPE_LINK_LIMIT:
            try:
                parser = LinkCoverage()
                parser.feed(part.get_content())
                parser.close()
            except (TypeError, ValueError, AssertionError, LookupError):
                incomplete = True
    hosts: set[str] = set()
    redirects: set[str] = set()
    incomplete |= len(hrefs) > SHAPE_LINK_LIMIT
    for href in list(hrefs)[:SHAPE_LINK_LIMIT]:
        try:
            host = ascii_host(urlparse(href).hostname)
            targets = {ascii_host(h) for h in unwrapped_destinations(href, limit=None)}
        except ValueError:
            incomplete = True
            continue
        if not host or None in targets:
            incomplete = True
            continue
        hosts.add(host)
        hosts.update(h for h in targets if h is not None)
        if targets or tenant_domain(host) in TRACKER_DOMAINS:
            redirects.add(host)
    clean = _vt_clean_hosts(vt)
    failed = {ascii_host(v.get('host')) for v in (vt or ()) if
              (v.get('status') != 'ok' and not _is_budget_deferred_vt(v))
              or v.get('malicious') or v.get('suspicious')}
    result = dict(hosts=sorted(hosts), checked=sorted((clean - failed) & hosts),
                  redirects=sorted(redirects), incomplete=incomplete or bool(failed))
    if include_destinations:
        result['hrefs'] = list(hrefs)[:SHAPE_LINK_LIMIT]
        result['html_hrefs'] = html_hrefs
        for part in msg.walk():
            if part.get_content_type() in {'text/plain', 'text/html'} and part.get_content_disposition() != 'attachment':
                try:
                    part.get_content()
                except (TypeError, ValueError, AssertionError, LookupError):
                    result['incomplete'] = True
    return result


def benign_shape_delta(*, links, sender_host, history, has_attachment, asks):
    """Permission to omit only the existing shape raise, never to lower another floor.

    Historic shape bits do not prove what an attachment contained or what was asked.
    Where those aspects cannot be compared, retain the raise on attachment/request.
    """
    own = tenant_domain(sender_host)
    if not own or has_attachment or links['incomplete'] or not all(
            asks.get(key) is False for key in SHAPE_REQUESTS):
        return False
    for host in links['hosts']:
        domain = tenant_domain(host)
        if not domain or host not in links['checked'] or domain in SHORTENERS:
            return False
        if domain != own and (host in links['redirects'] or domain not in history):
            return False
    return True


def _qr_host_first_party(qh: str, *, sender_domain: str, sender_owners: set[str],
                         ownership_sets, auth: dict, lk_hit: str | None,
                         openphish_hosts=(), vt_bad_hosts=()) -> bool:
    """True only when a QR host provably belongs to the authenticated sender or its brand family.

    Never exempts shorteners, punycode, lookalikes, OpenPhish/VT hits, unauthenticated senders,
    shared/ESP/freemail domains, or click-tracker domains.
    """
    auth = auth or {}
    auth_proven = bool(
        auth.get("dmarc") == "pass"
        or auth.get("local_submission")
        or auth.get("local_mta_injected")
    )
    if not auth_proven:
        return False
    host = ascii_host(qh)
    if not host or "xn--" in host or lk_hit:
        return False
    if registrable_domain(host) in SHORTENERS:
        return False
    if host in (openphish_hosts or ()) or host in (vt_bad_hosts or ()):
        return False
    from .baseline import is_shared_sender_domain
    qr_tenant = tenant_domain(host)
    sender_tenant = tenant_domain(sender_domain)
    if (not qr_tenant or not sender_tenant
            or is_shared_sender_domain(sender_domain)
            or is_shared_sender_domain(host)
            or qr_tenant in TRACKER_DOMAINS
            or sender_tenant in TRACKER_DOMAINS):
        return False
    if qr_tenant == sender_tenant:
        return True
    if len(sender_owners) == 1 and brand_owners(host, ownership_sets, exclusive=True) == sender_owners:
        return True
    return False


_TRUST_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _is_valid_trust_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or not _TRUST_HOST_RE.fullmatch(h):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        pass
    return not any(label.startswith("xn--") for label in h.split("."))


def _is_public_registrable_domain(dom: str) -> bool:
    from .public_suffix import registrable_domain as _psl_reg
    d = (dom or "").strip().lower().rstrip(".")
    if not _is_valid_trust_host(d):
        return False
    return bool(
        d == _psl_reg(d, include_private=False, require_known_suffix=True)
        and d == registrable_domain(d)
    )


def _verified_comparison(msg, authserv, *, require_header_from=True):
    edge = trusted_auth_results(msg, authserv, require_header_from=require_header_from)
    return edge.dmarc == 'pass' and bool(edge.from_addr) and not (edge.duplicate_stamp or edge.duplicate_result)


def _contradictory_claim(facts, sets):
    text = f"{facts['display_name']} {facts['subject']}"
    active = sets if sets else BUILTIN_REGISTRY
    claims = {name.casefold() for name in claimed(text, active)}
    return bool(claims and claims - brand_owners(facts['from_domain'], active, exclusive=False))


def _sender_comparison(lk, facts, sets, domains, msg, authserv, decisions, *, registry: BrandRegistry | None = None):
    """Filter only an exact reviewed comparison, then check every remaining brand."""
    sender = facts['from_domain']
    active_sets = registry if isinstance(registry, BrandRegistry) else sets
    while lk:
        pair = (sender, lk)
        if pair not in fp_domains.COLLISION_CANDIDATES:
            break
        if not _verified_comparison(msg, authserv):
            decisions.add('auth')
            break
        brand = fp_domains.COLLISION_CANDIDATES[pair]
        if (_contradictory_claim(facts, active_sets)
                or mentions_brand(f"{facts['display_name']} {facts['subject']}", (brand,))):
            decisions.add('brand_claim')
            break
        if pair not in fp_domains.REVIEWED_COLLISIONS:
            decisions.add('unverified')
            break
        decisions.add('reviewed_pair')
        domains = tuple(d for d in domains if d != lk)
        lk = lookalike(sender, domains, registry=registry)
    return lk


def _query_separators(href):
    # HTMLParser resolves entities, the bounded anchor scanner preserves source
    # bytes. Equate only canonical query separators, never encoded URL syntax.
    path, sep, query = href.partition('?')
    return path + sep + re.sub(r'&amp;(?=[a-zA-Z0-9_.-]+=)', '&', query)


def _is_any_shortener(host: str, brand_registry=None) -> bool:
    h = (host or '').strip().lower().rstrip('.')
    if not h:
        return False
    reg = registrable_domain(h)
    if h in SHORTENERS or reg in SHORTENERS:
        return True
    if BUILTIN_REGISTRY.is_shortener_domain(h):
        return True
    if brand_registry is not None and getattr(brand_registry, 'is_shortener_domain', None):
        if brand_registry.is_shortener_domain(h):
            return True
    return False


def _tracker_coverage(
    msg,
    links,
    vt,
    intel,
    attachment,
    payment,
    hidden,
    caught,
    *,
    allow_benign_duplicates: bool = False,
    link_occ: dict | None = None,
    brand_registry=None,
):
    """One bounded offline completeness check per message with a candidate.

    Direct provider/approved-host suppression (`allow_benign_duplicates=False`) keeps v21's
    strict duplicate-href rejection. Soft `opaque_click_wrapper` (`allow_benign_duplicates=True`)
    allows repeated identical/non-URL HTML hrefs only when `extract_link_occurrences()` completed
    cleanly with zero truncation, zero parser defects, and zero conflicting URL-shaped labels.
    """
    if (caught or intel.get('exact_url_matches') or intel.get('openphish_hosts')
            or intel.get('disposable_sender')
            or hidden.get('prompt_injection') or attachment.get('active_content')
            or payment.get('changed') or any(v.get('malicious') or v.get('suspicious') for v in vt)):
        return 'threat'
    if (msg.defects or attachment.get('ocr_timed_out') or attachment.get('budget_exceeded')
            or any(
                not _is_budget_deferred_vt(v)
                and (type(v.get('total')) is not int or v['total'] <= 0
                     or v.get('malicious') != 0 or v.get('suspicious') != 0)
                for v in vt
            )
            or attachment_channel.has_blocking_coverage_gap(payment.get('attachment_coverage'))):
        return 'incomplete'
    coverage = shape_link_evidence(msg, vt, include_destinations=True)
    scanned = {_query_separators(link['href']) for link in links}
    html = coverage['html_hrefs']
    has_dup_html = len(html) != len(set(html))
    if has_dup_html:
        if not allow_benign_duplicates:
            dup_incomplete = True
        else:
            from collections import Counter as _Counter
            html_counts = _Counter(
                _query_separators('https:' + h if h.startswith('//') else h)
                for h in html
            )
            occ_counts = link_occ.get('href_counts') if isinstance(link_occ, dict) else None
            counts_match = (
                isinstance(occ_counts, dict)
                and (len(html) <= SHAPE_LINK_LIMIT and occ_counts == dict(html_counts))
            )
            occ_clean = (
                isinstance(link_occ, dict)
                and not link_occ.get('truncated')
                and not link_occ.get('incomplete')
                and not link_occ.get('duplicate_conflicts')
                and counts_match
            )
            dup_incomplete = not occ_clean
    else:
        dup_incomplete = False
    if (coverage['incomplete'] or message_soft_limits() or dup_incomplete
            or {_query_separators(href) for href in coverage['hrefs']} != scanned
            or not {_query_separators(link['href']) for link in links if link['anchor']}.issubset(html)
            or any(part.defects for part in msg.walk())):
        return 'incomplete'
    if any(_is_any_shortener(host, brand_registry) for host in coverage['hosts']):
        return 'shortener'
    return ''


def _tracker_decision(*, link, host, ahost, sender, approved, auth_ok, brand_claim,
                      ambiguous_sender, coverage, brand_registry=None):
    """An opaque, sender-owned label may travel through a narrowly scoped wrapper."""
    domain = registrable_domain(host)
    sender_domain = registrable_domain(sender)
    if _is_any_shortener(host, brand_registry) or _is_any_shortener(sender, brand_registry):
        return 'shortener'
    if tenant_domain(ahost) != tenant_domain(sender) or registrable_domain(ahost) != sender_domain:
        return 'foreign_anchor'
    if brand_claim:
        return 'brand_claim'
    if not auth_ok:
        return 'auth'
    if (ambiguous_sender or not _is_valid_trust_host(sender)
            or is_shared_mailbox_domain(sender, brand_registry=brand_registry)
            or tenant_domain(sender) != sender_domain
            or sender_domain in TRACKER_DOMAINS or sender_domain in fp_domains.CLICK_PATHS):
        return 'ambiguous_sender'
    href = _query_separators(link['href'])
    parsed = urlparse(href)
    # Reject anything ambiguous, including credentials, truncation, noncanonical
    # authority, entities, relative/nested targets and additional URL encodings.
    if (not _is_valid_trust_host(host) or not _is_valid_trust_host(ahost) or parsed.params
            or any(segment in {'.', '..'} for segment in parsed.path.split('/'))
            or parsed.netloc.lower() != host or len(link['anchor']) >= 120
            or any(c.isspace() or c in '@\\' for c in href + link['anchor'])):
        return 'incomplete'
    if coverage:
        return coverage
    tail = href.split('://', 1)[-1][len(host):]
    for _ in range(2):
        tail = unquote(tail)
    if re.search(r'//|[:\\%#]|(?:^|[?&])(?:url|target|dest|redirect|next|return)=', tail, re.I):
        return 'conflicting_target'
    if approved:
        return 'approved_host'
    if parsed.path in fp_domains.LEGACY_CLICK_PATHS.get(domain, ()):
        return 'provider'
    for path in (fp_domains.EXACT_HOST_CLICK_PATHS.get(host, ())
                 + fp_domains.CLICK_PATHS.get(domain, ())):
        if ((path.endswith('/') and parsed.path.startswith(path) and len(parsed.path) > len(path))
                or (parsed.path == path and parsed.query and not path.endswith('/'))):
            return 'provider'
    return 'unverified'


def rule_signals(msg, *, brands=(), brand_domains=(), authserv="mail.example.com",
                 history_hits=0, sent_to=0, trusted=(), max_links=25,
                 thread_level: int = 0, own_senders=(), own_domain: str = "",
                 rspamd_threshold: float = 8.0,
                 personal_contact: bool = True, novelty_ok: bool = False,
                 relation: dict | None = None, dev=None,
                 own_domain_floor_recent: bool = False, payment=None, virustotal=None,
                 benign_shape=False, public_intel=None, infra_drift=None,
                 qr_hosts=(), use_rspamd: bool | None = None,
                 identity_ctx=None, thread_pivot=None, style_drift=None,
                 hidden_content=None, sender_known_link_domains=None,
                 attachment_findings=None, extra_saas_domains=(),
                 tactic_rules=None,
                 trusted_link_hosts=None,
                 trusted_sister_domains=None,
                 callback_signals=None,
                 flood_buried_alert: bool = False,
                 domain_known_link_domains=None,
                 sender_ask_novel: bool = False,
                 composite_drift=None, provider_collision_allowed: bool = False,
                 provider_collision_soft_allowed: bool = False,
                 vt_mode: str = "unspecified") -> dict:
    from . import decision_trace as trace, signal_trace

    vt_mode_norm = str(vt_mode or "unspecified").strip().lower()
    if vt_mode_norm not in {"enabled", "disabled", "dry_run", "unspecified"}:
        vt_mode_norm = "unspecified"
    vt_clean_hosts = _vt_clean_hosts(virustotal)
    vt_active = (vt_mode_norm == "enabled") or (vt_mode_norm == "unspecified" and bool(virustotal))

    raw_brand_domains = brand_domains
    brand_registry = resolve_brand_registry(brands, raw_brand_domains)
    sets = brand_registry.identity_domain_sets()
    ownership_sets = brand_registry
    if isinstance(raw_brand_domains, (Mapping, BrandRegistry)):
        brand_domains = brand_registry.protected_domains
    else:
        brand_domains = tuple(sorted(set(brand_registry.protected_domains) | set(flatten(raw_brand_domains))))
    facts = sender_facts(
        msg,
        brand_registry.all_match_names,
        exact_case_acronyms=brand_registry.exact_case_acronyms,
    )
    auth = auth_summary(msg, authserv, own_domain)
    trusted_lh_set = {
        (str(s).strip().lower(), str(h).strip().lower().rstrip("."))
        for s, h in (trusted_link_hosts or ())
        if s and h
    }
    trusted_sister_set: set[tuple[str, str]] = set()
    for a_dom, b_dom in (trusted_sister_domains or ()):
        a_c = str(a_dom).strip().lower().rstrip(".")
        b_c = str(b_dom).strip().lower().rstrip(".")
        if a_c and b_c and a_c != b_c:
            trusted_sister_set.add((a_c, b_c))
            trusted_sister_set.add((b_c, a_c))
    if use_rspamd is None:
        from . import instance as _instance
        use_rspamd = (
            _instance.current_instance().features.rspamd_headers is not False
            if _instance.has_explicit_instance()
            else True
        )
    ra = (
        rspamd_evidence(msg)
        if use_rspamd
        else {"present": False, "score": None, "reject": None, "action": "", "symbols": []}
    )
    hits: list[str] = []
    covered: list[str] = []        # checks rspamd already performs, when it already spoke
    hard_hits: list[str] = []      # provable, campaign-specific: the only hits that may teach rspamd
    signal_codes: set[str] = set()
    floor = "safe"
    display: dict = {"raises": []}
    credible_link = False
    raw_link_mismatches: list[dict] = []
    link_mismatch_hosts: list[str] = []
    raw_sister_candidates: list[dict] = []

    # The scanner's own verdict. `caught` means rspamd reached the level at which it acts on the
    # mail itself, so a check it also performs adds no information — ours is then an observation.
    # Where rspamd is blind (no header, or a score below its threshold) our check is the only one
    # that exists and keeps its full weight. This is the line between "reviewer" and "second
    # scanner": we may only speak where the scanner is silent.
    caught = ((ra["score"] is not None and ra["score"] >= rspamd_threshold)
              or any(s["name"].startswith(("PHISHING", "PHISH_")) for s in ra["symbols"]))

    def mark_hard(text: str) -> None:
        hard_hits.append(text)

    def raise_to(code: str, level: str, *reasons: str, observed=None, hard=False, **evidence) -> None:
        """Only changes produce a transition. A later hit still records its own requested level.

        `hard` is the signal's contribution to hard_hits. Separate policy guards
        protect additional floors such as a changed payment account.
        """
        nonlocal floor
        prior = floor
        if ORDER[level] > ORDER[floor]:
            add_raise(display, floor, level, reasons, hits=observed)
            floor = level
        if trace.enabled():
            trace.check(code, "triggered", "raised_floor" if prior != floor else "supporting_signal",
                        before=ORDER[prior], after=ORDER[floor], level=ORDER[level], hard=hard, **evidence)
            if prior != floor:
                trace.transition("rule_floor", code, before=ORDER[prior], after=ORDER[floor],
                                 floor=floor, hard=hard, **evidence)

    def note_covered(text: str, level: str = "review", hard: bool = False, *, display_text=None,
                     code: str) -> bool:
        """A check rspamd also performs. Silent when rspamd already acted on this mail."""
        if caught:
            covered.append(text)
            trace.check(code, "suppressed", "rspamd_covered")
            return False
        hits.append(text)
        signal_codes.add(code)
        if hard:
            mark_hard(text)
        raise_to(code, level, display_text or text, observed=[text], hard=hard)
        return True

    # Mailcow/rspamd already gated on SPF/DKIM/DMARC: anything that reached the INBOX passed that
    # filter. So auth is *scoring material for the model*, never a floor of its own — one exception,
    # where the From domain claims a brand and its own signature fails (impersonation, not a
    # filtering gap).
    if auth["stamped"] and auth["dmarc"] == "fail":
        hits.append("dmarc=fail (rspamd liet het door)")
        signal_codes.add("dmarc_fail")
        trace.check("dmarc_fail", "triggered", "observation_only")
        configured_brand_names = {k.casefold() for k in sets}
        if (
            facts["registrable_domain"] in tuple(brand_domains)
            or bool(brand_owners(facts["from_domain"], brand_registry, exclusive=False) & configured_brand_names)
        ):
            hits.append("merk-domein faalt eigen DMARC")
            signal_codes.add("brand_dmarc_fail")
            # rspamd's dmarc module scores exactly this; only ours when the scanner stayed silent.
            note_covered("merk-domein faalt eigen DMARC", level="suspicious", hard=True, code="brand_dmarc_fail")
        else:
            trace.check("brand_dmarc_fail", "no_match", "not_brand_domain")
        trace.check("spf_fail_dkim_not_pass", "skipped", "already_decided")
    elif auth["stamped"]:
        signal_trace.auth_negative("dmarc_fail", auth["dmarc"])
        if auth["spf"] == "fail" and auth["dkim"] != "pass":
            hits.append("spf=fail, dkim!=pass")
            signal_codes.add("spf_fail_dkim_not_pass")
            trace.check("spf_fail_dkim_not_pass", "triggered", "observation_only")
        else:
            signal_trace.auth_negative("spf_fail_dkim_not_pass", auth["spf"])
    else:
        hits.append("geen Authentication-Results (lokaal ingediend)" if not auth.get("local_mta_injected")
                    else "geen Authentication-Results: door onze eigen mailserver zelf ingeleverd")
        signal_codes.add("missing_auth_results")
        trace.check("dmarc_fail", "insufficient_evidence", "missing_auth_results")
        trace.check("spf_fail_dkim_not_pass", "insufficient_evidence", "missing_auth_results")

    # Foreign dkim=fail content-injection sensor (Item 1): a valid attacker signature can coexist
    # with a failing signature from a forwarded/injected brand domain. Never suppress on untrusted
    # List-Id headers; Stage 2 Investigator clears genuine mailing-list forwards.
    edge_auth = trusted_auth_results(msg, authserv)
    foreign_brand_fails: list[str] = []
    foreign_other_fails: list[str] = []
    if edge_auth.dkim_fails:
        s_reg = facts["registrable_domain"]
        s_owners = brand_owners(facts["from_domain"], ownership_sets)
        for fail_dom in edge_auth.dkim_fails:
            f_reg = registrable_domain(fail_dom)
            if not f_reg or f_reg == s_reg:
                continue
            f_owners = brand_owners(f_reg, ownership_sets)
            if f_owners - s_owners:
                if f_reg not in foreign_brand_fails:
                    foreign_brand_fails.append(f_reg)
            elif f_reg not in foreign_other_fails:
                foreign_other_fails.append(f_reg)
    if foreign_brand_fails:
        signal_codes.add("foreign_brand_dkim_fail")
        hits.append(f"mislukte DKIM-handtekening van ander merkdomein ({', '.join(foreign_brand_fails[:2])})")
        raise_to("foreign_brand_dkim_fail", "review", hits[-1])
    elif not auth["stamped"]:
        trace.check("foreign_brand_dkim_fail", "insufficient_evidence", "missing_auth_results")
    elif foreign_other_fails:
        trace.check("foreign_brand_dkim_fail", "no_match", "not_brand_domain")
    else:
        trace.check("foreign_brand_dkim_fail", "no_match", "criteria_not_met")

    # A mail that claims one of our OWN addresses while the edge did not stamp it as an
    # authenticated submission of that address is a forgery by construction — the one thing that
    # makes our own monitoring mail trustworthy ([skip_review]) is exactly what is missing. It may
    # never be mistaken for ordinary first-contact mail.
    #
    # The exception is mail our own MTA injected itself: mailcow's quarantine notifier and local
    # system mail never pass the milter, so they carry no stamp at all while their Received chain
    # stays inside our own network. That is our own infrastructure, not a typed From header — three
    # such mails were floored to `suspicious` in one week (2026-11-07). An external forgery always
    # arrives through a public hop, and then this stays a hard signal.
    if facts["from_addr"] in {a.strip().lower() for a in own_senders if a.strip()} \
            and auth["submitted_as"] != facts["from_addr"]:
        if auth.get("local_mta_injected"):
            trace.check("own_address_spoof", "suppressed", "local_mta_injected")
            hits.append("eigen adres, lokaal ingeleverd door onze eigen mailserver "
                        "(geen inkomende SMTP-sessie om te authenticeren)")
        else:
            hits.append("claimt een eigen adres, maar is niet geauthenticeerd ingediend")
            signal_codes.add("own_address_spoof")
            mark_hard("claimt een eigen adres")
            raise_to("own_address_spoof", "suspicious", hits[-1], hard=True)
    else:
        trace.check("own_address_spoof", "no_match", "criteria_not_met")

    # An authenticated SMTP session outside our own domain is somebody else's infrastructure:
    # the "geauthenticeerde lokale inzending" line in the prompt is reserved for own domain.
    # Without this hit the model sees bare none/none/none for a foreign authenticated sender
    # and has no way to tell it apart from our own mail.
    if auth["submitted_as"] and not auth["local_submission"]:
        hits.append(f"geauthenticeerde inzending als {auth['submitted_as']}, "
                    f"maar From is {facts['from_domain']} — niet ons eigen domein")
        signal_codes.add("foreign_authenticated_sender")
        trace.check("foreign_authenticated_sender", "triggered", "observation_only")
    else:
        trace.check("foreign_authenticated_sender", "no_match", "criteria_not_met")

    score = ra["score"]
    if score is not None and score >= rspamd_threshold:
        hits.append(f"rspamd-score {score:g} haalt de eigen actiedrempel {rspamd_threshold:g}")
        signal_codes.add("rspamd_threshold")
        raise_to("rspamd_threshold", "review", hits[-1], spam_score=score,
                 spam_threshold=rspamd_threshold, comparison="ge", met=True)
    elif score is not None:
        trace.check("rspamd_threshold", "no_match", "below_threshold", spam_score=score,
                    spam_threshold=rspamd_threshold, comparison="ge", met=False)
    elif use_rspamd:
        trace.check("rspamd_threshold", "insufficient_evidence", "score_missing")
    else:
        trace.check("rspamd_threshold", "skipped", "disabled")

    # Apple Private Email Relay (`privaterelay.appleid.com`) rewrites third-party senders onto
    # `appleid.com`, which is within Levenshtein distance 2 of `apple.com`. Only suppress the
    # lookalike hit when the message has a single unambiguous `privaterelay.appleid.com` From
    # and our own edge stamped an aligned `dmarc=pass` — and NEVER grant Apple brand ownership:
    # a relayed mail claiming "Apple" (or any other brand) still hits the display-name mismatch
    # rule below, and unauthenticated/multi-From/lookalike variants stay hard.
    verified_apple_relay = verified_apple_private_relay(msg, authserv)

    # Domain-agnostic impersonation: the display name claims a brand, the domain is not that
    # brand's. Always evaluates independently of lookalike() so a shared mailbox provider or
    # lookalike domain claiming a brand is ALWAYS caught on brand_mismatch.
    sender_brand_owners = (
        brand_owners(facts['from_domain'], brand_registry, exclusive=False)
        if brand_registry else set()
    )
    mismatch = [
        b for b in claimed(facts['display_name'], brand_registry)
        if facts['registrable_domain'] not in sets.get(b, ())
        and b.casefold() not in sender_brand_owners
    ]
    if mismatch:
        if facts["freemail"]:
            hits.append(f"vrije mail ({facts['registrable_domain']}) in de displaynaam van een merk")
        else:
            hits.append(f"displaynaam noemt een merk, domein {facts['registrable_domain']} is niet van dat merk")
        signal_codes.add("brand_mismatch")
        raise_to("brand_mismatch", "review", hits[-1])
    elif not facts["display_name"]:
        trace.check("brand_mismatch", "insufficient_evidence", "display_name_missing")
    else:
        trace.check("brand_mismatch", "no_match", "criteria_not_met")

    script_obf = detect_display_script_obfuscation(facts["display_name"])
    if script_obf["detected"]:
        signal_codes.add("mixed_script_display")
        hits.append("afzendernaam mengt schriften of bevat onzichtbare tekens")
        raise_to("mixed_script_display", "review", hits[-1])
    elif not facts["display_name"]:
        trace.check("mixed_script_display", "insufficient_evidence", "display_name_missing")
    else:
        trace.check("mixed_script_display", "no_match", "criteria_not_met")

    # General shared-provider rule (§3.1): authenticated mail from an exact known consumer
    # shared-mailbox provider (e.g. posteo.de, mailbox.org, gmail.com) stops firing the
    # domain-typosquat rules (lookalike_domain / personal_domain_lookalike). All content,
    # display-name brand_mismatch, personal_display_impersonation, ask, link, attachment,
    # and AI checks remain 100% active. Typosquats of providers (posteo.org, poste0.de),
    # subdomains (mail.posteo.de), unauthenticated mail, and multi-From stay hard.
    auth_shared_mailbox = _is_authenticated_shared_mailbox(msg, facts, auth, authserv)
    lk = (
        None
        if (verified_apple_relay or auth_shared_mailbox)
        else lookalike(facts["from_domain"], tuple(brand_domains), registry=brand_registry)
    )
    collision_decisions: set[str] = set()
    lookalike_soft_detail: dict | None = None
    sender_lk = _sender_comparison(
        lk, facts, brand_registry, brand_domains, msg, authserv, collision_decisions,
        registry=brand_registry,
    )
    if sender_lk:
        lk_detail = lookalike_detail(facts["from_domain"], (sender_lk,), registry=brand_registry)
        lk_kind = lk_detail[1] if lk_detail is not None else "dist1"
        target_tier = brand_registry.tier_for_domain(sender_lk)
        sender_dom_l = (facts["from_domain"] or "").strip().lower()
        sender_reg_l = (facts["registrable_domain"] or "").strip().lower()
        pi_threat = bool(
            isinstance(public_intel, Mapping)
            and (
                public_intel.get("exact_url_matches")
                or public_intel.get("openphish_hosts")
                or public_intel.get("disposable_sender")
            )
        )
        reviewed_sub_brand = fp_domains.COLLISION_CANDIDATES.get((sender_reg_l, sender_lk), "")
        reviewed_sub_pair = bool(
            sender_reg_l
            and sender_dom_l != sender_reg_l
            and (sender_reg_l, sender_lk) in fp_domains.REVIEWED_COLLISIONS
        )
        body_claim = False
        if (lk_kind in ("exact_sld", "dist1", "dist2", "token") or reviewed_sub_pair) and sets:
            body_preview = body_analysis(msg, max_chars=2000)["text"]
            body_claim = any(
                facts["registrable_domain"] not in sets.get(b, ())
                and b.casefold() not in sender_brand_owners
                for b in claimed(body_preview, brand_registry)
            )
            if not body_claim and reviewed_sub_brand:
                body_claim = mentions_brand(body_preview, (reviewed_sub_brand,))
        reviewed_sub_claim = bool(
            reviewed_sub_brand
            and mentions_brand(f"{facts['display_name']} {facts['subject']}", (reviewed_sub_brand,))
        )
        soft_base_ok = bool(
            not facts["freemail"]
            and not is_shared_mailbox_domain(sender_dom_l, brand_registry=brand_registry)
            and not is_shared_sender_domain(facts["registrable_domain"], brand_registry=brand_registry)
            and _verified_comparison(msg, authserv, require_header_from=False)
            and not _contradictory_claim(facts, brand_registry)
            and not reviewed_sub_claim
            and not body_claim
            and not mismatch
            and not caught
            and not hard_hits
            and not pi_threat
            and "xn--" not in sender_dom_l
        )
        soft_exact_sld_eligible = bool(
            soft_base_ok
            and lk_kind == "exact_sld"
            and target_tier == "standard"
            and _same_sld_different_tld(sender_reg_l, sender_lk)
            and _has_reviewed_established_tld(sender_dom_l)
            and _verified_comparison(msg, authserv, require_header_from=True)
            and not _is_visual_confusable_lookalike(sender_dom_l, sender_lk)
            and not _has_subdomain_lure_token(sender_dom_l)
        )
        soft_dist1_eligible = bool(
            soft_base_ok
            and lk_kind == "dist1"
            and not _is_visual_confusable_lookalike(sender_dom_l, sender_lk)
        )
        soft_dist2_eligible = bool(
            soft_base_ok
            and lk_kind == "dist2"
            and not _is_confusable_dist2_spoof(sender_dom_l, sender_lk)
        )
        soft_token_eligible = bool(
            soft_base_ok
            and lk_kind == "token"
            and not _is_visual_confusable_lookalike(sender_dom_l, sender_lk)
            and not _has_lure_domain_token(sender_dom_l, sender_lk)
            and not _has_subdomain_lure_token(sender_dom_l)
        )
        reviewed_subdomain_eligible = bool(
            soft_base_ok
            and reviewed_sub_pair
        )
        if (
            soft_exact_sld_eligible
            or soft_dist1_eligible
            or soft_dist2_eligible
            or soft_token_eligible
            or reviewed_subdomain_eligible
        ):
            hits.append(f"mogelijk lijken-op-domein (controle nodig) {facts['registrable_domain']} ~ {sender_lk}")
            signal_codes.add("lookalike_domain_soft")
            raise_to("lookalike_domain_soft", "review", hits[-1])
            lookalike_soft_detail = {
                "sender_domain": sender_reg_l,
                "target": sender_lk,
                "kind": lk_kind,
                "tier": target_tier,
            }
        else:
            hits.append(f"lijken-op-domein {facts['registrable_domain']} ~ {sender_lk}")
            signal_codes.add("lookalike_domain")
            mark_hard(f"lijken-op-domein {facts['registrable_domain']}")
            raise_to("lookalike_domain", "suspicious", hits[-1], hard=True)
    elif verified_apple_relay:
        trace.check("lookalike_domain", "skipped", "verified_relay")
    elif auth_shared_mailbox:
        trace.check("lookalike_domain", "skipped", "sender_ineligible")
    elif 'reviewed_pair' in collision_decisions:
        trace.check("lookalike_domain", "suppressed", "reviewed_pair")
    elif not facts["from_domain"] or not brand_domains:
        trace.check("lookalike_domain", "insufficient_evidence", "comparison_unavailable")
    else:
        trace.check("lookalike_domain", "no_match", "criteria_not_met")

    if (facts["reply_to"] and registrable_domain(facts["reply_domain"]) != facts["registrable_domain"]
            and facts["reply_domain"] in FREEMAIL_REPLY_DOMAINS):
        hits.append("Reply-To op vrije mail, anders dan From")
        signal_codes.add("freemail_reply_to")
        raise_to("freemail_reply_to", "review", hits[-1])
    else:
        trace.check("freemail_reply_to", "no_match", "criteria_not_met")

    sender_owners = None
    tracker_decisions: set[str] = set()
    tracker_coverage_strict = None
    tracker_coverage_soft = None
    tracker_auth = {}
    link_mismatch_reasons: set[str] = set()
    dsn_info = dsn_report_info(msg)
    is_dsn = bool(dsn_info["is_dsn"])
    userinfo_hit = ""
    ip_host_hit = ""
    ip_private_suppressed = False
    is_local_mail = bool(auth.get("local_submission") or auth.get("local_mta_injected"))

    def _check_ip_literal(raw_h: str) -> None:
        nonlocal ip_host_hit, ip_private_suppressed
        cand = str(raw_h or "").strip().strip("[]").lower()
        if not cand:
            return
        try:
            ip_obj = ipaddress.ip_address(cand)
        except ValueError:
            return
        if is_local_mail and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved):
            ip_private_suppressed = True
            return
        if not ip_host_hit:
            ip_host_hit = str(ip_obj)

    links = extract_links(msg, max_links, include_plain=True)
    link_occ = extract_link_occurrences(msg)
    if not links:
        trace.check("link_text_mismatch", "skipped", "no_links")
    # Pre-scan URL-shaped anchors for message-wide tracker consistency (§3.3).
    # Any unwrapped destination conflict or duplicate-href label conflict vetoes opaque
    # softening across the message, and bulk third-party anchor wrapping requires a single
    # consistent click-tracking host.
    _msg_has_unwrapped_conflict = bool(link_occ["duplicate_conflicts"])
    _msg_opaque_mismatch_hosts: set[str] = set()
    for _lnk in links:
        _anc = str(_lnk.get("anchor") or "")
        if not _anc.lower().startswith(("http://", "https://", "www.")):
            continue
        _h = safe_url_hostname(_lnk.get("href") or "")
        if not _h:
            continue
        _at = _anc.split()[0]
        _ah = safe_url_hostname(_at if "//" in _at else "http://" + _at)
        _ad = registrable_domain(_ah) if _ah else ""
        _hd = registrable_domain(_h)
        if not _ad:
            continue
        _rh = unwrapped_destinations(_lnk.get("href") or "", limit=None)
        _ec = [h for h in unwrapped_destinations(_lnk.get("href") or "", limit=None, mixed_case=True)
               if h not in _rh and registrable_domain(h) != _ad]
        if _ec or any(registrable_domain(h) != _ad for h in _rh):
            _msg_has_unwrapped_conflict = True
        elif not _rh and _ad != _hd:
            _msg_opaque_mismatch_hosts.add(_h.lower().rstrip("."))
    _single_consistent_tracker = bool(
        not _msg_has_unwrapped_conflict and len(_msg_opaque_mismatch_hosts) == 1
    )
    if link_occ["duplicate_conflicts"]:
        for _dc in link_occ["duplicate_conflicts"]:
            _dc_host = safe_url_hostname(_dc.get("href") or "").lower().rstrip(".")
            _dc_lbl = str(_dc.get("conflict_anchor") or _dc.get("conflict_url_label") or "").strip()
            _dc_lbl_tok = _dc_lbl.split()[0] if _dc_lbl else ""
            _dc_ahost = safe_url_hostname(
                _dc_lbl_tok if "//" in _dc_lbl_tok else ("http://" + _dc_lbl_tok if _dc_lbl_tok else "")
            )
            hits.append(
                f"conflicterende dubbele linktekst {_dc_ahost or 'url'} voor {_dc_host or 'link'}"
            )
            signal_codes.add("link_text_mismatch")
            mark_hard(f"conflicterende linktekst {_dc_ahost or 'url'} -> {_dc_host or 'link'}")
            credible_link = True
            raise_to("link_text_mismatch", "suspicious", hits[-1], hard=True)
            link_mismatch_reasons.add("duplicate_label_conflict")
            if _dc_host and _dc_host not in link_mismatch_hosts:
                link_mismatch_hosts.append(_dc_host)
            raw_link_mismatches.append({
                "eligible": False,
                "reason": "duplicate_label_conflict",
                "sender_domain": facts["registrable_domain"],
                "href_host": _dc_host,
                "href_domain": registrable_domain(_dc_host) if _dc_host else "",
                "anchor_domain": registrable_domain(_dc_ahost) if _dc_ahost else "",
            })
    for link in links:
        parsed_href = safe_urlparse(link["href"])
        if parsed_href is not None and (parsed_href.username is not None or "@" in (parsed_href.netloc or "")):
            if not userinfo_hit:
                userinfo_hit = safe_url_hostname(link["href"]) or "onbekend"
        host = safe_url_hostname(link["href"])
        if not host:
            trace.check("link_text_mismatch", "insufficient_evidence", "host_missing")
            continue
        _check_ip_literal(host)
        if "xn--" in host:
            # rspamd's IDN/homograph handling covers this; ours is the fallback when it stayed quiet.
            credible_link |= note_covered(f"punycode-host {host}", level="review", hard=True, code="punycode_link")
        if _is_any_shortener(host, brand_registry):
            _sh_reg = registrable_domain(host)
            _open_sh = (host.lower().rstrip(".") in SHORTENERS or _sh_reg in SHORTENERS)
            _own_brand_sh = False
            if not _open_sh and auth.get("dmarc") == "pass" and not facts["freemail"]:
                _from_owners = (
                    brand_owners(facts["from_domain"], brand_registry, exclusive=False)
                    | brand_owners(facts["from_domain"], BUILTIN_REGISTRY, exclusive=False)
                )
                if _from_owners:
                    for _bn in _from_owners:
                        for _ent in (brand_registry.get(_bn), BUILTIN_REGISTRY.get(_bn)):
                            if _ent is not None and (_sh_reg in _ent.shortener_domains or host.lower().rstrip(".") in _ent.shortener_domains):
                                _own_brand_sh = True
                                break
                        if _own_brand_sh:
                            break
            if not _own_brand_sh:
                credible_link |= note_covered(f"verkorte link {_sh_reg}", level="review", code="shortened_link")

        anchor = link["anchor"]
        if anchor.lower().startswith(("http://", "https://", "www.")):
            anchor_tok = anchor.split()[0]
            ahost = safe_url_hostname(anchor_tok if "//" in anchor_tok else "http://" + anchor_tok)
            href_dom = registrable_domain(host)
            anchor_dom = registrable_domain(ahost) if ahost else ""
            if not anchor_dom:
                trace.check("link_text_mismatch", "insufficient_evidence", "host_missing")
                continue
            # Compare the exposed target, not the postman, even on a brand's own wrapper.
            real_hosts = unwrapped_destinations(link["href"], limit=None)
            # Additional case variants can veto a match, never establish one.
            extra_conflicts = [h for h in unwrapped_destinations(link["href"], limit=None, mixed_case=True)
                               if h not in real_hosts and registrable_domain(h) != anchor_dom]
            if not real_hosts and not extra_conflicts and anchor_dom == href_dom:
                trace.check("link_text_mismatch", "no_match", "comparison_matched")
                continue
            differing = extra_conflicts + [h for h in real_hosts if registrable_domain(h) != anchor_dom]
            if real_hosts and not differing:
                trace.check("link_text_mismatch", "no_match", "comparison_matched")
                hits.append(f"linktekst {ahost} loopt via clicktracker {host} "
                            f"naar {anchor_dom} (zelfde domein, normaal)")
                continue
            if sender_owners is None:
                sender_owners = brand_owners(facts['from_domain'], ownership_sets, exclusive=True)
            sender_owners_veto = brand_owners(
                facts['from_domain'], ownership_sets, exclusive=False, include_verified=True,
            )
            anchor_owners = brand_owners(ahost, ownership_sets, exclusive=False, include_verified=True)
            foreign_brand = bool(anchor_owners - sender_owners_veto)
            if (not extra_conflicts and not foreign_brand and len(sender_owners) == 1 and auth['dmarc'] == 'pass'
                    and all(brand_owners(target, ownership_sets, exclusive=True) == sender_owners
                            for target in real_hosts or [host])):
                trace.check("link_text_mismatch", "suppressed", "same_brand")
                dest = ', '.join(real_hosts or [host])
                hits.append(f"linktekst {ahost} loopt naar eigen merkdomein {dest} (normaal)")
                continue
            if differing:
                tracker_decisions.add('conflicting_target')
                dest = registrable_domain(differing[0])
                hits.append(f"linktekst {ahost} wijst via {host} naar {dest}")
                signal_codes.add("link_text_mismatch")
                mark_hard(f"linktekst {ahost} -> {dest}")
                credible_link = True
                raise_to("link_text_mismatch", "suspicious", hits[-1], hard=True)
                link_mismatch_reasons.add("unwrapped_conflict")
                host_l = host.lower().rstrip(".")
                raw_link_mismatches.append({
                    "eligible": False,
                    "reason": "unwrapped_differing",
                    "sender_domain": facts["registrable_domain"],
                    "href_host": host_l,
                    "href_domain": href_dom,
                    "anchor_domain": anchor_dom,
                })
                continue
            host_l = host.lower().rstrip(".")
            sender_dom = facts["registrable_domain"]
            sender_is_shared = is_shared_sender_domain(sender_dom, brand_registry=brand_registry)
            approved = (sender_dom, host_l) in trusted_lh_set
            reviewed_provider = (
                href_dom in fp_domains.CLICK_PATHS
                or host_l in fp_domains.EXACT_HOST_CLICK_PATHS
            )
            candidate = reviewed_provider or href_dom in fp_domains.LEGACY_CLICK_PATHS or approved
            # Preserve opaque first-party tracking for ordinary non-brand senders.
            if (not candidate and not foreign_brand and not lk and not verified_apple_relay
                    and href_dom == sender_dom):
                trace.check("link_text_mismatch", "suppressed", "first_party")
                hits.append(f"linktekst {ahost} loopt via eigen trackingdomein {host} (normaal)")
                continue
            strict_cov = None
            if candidate:
                if tracker_coverage_strict is None:
                    tracker_coverage_strict = _tracker_coverage(
                        msg, links, virustotal or (), public_intel or {}, attachment_findings or {},
                        payment or {}, hidden_content or {}, caught,
                        brand_registry=brand_registry)
                    tracker_claim = _contradictory_claim(facts, brand_registry)
                strict_cov = tracker_coverage_strict
                if not strict_cov and vt_active and ascii_host(host_l) not in vt_clean_hosts:
                    strict_cov = "incomplete"
                explicit = reviewed_provider and not approved
                if explicit not in tracker_auth:
                    tracker_auth[explicit] = _verified_comparison(msg, authserv, require_header_from=explicit)
                decision = _tracker_decision(
                    link=link, host=host_l, ahost=ahost, sender=facts['from_domain'], approved=approved,
                    auth_ok=tracker_auth[explicit], brand_claim=foreign_brand or tracker_claim,
                    ambiguous_sender=lk or verified_apple_relay or lookalike(host_l, brand_domains),
                    coverage=strict_cov, brand_registry=brand_registry)
                tracker_decisions.add(decision)
                if decision == 'approved_host':
                    trace.check("link_text_mismatch", "suppressed", "trusted_link_host")
                    hits.append(f"linktekst {ahost} loopt via goedgekeurde linkhost {host_l} (normaal)")
                    continue
                if decision == 'provider':
                    trace.check("link_text_mismatch", "suppressed", "first_party_tracker")
                    hits.append(f"linktekst {ahost} loopt via ESP-clickdomein {host} "
                                "naar de eigen site (normaal)")
                    continue
            elif (not verified_apple_relay and href_dom in TRACKER_DOMAINS
                  and anchor_dom == sender_dom):
                # Existing providers outside the reviewed path table keep their legacy behavior.
                trace.check("link_text_mismatch", "suppressed", "first_party_tracker")
                hits.append(f"linktekst {ahost} loopt via ESP-clickdomein {host} "
                            "naar de eigen site (normaal)")
                continue
            # Mailbox-scoped human-approved sister domain for DMARC-authenticated own-site links.
            if (not candidate
                    and auth.get("dmarc") == "pass"
                    and not foreign_brand
                    and not lk
                    and not verified_apple_relay
                    and not facts["freemail"]
                    and not sender_is_shared
                    and anchor_dom == sender_dom
                    and (sender_dom, href_dom) in trusted_sister_set):
                trace.check("link_text_mismatch", "suppressed", "trusted_sister_domain")
                hits.append(f"linktekst {ahost} loopt via zusterdomein {host_l} (normaal)")
                continue
            is_href_shortener = _is_any_shortener(host_l, brand_registry)
            if anchor_dom == sender_dom and not candidate:
                tracker_decisions.add('shortener' if is_href_shortener else 'unverified')
            from .features import FREEMAIL
            foreign_anchor_brands = anchor_owners - sender_owners_veto
            foreign_anchor_blocks_bulk = bool(foreign_anchor_brands)
            if foreign_anchor_brands:
                _parsed_bulk = (
                    None
                    if any(ch.isspace() for ch in link["anchor"])
                    else safe_urlparse(anchor_tok if "://" in anchor_tok else f"https://{anchor_tok}")
                )
                _bulk_anchor_path = (_parsed_bulk.path or "") if _parsed_bulk is not None else ""
                _bulk_segs = _bulk_anchor_path.split("/")
                _non_root_profile = bool(
                    _parsed_bulk is not None
                    and len(_bulk_anchor_path.strip("/")) >= 2
                    and not any(seg in {".", ".."} for seg in _bulk_segs)
                )
                if _non_root_profile and not _contradictory_claim(facts, brand_registry):
                    # Unclaimed non-sensitive social profile or standard-tier links in bulk ESP
                    # newsletters (e.g. facebook.com/company, linkedin.com/company/...) route to
                    # Level-1 `opaque_click_wrapper` review instead of hard suspicious; finance,
                    # government, cloud_identity, carrier, telecom, insurance, sensitive paths,
                    # bare roots, and claimed brands ALWAYS stay hard suspicious.
                    _all_soft_social = True
                    for fb in foreign_anchor_brands:
                        _fb_entries = [
                            e for e in (brand_registry.get(fb), BUILTIN_REGISTRY.get(fb)) if e is not None
                        ]
                        if not _fb_entries:
                            _all_soft_social = False
                            break
                        if any(
                            e.tier == "critical"
                            or e.category not in ("social", "commerce", "travel")
                            or (e.tier != "standard" and e.category != "social")
                            for e in _fb_entries
                        ):
                            _all_soft_social = False
                            break
                    if _all_soft_social:
                        foreign_anchor_blocks_bulk = False
            base_soft_elig_no_fb = bool(
                auth.get("dmarc") == "pass"
                and not lk
                and not verified_apple_relay
                and not facts["freemail"]
                and not sender_is_shared
                and not is_shared_mailbox_domain(facts["from_domain"], brand_registry=brand_registry)
                and _is_public_registrable_domain(sender_dom)
                and _is_valid_trust_host(host_l)
                and sender_dom != host_l
                and not is_href_shortener
                and href_dom not in FREEMAIL
                and not is_multi_tenant_host(host_l)
                and _is_public_registrable_domain(href_dom)
                and not lookalike(host_l, tuple(brand_domains))
            )
            base_soft_elig = bool(base_soft_elig_no_fb and not foreign_brand)
            is_elig = bool(not candidate and base_soft_elig and anchor_dom == sender_dom)
            from email.utils import getaddresses as _getaddresses
            pi_link_threat = bool(
                isinstance(public_intel, Mapping)
                and (
                    public_intel.get("exact_url_matches")
                    or public_intel.get("openphish_hosts")
                    or public_intel.get("disposable_sender")
                )
            )
            has_bulk_esp_hdr = bool(
                msg.get("List-Unsubscribe")
                or msg.get("List-ID")
                or msg.get("Feedback-ID")
            )
            reply_addrs = [addr for _, addr in _getaddresses(msg.get_all("Reply-To", ())) if "@" in (addr or "")]
            cross_domain_reply = any(
                registrable_domain(addr.rsplit("@", 1)[-1]) != sender_dom
                for addr in reply_addrs
            ) or bool(
                facts.get("reply_to")
                and registrable_domain(facts.get("reply_domain") or "") != sender_dom
            )
            exact_host_parents = {registrable_domain(h) for h in fp_domains.EXACT_HOST_CLICK_PATHS}
            exact_parent_blocked = bool(
                href_dom in exact_host_parents and host_l not in fp_domains.EXACT_HOST_CLICK_PATHS
            )
            href_clean = _query_separators(link["href"])
            parsed_href = urlparse(href_clean)
            canonical_url_ok = bool(
                _is_valid_trust_host(host_l)
                and _is_valid_trust_host(ahost)
                and not parsed_href.params
                and not any(seg in {".", ".."} for seg in parsed_href.path.split("/"))
                and parsed_href.netloc.lower() == host_l
                and len(link["anchor"]) < 120
                and not any(c.isspace() or c in "@\\" for c in href_clean + link["anchor"])
            )
            tail_decoded = href_clean.split("://", 1)[-1][len(host_l):]
            for _ in range(2):
                tail_decoded = unquote(tail_decoded)
            suspicious_tail = bool(
                re.search(r"//|[:\\%#]|(?:^|[?&])(?:url|target|dest|redirect|next|return)=", tail_decoded, re.I)
            )
            anchor_decoded = link["anchor"]
            for _ in range(2):
                anchor_decoded = unquote(anchor_decoded)
            full_link_inspect = f"{host_l} {tail_decoded} {anchor_decoded}".lower()
            has_sensitive_link_term = any(
                tok in full_link_inspect
                for tok in (
                    "login", "signin", "sign-in", "verify", "password", "passwd",
                    "credential", "webmail", "oauth", "auth", "pay", "payment",
                    "invoice", "billing", "reset", "account",
                )
            )
            same_sld_tld_pair = bool(
                not candidate
                and base_soft_elig
                and _same_sld_different_tld(anchor_dom, href_dom)
                and sender_dom in (anchor_dom, href_dom)
                and not _msg_has_unwrapped_conflict
            )
            bulk_third_party_cand = bool(
                not candidate
                and base_soft_elig_no_fb
                and not foreign_anchor_blocks_bulk
                and has_bulk_esp_hdr
                and anchor_dom != sender_dom
                and _single_consistent_tracker
                and not _msg_has_unwrapped_conflict
            )
            own_bulk_cand = bool(
                is_elig
                and has_bulk_esp_hdr
                and not _msg_has_unwrapped_conflict
            )
            soft_link_cand = bool(own_bulk_cand or bulk_third_party_cand or same_sld_tld_pair)
            soft_cov = None
            if soft_link_cand and canonical_url_ok and not suspicious_tail:
                if tracker_coverage_soft is None:
                    tracker_coverage_soft = _tracker_coverage(
                        msg, links, virustotal or (), public_intel or {}, attachment_findings or {},
                        payment or {}, hidden_content or {}, caught,
                        allow_benign_duplicates=True, link_occ=link_occ,
                        brand_registry=brand_registry)
                soft_cov = tracker_coverage_soft
                if not soft_cov and vt_active and ascii_host(host_l) not in vt_clean_hosts:
                    soft_cov = "incomplete"
            opaque_wrapper_soft = bool(
                soft_link_cand
                and canonical_url_ok
                and not suspicious_tail
                and not has_sensitive_link_term
                and not cross_domain_reply
                and _verified_comparison(msg, authserv, require_header_from=False)
                and soft_cov == ""
                and not link_occ["truncated"]
                and not link_occ["incomplete"]
                and not link_occ["duplicate_conflicts"]
                and not abused_saas_hosts([link], extra_domains=extra_saas_domains or ())
                and not exact_parent_blocked
                and not hard_hits
                and not caught
                and not pi_link_threat
                and not _contradictory_claim(facts, brand_registry)
                and not _is_spoofed_tracker_host(host_l, href_dom)
                and "xn--" not in host_l
                and "xn--" not in ahost.lower()
            )
            if opaque_wrapper_soft:
                hits.append(f"linktekst {ahost} loopt via ondoorzichtige clickhost {host} (controle nodig)")
                signal_codes.add("opaque_click_wrapper")
                raise_to("opaque_click_wrapper", "review", hits[-1])
            else:
                hits.append(f"linktekst {ahost} wijst naar {host}")
                signal_codes.add("link_text_mismatch")
                mark_hard(f"linktekst {ahost} -> {host}")
                credible_link = True
                raise_to("link_text_mismatch", "suspicious", hits[-1], hard=True)
                _lm_before = len(link_mismatch_reasons)
                if foreign_brand:
                    link_mismatch_reasons.add("foreign_brand")
                if candidate and anchor_dom != sender_dom:
                    link_mismatch_reasons.add("known_esp_third_party")
                if len(_msg_opaque_mismatch_hosts) > 1:
                    link_mismatch_reasons.add("multi_tracker")
                if auth.get("dmarc") != "pass":
                    link_mismatch_reasons.add("dmarc_unverified")
                if has_sensitive_link_term:
                    link_mismatch_reasons.add("sensitive_term")
                if suspicious_tail:
                    link_mismatch_reasons.add("suspicious_tail")
                if cross_domain_reply:
                    link_mismatch_reasons.add("cross_domain_reply")
                if (
                    link_occ["truncated"]
                    or link_occ["incomplete"]
                    or soft_cov == "incomplete"
                    or strict_cov == "incomplete"
                    or tracker_coverage_soft == "incomplete"
                    or tracker_coverage_strict == "incomplete"
                ):
                    link_mismatch_reasons.add("coverage_incomplete")
                if is_href_shortener or is_multi_tenant_host(host_l):
                    link_mismatch_reasons.add("shortener_or_multitenant")
                if len(link_mismatch_reasons) == _lm_before:
                    link_mismatch_reasons.add("other_mismatch")
            if host_l and host_l not in link_mismatch_hosts:
                link_mismatch_hosts.append(host_l)
            raw_link_mismatches.append({
                "eligible": is_elig,
                "sender_domain": sender_dom,
                "href_host": host_l,
                "href_domain": href_dom,
                "anchor_domain": anchor_dom,
            })
        else:
            trace.check("link_text_mismatch", "skipped", "anchor_missing")

    # Host reputation alone only raises on credible, external detections.
    # Rejected votes stay out of rule hits and the model prompt.
    vt_context = []
    if not virustotal:
        trace.check("virustotal_malicious", "skipped", "input_unavailable")
    for vt in virustotal or ():
        vt_status = vt.get('status')
        if vt_status != 'ok':
            if _is_budget_deferred_vt(vt):
                trace.check("virustotal_malicious", "insufficient_evidence", "live_budget_deferred")
            else:
                outcome = "error" if vt_status in ("timeout", "api_error", "invalid") else "insufficient_evidence"
                trace.check("virustotal_malicious", outcome, "lookup_unavailable")
            continue
        malicious = vt.get('malicious', 0)
        suspicious = vt.get('suspicious', 0)
        if not (malicious or suspicious):
            trace.check("virustotal_malicious", "no_match", "no_detections")
            continue
        total = vt.get('total', 0)
        text = f"virustotal: {vt['host']} {malicious}/{total} malicious"
        if suspicious:
            text += f", {suspicious} suspicious"
        notes = []
        suppression = None
        if not credible_vt_count(malicious, total):
            notes.append(f"VT-telling onder drempel ({malicious}/{total}), geen bewijs")
        if same_vt_brand(facts['from_domain'], vt['host'], ownership_sets):
            suppression = "same_brand"
            notes.append('eigen merk-/infradomein, geen bewijs')
        if human_trusted((relation or {}).get('kind'), (relation or {}).get('kind_source')):
            suppression = "human_trusted"
            notes.append('expliciet vertrouwde relatie, alleen context')
        if notes:
            trace.check("virustotal_malicious", "suppressed" if suppression else "insufficient_evidence",
                        suppression or "below_threshold")
            vt_context.append(' — '.join((text, *notes)))
            continue
        hits.append(text)
        signal_codes.add("virustotal_malicious")
        raise_to("virustotal_malicious", 'suspicious', text, hard=True)
        mark_hard(text)
        vt_host = (vt.get("host") or "").strip(".").lower()
        credible_link |= any(safe_url_hostname(link["href"]) == vt_host for link in links)

    risky = risky_attachments(msg)
    if risky:
        # mime_types scores exactly these extensions (`bad_extensions`); ours only speaks alone.
        note_covered("risicobijlage " + ", ".join(risky[:3]), level="review",
                     display_text="Bijlage van een bestandstype dat extra controle vraagt",
                     code="risky_attachment")
    else:
        trace.check("risky_attachment", "no_match", "criteria_not_met")

    if body_analysis(msg)["divergent"]:
        # Observation-only: alert the model to strong multipart/alternative divergence without
        # raising the deterministic floor on its own.
        hits.append("MIME-afwijking: text/plain en text/html wijken sterk af (observatie)")
        signal_codes.add("mime_divergence")
        trace.check("mime_divergence", "triggered", "observation_only")
    else:
        trace.check("mime_divergence", "no_match", "criteria_not_met")

    # A conversation we already questioned may not quietly return to the inbox one reply at a
    # time (seen live: three mails from one sender, judged review / safe / review within three
    # minutes, because each mail was judged in isolation). Capped at `suspicious`: inheritance is
    # never allowed to reach the level that sends mail to Junk and trains rspamd — only the
    # mail's own evidence may do that.
    if thread_level >= ORDER["review"]:
        hits.append("eerdere mail in deze thread was al gemarkeerd")
        signal_codes.add("thread_previously_flagged")
        raise_to("thread_previously_flagged", "suspicious" if thread_level >= ORDER["phishing"] else "review", hits[-1])
    else:
        trace.check("thread_previously_flagged", "no_match", "criteria_not_met")

    # Novelty is a relationship observation even without a personal greeting.
    first_contact = (history_hits == 0 and sent_to == 0 and not novelty_ok
                     and facts["from_addr"] not in tuple(trusted)
                     and own_domain_status(facts["from_addr"], own_domain, auth) != "authenticated")
    new_sender = (bool(facts['from_addr']) and first_contact
                  and not ((relation or {}).get('in_n') or (relation or {}).get('out_n')))

    # --- the relation baseline (Fase D1) -------------------------------------------
    # THE FLOOR RULE, in force here: the baseline may only raise a floor, never lower
    # one. Relation facts enter as *observations* — text in `hits` that names the counter
    # it rests on — and none of them calls raise_to(). The only floor change is the dev
    # raise below, which only ever goes UP. There is no path from baseline data to
    # mark_hard(): `hard` and `hard_hits` are already computed above and nothing below
    # touches them, so no relation fact, however old or well-known the sender, can weaken
    # a hard signal. `relation is None` (no baseline configured, or it is down) skips
    # this whole block and the output is byte-identical to the pre-baseline behaviour.
    if relation is not None and 'counts' not in relation:
        in_n = int(relation.get("in_n") or 0)
        out_n = int(relation.get("out_n") or 0)
        if in_n or out_n:
            hits.append("bekend: " + reply_line(in_n, out_n, relation))
            first = relation.get("first_seen")
            if first is not None:
                hits.append(f"bekend sinds {first:%Y-%m} "
                            f"({relation.get('kind') or 'onbekend'})")
            latency = relation.get("reply_latency_h")
            if out_n and latency is not None:
                hits.append(f"antwoordde eerder binnen {float(latency):.1f} uur")
        if relation.get("dormant"):
            days = int(float(relation.get("days_since") or 0))
            hits.append(f"{days} dagen stil (relatie slapend)")
        shapes = relation.get("shapes_top") or []
        if shapes:
            seen = ", ".join(f"{s} ({n}x)" for s, n in shapes[:3])
            hits.append(f"vormen eerder van deze afzender: {seen}")
        twin = relation.get("twin")
        if twin:
            hits.append(f"lijkt het meest op eerder contact van {twin['addr']} "
                        f"(cosinus {twin['cosine']:.2f})")
    rel_kind = (relation or {}).get("kind") if relation is not None else None
    rel_source = (relation or {}).get("kind_source") if relation is not None else None
    is_human_trusted = human_trusted(rel_kind, rel_source)
    if relation is not None and human_blocked(rel_kind, rel_source):
        # A raise, never a lowering, never hard: suspicious + an alert that
        # names the sender. policy.decide will not route this to Junk on this
        # fact alone, and nothing here calls rspamd.
        hits.insert(0, blocked_notice(relation.get("addr") or facts.get("from_addr") or ""))
        signal_codes.add("human_blocked")
        raise_to("human_blocked", "suspicious", hits[0])
    elif relation is None:
        trace.check("human_blocked", "insufficient_evidence", "baseline_missing", baseline="absent")
    else:
        trace.check("human_blocked", "no_match", "criteria_not_met")
    if dev and 'counts' not in (relation or {}):
        # A deviation is ALWAYS visible, and a raising one is a raise — even for
        # the best-known supplier, and even for our own domain.
        status = own_domain_status(facts["from_addr"], own_domain, auth)
        raising = raising_devs(dev, relation, kind=rel_kind, kind_source=rel_source)
        shape_mark = ('nieuwe_vorm' in raising and benign_shape
                      and not (status and own_domain_floor_recent))
        if shape_mark:
            raising = tuple(kind for kind in raising if kind != 'nieuwe_vorm')
            display['shape_mark'] = True
            trace.check("sender_deviation", "suppressed", "benign_shape", signals=["nieuwe_vorm"])
        candidates = [k for k in RAISING_DEVS if k in tuple(dev)]
        for kind in candidates:
            hits.append(DEV_TEXTS[kind])
            signal_codes.add(kind)
        if shape_mark:
            hits.append('Vormafwijking zonder nieuwe risicosignalen — alleen kleurmarkering')
        for kind in tuple(dev):
            if kind not in RAISING_DEVS and kind in DEV_TEXTS:
                hits.append(DEV_TEXTS[kind])
                signal_codes.add(kind)
        unknown = [k for k in tuple(dev) if k not in DEV_TEXTS]
        if unknown:
            hits.append("afwijkend gedrag: " + ", ".join(unknown))
        suppressed = bool(status and raising and own_domain_floor_recent)
        if status and raising and not suppressed:
            detail = ", ".join(DEV_TEXTS[k] for k in raising if k in DEV_TEXTS)
            hits.insert(0, f"eigen domein, wijkt af: {detail}")
            signal_codes.add("own_domain_deviation")
        if raising and not suppressed:
            current_shape, intent = live_shape(msg, facts["from_addr"], facts["registrable_domain"])
            hosts = link_hosts(safe_url_hostname(link["href"]) for link in links)
            observed = [DEV_TEXTS[k] for k in raising]
            reasons = []
            for kind in raising:
                delta = deviation_delta(kind, current_shape, intent, relation or {}, hosts)
                reasons.append(DEV_TEXTS[kind] + (f" — {delta}" if delta else ""))
            raise_to("sender_deviation", "review", *reasons, observed=[*observed, *([hits[0]] if status else [])],
                     signals=raising, baseline="changed")
        elif suppressed:
            trace.check("sender_deviation", "suppressed", "recent_own_domain_floor", signals=raising)
        elif not shape_mark:
            signal_trace.deviation_not_raised(candidates, is_human_trusted)
    elif relation is None:
        trace.check("sender_deviation", "insufficient_evidence", "baseline_missing", baseline="absent")
    elif 'counts' in relation:
        trace.check("sender_deviation", "skipped", "counts_only")
    else:
        trace.check("sender_deviation", "no_match", "no_deviation_reported")

    # Independent of shape, reputation, human trust and own-domain time windows.
    if payment and payment.get('changed'):
        hits.insert(0, 'IBAN-afwijking: ' + payment['explanation'])
        signal_codes.add("payment_iban_changed")
        raise_to("payment_iban_changed", "review", hits[0], baseline="changed")
    else:
        signal_trace.payment_not_raised(payment)

    # Wave 3A: pull-only local public threat intelligence (disposable sender & exact-host OpenPhish).
    if public_intel:
        from . import public_intel as _public_intel
        pi_cls = _public_intel.classify_public_intel(public_intel)
        is_trusted = facts["from_addr"] in tuple(trusted) or is_human_trusted
        disposable = public_intel.get("disposable_sender")
        if disposable and not is_trusted:
            d_dom = pi_cls["disposable_domain"] or facts.get("registrable_domain") or "?"
            hits.append(f"wegwerp-e-maildomein ({d_dom})")
            signal_codes.add("disposable_email")
            raise_to("disposable_email", "review", hits[-1])
        elif disposable:
            trace.check("disposable_email", "suppressed", "trusted_sender")
        elif disposable is False:
            trace.check("disposable_email", "no_match", "no_detection_reported")
        else:
            trace.check("disposable_email", "insufficient_evidence", "input_unavailable")

        exact_matches = pi_cls["exact_url_matches"]
        exact_hosts = pi_cls["exact_url_hosts"]
        exact_host_set = set(exact_hosts)
        if exact_matches:
            for item in exact_matches[:3]:
                host = item["host"]
                signal_codes.add("public_intel_url_exact")
                hit_msg = f"bekende phishing-URL (OpenPhish: {host})"
                hits.insert(0, hit_msg)
                mark_hard(hit_msg)
                raise_to("public_intel_url_exact", "phishing", hit_msg, hard=True)
        elif public_intel.get("exact_url_matches") is None:
            trace.check("public_intel_url_exact", "insufficient_evidence", "input_unavailable")
        else:
            trace.check("public_intel_url_exact", "no_match", "no_detection_reported")

        phish_hosts = public_intel.get("openphish_hosts")
        if phish_hosts is None:
            trace.check("openphish_host", "insufficient_evidence", "input_unavailable")
        elif not phish_hosts:
            trace.check("openphish_host", "no_match", "no_detection_reported")
        else:
            if any(
                (isinstance(e, Mapping) and not str(e.get("host") or "").strip())
                or (isinstance(e, str) and not e.strip())
                for e in phish_hosts
            ):
                trace.check("openphish_host", "insufficient_evidence", "host_missing")
            # Score every match before applying the 3-entry display cap. In v2026.12.25+,
            # single-feed bare host hits route to Level-1 `review` (Stage-2 clearable only
            # with host-specific destination-link grounding); exact URL matches above stay Level 3.
            dedicated_hosts = [h for h in pi_cls["dedicated_hosts"] if h not in exact_host_set]
            mt_hosts = [h for h in pi_cls["multi_tenant_hosts"] if h not in exact_host_set]
            displayed = 0
            for host in dedicated_hosts[:3]:
                signal_codes.add("openphish_host")
                hits.append(f"bekend phishing-domein in publieke lijst (OpenPhish: {host}; controle nodig)")
                raise_to("openphish_host", "review", hits[-1])
                displayed += 1
            remaining_slots = max(0, 3 - displayed)
            for host in mt_hosts[:remaining_slots]:
                signal_codes.add("openphish_multi_tenant_host")
                hits.append(f"bekend phishing-adres op gedeeld platform (OpenPhish: {host})")
                raise_to("openphish_multi_tenant_host", "review", hits[-1])
            if mt_hosts and remaining_slots == 0:
                signal_codes.add("openphish_multi_tenant_host")
                raise_to(
                    "openphish_multi_tenant_host",
                    "review",
                    f"bekend phishing-adres op gedeeld platform (OpenPhish: {mt_hosts[0]})",
                )
        if pi_cls["unclassified_legacy"]:
            hits.append("publieke dreigingslijst-treffer (controle nodig)")
            signal_codes.add("public_intel_match")
            raise_to("public_intel_match", "review", hits[-1])
    else:
        trace.check("disposable_email", "skipped", "input_unavailable")
        trace.check("public_intel_url_exact", "skipped", "input_unavailable")
        trace.check("openphish_host", "skipped", "input_unavailable")

    # Wave 3B Rank 6: infrastructure or language drift on an established contact (observation feeding AI + Doubt Gate).
    infra_changed = infra_drift and infra_drift.get("drifted")
    if infra_changed:
        detail = infra_drift.get("summary") or "onbekende verzendinfrastructuur of taalwissel"
        hits.append(f"infrastructuur-/taalafwijking: {detail}")
        signal_codes.add("infra_tone_drift")
        trace.check("infra_tone_drift", "triggered", "observation_only", baseline="changed")
    elif infra_changed is False:
        trace.check("infra_tone_drift", "no_match", "no_deviation_reported", baseline="unknown")
    else:
        trace.check("infra_tone_drift", "skipped", "input_unavailable")

    # Wave 3B Rank 9 + First-party QR exception: QR-code link extracted inside offline sandbox.
    qr_hosts_external: list[str] = []
    qr_hosts_first_party: list[str] = []
    if qr_hosts:
        unique_qr = sorted({str(h).strip().lower() for h in qr_hosts if h and str(h).strip()})
        if unique_qr:
            if sender_owners is None:
                sender_owners = brand_owners(facts['from_domain'], ownership_sets, exclusive=True)
            openphish_set = {
                str(e.get("host") or "").strip().lower()
                for e in (
                    list((public_intel or {}).get("openphish_hosts") or ())
                    + list((public_intel or {}).get("exact_url_matches") or ())
                )
                if isinstance(e, Mapping) and e.get("host")
            }
            vt_bad_set = {
                str(v.get("host") or "").strip().lower()
                for v in (virustotal or ())
                if isinstance(v, dict) and v.get("status") == "ok"
                and (v.get("malicious") or v.get("suspicious")) and v.get("host")
            }
            for qh in unique_qr:
                qh_ascii = ascii_host(qh) or qh
                lk_hit = lookalike(qh_ascii, brand_domains) or lookalike(qh, brand_domains)
                if lk_hit:
                    signal_codes.add("qr_lookalike_domain")
                    hard_msg = f"QR-code lookalike-domein ({qh_ascii} lijkt op {lk_hit})"
                    mark_hard(hard_msg)
                    raise_to("qr_lookalike_domain", "suspicious", hard_msg, hard=True)
                if "xn--" in qh_ascii or "xn--" in qh:
                    signal_codes.add("qr_punycode_domain")
                    hard_msg = f"QR-code punycode-domein ({qh_ascii})"
                    mark_hard(hard_msg)
                    raise_to("qr_punycode_domain", "suspicious", hard_msg, hard=True)
                if _qr_host_first_party(
                    qh_ascii,
                    sender_domain=facts["from_domain"],
                    sender_owners=sender_owners,
                    ownership_sets=ownership_sets,
                    auth=auth,
                    lk_hit=lk_hit,
                    openphish_hosts=openphish_set,
                    vt_bad_hosts=vt_bad_set,
                ):
                    qr_hosts_first_party.append(qh_ascii)
                else:
                    qr_hosts_external.append(qh_ascii)
            if qr_hosts_external:
                hits.append("QR-code met externe link in bijlage/afbeelding: " + ", ".join(qr_hosts_external[:3]))
                signal_codes.add("qr_link")
                raise_to("qr_link", "review", hits[-1])
            elif qr_hosts_first_party:
                trace.check("qr_link", "suppressed", "first_party")
                hits.append("QR-code naar eigen domein in bijlage/afbeelding: "
                            + ", ".join(qr_hosts_first_party[:3]) + " (normaal)")
    else:
        trace.check("qr_link", "skipped", "host_missing")

    is_own_auth = own_domain_status(facts["from_addr"], own_domain, auth) == "authenticated"
    bulk_val = bulk_reason(msg)
    trusted_bulk = bool(bulk_val and bulk_suppression_authenticated(auth))

    # Wave 3B: Cross-domain custom Reply-To contextual observation (never activates freemail veto).
    _rt_raw_dom = (facts.get("reply_domain") or "").strip().lower().rstrip(".")
    _rt_valid_host = bool(
        _rt_raw_dom
        and len(_rt_raw_dom) <= 253
        and re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+",
            _rt_raw_dom,
        )
    )
    _rt_reg = registrable_domain(_rt_raw_dom) if _rt_valid_host else ""
    _from_reg_rt = (facts.get("registrable_domain") or "").strip().lower().rstrip(".")
    if (
        facts.get("reply_to")
        and _rt_reg
        and _from_reg_rt
        and _rt_reg != _from_reg_rt
        and _rt_raw_dom not in FREEMAIL_REPLY_DOMAINS
        and _rt_reg not in FREEMAIL_REPLY_DOMAINS
    ):
        _same_owner_rt = any(
            _from_reg_rt in doms and _rt_reg in doms
            for doms in (sets or {}).values()
        )
        _sister_pairs_rt = {
            (str(s).strip().lower(), str(d).strip().lower())
            for s, d in (trusted_sister_domains or ())
            if s and d
        }
        _trusted_sister_rt = (
            (_from_reg_rt, _rt_reg) in _sister_pairs_rt
            or (_rt_reg, _from_reg_rt) in _sister_pairs_rt
        )
        _prior_rt_doms = {
            registrable_domain(str(d).strip().lower()) or str(d).strip().lower()
            for d in (
                (thread_pivot or {}).get("prior_reply_to_domains")
                or (thread_pivot or {}).get("reply_to_domains")
                or ()
            )
            if d
        }
        _known_route_rt = _rt_reg in _prior_rt_doms or _rt_raw_dom in _prior_rt_doms
        if is_local_mail or is_own_auth:
            trace.check("cross_domain_reply_to", "suppressed", "own_authenticated")
        elif trusted_bulk:
            trace.check("cross_domain_reply_to", "suppressed", "bulk_mail")
        elif is_human_trusted:
            trace.check("cross_domain_reply_to", "suppressed", "human_trusted")
        elif _same_owner_rt:
            trace.check("cross_domain_reply_to", "suppressed", "same_brand")
        elif _trusted_sister_rt:
            trace.check("cross_domain_reply_to", "suppressed", "trusted_sister_domain")
        elif _known_route_rt:
            trace.check("cross_domain_reply_to", "suppressed", "known_hosts")
        else:
            hits.append(f"Reply-To op ander domein ({_rt_reg}), anders dan From")
            signal_codes.add("cross_domain_reply_to")
            trace.check("cross_domain_reply_to", "triggered", "observation_only")
    else:
        trace.check("cross_domain_reply_to", "no_match", "criteria_not_met")

    # Phase 1: Hidden HTML / zero-width / prompt-injection signals (monotonic).
    if isinstance(hidden_content, Mapping):
        if hidden_content.get("prompt_injection"):
            hc_reasons = hidden_content.get("reasons") or ()
            detail = "; ".join(str(r) for r in hc_reasons[:2]) if hc_reasons else "instructie-override of delimiter-smokkel"
            hard_msg = f"vermoedelijke prompt-injectie in mailinhoud ({detail})"
            hits.insert(0, hard_msg)
            signal_codes.add("prompt_injection_suspected")
            mark_hard(hard_msg)
            raise_to("prompt_injection_suspected", "suspicious", hard_msg, hard=True)
        else:
            trace.check("prompt_injection_suspected", "no_match", "criteria_not_met")
            hidden = hidden_content.get("hidden_text") or hidden_content.get("zero_width")
            if hidden and not trusted_bulk and not is_human_trusted and not is_own_auth:
                hc_parts: list[str] = []
                if hidden_content.get("hidden_text"):
                    hc_parts.append("verborgen HTML-tekst")
                if hidden_content.get("zero_width"):
                    hc_parts.append("onzichtbare/BiDi-tekens")
                hc_msg = "verborgen inhoud gedetecteerd: " + " en ".join(hc_parts)
                hits.append(hc_msg)
                signal_codes.add("hidden_html_text")
                hc_reasons_raw = hidden_content.get("reasons") or ()
                is_bidi_override = bool(
                    hidden_content.get("bidi_override")
                    or any("bidi override" in str(r).lower() for r in hc_reasons_raw)
                )
                if is_bidi_override:
                    raise_to("hidden_html_text", "review", hc_msg)
                else:
                    trace.check("hidden_html_text", "triggered", "observation_only")
            elif hidden:
                signal_trace.soft_suppressed("hidden_html_text", trusted_bulk, is_human_trusted)
            else:
                trace.check("hidden_html_text", "no_match", "criteria_not_met")
    else:
        trace.check("prompt_injection_suspected", "skipped", "input_unavailable")

    maturity_tier = (
        str(identity_ctx["maturity_tier"])
        if isinstance(identity_ctx, Mapping) and identity_ctx.get("maturity_tier")
        else None
    )

    # Phase 1: Personal display-name impersonation & vendor cousin-domain lookalike.
    if isinstance(identity_ctx, Mapping):
        sender_reg_id = facts["registrable_domain"]
        sender_shared = is_shared_sender_domain(sender_reg_id) if sender_reg_id else True
        sender_stats = (
            identity_ctx.get("sender_domain_stats")
            if isinstance(identity_ctx.get("sender_domain_stats"), Mapping)
            else {}
        )
        sender_dom_in_n = int(sender_stats.get("in_n") or 0)
        sender_dom_in_junk = int(sender_stats.get("in_junk") or 0)
        sender_dom_days = float(sender_stats.get("established_days") or 0.0)
        sender_dom_mature = bool(sender_stats.get("has_mature_two_way"))
        sender_dom_established = bool(
            sender_reg_id
            and auth.get("dmarc") == "pass"
            and not facts["freemail"]
            and not sender_shared
            and sender_dom_in_junk == 0
            and (sender_dom_mature or (sender_dom_in_n >= 3 and sender_dom_days >= 14.0))
        )

        rel_in_junk = int((relation or {}).get("in_junk") or 0) if isinstance(relation, Mapping) else 0
        sender_in_junk = max(rel_in_junk, int(identity_ctx.get("sender_in_junk") or 0))
        sender_dn_norm = str(identity_ctx.get("sender_display_name_norm") or "").strip().lower()
        curr_dn_norm = str(identity_ctx.get("display_name_norm") or "").strip().lower()
        if sender_dn_norm and not curr_dn_norm and facts.get("display_name"):
            from .conversation import normalize_display_name
            curr_dn_norm = normalize_display_name(facts["display_name"])
        # An already-established mature two-way address (unambiguous single-From with
        # aligned DMARC pass, never junked, not human-blocked, and with no contradicting
        # prior display name) is a known multi-address contact, not an impersonator.
        is_mature_known_sender = bool(
            maturity_tier == "mature_two_way"
            and verified_single_from_dmarc_pass(msg, authserv)
            and sender_in_junk == 0
            and not human_blocked(rel_kind, rel_source)
            and not bool(identity_ctx.get("sender_human_blocked"))
            and (not sender_dn_norm or (curr_dn_norm and sender_dn_norm == curr_dn_norm))
        )

        collisions = identity_ctx.get("display_name_collisions") or ()
        if collisions and not is_own_auth and not is_human_trusted and not is_mature_known_sender:
            if sender_owners is None:
                sender_owners = brand_owners(facts["from_domain"], ownership_sets, exclusive=True)
            matched_col_dom = ""
            for col in collisions:
                if not isinstance(col, Mapping):
                    continue
                col_dom = str(col.get("registrable_domain") or "").strip().lower()
                if not col_dom and col.get("addr") and "@" in str(col["addr"]):
                    col_dom = registrable_domain(str(col["addr"]).rsplit("@", 1)[-1])
                if not col_dom or col_dom == facts["registrable_domain"]:
                    continue
                if len(sender_owners) == 1 and brand_owners(col_dom, ownership_sets, exclusive=True) == sender_owners:
                    continue
                if auth.get("dmarc") == "pass" and (facts["registrable_domain"], col_dom) in trusted_sister_set:
                    continue
                matched_col_dom = col_dom
                break
            if matched_col_dom:
                sender_label = facts["registrable_domain"] or facts["from_domain"] or "?"
                imp_msg = (
                    f"displaynaam komt overeen met bekend contact op {matched_col_dom}, "
                    f"maar mail komt van {sender_label}"
                )
                hits.append(imp_msg)
                signal_codes.add("personal_display_impersonation")
                sender_mailbox_shared = is_shared_mailbox_domain(facts["from_domain"])
                if (facts["freemail"]
                        or not _verified_comparison(msg, authserv, require_header_from=False)
                        or sender_shared
                        or sender_mailbox_shared
                        or "xn--" in (facts["from_domain"] or "").lower()):
                    mark_hard(f"displaynaam-impersonatie van contact op {matched_col_dom}")
                    raise_to("personal_display_impersonation", "suspicious", imp_msg, hard=True)
                else:
                    raise_to("personal_display_impersonation", "review", imp_msg)
            else:
                trace.check("personal_display_impersonation", "suppressed", "no_eligible_collision")
        elif collisions:
            trace.check("personal_display_impersonation", "suppressed",
                        "own_authenticated" if is_own_auth else
                        "human_trusted" if is_human_trusted else "mature_known_sender")
        elif not curr_dn_norm:
            trace.check("personal_display_impersonation", "insufficient_evidence", "display_name_missing")
        else:
            trace.check("personal_display_impersonation", "no_match", "no_collision_reported")

        raw_vendor_doms = identity_ctx.get("personal_vendor_domains") or ()
        vendor_doms = tuple(sorted({
            registrable_domain(str(d))
            for d in raw_vendor_doms
            if d and registrable_domain(str(d))
            and not (auth.get("dmarc") == "pass" and (facts["registrable_domain"], registrable_domain(str(d))) in trusted_sister_set)
        }))
        if (vendor_doms and facts["registrable_domain"]
                and not facts["freemail"]
                and not auth_shared_mailbox
                and not sender_shared
                and not verified_apple_relay
                and not is_human_trusted
                and not sender_dom_established):
            vlk_detail = lookalike_detail(facts["from_domain"], vendor_doms, personal_vendor=True)
            vlk = vlk_detail[0] if vlk_detail is not None else None
            vlk_kind = vlk_detail[1] if vlk_detail is not None else ""
            if vlk and not same_vt_brand(facts["from_domain"], vlk, ownership_sets):
                vlk_msg = f"lookalike van bekend contactdomein ({facts['registrable_domain']} lijkt op {vlk})"
                hits.append(vlk_msg)
                signal_codes.add("personal_domain_lookalike")
                provider_collision_slds = {
                    registrable_domain(p).split(".", 1)[0]
                    for p, _ in fp_domains.PROVIDER_COLLISIONS
                    if p
                }
                sender_sld = (facts["registrable_domain"] or "").split(".", 1)[0]
                if (_verified_comparison(msg, authserv, require_header_from=False)
                        and not facts["freemail"]
                        and not sender_shared
                        and not is_shared_mailbox_domain(facts["from_domain"])
                        and sender_sld not in provider_collision_slds
                        and vlk_kind in ("exact_sld", "dist2")
                        and not _is_visual_confusable_lookalike(facts["from_domain"], vlk)):
                    raise_to("personal_domain_lookalike", "review", vlk_msg)
                else:
                    mark_hard(vlk_msg)
                    raise_to("personal_domain_lookalike", "suspicious", vlk_msg, hard=True)
                sender_dom = facts["registrable_domain"]
                if (auth.get("dmarc") == "pass"
                        and not facts["freemail"]
                        and not sender_shared
                        and not lk
                        and not verified_apple_relay
                        and _is_public_registrable_domain(sender_dom)
                        and _is_public_registrable_domain(vlk)
                        and sender_dom != vlk):
                    raw_sister_candidates.append({
                        "sender_domain": sender_dom,
                        "related_domain": vlk,
                    })
            elif vlk:
                trace.check("personal_domain_lookalike", "suppressed", "same_brand")
            else:
                trace.check("personal_domain_lookalike", "no_match", "criteria_not_met")
        elif not raw_vendor_doms:
            trace.check("personal_domain_lookalike", "insufficient_evidence", "baseline_missing", baseline="absent")
        elif not vendor_doms:
            trace.check("personal_domain_lookalike", "skipped", "no_eligible_domains")
        else:
            trace.check("personal_domain_lookalike", "skipped",
                        "human_trusted" if is_human_trusted else
                        "established_domain" if sender_dom_established else "sender_ineligible")
    else:
        trace.check("personal_display_impersonation", "skipped", "input_unavailable")
        trace.check("personal_domain_lookalike", "skipped", "input_unavailable")

    # Phase 1 + v2: Thread structural pivots (Cc drop / partial Cc drop / dormant revival / participant shift / channel shift).
    if isinstance(thread_pivot, Mapping):
        thread_known = thread_pivot.get("known_thread")
        if thread_known is False:
            trace.check("thread_changes", "insufficient_evidence", "baseline_missing", baseline="absent")
        if thread_pivot.get("cc_drop"):
            dropped = [str(c) for c in (thread_pivot.get("dropped_cc") or ()) if c]
            detail = (
                thread_pivot.get("cc_drop_summary")
                or (f"CC-deelnemers weggevallen ({', '.join(dropped[:3])})" if dropped
                    else "CC-deelnemers weggevallen uit lopende thread")
            )
            cc_msg = f"thread-afwijking: {detail}"
            hits.append(cc_msg)
            signal_codes.add("thread_cc_drop")
            raise_to("thread_cc_drop", "review", cc_msg, baseline="changed")
        elif thread_known and "cc_drop" in thread_pivot:
            trace.check("thread_cc_drop", "no_match", "criteria_not_met", baseline="established")
        if thread_pivot.get("partial_cc_drop"):
            p_dropped = [str(c) for c in (thread_pivot.get("partial_dropped_cc") or ()) if c]
            p_detail = (
                f"CC-deelnemers deels weggevallen ({', '.join(p_dropped[:3])}) bij gevoelige vraag"
                if p_dropped else "CC-deelnemers deels weggevallen bij gevoelige vraag"
            )
            pcc_msg = f"thread-afwijking: {p_detail}"
            hits.append(pcc_msg)
            signal_codes.add("thread_partial_cc_drop")
            raise_to("thread_partial_cc_drop", "review", pcc_msg, baseline="changed")
        elif thread_known and "partial_cc_drop" in thread_pivot:
            trace.check("thread_partial_cc_drop", "no_match", "criteria_not_met", baseline="established")
        if thread_pivot.get("dormant_revival"):
            days_int = int(round(float(thread_pivot.get("dormant_days") or 0.0)))
            dr_msg = f"thread-afwijking: slapende thread heropend na {days_int} dagen met link, bijlage of gevoelige vraag"
            hits.append(dr_msg)
            signal_codes.add("thread_dormant_revival")
            raise_to("thread_dormant_revival", "review", dr_msg, baseline="changed")
        elif thread_known and "dormant_revival" in thread_pivot:
            trace.check("thread_dormant_revival", "no_match", "criteria_not_met", baseline="established")
        if thread_pivot.get("participant_shift"):
            detail = (
                thread_pivot.get("participant_shift_summary")
                or thread_pivot.get("shift_detail")
                or "onbekende afzender of domeinwissel in bestaande thread"
            )
            ps_msg = f"thread-afwijking: {detail}"
            hits.append(ps_msg)
            signal_codes.add("thread_participant_shift")
            raise_to("thread_participant_shift", "review", ps_msg, baseline="changed")
        elif thread_known and "participant_shift" in thread_pivot:
            trace.check("thread_participant_shift", "no_match", "criteria_not_met", baseline="established")
        if thread_pivot.get("thread_channel_shift"):
            hits.append("thread-observatie: eerste link of bijlage in voorheen puur tekstuele thread")
            signal_codes.add("thread_channel_shift")
            trace.check("thread_channel_shift", "triggered", "observation_only", baseline="changed")
        elif thread_known and "thread_channel_shift" in thread_pivot:
            trace.check("thread_channel_shift", "no_match", "criteria_not_met", baseline="established")
    else:
        trace.check("thread_changes", "skipped", "input_unavailable")

    # Phase 1: Per-sender style drift (observation feeding AI, composite_drift, and Doubt Gate).
    if isinstance(style_drift, Mapping) and style_drift.get("drifted"):
        detail = style_drift.get("summary") or "stijl- of opmaakafwijking ten opzichte van eerdere mails van deze afzender"
        sd_msg = f"stijlafwijking afzender: {detail}"
        hits.append(sd_msg)
        signal_codes.add("sender_style_drift")
        trace.check("sender_style_drift", "triggered", "observation_only", baseline="changed")
    else:
        signal_trace.style_not_raised(style_drift)

    # Phase 4: Deep offline sandbox findings (PDF URI annotations, SVG scripts/links, ICS links, Office remote templates, OCR).
    att_findings = attachment_findings if isinstance(attachment_findings, Mapping) else {}
    att_active = [
        item for item in (att_findings.get("active_content") or ())
        if isinstance(item, Mapping)
    ]
    if att_active:
        kinds_str = ", ".join(
            f"{str(a.get('kind') or 'file')}({','.join(str(r) for r in (a.get('reasons') or ())[:2])})"
            for a in att_active[:3]
        )
        msg_active = f"actieve of schadelijke inhoud in bijlage: {kinds_str}"
        hits.append(msg_active)
        mark_hard(msg_active)
        signal_codes.add("weaponized_attachment_active_content")
        raise_to("weaponized_attachment_active_content", "suspicious", msg_active, hard=True)
    elif "active_content" in att_findings:
        trace.check("weaponized_attachment_active_content", "no_match", "no_detection_reported")
    else:
        trace.check("weaponized_attachment_active_content", "skipped", "input_unavailable")

    sender_reg = facts["registrable_domain"]
    att_link_hosts_ext: list[str] = []
    att_link_hosts_first_party: list[str] = []
    att_link_kinds_ext: set[str] = set()
    att_link_suppressed_reasons: set[str] = set()
    att_sender_auth_ok = bool(
        sender_reg
        and not facts["freemail"]
        and not is_shared_sender_domain(sender_reg, brand_registry=brand_registry)
        and not is_shared_mailbox_domain(facts["from_domain"], brand_registry=brand_registry)
        and not lk
        and not verified_apple_relay
        and _verified_comparison(msg, authserv, require_header_from=False)
    )
    known_att_link_doms = {
        registrable_domain(str(d).strip(".").lower()) or str(d).strip(".").lower()
        for d in (*(sender_known_link_domains or ()), *(domain_known_link_domains or ()))
        if str(d or "").strip(".")
    }
    if sender_owners is None and att_sender_auth_ok:
        sender_owners = brand_owners(facts["from_domain"], ownership_sets, exclusive=True)

    def _att_host_suppressed_reason(h_clean: str, h_reg: str) -> str:
        if not att_sender_auth_ok or not h_reg:
            return ""
        h_ascii = ascii_host(h_clean)
        if (
            not h_clean.isascii()
            or h_ascii is None
            or "xn--" in h_clean
            or "xn--" in h_ascii
            or _is_any_shortener(h_clean, brand_registry)
            or abused_saas_hosts([h_ascii], extra_domains=extra_saas_domains or ())
            or lookalike(h_ascii, tuple(brand_domains))
        ):
            return ""
        if sender_owners and len(sender_owners) == 1 and brand_owners(h_ascii, ownership_sets, exclusive=True) == sender_owners:
            return "same_brand"
        if (sender_reg, h_ascii) in trusted_lh_set or (sender_reg, h_reg) in trusted_sister_set:
            return "trusted_sister_domain"
        if h_reg in known_att_link_doms or h_ascii in known_att_link_doms:
            return "known_hosts"
        return ""

    _att_kind_keys = (
        ("pdf_uri_hosts", "pdf_uri_external"),
        ("svg_link_hosts", "svg_external_link"),
        ("ics_link_hosts", "ics_external_link"),
        ("office_link_hosts", "office_external_link"),
    )
    for field_key, code_name in _att_kind_keys:
        for raw_h in (att_findings.get(field_key) or ()):
            h_clean = str(raw_h or "").strip(".").lower()
            if not h_clean:
                continue
            h_reg = registrable_domain(h_clean)
            if sender_reg and h_reg == sender_reg:
                if h_clean not in att_link_hosts_first_party:
                    att_link_hosts_first_party.append(h_clean)
            elif (sup_reason := _att_host_suppressed_reason(h_clean, h_reg)):
                att_link_suppressed_reasons.add(sup_reason)
                if h_clean not in att_link_hosts_first_party:
                    att_link_hosts_first_party.append(h_clean)
            else:
                if h_clean not in att_link_hosts_ext:
                    att_link_hosts_ext.append(h_clean)
                att_link_kinds_ext.add(code_name)
    has_untyped_att_link = False
    for raw_h in (att_findings.get("link_hosts") or ()):
        h_clean = str(raw_h or "").strip(".").lower()
        if not h_clean or h_clean in att_link_hosts_ext or h_clean in att_link_hosts_first_party:
            continue
        h_reg = registrable_domain(h_clean)
        if sender_reg and h_reg == sender_reg:
            att_link_hosts_first_party.append(h_clean)
        elif (sup_reason := _att_host_suppressed_reason(h_clean, h_reg)):
            att_link_suppressed_reasons.add(sup_reason)
            att_link_hosts_first_party.append(h_clean)
        else:
            att_link_hosts_ext.append(h_clean)
            has_untyped_att_link = True

    # Per-document PDF/OCR prompt-injection directives stay strictly hard (same invariant as body/HTML).
    if att_findings.get("prompt_injection_suspected"):
        doc_pi = [str(r) for r in (att_findings.get("prompt_injection_reasons") or ())[:2] if r]
        pi_detail = "; ".join(doc_pi) if doc_pi else "instructie-override of delimiter-smokkel in bijlage"
        hard_pi_msg = f"vermoedelijke prompt-injectie in bijlagetekst ({pi_detail})"
        hits.insert(0, hard_pi_msg)
        signal_codes.add("prompt_injection_suspected")
        mark_hard(hard_pi_msg)
        raise_to("prompt_injection_suspected", "suspicious", hard_pi_msg, hard=True)

    # Offline Tesseract OCR hosts from images / scanned PDFs.
    ocr_hosts_external: list[str] = []
    ocr_lookalike_domains: list[str] = []
    for raw_h in (att_findings.get("ocr_link_hosts") or ()):
        h_raw = str(raw_h or "").strip(".").lower()
        if not h_raw:
            continue
        h_ascii = ascii_host(h_raw) or h_raw
        lk_ocr = lookalike(h_ascii, brand_domains) or lookalike(h_raw, brand_domains)
        if lk_ocr:
            if h_ascii not in ocr_lookalike_domains:
                ocr_lookalike_domains.append(h_ascii)
            signal_codes.add("ocr_lookalike_domain")
            hard_msg = f"OCR lookalike-domein in afbeelding/bijlage ({h_ascii} lijkt op {lk_ocr})"
            hits.append(hard_msg)
            mark_hard(hard_msg)
            raise_to("ocr_lookalike_domain", "suspicious", hard_msg, hard=True)
        elif "xn--" in h_ascii or "xn--" in h_raw:
            if h_ascii not in ocr_lookalike_domains:
                ocr_lookalike_domains.append(h_ascii)
            signal_codes.add("ocr_lookalike_domain")
            hard_msg = f"OCR punycode-domein in afbeelding/bijlage ({h_ascii})"
            hits.append(hard_msg)
            mark_hard(hard_msg)
            raise_to("ocr_lookalike_domain", "suspicious", hard_msg, hard=True)
        h_reg = registrable_domain(h_ascii)
        if not (sender_reg and h_reg == sender_reg):
            if h_ascii not in ocr_hosts_external:
                ocr_hosts_external.append(h_ascii)

    if ocr_hosts_external and not trusted_bulk and not is_human_trusted and not is_own_auth:
        ocr_msg = "externe link in afbeelding/gescande bijlage (OCR): " + ", ".join(ocr_hosts_external[:3])
        hits.append(ocr_msg)
        signal_codes.add("ocr_link_host")
        short_ocr = [h for h in ocr_hosts_external if _is_any_shortener(h, brand_registry)]
        if short_ocr:
            raise_to("ocr_link_host", "review", ocr_msg)
        else:
            trace.check("ocr_link_host", "triggered", "observation_only")
    elif ocr_hosts_external:
        signal_trace.soft_suppressed("ocr_link_host", trusted_bulk, is_human_trusted)
    elif att_findings.get("ocr_timed_out") or att_findings.get("budget_exceeded"):
        trace.check("ocr_link_host", "insufficient_evidence", "inspection_incomplete")
    elif att_findings.get("ocr_used"):
        trace.check("ocr_link_host", "no_match", "no_external_hosts")
    else:
        trace.check("ocr_link_host", "skipped", "input_unavailable")

    if att_link_hosts_ext and not trusted_bulk and not is_human_trusted and not is_own_auth:
        att_msg = "externe link in bijlage: " + ", ".join(att_link_hosts_ext[:3])
        hits.append(att_msg)
        signal_codes.add("attachment_external_link")
        for ck in sorted(att_link_kinds_ext):
            signal_codes.add(ck)
        short_att = [h for h in att_link_hosts_ext if _is_any_shortener(h, brand_registry)]
        pdf_rel_junk = int((relation or {}).get("in_junk") or 0) if isinstance(relation, Mapping) else 0
        pdf_id_junk = int(identity_ctx.get("sender_in_junk") or 0) if isinstance(identity_ctx, Mapping) else 0
        pdf_sender_blocked = bool(
            human_blocked(rel_kind, rel_source)
            or (isinstance(identity_ctx, Mapping) and identity_ctx.get("sender_human_blocked"))
        )
        established_two_way_pdf = bool(
            not short_att
            and not has_untyped_att_link
            and att_link_kinds_ext == {"pdf_uri_external"}
            and verified_single_from_dmarc_pass(msg, authserv)
            and max(pdf_rel_junk, pdf_id_junk) == 0
            and not pdf_sender_blocked
            and (
                maturity_tier == "mature_two_way"
                or (maturity_tier is None and sent_to >= 1 and history_hits >= 3)
            )
        )
        if established_two_way_pdf:
            trace.check("attachment_external_link", "triggered", "observation_only")
        else:
            raise_to("attachment_external_link", "review", att_msg)
        if short_att:
            sh_msg = "verkorte link in bijlage: " + ", ".join(short_att[:3])
            hits.append(sh_msg)
            raise_to("attachment_shortened_link", "review", sh_msg)
    elif att_link_hosts_ext:
        signal_trace.soft_suppressed("attachment_external_link", trusted_bulk, is_human_trusted)
    elif att_link_suppressed_reasons:
        trace.check("attachment_external_link", "suppressed", sorted(att_link_suppressed_reasons)[0])
    elif "link_hosts" in att_findings:
        trace.check("attachment_external_link", "no_match", "no_external_hosts")
    else:
        trace.check("attachment_external_link", "skipped", "input_unavailable")

    # Phase 1 + Phase 4: Abused SaaS hosting novelty (Links + QR hosts + attachment & OCR link hosts, excluding first-party & known).
    all_saas_links = extract_links(msg, max_links, include_plain=True)
    saas_raw = abused_saas_hosts(
        all_saas_links,
        list(qr_hosts or ()) + att_link_hosts_ext + ocr_hosts_external,
        extra_domains=extra_saas_domains or (),
    )
    saas_novel: list[str] = []
    if saas_raw and not trusted_bulk and not is_human_trusted and not is_own_auth:
        known_link_doms = {
            registrable_domain(str(d))
            for d in (*(sender_known_link_domains or ()), *(domain_known_link_domains or ()))
            if d and registrable_domain(str(d))
        }
        for sh in saas_raw:
            sh_reg = registrable_domain(sh)
            if sender_reg and sh_reg == sender_reg:
                continue
            if sh_reg in known_link_doms or sh in known_link_doms:
                continue
            saas_novel.append(sh)
        style_sample_n = int((style_drift or {}).get("sample_n") or 0) if isinstance(style_drift, Mapping) else 0
        if saas_novel and (
            first_contact
            or new_sender
            or maturity_tier in ("cold", "inbound_only", "fresh_two_way", "dormant")
            or style_sample_n >= 3
        ):
            hits.append("nieuw gedeeld SaaS-/bestandsplatform in link: " + ", ".join(saas_novel[:3]))
            signal_codes.add("abused_saas_novelty")
            raise_to("abused_saas_novelty", "review", hits[-1])
        elif saas_novel:
            trace.check("abused_saas_novelty", "suppressed", "sender_ineligible")
        else:
            trace.check("abused_saas_novelty", "no_match", "known_hosts")
    elif saas_raw:
        signal_trace.soft_suppressed("abused_saas_novelty", trusted_bulk, is_human_trusted)
    else:
        trace.check("abused_saas_novelty", "no_match", "criteria_not_met")

    # Phase 4 + v2: Declarative community tactic pack evaluation (soft signals only; ReDoS-free).
    community_tactic_hits: list[dict] = []
    if tactic_rules and not trusted_bulk and not is_human_trusted and not is_own_auth:
        from . import detection_packs as _dp
        att_exts = sorted({
            "." + (part.get_filename() or "").rsplit(".", 1)[-1].lower()
            for part in msg.walk()
            if not part.is_multipart() and part.get_filename() and "." in str(part.get_filename())
        })
        ext_link_present = bool(att_link_hosts_ext or qr_hosts_external or ocr_hosts_external or any(
            (h := safe_url_hostname(str(l.get("href") or "")))
            and registrable_domain(h) != sender_reg
            for l in all_saas_links
            if isinstance(l, Mapping) and l.get("href")
        ))
        body_text = body_analysis(msg, 4000).get("text") or ""
        ocr_snippet = str(att_findings.get("ocr_text_excerpt") or "")[:2000]
        if ocr_snippet:
            body_text = (body_text + "\n" + ocr_snippet)[:6000]
        matched_rules = _dp.evaluate_tactic_rules(
            tactic_rules,
            subject=facts.get("subject") or "",
            body=body_text,
            has_external_link=ext_link_present,
            abused_saas=saas_raw,
            attachment_exts=att_exts,
        )
        mature_vec_unlock = bool(
            maturity_tier == "mature_two_way"
            and (sender_ask_novel or saas_novel or att_link_hosts_ext or ocr_hosts_external)
        )
        if matched_rules and (
            first_contact
            or new_sender
            or maturity_tier in ("cold", "inbound_only", "fresh_two_way", "dormant")
            or mature_vec_unlock
        ):
            for mr in matched_rules[:3]:
                community_tactic_hits.append(mr)
                t_msg = f"bekend aanvalspatroon ({mr['id']}): {mr['description']}"
                hits.append(t_msg)
                signal_codes.add("community_tactic_match")
                raise_to("community_tactic_match", "review", t_msg)
        elif matched_rules:
            trace.check("community_tactic_match", "suppressed", "sender_ineligible")
        else:
            trace.check("community_tactic_match", "no_match", "criteria_not_met")
    elif tactic_rules:
        signal_trace.soft_suppressed("community_tactic_match", trusted_bulk, is_human_trusted)
    else:
        trace.check("community_tactic_match", "skipped", "input_unavailable")

    # Behavioral Profiling v2: Linkless callback phishing (TOAD) — soft review, zero raw phone storage.
    callback_hit_meta: dict | None = None
    callback_observed_meta: dict | None = None
    callback_matched = isinstance(callback_signals, Mapping) and callback_signals.get("matched")
    if isinstance(callback_signals, Mapping):
        cb_cues_all = [str(c)[:64] for c in (callback_signals.get("cue_hits") or ())[:6] if c]
        cb_phone_n = int(callback_signals.get("phone_count") or 0)
        cb_call_verb = bool(callback_signals.get("has_call_verb"))
        cb_lure = bool(
            callback_signals.get("lure_detected")
            if "lure_detected" in callback_signals
            else (cb_phone_n >= 1 and (len(cb_cues_all) >= 1 or cb_call_verb))
        )
        callback_observed_meta = {
            "matched": bool(callback_matched),
            "lure_detected": cb_lure,
            "zero_external_links": bool(callback_signals.get("zero_external_links")),
            "phone_count": cb_phone_n,
            "has_call_verb": cb_call_verb,
            "cue_hits": cb_cues_all,
            "suppressed_for_mature": False,
        }
    if (
        callback_matched
        and not trusted_bulk
        and not is_human_trusted
        and not is_own_auth
        and (
            first_contact
            or new_sender
            or maturity_tier in (None, "cold", "inbound_only", "fresh_two_way", "dormant")
        )
    ):
        cb_cues = [str(c) for c in (callback_signals.get("cue_hits") or ())[:4] if c]
        cb_msg = "vermoedelijke terugbel-phishing zonder externe links" + (
            f" ({', '.join(cb_cues[:3])})" if cb_cues else ""
        )
        hits.append(cb_msg)
        signal_codes.add("callback_phishing_candidate")
        raise_to("callback_phishing_candidate", "review", cb_msg)
        callback_hit_meta = {
            "matched": True,
            "zero_external_links": bool(callback_signals.get("zero_external_links")),
            "phone_count": int(callback_signals.get("phone_count") or 0),
            "cue_hits": cb_cues,
        }
    elif not isinstance(callback_signals, Mapping):
        trace.check("callback_phishing_candidate", "skipped", "input_unavailable")
    elif callback_matched:
        if callback_observed_meta is not None:
            callback_observed_meta["suppressed_for_mature"] = True
        trace.check("callback_phishing_candidate", "suppressed", "sender_ineligible")
    else:
        trace.check("callback_phishing_candidate", "no_match", "criteria_not_met")

    # Behavioral Profiling v2: Security/financial alert arriving during an active email-bombing flood.
    if flood_buried_alert:
        fb_msg = "beveiligings- of bankmelding tijdens actieve mailvloed"
        hits.append(fb_msg)
        signal_codes.add("flood_buried_alert_candidate")
        raise_to("flood_buried_alert_candidate", "review", fb_msg)
    else:
        trace.check("flood_buried_alert_candidate", "no_match", "no_detection_reported")

    # Behavioral Profiling v2: Composite weak behavioral drift (observation-only; Investigator-first).
    if isinstance(composite_drift, Mapping) and composite_drift.get("composite_triggered"):
        cues = [str(c) for c in (composite_drift.get("weak_cues") or ())[:4] if c]
        hits.append(f"gecombineerde gedragsafwijking (observatie): {', '.join(cues)}")
        signal_codes.add("composite_behavioral_drift")
        trace.check("composite_behavioral_drift", "triggered", "observation_only")
    elif isinstance(composite_drift, Mapping):
        trace.check("composite_behavioral_drift", "no_match", "no_deviation_reported", baseline="unknown")
    else:
        trace.check("composite_behavioral_drift", "skipped", "input_unavailable")

    for raw_ip_cand in (*(qr_hosts or ()), *(att_link_hosts_ext or ()), *(att_link_hosts_first_party or ())):
        _check_ip_literal(raw_ip_cand)
    if userinfo_hit:
        signal_codes.add("url_userinfo")
        hits.append(f"link met gebruikersnaam/@ in adresautoriteit ({userinfo_hit})")
        credible_link = True
        raise_to("url_userinfo", "review", hits[-1])
    elif links:
        trace.check("url_userinfo", "no_match", "criteria_not_met")
    else:
        trace.check("url_userinfo", "skipped", "no_links")
    if ip_host_hit:
        signal_codes.add("url_ip_host")
        hits.append(f"link gebruikt direct IP-adres ({ip_host_hit})")
        credible_link = True
        raise_to("url_ip_host", "review", hits[-1])
    elif ip_private_suppressed:
        trace.check(
            "url_ip_host",
            "suppressed",
            "local_mta_injected" if auth.get("local_mta_injected") else "own_authenticated",
        )
    elif links or qr_hosts or att_link_hosts_ext or att_link_hosts_first_party:
        trace.check("url_ip_host", "no_match", "criteria_not_met")
    else:
        trace.check("url_ip_host", "skipped", "no_links")

    # General structural sensor (v2026.12.21 §2.4): copied-newsletter hashbusting split.
    # 1..2 leading external links to domain A followed by >=5 trailing links >=60% to unrelated domain B.
    # Separates aligned auth (DMARC=pass or aligned DKIM=pass or own_auth) from explicit failure or missing auth.
    lead_split_meta: dict | None = None
    ordered_content_links = extract_ordered_content_links(
        msg, max(max_links, 100), skip_dsn_encapsulated=bool(is_dsn),
    )
    if ordered_content_links:
        ls_ordered = summarize_link_roles(
            ordered_content_links,
            from_domain=facts["from_domain"],
            ownership_sets=brand_registry,
        )
        split_cand = ls_ordered.get("lead_link_content_split") or {}
        if split_cand.get("detected"):
            aligned_auth = bool(
                auth.get("dmarc") == "pass"
                or auth.get("dkim_aligned") is True
                or is_own_auth
            )
            explicit_auth_fail = bool(
                auth.get("dmarc") == "fail"
                or auth.get("spf") == "fail"
                or auth.get("dkim") == "fail"
            )
            auth_state = "aligned" if aligned_auth else ("fail" if explicit_auth_fail else "missing")
            if not aligned_auth and not is_human_trusted:
                lead_dom = str(split_cand.get("lead_domain") or "")
                trail_dom = str(split_cand.get("trailing_domain") or "")
                trail_pct = int(round(float(split_cand.get("trailing_share") or 0.0) * 100))
                split_msg = (
                    f"afwijkende eerste link ({lead_dom}) boven gekopieerde externe linkgroep "
                    f"({trail_dom}, {trail_pct}%, auth={auth_state})"
                )
                hits.append(split_msg)
                signal_codes.add("lead_link_content_split")
                raise_to("lead_link_content_split", "review", split_msg)
                lead_split_meta = {
                    "lead_domain": lead_dom,
                    "lead_count": int(split_cand.get("lead_count") or 0),
                    "trailing_domain": trail_dom,
                    "trailing_count": int(split_cand.get("trailing_count") or 0),
                    "trailing_total": int(split_cand.get("trailing_total") or 0),
                    "trailing_share": float(split_cand.get("trailing_share") or 0.0),
                    "auth_state": auth_state,
                }
            else:
                trace.check(
                    "lead_link_content_split",
                    "suppressed",
                    "auth_passed" if aligned_auth else "human_trusted",
                )
        else:
            trace.check("lead_link_content_split", "no_match", "criteria_not_met")
    else:
        trace.check("lead_link_content_split", "skipped", "no_links")

    result = {**display, "relation_kind": rel_kind,
            "facts": facts, "auth": auth, "hits": hits, "hard_hits": hard_hits,
            "signal_codes": sorted(signal_codes),
            "hard": bool(hard_hits), "floor": floor, "covered": covered,
            "bulk": bulk_val, "trusted_bulk": trusted_bulk, "spam_score": score, "rspamd": ra,
            "rspamd_caught": caught,
            "history_hits": history_hits, "sent_to": sent_to,
            "first_contact": first_contact and personal_contact,
            "new_sender": new_sender,
            "credible_link": credible_link}
    if foreign_other_fails:
        result["foreign_dkim_fail_domains"] = foreign_other_fails[:3]
    if lead_split_meta is not None:
        result["lead_link_content_split"] = lead_split_meta
    if lookalike_soft_detail is not None:
        result["lookalike_soft_detail"] = lookalike_soft_detail
    if "freemail_reply_to" in signal_codes and independent_reply_redirect(msg):
        result["independent_reply_redirect"] = True
    if is_dsn:
        result["structural_dsn"] = True
        outer_links_all = extract_links(msg, max_links, include_plain=True, skip_dsn_encapsulated=True)
        bounce_auth_ok = bool(auth.get("dmarc") == "pass" or auth.get("dkim_aligned") is True)
        outer_links_non_help = [
            lnk for lnk in outer_links_all
            if not is_neutral_dsn_help_link(
                lnk.get("href") or "",
                facts["from_domain"],
                bounce_authenticated=bounce_auth_ok,
            )
        ]
        all_dsn_links = extract_links(msg, max_links, include_plain=True, skip_dsn_encapsulated=False)
        outer_hrefs = {str(lnk.get("href") or "") for lnk in outer_links_all}
        encap_links = [lnk for lnk in all_dsn_links if str(lnk.get("href") or "") not in outer_hrefs]
        result["dsn_outer_clean"] = bool(
            dsn_info.get("has_encapsulated_orig")
            and not hard_hits
            and not outer_links_non_help
            and not qr_hosts
            and not att_link_hosts_ext
            and not att_link_hosts_first_party
            and not ocr_hosts_external
            and not att_active
            and not saas_novel
            and not (isinstance(hidden_content, Mapping) and hidden_content.get("prompt_injection"))
        )
        result["dsn_parts"] = {
            "has_full_encapsulated": bool(dsn_info.get("has_full_encapsulated")),
            "headers_only_encapsulated": bool(dsn_info.get("headers_only_encapsulated")),
            "outer_has_non_help_links": bool(outer_links_non_help),
            "encapsulated_has_links": bool(encap_links),
            "encapsulated_has_pdf": bool(att_findings.get("nested_rfc822_pdf_count")),
            "encapsulated_has_pdf_text": bool(att_findings.get("nested_rfc822_has_pdf_text")),
            "encapsulated_has_threats": bool(att_findings.get("nested_rfc822_has_threats")),
            "delivery_action": str(dsn_info.get("delivery_action") or ""),
            "delivery_status": str(dsn_info.get("delivery_status") or ""),
        }
    att_cov_status = str(att_findings.get("coverage_status") or "")
    if att_cov_status and att_cov_status != "ok":
        result["attachment_coverage_status"] = att_cov_status
    if tracker_decisions: result['tracker_decisions'] = sorted(tracker_decisions)
    if collision_decisions: result['collision_decisions'] = sorted(collision_decisions)
    if "opaque_click_wrapper" in signal_codes and (
        msg.get("List-Unsubscribe") or msg.get("List-ID") or msg.get("Feedback-ID")
    ):
        result["bulk_esp_header"] = True
    if vt_context: result['vt_context'] = vt_context
    if payment is not None: result['payment'] = payment
    if is_own_auth: result['own_auth'] = True
    if verified_apple_relay: result['verified_apple_relay'] = True
    if qr_hosts_external: result['qr_hosts_external'] = qr_hosts_external
    if qr_hosts_first_party: result['qr_hosts_first_party'] = qr_hosts_first_party
    if saas_novel: result['abused_saas_hosts'] = saas_novel
    if maturity_tier is not None: result['maturity_tier'] = maturity_tier
    if att_link_hosts_ext: result['attachment_link_hosts_external'] = att_link_hosts_ext
    if att_link_hosts_first_party: result['attachment_link_hosts_first_party'] = att_link_hosts_first_party
    if att_active: result['attachment_active_content'] = att_active
    if community_tactic_hits: result['community_tactic_hits'] = community_tactic_hits
    if link_mismatch_hosts: result['link_mismatch_hosts'] = link_mismatch_hosts[:5]
    if link_mismatch_reasons: result['link_mismatch_reasons'] = sorted(link_mismatch_reasons)
    if link_occ["truncated"] or link_occ["incomplete"]:
        result['link_occurrences_incomplete'] = True
    if ocr_hosts_external: result['ocr_link_hosts'] = ocr_hosts_external
    if ocr_lookalike_domains: result['ocr_lookalike_domains'] = ocr_lookalike_domains
    if att_findings.get('ocr_timed_out'): result['ocr_timed_out'] = True
    if att_findings.get('budget_exceeded'): result['attachment_budget_exceeded'] = True
    if mismatch: result['brand_mismatch_brands'] = sorted(set(mismatch))
    if callback_hit_meta: result['callback_phishing'] = callback_hit_meta
    if callback_observed_meta is not None: result['callback_signals_observed'] = callback_observed_meta

    from .policy import is_high_confidence_hard
    vt_flagged_hosts = {
        str(v.get('host') or '').strip().lower().rstrip('.')
        for v in (virustotal or ())
        if isinstance(v, Mapping)
        and v.get('status') == 'ok'
        and (int(v.get('malicious') or 0) > 0 or int(v.get('suspicious') or 0) > 0)
    }
    vt_flagged_doms = {registrable_domain(h) for h in vt_flagged_hosts if h}
    openphish_hosts_set: set[str] = set()
    if isinstance(public_intel, Mapping):
        for entry in (
            list(public_intel.get('openphish_hosts') or ())
            + list(public_intel.get('exact_url_matches') or ())
        ):
            h_val = entry.get('host') if isinstance(entry, Mapping) else entry
            if isinstance(h_val, str) and h_val.strip():
                openphish_hosts_set.add(h_val.strip().lower().rstrip('.'))
    openphish_doms_set = {registrable_domain(h) for h in openphish_hosts_set if h}
    high_conf = is_high_confidence_hard(result)

    if not high_conf and raw_link_mismatches and all(m["eligible"] for m in raw_link_mismatches):
        uniq_lh = {
            (m["sender_domain"], m["href_host"]): m
            for m in raw_link_mismatches
        }
        if len(uniq_lh) == 1:
            only = next(iter(uniq_lh.values()))
            h_l = only["href_host"]
            h_d = only["href_domain"]
            if (h_l not in vt_flagged_hosts
                    and h_d not in vt_flagged_doms
                    and h_l not in openphish_hosts_set
                    and h_d not in openphish_doms_set):
                result['link_host_candidates'] = [{
                    "sender_domain": only["sender_domain"],
                    "href_host": h_l,
                    "anchor_domain": only["anchor_domain"],
                    "href_domain": h_d,
                }]

    if not high_conf and len(raw_sister_candidates) == 1 and not lk:
        sc = raw_sister_candidates[0]
        s_d = sc["sender_domain"]
        if (s_d not in vt_flagged_doms
                and s_d not in vt_flagged_hosts
                and s_d not in openphish_doms_set
                and s_d not in openphish_hosts_set):
            result['sister_domain_candidates'] = [sc]

    return result


# Canonical calibration signal families tracked by portal_read & weekly_calibration_report.
CALIBRATION_SIGNAL_CODES = frozenset({
    "nieuwe_vorm",
    "brand_mismatch",
    "foreign_brand_dkim_fail",
    "url_userinfo",
    "url_ip_host",
    "mixed_script_display",
    "disposable_email",
    "public_intel_url_exact",
    "openphish_host",
    "rdap_young",
    "tactic_memory",
    "public_tactic_memory",
    "infra_tone_drift",
    "qr_link",
    "off_channel",
    "personal_display_impersonation",
    "personal_domain_lookalike",
    "lookalike_domain_soft",
    "opaque_click_wrapper",
    "prompt_injection_suspected",
    "hidden_html_text",
    "thread_cc_drop",
    "thread_participant_shift",
    "sender_style_drift",
    "abused_saas_novelty",
    "weaponized_attachment_active_content",
    "attachment_external_link",
    "community_tactic_match",
    "thread_dormant_revival",
    "thread_partial_cc_drop",
    "thread_channel_shift",
    "composite_behavioral_drift",
    "sender_first_time_sensitive_ask",
    "mailbox_ask_surprise",
    "callback_phishing_candidate",
    "flood_buried_alert_candidate",
    "ocr_lookalike_domain",
    "ocr_link_host",
    "ai_brand_domain_mismatch",
    "lead_link_content_split",
})


def extract_signal_tags(evidence) -> set[str]:
    """Identify which canonical signal families fired on a stored decision_evidence dict.

    Primary path: language-independent `signal_codes` + structured evidence keys.
    Fallback path: legacy Dutch substring matching ONLY for historical rows written
    before `signal_codes` existed.
    """
    import json as _json

    if isinstance(evidence, str):
        try:
            evidence = _json.loads(evidence)
        except ValueError:
            return set()
    if not isinstance(evidence, dict):
        return set()

    tags: set[str] = set()
    raw_codes = evidence.get("signal_codes")
    has_structured_codes = isinstance(raw_codes, list)
    if has_structured_codes:
        for code in raw_codes:
            if not isinstance(code, str):
                continue
            if code in CALIBRATION_SIGNAL_CODES:
                tags.add(code)
            elif code == "openphish_multi_tenant_host":
                tags.add("openphish_host")

    # Language-independent structured evidence keys (work in both new and legacy rows).
    if evidence.get("qr_hosts"):
        tags.add("qr_link")
    if evidence.get("ocr_lookalike_domains"):
        tags.add("ocr_lookalike_domain")
    if evidence.get("ocr_link_hosts"):
        tags.add("ocr_link_host")
    if isinstance(evidence.get("callback_phishing"), dict) and evidence["callback_phishing"].get("matched"):
        tags.add("callback_phishing_candidate")
    if evidence.get("flood_buried_alert"):
        tags.add("flood_buried_alert_candidate")
    if isinstance(evidence.get("composite_drift"), dict) and evidence["composite_drift"].get("composite_triggered"):
        tags.add("composite_behavioral_drift")
    if evidence.get("attachment_active_content"):
        tags.add("weaponized_attachment_active_content")
    if evidence.get("attachment_link_hosts"):
        tags.add("attachment_external_link")
    if evidence.get("community_tactic_hits"):
        tags.add("community_tactic_match")
    if evidence.get("infra_drift"):
        tags.add("infra_tone_drift")
    rdap = evidence.get("rdap")
    if isinstance(rdap, dict) and rdap.get("age_days") is not None:
        if int(rdap["age_days"]) < 90:
            tags.add("rdap_young")
    elif rdap:
        tags.add("rdap_young")
    pi = evidence.get("public_intel") or {}
    if isinstance(pi, dict):
        if pi.get("disposable_domain") or pi.get("disposable_sender"):
            tags.add("disposable_email")
        exact_hosts_tag: set[str] = set()
        if pi.get("exact_url_matches"):
            tags.add("public_intel_url_exact")
            for entry in pi.get("exact_url_matches") or ():
                h_val = entry.get("host") if isinstance(entry, Mapping) else entry
                if isinstance(h_val, str) and h_val.strip():
                    exact_hosts_tag.add(h_val.strip().lower().rstrip("."))
        if pi.get("openphish_hosts"):
            bare_hosts_tag = []
            for entry in pi.get("openphish_hosts") or ():
                h_val = entry.get("host") if isinstance(entry, Mapping) else entry
                if isinstance(h_val, str) and h_val.strip():
                    bare_hosts_tag.append(h_val.strip().lower().rstrip("."))
            if not exact_hosts_tag or any(h not in exact_hosts_tag for h in bare_hosts_tag):
                tags.add("openphish_host")
    tm_hits = evidence.get("tactic_matches") or []
    if isinstance(tm_hits, list):
        for m in tm_hits:
            if isinstance(m, dict):
                tags.add("public_tactic_memory" if m.get("public") else "tactic_memory")

    # Legacy Dutch text fallback for pre-Fase-5 DB rows that lack `signal_codes`.
    if not has_structured_codes:
        raw_hits = evidence.get("hits")
        hits = [str(h) for h in raw_hits] if isinstance(raw_hits, list) else []
        raw_hard = evidence.get("hard_hits")
        hard = [str(h) for h in raw_hard] if isinstance(raw_hard, list) else []
        raise_bits: list[str] = []
        raw_raises = evidence.get("raises")
        if isinstance(raw_raises, list):
            for r in raw_raises:
                if isinstance(r, dict):
                    for key in ("reasons", "hits"):
                        vals = r.get(key)
                        if isinstance(vals, list):
                            raise_bits.extend(str(v) for v in vals)
        all_text = " ".join(hits + hard + raise_bits).lower()
        if "eerste keer deze vorm" in all_text or "nieuwe_vorm" in all_text:
            tags.add("nieuwe_vorm")
        if ("claimt " in all_text and "echte domeinen" in all_text) or "displaynaam noemt een merk" in all_text:
            tags.add("brand_mismatch")
        if "wegwerp-e-maildomein" in all_text:
            tags.add("disposable_email")
        if "openphish" in all_text:
            tags.add("openphish_host")
        if ("pas " in all_text and "geregistreerd" in all_text) or "dagen geleden geregistreerd" in all_text:
            tags.add("rdap_young")
        if "off-channel" in all_text or "off_channel" in all_text:
            tags.add("off_channel")
        if "qr-code" in all_text:
            tags.add("qr_link")
    return tags
