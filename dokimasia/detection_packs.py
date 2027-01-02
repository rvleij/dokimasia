"""Versioned, strictly validated, ReDoS-free detection packs (SaaS abuse & tactics).

Pure Python standard library only. Built-in packs live under `dokimasia/packs/`,
and operator custom packs may be supplied as `.json` or `.toml` files.
Tactic rules are strictly declarative substring/token matchers (no regexes) and
untrusted/custom packs may never emit `severity="hard"`.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import ipaddress
import json
import pathlib
import re
import tomllib
import unicodedata

from .public_suffix import ascii_host, registrable_domain as psl_registrable_domain

PACKS_DIR = pathlib.Path(__file__).with_name("packs")

PACK_VERSION = 1
MAX_SAAS_ENTRIES = 2000
MAX_TACTIC_RULES = 200
MAX_TAXONOMY_RULES = 200
MAX_PHRASES_PER_FIELD = 50
MAX_PHRASE_LEN = 120
MAX_DESCRIPTION_LEN = 500
MAX_NOTE_LEN = 240
MAX_ASKS_PER_RULE = 10
MAX_EXTS_PER_RULE = 20

DEFAULT_TAXONOMY_PACKS: tuple[str, ...] = (
    "taxonomy_global",
    "taxonomy_nl",
    "taxonomy_de",
    "taxonomy_fr",
)

_PACK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_RULE_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,63}")
_LANG_RE = re.compile(r"(?:any|[a-z]{2})")
_EXT_RE = re.compile(r"\.[a-z0-9]{1,10}")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z")
_REGEX_LIKE_RE = re.compile(
    r"(?:^\s*/.*/[a-z]*\s*$|\(\?[a-z:=!<]|(?:\.\*|\.\+|\\b|\\d|\\s|\\w|\\D|\\S|\\W)|[\[\]{}|^$])"
)
_FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset({
    "password", "passwd", "password_hash", "token", "access_token",
    "api_key", "secret", "dsn", "card_secret", "private_key",
})
_FORBIDDEN_SECRET_SUFFIXES: tuple[str, ...] = (
    "_password", "_passwd", "_token", "_secret", "_api_key", "_dsn", "_private_key",
)

TAXONOMY_STAGES: tuple[str, ...] = ("subject", "sender", "domain")
TAXONOMY_STAGE_ORDER: dict[str, int] = {stage: idx for idx, stage in enumerate(TAXONOMY_STAGES)}
TAXONOMY_KIND_HINT_CATEGORIES: frozenset[str] = frozenset({
    "healthcare",
    "education",
    "association",
    "financial",
    "government",
})
_TAXONOMY_REQUIRED_TOP_KEYS: frozenset[str] = frozenset({
    "pack_version",
    "pack_type",
    "name",
    "description",
})
_TAXONOMY_ALLOWED_TOP_KEYS: frozenset[str] = _TAXONOMY_REQUIRED_TOP_KEYS | frozenset({
    "intent_rules",
    "kind_domain_hints",
})
_TAXONOMY_RULE_REQUIRED_KEYS: frozenset[str] = frozenset({"name", "intent", "stage"})
_TAXONOMY_RULE_MATCHER_KEYS: frozenset[str] = frozenset({
    "subject_any",
    "subject_all",
    "subject_wb",
    "from_local_prefix",
    "from_local_exact",
    "from_local_contains",
    "domain_exact",
    "domain_suffix",
    "domain_contains",
})
_TAXONOMY_RULE_ALLOWED_KEYS: frozenset[str] = (
    _TAXONOMY_RULE_REQUIRED_KEYS
    | _TAXONOMY_RULE_MATCHER_KEYS
    | frozenset({"priority", "requires_attach"})
)
_TAXONOMY_KIND_HINT_KEYS: frozenset[str] = frozenset({
    "domain_exact",
    "domain_suffix",
    "domain_contains",
})

SAAS_CATEGORIES: frozenset[str] = frozenset({
    "cloud_doc",
    "form_builder",
    "esignature",
    "file_share",
    "pages_hosting",
    "link_hub",
})

PRIVATE_RESERVED_TLDS: frozenset[str] = frozenset({
    "local",
    "internal",
    "localhost",
    "localdomain",
    "lan",
    "arpa",
    "home",
    "corp",
    "intranet",
    "private",
})

ALLOWED_TACTIC_SEVERITIES: frozenset[str] = frozenset({"soft", "hard"})
ALLOWED_TACTIC_CATEGORIES: frozenset[str] = frozenset({
    "phishing",
    "scam",
    "bec",
    "bill",
    "bank",
    "government",
    "recruiter",
    "personal",
    "correspondence",
    "work",
    "order",
    "notification",
    "newsletter",
    "other",
})
ALLOWED_ASKS: frozenset[str] = frozenset({
    "credentials",
    "payment",
    "personal_data",
    "attachment_open",
    "paid_service",
    "third_party_referral",
    "off_channel",
})

_SAAS_TOP_KEYS: frozenset[str] = frozenset({
    "pack_version",
    "pack_type",
    "name",
    "description",
    "entries",
})
_SAAS_ENTRY_KEYS: frozenset[str] = frozenset({
    "domain",
    "category",
    "risk_note",
})

_TACTIC_TOP_KEYS: frozenset[str] = frozenset({
    "pack_version",
    "pack_type",
    "name",
    "description",
    "rules",
})
_TACTIC_RULE_KEYS: frozenset[str] = frozenset({
    "id",
    "lang",
    "category",
    "severity",
    "description",
    "required_asks",
    "subject_any",
    "body_any",
    "min_matches",
    "requires_external_link",
    "requires_abused_saas",
    "requires_attachment_exts",
})

BRAND_PACK_VERSION = 2
MAX_BRAND_ENTRIES = 500
MAX_BRAND_ALIASES = 20
MAX_BRAND_DOMAINS = 64
BRAND_TIERS: tuple[str, ...] = ("critical", "high", "standard")
BRAND_TIER_PRIORITY: dict[str, int] = {"critical": 3, "high": 2, "standard": 1}
BRAND_CATEGORIES: frozenset[str] = frozenset({
    "finance",
    "government",
    "carrier",
    "cloud_identity",
    "social",
    "telecom",
    "commerce",
    "travel",
    "utility",
    "insurance",
    "other",
})
BRAND_MATCH_MODES: frozenset[str] = frozenset({
    "case_insensitive",
    "exact_case_acronym",
})
VERIFIED_BRAND_TLDS: frozenset[str] = frozenset({
    ".amazon",
    ".amex",
    ".apple",
    ".google",
    ".microsoft",
})
_BRAND_SHORTENER_DOMAINS: frozenset[str] = frozenset({
    "amzn.to",
    "c.gle",
    "g.co",
})
_BRAND_TLD_RE = re.compile(r"^\.[a-z][a-z0-9-]{1,61}[a-z0-9]\Z")
_BRAND_TOP_KEYS: frozenset[str] = frozenset({
    "pack_version",
    "pack_type",
    "name",
    "description",
    "brands",
})
_BRAND_ENTRY_REQUIRED_KEYS: frozenset[str] = frozenset({
    "name",
    "tier",
    "category",
    "match_mode",
    "domains",
})
_BRAND_ENTRY_ALLOWED_KEYS: frozenset[str] = _BRAND_ENTRY_REQUIRED_KEYS | frozenset({
    "aliases",
    "shared_service_domains",
    "shortener_domains",
    "brand_tlds",
})


def _is_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _normalize_match_text(text: str) -> str:
    """Accent-fold, casefold, and collapse whitespace without using regexes."""
    decomposed = unicodedata.normalize("NFKD", str(text or ""))
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.casefold().split())


def _resolve_pack_path(pack: str, packs_dir: pathlib.Path) -> pathlib.Path:
    key = str(pack).strip().lower()
    if not _PACK_NAME_RE.fullmatch(key):
        raise ValueError(f"invalid detection pack name: {pack!r}")
    root = pathlib.Path(packs_dir).resolve()
    path = (root / f"{key}.json").resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"invalid detection pack path: {pack!r}")
    if not path.is_file():
        raise FileNotFoundError(f"unknown detection pack: {pack!r}")
    return path


def _load_structured_file(path: pathlib.Path) -> Mapping:
    resolved = pathlib.Path(path).expanduser()
    text = resolved.read_text(encoding="utf-8")
    if resolved.suffix.lower() == ".toml":
        data = tomllib.loads(text)
    else:
        data = json.loads(text)
    if not isinstance(data, Mapping):
        raise ValueError(f"{resolved}: pack file must contain a top-level mapping/object")
    return data


def _validate_pack_header(
    data: Mapping,
    *,
    expected_type: str,
    required_keys: frozenset[str],
    source: str,
) -> tuple[str, str]:
    if not isinstance(data, Mapping):
        raise ValueError(f"{source}: pack must be a mapping/object")
    keys = set(data.keys())
    missing = sorted(required_keys - keys)
    extra = sorted(keys - required_keys)
    if missing:
        raise ValueError(f"{source}: missing required pack field(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"{source}: unexpected pack field(s): {', '.join(extra)}")

    version = data["pack_version"]
    if not _is_int(version) or version != PACK_VERSION:
        raise ValueError(f"{source}: unsupported pack_version {version!r} (expected {PACK_VERSION})")

    pack_type = data["pack_type"]
    if pack_type != expected_type:
        raise ValueError(f"{source}: invalid pack_type {pack_type!r} (expected {expected_type!r})")

    name = data["name"]
    if not isinstance(name, str) or not _PACK_NAME_RE.fullmatch(name.strip().lower()):
        raise ValueError(f"{source}: invalid pack name {name!r}")

    desc = data["description"]
    if not isinstance(desc, str) or not desc.strip() or len(desc.strip()) > MAX_DESCRIPTION_LEN:
        raise ValueError(f"{source}: description must be a non-empty string (<= {MAX_DESCRIPTION_LEN} chars)")

    return name.strip().lower(), desc.strip()


def _validate_saas_domain(raw_domain: object, *, source: str, idx: int) -> str:
    if not isinstance(raw_domain, str):
        raise ValueError(f"{source}: entry[{idx}].domain must be a string")
    raw = raw_domain.strip().lower()
    if not raw or len(raw) > 253:
        raise ValueError(f"{source}: entry[{idx}].domain is empty or exceeds 253 chars")
    if "*" in raw or "/" in raw or ":" in raw or "@" in raw or any(ch.isspace() for ch in raw):
        raise ValueError(f"{source}: entry[{idx}].domain contains forbidden characters: {raw_domain!r}")
    if raw.startswith(".") or raw.endswith("."):
        raise ValueError(f"{source}: entry[{idx}].domain must not have leading/trailing dots: {raw_domain!r}")

    # Reject raw IPv4 / IPv6 literals.
    try:
        ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError(f"{source}: entry[{idx}].domain must not be an IP address: {raw_domain!r}")

    host = ascii_host(raw)
    if host is None or host != raw:
        raise ValueError(f"{source}: entry[{idx}].domain is not a valid ASCII hostname: {raw_domain!r}")

    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError(f"{source}: entry[{idx}].domain must not be a single-label host or TLD: {raw_domain!r}")

    if labels[-1] in PRIVATE_RESERVED_TLDS or host == "localhost" or host.endswith(".localhost"):
        raise ValueError(f"{source}: entry[{idx}].domain uses a private/reserved suffix: {raw_domain!r}")

    # Reject ICANN public suffixes themselves (e.g. `co.uk`, `com.au`) while allowing
    # multi-tenant SaaS suffixes listed in the PSL PRIVATE section (e.g. `pages.dev`, `r2.dev`).
    if psl_registrable_domain(host, include_private=False) is None:
        raise ValueError(f"{source}: entry[{idx}].domain is a raw public suffix / TLD: {raw_domain!r}")

    return host


def validate_saas_pack(data: Mapping, *, source: str = "<memory>") -> tuple[dict, ...]:
    """Strictly validate a SaaS-abuse detection pack and return normalized entry dicts."""
    _validate_pack_header(
        data,
        expected_type="saas_abuse",
        required_keys=_SAAS_TOP_KEYS,
        source=source,
    )
    entries = data["entries"]
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{source}: entries must be a non-empty list")
    if len(entries) > MAX_SAAS_ENTRIES:
        raise ValueError(f"{source}: entries exceeds maximum of {MAX_SAAS_ENTRIES}")

    seen_domains: set[str] = set()
    normalized: list[dict] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise ValueError(f"{source}: entry[{idx}] must be a mapping/object")
        ekeys = set(entry.keys())
        missing = sorted(_SAAS_ENTRY_KEYS - ekeys)
        extra = sorted(ekeys - _SAAS_ENTRY_KEYS)
        if missing:
            raise ValueError(f"{source}: entry[{idx}] missing field(s): {', '.join(missing)}")
        if extra:
            raise ValueError(f"{source}: entry[{idx}] has unexpected field(s): {', '.join(extra)}")

        dom = _validate_saas_domain(entry["domain"], source=source, idx=idx)
        if dom in seen_domains:
            raise ValueError(f"{source}: duplicate domain {dom!r} in entry[{idx}]")
        seen_domains.add(dom)

        cat = entry["category"]
        if not isinstance(cat, str) or cat.strip() not in SAAS_CATEGORIES:
            raise ValueError(
                f"{source}: entry[{idx}].category {cat!r} not in allowed categories "
                f"({', '.join(sorted(SAAS_CATEGORIES))})"
            )

        note = entry["risk_note"]
        if not isinstance(note, str) or not note.strip() or len(note.strip()) > MAX_NOTE_LEN:
            raise ValueError(
                f"{source}: entry[{idx}].risk_note must be a non-empty string (<= {MAX_NOTE_LEN} chars)"
            )

        normalized.append({
            "domain": dom,
            "category": cat.strip(),
            "risk_note": note.strip(),
        })
    return tuple(normalized)


def _validate_phrase_list(val: object, *, field: str, source: str, rule_id: str) -> tuple[str, ...]:
    if not isinstance(val, list):
        raise ValueError(f"{source}: rule {rule_id!r}.{field} must be a list of strings")
    if len(val) > MAX_PHRASES_PER_FIELD:
        raise ValueError(
            f"{source}: rule {rule_id!r}.{field} exceeds maximum of {MAX_PHRASES_PER_FIELD} phrases"
        )
    out: list[str] = []
    seen: set[str] = set()
    for p_idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(f"{source}: rule {rule_id!r}.{field}[{p_idx}] must be a string")
        raw = item.strip()
        if not raw:
            raise ValueError(f"{source}: rule {rule_id!r}.{field}[{p_idx}] must not be empty")
        if len(raw) > MAX_PHRASE_LEN:
            raise ValueError(
                f"{source}: rule {rule_id!r}.{field}[{p_idx}] exceeds {MAX_PHRASE_LEN} chars"
            )
        if any(ord(ch) < 32 for ch in raw):
            raise ValueError(
                f"{source}: rule {rule_id!r}.{field}[{p_idx}] contains control characters"
            )
        if _REGEX_LIKE_RE.search(raw):
            raise ValueError(
                f"{source}: rule {rule_id!r}.{field}[{p_idx}] contains regex-like syntax "
                f"(packs are ReDoS-free substring matchers only): {raw!r}"
            )
        norm = _normalize_match_text(raw)
        if not norm:
            raise ValueError(f"{source}: rule {rule_id!r}.{field}[{p_idx}] normalizes to empty")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def validate_tactic_pack(
    data: Mapping,
    *,
    source: str = "<memory>",
    allow_hard: bool = False,
) -> tuple[dict, ...]:
    """Strictly validate a declarative ReDoS-free tactic pack and return normalized rule dicts."""
    _validate_pack_header(
        data,
        expected_type="tactics",
        required_keys=_TACTIC_TOP_KEYS,
        source=source,
    )
    rules = data["rules"]
    if not isinstance(rules, list) or not rules:
        raise ValueError(f"{source}: rules must be a non-empty list")
    if len(rules) > MAX_TACTIC_RULES:
        raise ValueError(f"{source}: rules count {len(rules)} exceeds maximum of {MAX_TACTIC_RULES}")

    seen_ids: set[str] = set()
    normalized: list[dict] = []
    for idx, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            raise ValueError(f"{source}: rules[{idx}] must be a mapping/object")
        rkeys = set(rule.keys())
        missing = sorted(_TACTIC_RULE_KEYS - rkeys)
        extra = sorted(rkeys - _TACTIC_RULE_KEYS)
        if missing:
            raise ValueError(f"{source}: rules[{idx}] missing field(s): {', '.join(missing)}")
        if extra:
            raise ValueError(f"{source}: rules[{idx}] has forbidden/unexpected field(s): {', '.join(extra)}")

        raw_id = rule["id"]
        if not isinstance(raw_id, str) or not _RULE_ID_RE.fullmatch(raw_id):
            raise ValueError(f"{source}: rules[{idx}].id invalid: {raw_id!r}")
        if raw_id in seen_ids:
            raise ValueError(f"{source}: duplicate rule id {raw_id!r}")
        seen_ids.add(raw_id)

        lang = rule["lang"]
        if not isinstance(lang, str) or not _LANG_RE.fullmatch(lang.strip().lower()):
            raise ValueError(f"{source}: rule {raw_id!r}.lang invalid: {lang!r}")
        lang_norm = lang.strip().lower()

        cat = rule["category"]
        if not isinstance(cat, str) or cat.strip().lower() not in ALLOWED_TACTIC_CATEGORIES:
            raise ValueError(f"{source}: rule {raw_id!r}.category invalid: {cat!r}")
        cat_norm = cat.strip().lower()

        sev = rule["severity"]
        if not isinstance(sev, str) or sev.strip().lower() not in ALLOWED_TACTIC_SEVERITIES:
            raise ValueError(f"{source}: rule {raw_id!r}.severity invalid: {sev!r}")
        sev_norm = sev.strip().lower()
        if sev_norm == "hard" and not allow_hard:
            raise ValueError(
                f"{source}: rule {raw_id!r} requests severity='hard', which is forbidden when allow_hard=False"
            )

        desc = rule["description"]
        if not isinstance(desc, str) or not desc.strip() or len(desc.strip()) > MAX_NOTE_LEN:
            raise ValueError(
                f"{source}: rule {raw_id!r}.description must be a non-empty string (<= {MAX_NOTE_LEN} chars)"
            )

        req_asks_raw = rule["required_asks"]
        if not isinstance(req_asks_raw, list) or len(req_asks_raw) > MAX_ASKS_PER_RULE:
            raise ValueError(f"{source}: rule {raw_id!r}.required_asks must be a list (<= {MAX_ASKS_PER_RULE})")
        req_asks: list[str] = []
        for a in req_asks_raw:
            if not isinstance(a, str) or a.strip().lower() not in ALLOWED_ASKS:
                raise ValueError(f"{source}: rule {raw_id!r}.required_asks has unknown ask {a!r}")
            a_norm = a.strip().lower()
            if a_norm not in req_asks:
                req_asks.append(a_norm)

        subject_any = _validate_phrase_list(
            rule["subject_any"], field="subject_any", source=source, rule_id=raw_id
        )
        body_any = _validate_phrase_list(
            rule["body_any"], field="body_any", source=source, rule_id=raw_id
        )
        if not subject_any and not body_any:
            raise ValueError(
                f"{source}: rule {raw_id!r} must specify at least one phrase in subject_any or body_any"
            )

        min_matches = rule["min_matches"]
        max_possible = len(subject_any) + len(body_any)
        if not _is_int(min_matches) or min_matches < 1 or min_matches > max_possible:
            raise ValueError(
                f"{source}: rule {raw_id!r}.min_matches must be an int in [1, {max_possible}]"
            )

        req_ext_link = rule["requires_external_link"]
        if not isinstance(req_ext_link, bool):
            raise ValueError(f"{source}: rule {raw_id!r}.requires_external_link must be a bool")

        req_abused_saas = rule["requires_abused_saas"]
        if not isinstance(req_abused_saas, bool):
            raise ValueError(f"{source}: rule {raw_id!r}.requires_abused_saas must be a bool")

        exts_raw = rule["requires_attachment_exts"]
        if not isinstance(exts_raw, list) or len(exts_raw) > MAX_EXTS_PER_RULE:
            raise ValueError(
                f"{source}: rule {raw_id!r}.requires_attachment_exts must be a list (<= {MAX_EXTS_PER_RULE})"
            )
        req_exts: list[str] = []
        for ext in exts_raw:
            if not isinstance(ext, str) or not _EXT_RE.fullmatch(ext.strip().lower()):
                raise ValueError(
                    f"{source}: rule {raw_id!r}.requires_attachment_exts has invalid extension {ext!r}"
                )
            e_norm = ext.strip().lower()
            if e_norm not in req_exts:
                req_exts.append(e_norm)

        normalized.append({
            "id": raw_id,
            "lang": lang_norm,
            "category": cat_norm,
            "severity": sev_norm,
            "description": desc.strip(),
            "required_asks": tuple(req_asks),
            "subject_any": subject_any,
            "body_any": body_any,
            "min_matches": min_matches,
            "requires_external_link": req_ext_link,
            "requires_abused_saas": req_abused_saas,
            "requires_attachment_exts": tuple(req_exts),
        })
    return tuple(normalized)


def load_saas_packs(
    packs: Iterable[str] = ("saas_abuse_global",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = PACKS_DIR,
) -> tuple[dict, ...]:
    """Load and merge validated SaaS-abuse packs plus an optional custom JSON/TOML file."""
    if isinstance(packs, (str, bytes)):
        raise ValueError("packs must be an iterable of pack names, not a string")

    merged: dict[str, dict] = {}
    for pack in packs:
        path = _resolve_pack_path(pack, packs_dir)
        data = _load_structured_file(path)
        for entry in validate_saas_pack(data, source=str(path)):
            merged[entry["domain"]] = entry

    if custom_file:
        cpath = pathlib.Path(custom_file).expanduser()
        data = _load_structured_file(cpath)
        for entry in validate_saas_pack(data, source=str(cpath)):
            merged[entry["domain"]] = entry

    return tuple(merged.values())


def load_saas_domains(
    packs: Iterable[str] = ("saas_abuse_global",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = PACKS_DIR,
) -> frozenset[str]:
    """Return the frozenset of validated abused SaaS domains from configured packs."""
    entries = load_saas_packs(packs, custom_file=custom_file, packs_dir=packs_dir)
    return frozenset(entry["domain"] for entry in entries)


def load_tactic_packs(
    packs: Iterable[str] = ("tactics_community",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = PACKS_DIR,
) -> tuple[dict, ...]:
    """Load and merge validated ReDoS-free tactic packs plus an optional custom JSON/TOML file.

    Custom files are strictly validated with `allow_hard=False`.
    """
    if isinstance(packs, (str, bytes)):
        raise ValueError("packs must be an iterable of pack names, not a string")

    merged: list[dict] = []
    seen_ids: set[str] = set()
    for pack in packs:
        path = _resolve_pack_path(pack, packs_dir)
        data = _load_structured_file(path)
        for rule in validate_tactic_pack(data, source=str(path), allow_hard=False):
            if rule["id"] in seen_ids:
                raise ValueError(f"{path}: duplicate rule id {rule['id']!r} across packs")
            seen_ids.add(rule["id"])
            merged.append(rule)

    if custom_file:
        cpath = pathlib.Path(custom_file).expanduser()
        data = _load_structured_file(cpath)
        for rule in validate_tactic_pack(data, source=str(cpath), allow_hard=False):
            if rule["id"] in seen_ids:
                raise ValueError(f"{cpath}: duplicate rule id {rule['id']!r} across packs")
            seen_ids.add(rule["id"])
            merged.append(rule)

    if len(merged) > MAX_TACTIC_RULES:
        raise ValueError(f"merged tactic rule count {len(merged)} exceeds maximum of {MAX_TACTIC_RULES}")

    return tuple(merged)


def evaluate_tactic_rules(
    rules: Iterable[Mapping],
    *,
    subject: str = "",
    body: str = "",
    asks=None,
    has_external_link: bool = False,
    abused_saas: Iterable[str] = (),
    attachment_exts: Iterable[str] = (),
    lang: str = "",
) -> list[dict]:
    """Pure, deterministic, ReDoS-free evaluator for declarative tactic rules.

    Returns a list of matched rule summary dicts:
    `{"id", "category", "severity", "description"}`.
    """
    subject_norm = _normalize_match_text(subject)
    body_norm = _normalize_match_text(body)
    lang_norm = str(lang or "").strip().lower()

    if isinstance(asks, Mapping):
        active_asks = {str(k).strip().lower() for k, v in asks.items() if v}
    elif isinstance(asks, (str, bytes)):
        val = str(asks).strip().lower()
        active_asks = {val} if val else set()
    else:
        active_asks = {str(a).strip().lower() for a in (asks or ()) if a and str(a).strip()}

    has_abused_saas = any(str(h).strip() for h in (abused_saas or ()))
    norm_exts = {
        ("." + str(e).strip().lstrip(".")).lower()
        for e in (attachment_exts or ())
        if str(e).strip().lstrip(".")
    }

    matched: list[dict] = []
    for rule in rules or ():
        rule_lang = str(rule.get("lang") or "any").strip().lower()
        if rule_lang != "any" and lang_norm and lang_norm != rule_lang:
            continue

        req_asks = rule.get("required_asks") or ()
        if any(str(req).strip().lower() not in active_asks for req in req_asks):
            continue

        if rule.get("requires_external_link") and not has_external_link:
            continue

        if rule.get("requires_abused_saas") and not has_abused_saas:
            continue

        req_exts = rule.get("requires_attachment_exts") or ()
        if req_exts:
            req_ext_set = {("." + str(e).strip().lstrip(".")).lower() for e in req_exts if str(e).strip()}
            if not (norm_exts & req_ext_set):
                continue

        subj_phrases = rule.get("subject_any") or ()
        body_phrases = rule.get("body_any") or ()
        match_count = 0
        if subject_norm:
            for phrase in subj_phrases:
                p_norm = _normalize_match_text(str(phrase))
                if p_norm and p_norm in subject_norm:
                    match_count += 1
        if body_norm:
            for phrase in body_phrases:
                p_norm = _normalize_match_text(str(phrase))
                if p_norm and p_norm in body_norm:
                    match_count += 1

        min_matches = int(rule.get("min_matches") or 1)
        if match_count >= min_matches:
            matched.append({
                "id": str(rule["id"]),
                "category": str(rule["category"]),
                "severity": str(rule["severity"]),
                "description": str(rule["description"]),
            })

    return matched


def _check_no_inline_secrets(value: object, *, source: str, prefix: str = "") -> None:
    if isinstance(value, Mapping):
        for key, val in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(key, str):
                low = key.lower()
                if not low.endswith(("_env", "_file")) and (
                    low in _FORBIDDEN_SECRET_KEYS or low.endswith(_FORBIDDEN_SECRET_SUFFIXES)
                ):
                    raise ValueError(f"{source}: forbidden inline secret key {path!r}")
            _check_no_inline_secrets(val, source=source, prefix=path)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _check_no_inline_secrets(item, source=source, prefix=f"{prefix}[{idx}]")


def _validate_taxonomy_token_list(
    val: object, *, field: str, source: str, owner: str
) -> tuple[str, ...]:
    if val is None:
        return ()
    if not isinstance(val, list):
        raise ValueError(f"{source}: {owner}.{field} must be a list of strings")
    if len(val) > MAX_PHRASES_PER_FIELD:
        raise ValueError(
            f"{source}: {owner}.{field} exceeds maximum of {MAX_PHRASES_PER_FIELD} entries"
        )
    out: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(f"{source}: {owner}.{field}[{idx}] must be a string")
        raw = item.strip()
        if not raw:
            raise ValueError(f"{source}: {owner}.{field}[{idx}] must not be empty")
        if len(raw) > MAX_PHRASE_LEN:
            raise ValueError(f"{source}: {owner}.{field}[{idx}] exceeds {MAX_PHRASE_LEN} chars")
        if any(ord(ch) < 32 for ch in raw):
            raise ValueError(f"{source}: {owner}.{field}[{idx}] contains control characters")
        if _REGEX_LIKE_RE.search(raw):
            raise ValueError(
                f"{source}: {owner}.{field}[{idx}] contains regex-like syntax "
                f"(taxonomy packs are ReDoS-free substring/word-boundary lists only): {raw!r}"
            )
        norm = " ".join(raw.lower().split())
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def _validate_taxonomy_domain_list(
    val: object, *, field: str, source: str, owner: str
) -> tuple[str, ...]:
    if val is None:
        return ()
    if not isinstance(val, list):
        raise ValueError(f"{source}: {owner}.{field} must be a list of strings")
    if len(val) > MAX_PHRASES_PER_FIELD:
        raise ValueError(
            f"{source}: {owner}.{field} exceeds maximum of {MAX_PHRASES_PER_FIELD} entries"
        )
    out: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(f"{source}: {owner}.{field}[{idx}] must be a string")
        raw = item.strip().lower()
        if not raw or len(raw) > 253:
            raise ValueError(f"{source}: {owner}.{field}[{idx}] is empty or exceeds 253 chars")
        if raw.startswith(".") or raw.endswith(".") or not _DOMAIN_LABEL_RE.fullmatch(raw):
            raise ValueError(f"{source}: {owner}.{field}[{idx}] is not a valid domain/suffix: {item!r}")
        if raw not in seen:
            seen.add(raw)
            out.append(raw)
    return tuple(out)


def validate_taxonomy_pack(data: Mapping, *, source: str = "<memory>") -> dict:
    """Strictly validate a declarative ReDoS-free taxonomy rule pack.

    Every target intent must resolve to the locked `taxonomy.INTENTS` vocabulary
    (directly or via `LEGACY_INTENT_MAP`). Unknown intents, unknown keys, regexes,
    and inline secret keys are rejected fail-closed.
    """
    from .taxonomy import normalize_intent

    if not isinstance(data, Mapping):
        raise ValueError(f"{source}: pack must be a mapping/object")
    _check_no_inline_secrets(data, source=source)

    keys = set(data.keys())
    missing = sorted(_TAXONOMY_REQUIRED_TOP_KEYS - keys)
    extra = sorted(keys - _TAXONOMY_ALLOWED_TOP_KEYS)
    if missing:
        raise ValueError(f"{source}: missing required pack field(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"{source}: unexpected pack field(s): {', '.join(extra)}")

    version = data["pack_version"]
    if not _is_int(version) or version != PACK_VERSION:
        raise ValueError(f"{source}: unsupported pack_version {version!r} (expected {PACK_VERSION})")

    pack_type = data["pack_type"]
    if pack_type != "taxonomy":
        raise ValueError(f"{source}: invalid pack_type {pack_type!r} (expected 'taxonomy')")

    pack_name = data["name"]
    if not isinstance(pack_name, str) or not _PACK_NAME_RE.fullmatch(pack_name.strip().lower()):
        raise ValueError(f"{source}: invalid pack name {pack_name!r}")

    desc = data["description"]
    if not isinstance(desc, str) or not desc.strip() or len(desc.strip()) > MAX_DESCRIPTION_LEN:
        raise ValueError(f"{source}: description must be a non-empty string (<= {MAX_DESCRIPTION_LEN} chars)")

    raw_rules = data.get("intent_rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError(f"{source}: intent_rules must be a list")
    if len(raw_rules) > MAX_TAXONOMY_RULES:
        raise ValueError(
            f"{source}: intent_rules count {len(raw_rules)} exceeds maximum of {MAX_TAXONOMY_RULES}"
        )

    seen_names: set[str] = set()
    normalized_rules: list[dict] = []
    for idx, rule in enumerate(raw_rules):
        if not isinstance(rule, Mapping):
            raise ValueError(f"{source}: intent_rules[{idx}] must be a mapping/object")
        rkeys = set(rule.keys())
        rmissing = sorted(_TAXONOMY_RULE_REQUIRED_KEYS - rkeys)
        rextra = sorted(rkeys - _TAXONOMY_RULE_ALLOWED_KEYS)
        if rmissing:
            raise ValueError(f"{source}: intent_rules[{idx}] missing field(s): {', '.join(rmissing)}")
        if rextra:
            raise ValueError(
                f"{source}: intent_rules[{idx}] has forbidden/unexpected field(s): {', '.join(rextra)}"
            )

        name = rule["name"]
        if not isinstance(name, str) or not _RULE_ID_RE.fullmatch(name):
            raise ValueError(f"{source}: intent_rules[{idx}].name invalid: {name!r}")
        if name in seen_names:
            raise ValueError(f"{source}: duplicate taxonomy rule name {name!r}")
        seen_names.add(name)

        raw_intent = rule["intent"]
        canon_intent = normalize_intent(raw_intent) if isinstance(raw_intent, str) else None
        if canon_intent is None:
            raise ValueError(
                f"{source}: rule {name!r} targets unknown intent {raw_intent!r} "
                "(must belong to locked taxonomy.INTENTS)"
            )

        stage = rule["stage"]
        if not isinstance(stage, str) or stage.strip().lower() not in TAXONOMY_STAGE_ORDER:
            raise ValueError(
                f"{source}: rule {name!r}.stage invalid: {stage!r} (expected one of {TAXONOMY_STAGES})"
            )
        stage_norm = stage.strip().lower()

        priority = rule.get("priority", 50)
        if not _is_int(priority) or not (0 <= priority <= 100):
            raise ValueError(f"{source}: rule {name!r}.priority must be an integer in 0..100")

        requires_attach = rule.get("requires_attach", False)
        if not isinstance(requires_attach, bool):
            raise ValueError(f"{source}: rule {name!r}.requires_attach must be a boolean")

        owner = f"rule {name!r}"
        subject_any = _validate_taxonomy_token_list(rule.get("subject_any"), field="subject_any", source=source, owner=owner)
        subject_all = _validate_taxonomy_token_list(rule.get("subject_all"), field="subject_all", source=source, owner=owner)
        subject_wb = _validate_taxonomy_token_list(rule.get("subject_wb"), field="subject_wb", source=source, owner=owner)
        from_local_prefix = _validate_taxonomy_token_list(rule.get("from_local_prefix"), field="from_local_prefix", source=source, owner=owner)
        from_local_exact = _validate_taxonomy_token_list(rule.get("from_local_exact"), field="from_local_exact", source=source, owner=owner)
        from_local_contains = _validate_taxonomy_token_list(rule.get("from_local_contains"), field="from_local_contains", source=source, owner=owner)
        domain_exact = _validate_taxonomy_domain_list(rule.get("domain_exact"), field="domain_exact", source=source, owner=owner)
        domain_suffix = _validate_taxonomy_domain_list(rule.get("domain_suffix"), field="domain_suffix", source=source, owner=owner)
        domain_contains = _validate_taxonomy_token_list(rule.get("domain_contains"), field="domain_contains", source=source, owner=owner)

        if not any((
            subject_any, subject_all, subject_wb,
            from_local_prefix, from_local_exact, from_local_contains,
            domain_exact, domain_suffix, domain_contains,
        )):
            raise ValueError(
                f"{source}: rule {name!r} must specify at least one subject, sender, or domain matcher"
            )

        normalized_rules.append({
            "name": name,
            "intent": canon_intent,
            "stage": stage_norm,
            "priority": priority,
            "requires_attach": requires_attach,
            "subject_any": subject_any,
            "subject_all": subject_all,
            "subject_wb": subject_wb,
            "from_local_prefix": from_local_prefix,
            "from_local_exact": from_local_exact,
            "from_local_contains": from_local_contains,
            "domain_exact": domain_exact,
            "domain_suffix": domain_suffix,
            "domain_contains": domain_contains,
        })

    raw_hints = data.get("kind_domain_hints", {})
    if not isinstance(raw_hints, Mapping):
        raise ValueError(f"{source}: kind_domain_hints must be a mapping/object")
    normalized_hints: dict[str, dict[str, tuple[str, ...]]] = {}
    for cat, hspec in raw_hints.items():
        if not isinstance(cat, str) or cat.strip().lower() not in TAXONOMY_KIND_HINT_CATEGORIES:
            raise ValueError(
                f"{source}: kind_domain_hints has unknown category {cat!r} "
                f"(allowed: {', '.join(sorted(TAXONOMY_KIND_HINT_CATEGORIES))})"
            )
        cat_norm = cat.strip().lower()
        if not isinstance(hspec, Mapping):
            raise ValueError(f"{source}: kind_domain_hints.{cat_norm} must be a mapping/object")
        hkeys = set(hspec.keys())
        hextra = sorted(hkeys - _TAXONOMY_KIND_HINT_KEYS)
        if hextra:
            raise ValueError(
                f"{source}: kind_domain_hints.{cat_norm} has unexpected field(s): {', '.join(hextra)}"
            )
        owner = f"kind_domain_hints.{cat_norm}"
        normalized_hints[cat_norm] = {
            "domain_exact": _validate_taxonomy_domain_list(hspec.get("domain_exact"), field="domain_exact", source=source, owner=owner),
            "domain_suffix": _validate_taxonomy_domain_list(hspec.get("domain_suffix"), field="domain_suffix", source=source, owner=owner),
            "domain_contains": _validate_taxonomy_token_list(hspec.get("domain_contains"), field="domain_contains", source=source, owner=owner),
        }

    has_any_hint = any(
        h["domain_exact"] or h["domain_suffix"] or h["domain_contains"]
        for h in normalized_hints.values()
    )
    if not normalized_rules and not has_any_hint:
        raise ValueError(f"{source}: taxonomy pack must define at least one intent rule or kind domain hint")

    return {
        "name": pack_name.strip().lower(),
        "description": desc.strip(),
        "intent_rules": tuple(normalized_rules),
        "kind_domain_hints": normalized_hints,
    }


def load_taxonomy_packs(
    packs: Iterable[str] = DEFAULT_TAXONOMY_PACKS,
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = PACKS_DIR,
) -> dict:
    """Load, validate, and deterministically merge taxonomy packs + optional custom JSON/TOML file."""
    if isinstance(packs, (str, bytes)):
        raise ValueError("packs must be an iterable of pack names, not a string")

    raw_loaded: list[tuple[int, dict]] = []
    for pack_idx, pack in enumerate(packs):
        path = _resolve_pack_path(pack, packs_dir)
        data = _load_structured_file(path)
        raw_loaded.append((pack_idx, validate_taxonomy_pack(data, source=str(path))))

    if custom_file:
        cpath = pathlib.Path(custom_file).expanduser()
        data = _load_structured_file(cpath)
        raw_loaded.append((len(raw_loaded), validate_taxonomy_pack(data, source=str(cpath))))

    seen_names: set[str] = set()
    ordered_rules: list[tuple[int, int, int, int, dict]] = []
    merged_hints: dict[str, dict[str, list[str]]] = {
        cat: {"domain_exact": [], "domain_suffix": [], "domain_contains": []}
        for cat in sorted(TAXONOMY_KIND_HINT_CATEGORIES)
    }

    for pack_idx, parsed in raw_loaded:
        for rule_idx, rule in enumerate(parsed["intent_rules"]):
            if rule["name"] in seen_names:
                raise ValueError(f"duplicate taxonomy rule name {rule['name']!r} across packs")
            seen_names.add(rule["name"])
            ordered_rules.append((
                TAXONOMY_STAGE_ORDER[rule["stage"]],
                rule["priority"],
                pack_idx,
                rule_idx,
                rule,
            ))
        for cat, hspec in parsed["kind_domain_hints"].items():
            bucket = merged_hints[cat]
            for field in ("domain_exact", "domain_suffix", "domain_contains"):
                for item in hspec[field]:
                    if item not in bucket[field]:
                        bucket[field].append(item)

    if len(ordered_rules) > MAX_TAXONOMY_RULES:
        raise ValueError(
            f"merged taxonomy rule count {len(ordered_rules)} exceeds maximum of {MAX_TAXONOMY_RULES}"
        )

    ordered_rules.sort(key=lambda row: (row[0], row[1], row[2], row[3]))
    return {
        "intent_rules": tuple(row[4] for row in ordered_rules),
        "kind_domain_hints": {
            cat: {field: tuple(vals) for field, vals in fields.items()}
            for cat, fields in merged_hints.items()
        },
    }


def _brand_shared_and_shortener_sets() -> tuple[frozenset[str], frozenset[str]]:
    """Return `(shared_or_saas_registrable_domains, shortener_registrable_domains)`."""
    from .features import FREEMAIL, SHARED_MAILBOX_DOMAINS, SHARED_SENDER_DOMAINS, SHORTENERS

    saas_regs: set[str] = set()
    try:
        for entry in load_saas_packs():
            dom = str(entry.get("domain") or "").strip().lower()
            if not dom:
                continue
            reg = psl_registrable_domain(dom, include_private=False)
            # Only treat apex SaaS domains (like dropbox.com, docusign.com, docusign.net, adobesign.com)
            # as shared registrable domains; subdomain-only abuse entries (e.g. docs.google.com,
            # s3.amazonaws.com, acrobat.adobe.com) are checked via exact match too.
            if reg and reg == dom:
                saas_regs.add(reg)
    except Exception:
        pass
    shared_all = frozenset(
        d.lower()
        for d in (*FREEMAIL, *SHARED_MAILBOX_DOMAINS, *SHARED_SENDER_DOMAINS, *saas_regs)
        if d
    )
    shorteners_all = frozenset(
        d.lower()
        for d in (*SHORTENERS, *_BRAND_SHORTENER_DOMAINS)
        if d
    )
    return shared_all, shorteners_all


def _validate_brand_registrable_domain(raw_domain: object, *, source: str, owner: str) -> str:
    if not isinstance(raw_domain, str):
        raise ValueError(f"{source}: {owner} domain must be a string")
    raw = raw_domain.strip().lower()
    if not raw or len(raw) > 253:
        raise ValueError(f"{source}: {owner} domain is empty or exceeds 253 chars")
    if "*" in raw or "/" in raw or ":" in raw or "@" in raw or any(ch.isspace() for ch in raw):
        raise ValueError(f"{source}: {owner} domain contains forbidden characters: {raw_domain!r}")
    if raw.startswith(".") or raw.endswith("."):
        raise ValueError(f"{source}: {owner} domain must not have leading/trailing dots: {raw_domain!r}")
    try:
        ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError(f"{source}: {owner} domain must not be an IP address: {raw_domain!r}")
    host = ascii_host(raw)
    if host is None or host != raw or not _DOMAIN_LABEL_RE.fullmatch(host):
        raise ValueError(f"{source}: {owner} domain is not a valid ASCII hostname: {raw_domain!r}")
    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError(f"{source}: {owner} domain must not be a single-label host or TLD: {raw_domain!r}")
    if labels[-1] in PRIVATE_RESERVED_TLDS or host == "localhost" or host.endswith(".localhost"):
        raise ValueError(f"{source}: {owner} domain uses a private/reserved suffix: {raw_domain!r}")
    reg = psl_registrable_domain(host, include_private=False)
    if reg is None:
        raise ValueError(f"{source}: {owner} domain is a raw public suffix / TLD: {raw_domain!r}")
    if reg != host:
        raise ValueError(
            f"{source}: {owner} domain {raw_domain!r} must be a registrable domain (expected {reg!r}, not a subdomain)"
        )
    return host


def _validate_brand_domain_list(raw_list: object, *, source: str, owner: str) -> tuple[str, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise ValueError(f"{source}: {owner} must be a list of domain strings")
    if len(raw_list) > MAX_BRAND_DOMAINS:
        raise ValueError(f"{source}: {owner} exceeds maximum of {MAX_BRAND_DOMAINS} domains")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        dom = _validate_brand_registrable_domain(item, source=source, owner=owner)
        if dom in seen:
            raise ValueError(f"{source}: {owner} contains duplicate domain {dom!r}")
        seen.add(dom)
        out.append(dom)
    return tuple(out)


def _check_no_forbidden_keys(mapping: Mapping, *, source: str, owner: str) -> None:
    for key in mapping:
        kl = str(key).strip().lower()
        if kl in _FORBIDDEN_SECRET_KEYS or kl.endswith(_FORBIDDEN_SECRET_SUFFIXES):
            raise ValueError(f"{source}: {owner} contains forbidden secret-like field {key!r}")


def validate_brand_pack(
    data: Mapping,
    *,
    source: str = "<memory>",
    allow_brand_tlds: bool = False,
) -> dict:
    """Strictly validate a v2 Brand Pack (`pack_version: 2`, `pack_type: "brands"`).

    Enforces capability separation (`domains` vs `shared_service_domains` vs
    `shortener_domains` vs built-in `brand_tlds`), registrable-domain PSL checks,
    category/tier/match_mode enumerations, and zero duplicate brand/domain ownership.
    """
    if not isinstance(data, Mapping):
        raise ValueError(f"{source}: brand pack must be a mapping/object")
    _check_no_forbidden_keys(data, source=source, owner="pack")
    keys = set(data.keys())
    missing = sorted(_BRAND_TOP_KEYS - keys)
    extra = sorted(keys - _BRAND_TOP_KEYS)
    if missing:
        raise ValueError(f"{source}: missing required pack field(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"{source}: unexpected pack field(s): {', '.join(extra)}")

    version = data["pack_version"]
    if not _is_int(version) or version != BRAND_PACK_VERSION:
        raise ValueError(f"{source}: unsupported pack_version {version!r} (expected {BRAND_PACK_VERSION})")
    if data["pack_type"] != "brands":
        raise ValueError(f"{source}: invalid pack_type {data['pack_type']!r} (expected 'brands')")
    pack_name = data["name"]
    if not isinstance(pack_name, str) or not _PACK_NAME_RE.fullmatch(pack_name.strip().lower()):
        raise ValueError(f"{source}: invalid pack name {pack_name!r}")
    desc = data["description"]
    if not isinstance(desc, str) or not desc.strip() or len(desc.strip()) > MAX_DESCRIPTION_LEN:
        raise ValueError(f"{source}: description must be a non-empty string (<= {MAX_DESCRIPTION_LEN} chars)")

    raw_brands = data["brands"]
    if not isinstance(raw_brands, list) or not raw_brands:
        raise ValueError(f"{source}: brands must be a non-empty list")
    if len(raw_brands) > MAX_BRAND_ENTRIES:
        raise ValueError(f"{source}: brands exceeds maximum of {MAX_BRAND_ENTRIES}")

    shared_known, shortener_known = _brand_shared_and_shortener_sets()
    seen_brand_names: set[str] = set()
    seen_identity_domains: dict[str, str] = {}
    seen_tlds: dict[str, str] = {}
    normalized: list[dict] = []

    for idx, item in enumerate(raw_brands):
        owner = f"brands[{idx}]"
        if not isinstance(item, Mapping):
            raise ValueError(f"{source}: {owner} must be a mapping/object")
        _check_no_forbidden_keys(item, source=source, owner=owner)
        ekeys = set(item.keys())
        emissing = sorted(_BRAND_ENTRY_REQUIRED_KEYS - ekeys)
        eextra = sorted(ekeys - _BRAND_ENTRY_ALLOWED_KEYS)
        if emissing:
            raise ValueError(f"{source}: {owner} missing field(s): {', '.join(emissing)}")
        if eextra:
            raise ValueError(f"{source}: {owner} has unexpected field(s): {', '.join(eextra)}")

        raw_name = item["name"]
        if not isinstance(raw_name, str) or not raw_name.strip() or len(raw_name.strip()) > 80:
            raise ValueError(f"{source}: {owner}.name must be a non-empty string (<= 80 chars)")
        bname = raw_name.strip()
        bname_cf = bname.casefold()
        if bname_cf in seen_brand_names:
            raise ValueError(f"{source}: duplicate brand name {bname!r} (case-insensitive)")
        seen_brand_names.add(bname_cf)

        tier = item["tier"]
        if not isinstance(tier, str) or tier.strip() not in BRAND_TIERS:
            raise ValueError(
                f"{source}: {owner}.tier {tier!r} not in allowed tiers ({', '.join(BRAND_TIERS)})"
            )
        tier_norm = tier.strip()

        category = item["category"]
        if not isinstance(category, str) or category.strip() not in BRAND_CATEGORIES:
            raise ValueError(
                f"{source}: {owner}.category {category!r} not in allowed categories "
                f"({', '.join(sorted(BRAND_CATEGORIES))})"
            )
        cat_norm = category.strip()

        match_mode = item["match_mode"]
        if not isinstance(match_mode, str) or match_mode.strip() not in BRAND_MATCH_MODES:
            raise ValueError(
                f"{source}: {owner}.match_mode {match_mode!r} not in allowed modes "
                f"({', '.join(sorted(BRAND_MATCH_MODES))})"
            )
        mode_norm = match_mode.strip()

        raw_aliases = item.get("aliases", [])
        if not isinstance(raw_aliases, list):
            raise ValueError(f"{source}: {owner}.aliases must be a list of strings")
        if len(raw_aliases) > MAX_BRAND_ALIASES:
            raise ValueError(f"{source}: {owner}.aliases exceeds maximum of {MAX_BRAND_ALIASES}")
        aliases: list[str] = []
        seen_aliases: set[str] = set()
        for a in raw_aliases:
            if not isinstance(a, str) or not a.strip() or len(a.strip()) < 2 or len(a.strip()) > 80:
                raise ValueError(f"{source}: {owner}.aliases entries must be 2..80 char strings")
            aclean = a.strip()
            acf = aclean.casefold()
            if acf == bname_cf or acf in seen_aliases:
                raise ValueError(f"{source}: {owner}.aliases contains duplicate/self alias {aclean!r}")
            seen_aliases.add(acf)
            aliases.append(aclean)

        domains = _validate_brand_domain_list(item["domains"], source=source, owner=f"{owner}.domains")
        shared_domains = _validate_brand_domain_list(
            item.get("shared_service_domains", []), source=source, owner=f"{owner}.shared_service_domains",
        )
        shortener_domains = _validate_brand_domain_list(
            item.get("shortener_domains", []), source=source, owner=f"{owner}.shortener_domains",
        )

        # Strict capability hygiene: never put shared/freemail/SaaS or shortener domains in exclusive `domains`.
        for dom in domains:
            if dom in shortener_known:
                raise ValueError(
                    f"{source}: {owner}.domains contains shortener domain {dom!r}; move to shortener_domains"
                )
            if dom in shared_known:
                raise ValueError(
                    f"{source}: {owner}.domains contains shared/freemail/multi-tenant domain {dom!r}; "
                    "move to shared_service_domains"
                )
        for dom in shared_domains:
            if dom in shortener_known:
                raise ValueError(
                    f"{source}: {owner}.shared_service_domains contains shortener domain {dom!r}; "
                    "move to shortener_domains"
                )

        overlap_ds = set(domains) & set(shared_domains)
        if overlap_ds:
            raise ValueError(f"{source}: {owner} overlaps domains and shared_service_domains: {sorted(overlap_ds)}")
        overlap_sh = (set(domains) | set(shared_domains)) & set(shortener_domains)
        if overlap_sh:
            raise ValueError(f"{source}: {owner} overlaps shortener_domains with identity domains: {sorted(overlap_sh)}")

        raw_tlds = item.get("brand_tlds", [])
        if not isinstance(raw_tlds, list):
            raise ValueError(f"{source}: {owner}.brand_tlds must be a list of strings")
        brand_tlds: list[str] = []
        seen_entry_tlds: set[str] = set()
        if raw_tlds and not allow_brand_tlds:
            raise ValueError(f"{source}: {owner}.brand_tlds is only permitted in built-in verified brand packs")
        for raw_tld in raw_tlds:
            if not isinstance(raw_tld, str):
                raise ValueError(f"{source}: {owner}.brand_tlds entries must be strings")
            tld = raw_tld.strip().lower()
            if not _BRAND_TLD_RE.fullmatch(tld) or tld not in VERIFIED_BRAND_TLDS:
                raise ValueError(
                    f"{source}: {owner}.brand_tlds entry {raw_tld!r} is not an approved ICANN brand TLD"
                )
            if tld in seen_entry_tlds:
                raise ValueError(f"{source}: {owner}.brand_tlds contains duplicate {tld!r}")
            if tld in seen_tlds:
                raise ValueError(
                    f"{source}: brand TLD {tld!r} claimed by both {seen_tlds[tld]!r} and {bname!r}"
                )
            seen_entry_tlds.add(tld)
            seen_tlds[tld] = bname
            brand_tlds.append(tld)

        if not domains and not shared_domains and not brand_tlds:
            raise ValueError(
                f"{source}: {owner} ({bname!r}) must define at least one domain, shared_service_domain, or brand_tld"
            )

        for dom in (*domains, *shared_domains):
            prev = seen_identity_domains.get(dom)
            if prev is not None and prev.casefold() != bname_cf:
                raise ValueError(
                    f"{source}: domain {dom!r} claimed by both {prev!r} and {bname!r}"
                )
            seen_identity_domains[dom] = bname

        normalized.append({
            "name": bname,
            "aliases": tuple(aliases),
            "tier": tier_norm,
            "category": cat_norm,
            "match_mode": mode_norm,
            "domains": domains,
            "shared_service_domains": shared_domains,
            "shortener_domains": shortener_domains,
            "brand_tlds": tuple(brand_tlds),
            "builtin": bool(allow_brand_tlds),
        })

    return {
        "name": pack_name.strip().lower(),
        "description": desc.strip(),
        "brands": tuple(normalized),
    }

