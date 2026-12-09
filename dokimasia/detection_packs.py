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
MAX_PHRASES_PER_FIELD = 50
MAX_PHRASE_LEN = 120
MAX_DESCRIPTION_LEN = 500
MAX_NOTE_LEN = 240
MAX_ASKS_PER_RULE = 10
MAX_EXTS_PER_RULE = 20

_PACK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_RULE_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,63}")
_LANG_RE = re.compile(r"(?:any|[a-z]{2})")
_EXT_RE = re.compile(r"\.[a-z0-9]{1,10}")
_REGEX_LIKE_RE = re.compile(
    r"(?:^\s*/.*/[a-z]*\s*$|\(\?[a-z:=!<]|(?:\.\*|\.\+|\\b|\\d|\\s|\\w|\\D|\\S|\\W)|[\[\]{}|^$])"
)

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
