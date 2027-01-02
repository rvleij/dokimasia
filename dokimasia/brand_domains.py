"""Explicit brand ownership, never learned from mail or reputation.

Brand Packs v2 (`pack_version: 2`, `pack_type: "brands"`) live under
`dokimasia/brands/*.json` as the single source of truth, with explicit
capability separation:
- `domains`: exclusive verified registrable domains (identity + impersonation +
  lookalikes + exclusive same-brand trust).
- `shared_service_domains`: brand-associated shared/consumer infrastructure
  (satisfies authenticated `brand_mismatch`/`brand_dmarc_fail` recognition and
  lookalike protection, NEVER grants `same_vt_brand` VT suppression,
  `link_summary` same-brand trust, or cross-tenant baseline inheritance).
- `shortener_domains`: brand redirectors (excluded from identity, lookalikes,
  and VT suppression).
- `brand_tlds`: built-in verified ICANN `.brand` delegations only; strictly
  rejected in custom/user packs.

Legacy flat v1 custom JSON/TOML brand files remain 100% supported.
Custom brand pack setup is documented in docs/getting-started.md.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import functools
import json
import pathlib
import re
import tomllib

from .detection_packs import (
    BRAND_PACK_VERSION,
    BRAND_TIER_PRIORITY,
    VERIFIED_BRAND_TLDS,
    _brand_shared_and_shortener_sets,
    load_saas_packs,
    validate_brand_pack,
)
from .features import is_multi_tenant_host, mentions_brand, registrable_domain
from .public_suffix import ascii_host

BRAND_PACKS_DIR = pathlib.Path(__file__).with_name("brands")
BUILTIN_BRAND_PACKS: tuple[str, ...] = ("global", "nl", "de", "fr")
_PACK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


@functools.lru_cache(maxsize=1)
def _exclusive_host_exclusions() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Return `(shared_regs, shortener_regs, saas_exact_hosts)` for exclusive-trust checks."""
    shared_regs, shortener_regs = _brand_shared_and_shortener_sets()
    saas_hosts: set[str] = set()
    try:
        for entry in load_saas_packs():
            dom = str(entry.get("domain") or "").strip().lower()
            if dom:
                saas_hosts.add(dom)
    except Exception:
        pass
    return shared_regs, shortener_regs, frozenset(saas_hosts)


def _is_host_excluded_from_exclusive_trust(host: str, reg: str) -> bool:
    """True when `host` is shared, freemail, shortener, multi-tenant, or SaaS-abuse infra."""
    shared_regs, shortener_regs, saas_hosts = _exclusive_host_exclusions()
    if reg in shared_regs or reg in shortener_regs:
        return True
    if host in saas_hosts or any(host.endswith("." + s) for s in saas_hosts):
        return True
    if is_multi_tenant_host(host):
        return True
    return False


def mailbox_inherits_instance_brands(brands_raw: object) -> bool:
    """True unless a mailbox `[brands]` table explicitly opts out via `replace_instance_packs = true`."""
    if not isinstance(brands_raw, Mapping):
        return True
    replace_flag = brands_raw.get("replace_instance_packs", False)
    if not isinstance(replace_flag, bool):
        raise ValueError("[brands].replace_instance_packs must be true or false")
    return not replace_flag


@dataclass(frozen=True)
class BrandEntry:
    """One verified or custom brand definition with explicit capability separation."""

    name: str
    aliases: tuple[str, ...] = ()
    tier: str = "standard"
    category: str = "other"
    match_mode: str = "case_insensitive"
    domains: tuple[str, ...] = ()
    shared_service_domains: tuple[str, ...] = ()
    shortener_domains: tuple[str, ...] = ()
    brand_tlds: tuple[str, ...] = ()
    builtin: bool = False

    @property
    def name_cf(self) -> str:
        return self.name.casefold()

    @property
    def identity_domains(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.domains, *self.shared_service_domains, *self.brand_tlds)))

    @property
    def exclusive_domains(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.domains, *self.brand_tlds)))

    @property
    def protected_domains(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.domains, *self.shared_service_domains)))

    @property
    def match_names(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((self.name, *self.aliases)))


@dataclass(frozen=True)
class BrandRegistry:
    """Immutable, capability-separated brand registry for one active worker or test scope."""

    entries: tuple[BrandEntry, ...] = ()
    _by_cf: dict[str, BrandEntry] = field(init=False, repr=False, compare=False, hash=False)
    _identity_dom_map: dict[str, tuple[BrandEntry, ...]] = field(init=False, repr=False, compare=False, hash=False)
    _exclusive_dom_map: dict[str, tuple[BrandEntry, ...]] = field(init=False, repr=False, compare=False, hash=False)
    _tld_map: dict[str, tuple[BrandEntry, ...]] = field(init=False, repr=False, compare=False, hash=False)
    _protected_domains: tuple[str, ...] = field(init=False, repr=False, compare=False, hash=False)
    _shortener_domains: frozenset[str] = field(init=False, repr=False, compare=False, hash=False)
    _carrier_domains: frozenset[str] = field(init=False, repr=False, compare=False, hash=False)
    _exact_acronyms: frozenset[str] = field(init=False, repr=False, compare=False, hash=False)

    def __post_init__(self) -> None:
        by_cf: dict[str, BrandEntry] = {}
        id_map: dict[str, list[BrandEntry]] = {}
        ex_map: dict[str, list[BrandEntry]] = {}
        tld_map: dict[str, list[BrandEntry]] = {}
        prot: set[str] = set()
        shorteners: set[str] = set()
        carriers: set[str] = set()
        acronyms: set[str] = set()

        def _entry_sort_key(e: BrandEntry) -> tuple[int, str]:
            return (-BRAND_TIER_PRIORITY.get(e.tier, 1), e.name_cf)

        builtin_identity_doms: set[str] = set()
        for entry in self.entries:
            if entry.builtin:
                builtin_identity_doms.update(entry.domains)
                builtin_identity_doms.update(entry.shared_service_domains)

        for entry in self.entries:
            by_cf[entry.name_cf] = entry
            for dom in entry.domains:
                id_map.setdefault(dom, []).append(entry)
                ex_map.setdefault(dom, []).append(entry)
                prot.add(dom)
                if entry.category == "carrier":
                    carriers.add(dom)
            for dom in entry.shared_service_domains:
                id_map.setdefault(dom, []).append(entry)
                prot.add(dom)
            for dom in entry.shortener_domains:
                if entry.builtin or dom not in builtin_identity_doms:
                    shorteners.add(dom)
            if entry.builtin:
                for tld in entry.brand_tlds:
                    if tld in VERIFIED_BRAND_TLDS:
                        tld_map.setdefault(tld, []).append(entry)
            if entry.match_mode == "exact_case_acronym":
                acronyms.add(entry.name_cf)

        object.__setattr__(self, "_by_cf", by_cf)
        object.__setattr__(
            self,
            "_identity_dom_map",
            {d: tuple(sorted(v, key=_entry_sort_key)) for d, v in id_map.items()},
        )
        object.__setattr__(
            self,
            "_exclusive_dom_map",
            {d: tuple(sorted(v, key=_entry_sort_key)) for d, v in ex_map.items()},
        )
        object.__setattr__(
            self,
            "_tld_map",
            {t: tuple(sorted(v, key=_entry_sort_key)) for t, v in tld_map.items()},
        )
        object.__setattr__(self, "_protected_domains", tuple(sorted(prot)))
        object.__setattr__(self, "_shortener_domains", frozenset(shorteners))
        object.__setattr__(self, "_carrier_domains", frozenset(carriers))
        object.__setattr__(self, "_exact_acronyms", frozenset(acronyms))

    def __bool__(self) -> bool:
        return bool(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(e.name for e in self.entries)

    @property
    def all_match_names(self) -> tuple[str, ...]:
        out: list[str] = []
        seen: set[str] = set()
        for e in self.entries:
            for nm in e.match_names:
                cf = nm.casefold()
                if cf not in seen:
                    seen.add(cf)
                    out.append(nm)
        return tuple(out)

    @property
    def protected_domains(self) -> tuple[str, ...]:
        return self._protected_domains

    @property
    def shortener_domains(self) -> frozenset[str]:
        return self._shortener_domains

    @property
    def carrier_domains(self) -> frozenset[str]:
        return self._carrier_domains

    @property
    def exact_case_acronyms(self) -> frozenset[str]:
        return self._exact_acronyms

    def get(self, name: str) -> BrandEntry | None:
        return self._by_cf.get(str(name or "").strip().casefold())

    def identity_domain_sets(self) -> dict[str, tuple[str, ...]]:
        return {e.name: tuple(sorted(set(e.identity_domains))) for e in self.entries}

    def exclusive_domain_sets(self) -> dict[str, tuple[str, ...]]:
        return {e.name: tuple(sorted(set(e.exclusive_domains))) for e in self.entries}

    def carrier_domain_sets(self) -> dict[str, tuple[str, ...]]:
        return {e.name: tuple(sorted(set(e.domains))) for e in self.entries if e.category == "carrier"}

    def entries_for_domain(self, domain: str) -> tuple[BrandEntry, ...]:
        reg = registrable_domain(str(domain or "").strip().lower().rstrip("."))
        return self._identity_dom_map.get(reg, ())

    def tier_for_domain(self, domain: str) -> str:
        owners = self.entries_for_domain(domain)
        if not owners:
            return "high"
        return owners[0].tier

    def is_shared_service_domain(self, host: str) -> bool:
        ah = ascii_host(host)
        if ah is None:
            return False
        reg = registrable_domain(ah)
        if not reg:
            return False
        for entry in self._identity_dom_map.get(reg, ()):
            if reg in entry.shared_service_domains:
                return True
        return False

    def is_shortener_domain(self, host: str) -> bool:
        ah = ascii_host(host)
        if ah is None:
            return False
        reg = registrable_domain(ah)
        return bool(reg and reg in self._shortener_domains)

    def owners(
        self,
        host: str,
        *,
        exclusive: bool = False,
        include_builtin_veto: bool = False,
    ) -> set[str]:
        """Return casefolded owning brand names for `host`.

        - `exclusive=False`: identity ownership (`domains`, `shared_service_domains`,
          and built-in `brand_tlds`) — used for authenticated `brand_mismatch`,
          `brand_dmarc_fail`, and `_contradictory_claim`. Shorteners NEVER match.
        - `exclusive=True`: exclusive brand ownership (`domains` and built-in
          `brand_tlds`, strictly rejecting shared/freemail/shortener/multi-tenant/SaaS
          hosts) — used for `same_vt_brand`, `link_summary`, and same-brand link trust.
        - `include_builtin_veto=True`: unions with `BUILTIN_REGISTRY` for symmetric
          foreign-brand link-anchor vetoes.
        """
        ah = ascii_host(host)
        if ah is None:
            return set()
        reg = registrable_domain(ah)
        if not reg:
            return set()
        # Shorteners never establish sender identity or same-brand trust.
        _, shortener_known, _ = _exclusive_host_exclusions()
        if reg in self._shortener_domains or reg in shortener_known:
            return set()

        out: set[str] = set()
        if exclusive:
            if not _is_host_excluded_from_exclusive_trust(ah, reg):
                for entry in self._exclusive_dom_map.get(reg, ()):
                    out.add(entry.name_cf)
                for tld, t_entries in self._tld_map.items():
                    if len(ah) > len(tld) and ah.endswith(tld):
                        for entry in t_entries:
                            out.add(entry.name_cf)
        else:
            for entry in self._identity_dom_map.get(reg, ()):
                out.add(entry.name_cf)
            for tld, t_entries in self._tld_map.items():
                if len(ah) > len(tld) and ah.endswith(tld):
                    for entry in t_entries:
                        out.add(entry.name_cf)

        if include_builtin_veto and self is not BUILTIN_REGISTRY:
            out |= BUILTIN_REGISTRY.owners(ah, exclusive=exclusive, include_builtin_veto=False)
        return out

    def claimed(self, text: str) -> tuple[str, ...]:
        """Return canonical brand names claimed in `text` (matching primary name or aliases)."""
        if not text:
            return ()
        hits: list[str] = []
        for entry in self.entries:
            acronyms = frozenset({entry.name_cf}) if entry.match_mode == "exact_case_acronym" else frozenset()
            if mentions_brand(text, entry.match_names, exact_case_acronyms=acronyms):
                hits.append(entry.name)
        return tuple(hits)

    def with_approved(self, approvals: Mapping[str, Iterable[str]]) -> BrandRegistry:
        """Return a new BrandRegistry adding mailbox-scoped human-approved domains to active brands.

        Never weakens built-in tiers/categories/match_modes/TLDs and never admits
        shorteners or shared/freemail/SaaS domains as exclusive domains.
        """
        if not approvals:
            return self
        shared_known, shortener_known, _ = _exclusive_host_exclusions()
        by_cf: dict[str, list[str]] = {}
        for brand, doms in approvals.items():
            cf = str(brand or "").strip().casefold()
            if not cf or cf not in self._by_cf:
                continue
            for raw in doms:
                reg = registrable_domain(str(raw or "").strip().lower().strip("."))
                if reg and "." in reg and reg not in shortener_known:
                    by_cf.setdefault(cf, []).append(reg)
        if not by_cf:
            return self
        updated: list[BrandEntry] = []
        for entry in self.entries:
            extras = by_cf.get(entry.name_cf)
            if not extras:
                updated.append(entry)
                continue
            doms = list(entry.domains)
            shared = list(entry.shared_service_domains)
            for reg in extras:
                if reg in entry.shortener_domains or reg in shortener_known:
                    continue
                if reg in shared_known:
                    if reg not in shared:
                        shared.append(reg)
                elif reg not in doms and reg not in shared:
                    doms.append(reg)
            updated.append(BrandEntry(
                name=entry.name,
                aliases=entry.aliases,
                tier=entry.tier,
                category=entry.category,
                match_mode=entry.match_mode,
                domains=tuple(sorted(set(doms))),
                shared_service_domains=tuple(sorted(set(shared))),
                shortener_domains=entry.shortener_domains,
                brand_tlds=entry.brand_tlds,
                builtin=entry.builtin,
            ))
        return BrandRegistry(tuple(updated))


def _merge_two_entries(base: BrandEntry, incoming: BrandEntry) -> BrandEntry:
    """Merge two entries for the same casefolded brand without allowing custom weakening."""
    base_pri = BRAND_TIER_PRIORITY.get(base.tier, 1)
    inc_pri = BRAND_TIER_PRIORITY.get(incoming.tier, 1)
    tier = base.tier if base_pri >= inc_pri else incoming.tier

    if base.builtin:
        category = base.category
        match_mode = base.match_mode
    elif incoming.builtin:
        category = incoming.category
        match_mode = incoming.match_mode
    else:
        category = base.category if base.category != "other" else incoming.category
        match_mode = (
            "exact_case_acronym"
            if (base.match_mode == "exact_case_acronym" or incoming.match_mode == "exact_case_acronym")
            else "case_insensitive"
        )

    aliases: list[str] = []
    seen_a: set[str] = {base.name_cf}
    for a in (*base.aliases, *incoming.aliases):
        acf = a.casefold()
        if acf not in seen_a:
            seen_a.add(acf)
            aliases.append(a)

    shared_known, shortener_known, _ = _exclusive_host_exclusions()
    builtin_doms = (set(base.domains) if base.builtin else set()) | (
        set(incoming.domains) if incoming.builtin else set()
    )
    builtin_shared = (set(base.shared_service_domains) if base.builtin else set()) | (
        set(incoming.shared_service_domains) if incoming.builtin else set()
    )
    # Non-builtin entries must never strip or demote built-in exclusive or shared identity domains.
    raw_shorteners = set(base.shortener_domains) | set(incoming.shortener_domains)
    shorteners = raw_shorteners - builtin_doms - builtin_shared
    raw_shared = (set(base.shared_service_domains) | set(incoming.shared_service_domains)) - shorteners
    shared = (raw_shared - builtin_doms) | builtin_shared
    doms = ((set(base.domains) | set(incoming.domains)) - shorteners - shared) | builtin_doms
    # Never let a custom or v1 entry promote a known shared/shortener domain into exclusive domains.
    for d in list(doms):
        if d in builtin_doms:
            continue
        if d in shortener_known:
            doms.discard(d)
            shorteners.add(d)
        elif d in shared_known:
            doms.discard(d)
            shared.add(d)

    tlds: set[str] = set()
    if base.builtin:
        tlds.update(t for t in base.brand_tlds if t in VERIFIED_BRAND_TLDS)
    if incoming.builtin:
        tlds.update(t for t in incoming.brand_tlds if t in VERIFIED_BRAND_TLDS)

    return BrandEntry(
        name=base.name,
        aliases=tuple(aliases),
        tier=tier,
        category=category,
        match_mode=match_mode,
        domains=tuple(sorted(doms)),
        shared_service_domains=tuple(sorted(shared)),
        shortener_domains=tuple(sorted(shorteners)),
        brand_tlds=tuple(sorted(tlds)),
        builtin=base.builtin or incoming.builtin,
    )


def merge_brand_registries(*registries: BrandRegistry) -> BrandRegistry:
    """Merge multiple BrandRegistry instances case-insensitively without weakening built-ins."""
    order: list[str] = []
    by_cf: dict[str, BrandEntry] = {}
    for reg in registries:
        if not isinstance(reg, BrandRegistry):
            continue
        for entry in reg.entries:
            cf = entry.name_cf
            if cf not in by_cf:
                order.append(cf)
                by_cf[cf] = entry
            else:
                by_cf[cf] = _merge_two_entries(by_cf[cf], entry)
    return BrandRegistry(tuple(by_cf[cf] for cf in order))


def merge_brand_sets(
    *mappings: Mapping[str, tuple[str, ...] | list[str]],
) -> dict[str, tuple[str, ...]]:
    """Merge brand->domains mappings case-insensitively, preserving the first canonical brand casing."""
    canonical_name: dict[str, str] = {}
    merged: dict[str, list[str]] = {}
    for mapping in mappings:
        if not isinstance(mapping, Mapping):
            continue
        for raw_brand, doms in mapping.items():
            brand = str(raw_brand).strip()
            if not brand:
                continue
            cf = brand.casefold()
            canon = canonical_name.setdefault(cf, brand)
            bucket = merged.setdefault(canon, [])
            for d in doms:
                clean = str(d).strip().lower()
                if clean:
                    bucket.append(clean)
    return {
        brand: tuple(dict.fromkeys(doms))
        for brand, doms in merged.items()
    }


def _registry_from_v2_parsed(parsed: Mapping) -> BrandRegistry:
    entries: list[BrandEntry] = []
    for item in parsed["brands"]:
        entries.append(BrandEntry(
            name=item["name"],
            aliases=tuple(item["aliases"]),
            tier=item["tier"],
            category=item["category"],
            match_mode=item["match_mode"],
            domains=tuple(item["domains"]),
            shared_service_domains=tuple(item["shared_service_domains"]),
            shortener_domains=tuple(item["shortener_domains"]),
            brand_tlds=tuple(item["brand_tlds"]),
            builtin=bool(item.get("builtin", False)),
        ))
    return BrandRegistry(tuple(entries))


def _registry_from_v1_mapping(
    table: Mapping,
    *,
    source: str = "<custom>",
    allow_builtin_metadata: bool = False,
    allow_empty: bool = False,
) -> BrandRegistry:
    """Convert a legacy v1 flat `Brand -> [domains]` mapping into a capability-safe BrandRegistry."""
    shared_known, shortener_known, _ = _exclusive_host_exclusions()
    entries: list[BrandEntry] = []
    for raw_brand, raw_doms in table.items():
        brand = str(raw_brand).strip()
        if not brand:
            continue
        if isinstance(raw_doms, str) or not isinstance(raw_doms, Iterable):
            raise ValueError(f"{source}: brand entry {brand!r} must be a list of strings")
        doms: list[str] = []
        shared: list[str] = []
        shorteners: list[str] = []
        tlds: list[str] = []
        b_meta = BUILTIN_REGISTRY.get(brand) if allow_builtin_metadata and "BUILTIN_REGISTRY" in globals() else None
        verified_tlds = set(b_meta.brand_tlds) if b_meta is not None else set()
        for raw in raw_doms:
            if not isinstance(raw, str):
                raise ValueError(f"{source}: brand entry {brand!r} must contain only strings")
            val = raw.strip().lower()
            if not val:
                continue
            if val.startswith("."):
                if allow_builtin_metadata and val in verified_tlds:
                    tlds.append(val)
                continue
            reg = registrable_domain(val.strip("."))
            if not reg or "." not in reg:
                continue
            if reg in shortener_known or (b_meta is not None and reg in b_meta.shortener_domains):
                shorteners.append(reg)
            elif reg in shared_known or (b_meta is not None and reg in b_meta.shared_service_domains):
                shared.append(reg)
            else:
                doms.append(reg)
        if not allow_empty and not doms and not shared and not tlds and not shorteners:
            continue
        if b_meta is not None:
            tier = b_meta.tier
            category = b_meta.category
            match_mode = b_meta.match_mode
            aliases = b_meta.aliases
            # Keep verified brand_tlds on active built-in brands even if caller passed domains only.
            if not tlds and b_meta.brand_tlds:
                tlds.extend(b_meta.brand_tlds)
            builtin_flag = True
        else:
            # Fail closed: unspecified v1 custom brands stay hard-protected (`high`) on cross-TLD
            # lookalikes unless explicitly marked `tier: "standard"` in a v2 brand pack.
            tier = "high"
            category = "other"
            match_mode = (
                "exact_case_acronym"
                if (1 <= len(brand) <= 3 and brand.isalpha() and brand.isupper())
                else "case_insensitive"
            )
            aliases = ()
            builtin_flag = False
        entries.append(BrandEntry(
            name=brand,
            aliases=aliases,
            tier=tier,
            category=category,
            match_mode=match_mode,
            domains=tuple(sorted(set(doms))),
            shared_service_domains=tuple(sorted(set(shared))),
            shortener_domains=tuple(sorted(set(shorteners))),
            brand_tlds=tuple(sorted(set(tlds))),
            builtin=builtin_flag,
        ))
    return BrandRegistry(tuple(entries))


def _load_one_brand_file(path: pathlib.Path, *, allow_brand_tlds: bool) -> BrandRegistry:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        raw = tomllib.loads(text)
    else:
        raw = json.loads(text)
    if not isinstance(raw, Mapping):
        raise ValueError(f"brand pack {str(path)!r} must be a mapping/object")
    if raw.get("pack_version") == BRAND_PACK_VERSION or raw.get("pack_type") == "brands":
        parsed = validate_brand_pack(raw, source=str(path), allow_brand_tlds=allow_brand_tlds)
        return _registry_from_v2_parsed(parsed)
    # Legacy v1 format: TOML `[brands]` table or top-level JSON/TOML mapping of Brand -> [domains].
    table = raw.get("brands", raw) if path.suffix.lower() == ".toml" else raw
    if not isinstance(table, Mapping):
        raise ValueError("custom brand file must contain a mapping of brand -> domains")
    for brand, doms in table.items():
        if not isinstance(doms, list) or not all(isinstance(d, str) for d in doms):
            raise ValueError(f"custom brand entry {brand!r} must be a list of strings")
    return _registry_from_v1_mapping(table, source=str(path), allow_builtin_metadata=allow_brand_tlds)


def load_brand_registry(
    packs: tuple[str, ...] = ("global",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = BRAND_PACKS_DIR,
) -> BrandRegistry:
    """Load and merge verified Brand Packs (v2 or legacy v1) plus optional custom file."""
    if isinstance(packs, (str, bytes)):
        raise ValueError("packs must be an iterable of pack names, not a string")
    registries: list[BrandRegistry] = []
    root = pathlib.Path(packs_dir).resolve()
    builtin_root = BRAND_PACKS_DIR.resolve()
    for pack in packs:
        key = str(pack).strip().lower()
        if not _PACK_NAME_RE.fullmatch(key):
            raise ValueError(f"invalid brand pack name: {pack!r}")
        path = (root / f"{key}.json").resolve()
        if not path.is_relative_to(root):
            raise ValueError(f"invalid brand pack path: {pack!r}")
        if not path.is_file():
            raise FileNotFoundError(f"unknown brand pack: {pack!r}")
        is_builtin = path.is_relative_to(builtin_root)
        registries.append(_load_one_brand_file(path, allow_brand_tlds=is_builtin))
    if custom_file:
        cpath = pathlib.Path(custom_file).expanduser()
        registries.append(_load_one_brand_file(cpath, allow_brand_tlds=False))
    return merge_brand_registries(*registries)


def load_brand_packs(
    packs: tuple[str, ...] = ("global",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = BRAND_PACKS_DIR,
) -> dict[str, tuple[str, ...]]:
    """Load verified brand->domains ownership from named packs plus optional custom file.

    Returns the backward-compatible `dict[str, tuple[str, ...]]` identity domain view
    (excluding shorteners, preserving built-in `.brand` TLDs).
    """
    return load_brand_registry(packs, custom_file=custom_file, packs_dir=packs_dir).identity_domain_sets()


BUILTIN_REGISTRY: BrandRegistry = load_brand_registry(BUILTIN_BRAND_PACKS)
VERIFIED: dict[str, tuple[str, ...]] = BUILTIN_REGISTRY.identity_domain_sets()
CARRIER_DOMAINS: dict[str, tuple[str, ...]] = BUILTIN_REGISTRY.carrier_domain_sets()


def domain_sets(names, domains):
    if isinstance(domains, BrandRegistry):
        return domains.identity_domain_sets()
    if isinstance(domains, Mapping):
        result = {}
        _, shortener_known, _ = _exclusive_host_exclusions()
        for name, values in domains.items():
            if isinstance(values, str):
                raise ValueError('brand domains must be lists, not strings')
            # Only built-in verified brand entries may assert an ICANN .brand TLD suffix.
            b_meta = BUILTIN_REGISTRY.get(str(name))
            verified_tlds = set(b_meta.brand_tlds) if b_meta is not None else set()
            cleaned: set[str] = set()
            for raw in values:
                if not raw:
                    continue
                val = str(raw).strip().lower()
                if not val:
                    continue
                if val.startswith('.'):
                    if val in verified_tlds:
                        cleaned.add(val)
                    continue
                reg = registrable_domain(val.strip('.'))
                if reg and '.' in reg and reg not in shortener_known:
                    cleaned.add(reg)
            result[str(name)] = tuple(sorted(cleaned))
        return result
    # Compatibility for existing configs/callers. Never grant another brand's
    # domains just because its name and domain both occur in two unrelated lists.
    pool = tuple(domains)
    result = {}
    for name in names:
        known = next((v for k, v in VERIFIED.items() if k.casefold() == name.casefold()), ())
        own = tuple(d for d in pool if d in known)
        # Approved DHL verification expands the old single-domain entry.
        if name.casefold() == 'dhl' and any(d == 'dhl.com' for d in own):
            own = VERIFIED['DHL']
        # Approved ING verification expands the old single-domain entry to include ing.com.
        if name.casefold() == 'ing' and any(d == 'ing.nl' for d in own):
            own = VERIFIED['ING']
        if not known and len(names) == len(pool):
            own = (pool[list(names).index(name)],)
        result[name] = own
    # Preserve protection for known domains present in a legacy flat pool even
    # when its names list omitted that brand. Never silently drop a hard target.
    for name, known in VERIFIED.items():
        if not any(k.casefold() == name.casefold() for k in result):
            own = tuple(d for d in pool if d in known)
            if own:
                result[name] = own
    return result


def resolve_brand_registry(
    brands: Iterable[str] = (),
    brand_domains: BrandRegistry | Mapping[str, Iterable[str]] | Iterable[str] = (),
    *,
    registry: BrandRegistry | None = None,
) -> BrandRegistry:
    """Resolve any caller's brand inputs into a strictly scoped BrandRegistry.

    Active brands present in `BUILTIN_REGISTRY` inherit their verified tier, category,
    match_mode, aliases, capability split, and verified `.brand` TLDs without ever
    leaking unconfigured brands or domains from outside the active scope.
    """
    if isinstance(registry, BrandRegistry):
        return registry
    if isinstance(brand_domains, BrandRegistry):
        return brand_domains
    sets = domain_sets(tuple(brands), brand_domains)
    if not sets:
        return BrandRegistry()
    return _registry_from_v1_mapping(
        sets,
        source="<active>",
        allow_builtin_metadata=True,
        allow_empty=True,
    )


def flatten(domains):
    if isinstance(domains, BrandRegistry):
        return domains.protected_domains
    _, shortener_known, _ = _exclusive_host_exclusions()
    values = (d for group in domains.values() for d in group) if isinstance(domains, Mapping) else domains
    return tuple(sorted({
        str(d).strip().lower()
        for d in values
        if d
        and not str(d).strip().startswith('.')
        and '.' in str(d)
        and str(d).strip().lower() not in shortener_known
    }))


def claimed(display, sets):
    if isinstance(sets, BrandRegistry):
        return sets.claimed(display)
    if isinstance(sets, Mapping):
        reg = resolve_brand_registry(tuple(sets.keys()), sets)
        return reg.claimed(display)
    return tuple(name for name in sets if mentions_brand(display, (name,)))
