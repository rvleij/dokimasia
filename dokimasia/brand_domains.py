"""Explicit brand ownership, never learned from mail or reputation.

Legacy flat configs are migrated by known ownership (not list index: ONVZ has
2 domains). Unknown custom brands require the new name -> domain-list table.
DNS/ownership evidence for DHL is recorded in docs/brand-domains.md.
"""
from __future__ import annotations
from collections.abc import Mapping
import json
import pathlib
import re
import tomllib
from .features import registrable_domain, mentions_brand

BRAND_PACKS_DIR = pathlib.Path(__file__).with_name("brands")
_PACK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def load_brand_packs(
    packs: tuple[str, ...] = ("global",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = BRAND_PACKS_DIR,
) -> dict[str, tuple[str, ...]]:
    """Load verified brand->domains ownership from named packs plus optional custom file.

    Custom files may be JSON (`{"Brand": ["example.com"]}`) or TOML
    (`[brands]\n"Brand" = ["example.com"]` or top-level `"Brand" = [...]`).
    """
    if isinstance(packs, (str, bytes)):
        raise ValueError("packs must be an iterable of pack names, not a string")
    merged: dict[str, list[str]] = {}
    root = pathlib.Path(packs_dir).resolve()
    for pack in packs:
        key = str(pack).strip().lower()
        if not _PACK_NAME_RE.fullmatch(key):
            raise ValueError(f"invalid brand pack name: {pack!r}")
        path = (root / f"{key}.json").resolve()
        if not path.is_relative_to(root):
            raise ValueError(f"invalid brand pack path: {pack!r}")
        if not path.is_file():
            raise FileNotFoundError(f"unknown brand pack: {pack!r}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, Mapping):
            raise ValueError(f"brand pack {pack!r} must be a JSON object")
        for brand, doms in data.items():
            if not isinstance(doms, list) or not all(isinstance(d, str) for d in doms):
                raise ValueError(f"brand pack {pack!r} entry {brand!r} must be a list of strings")
            merged.setdefault(str(brand), []).extend(doms)
    if custom_file:
        cpath = pathlib.Path(custom_file).expanduser()
        if cpath.suffix.lower() == ".toml":
            raw = tomllib.loads(cpath.read_text(encoding="utf-8"))
            table = raw.get("brands", raw) if isinstance(raw, Mapping) else {}
        else:
            table = json.loads(cpath.read_text(encoding="utf-8"))
        if not isinstance(table, Mapping):
            raise ValueError("custom brand file must contain a mapping of brand -> domains")
        for brand, doms in table.items():
            if not isinstance(doms, list) or not all(isinstance(d, str) for d in doms):
                raise ValueError(f"custom brand entry {brand!r} must be a list of strings")
            merged.setdefault(str(brand), []).extend(doms)
    return {
        brand: tuple(dict.fromkeys(d.strip().lower() for d in doms if d.strip()))
        for brand, doms in merged.items()
    }


VERIFIED = {
    'ABN AMRO': ('abnamro.nl',), 'ING': ('ing.nl', 'ing.com'),
    'Rabobank': ('rabobank.nl',), 'Kendrion': ('kendrion.com',),
    'Microsoft': ('microsoft.com', '.microsoft'), 'Apple': ('apple.com', '.apple'),
    'Amazon': ('amazon.com', 'amazon.nl', 'amazon.de', 'amazon.co.uk', 'amazon.fr', 'amazon.eu', '.amazon'),
    'DEGIRO': ('degiro.nl', 'degiro.com', 'degiro.de', 'degiro.eu'),
    'Belastingdienst': ('belastingdienst.nl',), 'DigiD': ('digid.nl',),
    'MijnOverheid': ('overheid.nl', 'mijnoverheid.nl'),
    'CJIB': ('cjib.nl',),
    'ICS': ('icscards.nl',),
    'PostNL': ('postnl.nl',), 'DPD': ('dpd.com', 'dpd.nl'),
    'DHL': ('dhl.com', 'dhl.de', 'dhl.nl', 'dhlparcel.nl', 'dhlecommerce.nl'),
    'PayPal': ('paypal.com',), 'ONVZ': ('onvz.nl', 'onvzzorg.nl'),
    'American Express': ('americanexpress.com', 'amex.com', '.amex'),
    'Google': ('google.com', 'c.gle', 'g.co', 'goo.gl', '.google'),
    'KPN': ('kpn.com', 'kpn.nl'), 'Ziggo': ('ziggo.nl',), 'Odido': ('odido.nl',),
    'ANWB': ('anwb.nl',), 'Marktplaats': ('marktplaats.nl',),
    'bunq': ('bunq.com',), 'Triodos': ('triodos.nl',),
    'SNS Bank': ('snsbank.nl',), 'ASN Bank': ('asnbank.nl',),
    'Zilveren Kruis': ('zilverenkruis.nl',),
    'Nederlandse Loterij': (
        'nederlandseloterij.nl', 'staatsloterij.nl', 'miljoenenspel.nl',
        'eurojackpot.nl', 'lotto.nl', 'toto.nl',
    ),
    'SVB': ('svb.nl',), 'UWV': ('uwv.nl',), 'DUO': ('duo.nl',),
}
CARRIER_DOMAINS = {b: VERIFIED[b] for b in ('PostNL', 'DPD', 'DHL')}

def domain_sets(names, domains):
    if isinstance(domains, Mapping):
        result = {}
        for name, values in domains.items():
            if isinstance(values, str):
                raise ValueError('brand domains must be lists, not strings')
            # Only built-in VERIFIED brand entries may assert an ICANN .brand TLD suffix.
            verified_tlds = {
                v.lower() for k, doms in VERIFIED.items() if k.casefold() == str(name).casefold()
                for v in doms if v.startswith('.')
            }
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
                if reg and '.' in reg:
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


def flatten(domains):
    values = (d for group in domains.values() for d in group) if isinstance(domains, Mapping) else domains
    return tuple(sorted({d for d in values if d and not str(d).startswith('.') and '.' in str(d)}))


def claimed(display, sets):
    return tuple(name for name in sets if mentions_brand(display, (name,)))
