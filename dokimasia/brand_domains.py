"""Explicit brand ownership, never learned from mail or reputation.

Legacy flat configs are migrated by known ownership (not list index: ONVZ has
2 domains). Unknown custom brands require the new name -> domain-list table.
Custom brand pack setup is documented in docs/getting-started.md.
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


def mailbox_inherits_instance_brands(brands_raw: object) -> bool:
    """True unless a mailbox `[brands]` table explicitly opts out via `replace_instance_packs = true`."""
    if not isinstance(brands_raw, Mapping):
        return True
    replace_flag = brands_raw.get("replace_instance_packs", False)
    if not isinstance(replace_flag, bool):
        raise ValueError("[brands].replace_instance_packs must be true or false")
    return not replace_flag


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


def load_brand_packs(
    packs: tuple[str, ...] = ("global",),
    *,
    custom_file: str | pathlib.Path = "",
    packs_dir: pathlib.Path = BRAND_PACKS_DIR,
) -> dict[str, tuple[str, ...]]:
    """Load verified brand->domains ownership from named packs plus optional custom file.

    Custom files may be JSON (`{"Brand": ["example.com"]}`) or TOML
    (`[brands]\n"Brand" = ["example.com"]` or top-level `"Brand" = [...]`).
    Brand keys differing only in letter case merge under the first canonical name.
    """
    if isinstance(packs, (str, bytes)):
        raise ValueError("packs must be an iterable of pack names, not a string")
    tables: list[dict[str, list[str]]] = []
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
        pack_table: dict[str, list[str]] = {}
        for brand, doms in data.items():
            if not isinstance(doms, list) or not all(isinstance(d, str) for d in doms):
                raise ValueError(f"brand pack {pack!r} entry {brand!r} must be a list of strings")
            pack_table.setdefault(str(brand), []).extend(doms)
        tables.append(pack_table)
    if custom_file:
        cpath = pathlib.Path(custom_file).expanduser()
        if cpath.suffix.lower() == ".toml":
            raw = tomllib.loads(cpath.read_text(encoding="utf-8"))
            table = raw.get("brands", raw) if isinstance(raw, Mapping) else {}
        else:
            table = json.loads(cpath.read_text(encoding="utf-8"))
        if not isinstance(table, Mapping):
            raise ValueError("custom brand file must contain a mapping of brand -> domains")
        custom_table: dict[str, list[str]] = {}
        for brand, doms in table.items():
            if not isinstance(doms, list) or not all(isinstance(d, str) for d in doms):
                raise ValueError(f"custom brand entry {brand!r} must be a list of strings")
            custom_table.setdefault(str(brand), []).extend(doms)
        tables.append(custom_table)
    return merge_brand_sets(*tables)


VERIFIED = {
    'ABN AMRO': ('abnamro.nl',), 'ING': ('ing.nl', 'ing.com', 'ing.de', 'ing-diba.de'),
    'Rabobank': ('rabobank.nl',),
    'Microsoft': ('microsoft.com', '.microsoft'), 'Apple': ('apple.com', '.apple'),
    'Amazon': ('amazon.com', 'amazon.nl', 'amazon.de', 'amazon.co.uk', 'amazon.fr', 'amazon.eu', '.amazon'),
    'DEGIRO': ('degiro.nl', 'degiro.com', 'degiro.de', 'degiro.eu'),
    'Belastingdienst': ('belastingdienst.nl',), 'DigiD': ('digid.nl',),
    'MijnOverheid': ('overheid.nl', 'mijnoverheid.nl'),
    'CJIB': ('cjib.nl',),
    'ICS': ('icscards.nl',),
    'PostNL': ('postnl.nl',), 'DPD': ('dpd.com', 'dpd.nl', 'dpd.de'),
    'DHL': ('dhl.com', 'dhl.de', 'dhl.nl', 'dhlparcel.nl', 'dhlecommerce.nl', 'dhlpaket.de'),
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
