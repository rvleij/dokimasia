#!/usr/bin/env python3
"""Validate Dokimasia detection packs (built-in and custom SaaS/tactic packs).

Checks schema integrity, ReDoS-free constraints, safe domain hygiene, and
zero personal/secret data leakage. Exits 0 on success, 1 on any failure.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import detection_packs  # noqa: E402
from dokimasia.bills import valid_iban  # noqa: E402

_SECRET_AND_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("real_scrypt_hash", re.compile(r"scrypt\$\d+\$\d+\$\d+\$[0-9a-f]{16,}\$[0-9a-f]{32,}")),
    ("matrix_room_id", re.compile(r"![A-Za-z0-9]{12,}:[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("home_path", re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+(?:/|\b)")),
    ("rfc1918_ip", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")),
)
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b")
_SYNTHETIC_IBAN_PREFIXES = ("XX00", "NL00TEST", "NL99TEST", "NL01TEST", "DE00", "GB00")


def _extra_repo_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    scripts_dir = str(ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    try:
        import oss_privacy_audit  # type: ignore[import-not-found]
    except Exception:
        return ()
    return tuple(getattr(oss_privacy_audit, "PRIVATE_PATTERNS", ()))


def _scan_file_privacy(path: Path, extra_patterns: tuple[tuple[str, re.Pattern[str]], ...]) -> list[str]:
    findings: list[str] = []
    text = path.read_text(encoding="utf-8")
    all_patterns = (*_SECRET_AND_PRIVACY_PATTERNS, *extra_patterns)
    for lineno, line in enumerate(text.splitlines(), 1):
        for kind, pat in all_patterns:
            if pat.search(line):
                findings.append(f"{path}:{lineno}: matched forbidden pattern {kind}")
        for m in _IBAN_RE.finditer(line):
            cand = m.group(1)
            if cand.startswith(_SYNTHETIC_IBAN_PREFIXES):
                continue
            if valid_iban(cand):
                findings.append(f"{path}:{lineno}: valid non-synthetic IBAN detected ({cand[:4]}...)")
    return findings


BRANDS_DIR = ROOT / "dokimasia" / "brands"


def validate_all(
    *,
    packs_dir: Path = detection_packs.PACKS_DIR,
    brands_dir: Path = BRANDS_DIR,
    custom_saas: list[Path] | None = None,
    custom_tactics: list[Path] | None = None,
    custom_taxonomy: list[Path] | None = None,
    custom_brands: list[Path] | None = None,
) -> dict:
    errors: list[str] = []
    saas_packs: list[dict] = []
    tactic_packs: list[dict] = []
    taxonomy_packs: list[dict] = []
    brand_packs: list[dict] = []
    seen_tactic_ids: set[str] = set()
    seen_taxonomy_rules: set[str] = set()
    seen_brand_domains: dict[str, str] = {}
    seen_brand_tlds: dict[str, str] = {}
    seen_brand_meta: dict[str, tuple[str, str, str, str]] = {}
    extra_patterns = _extra_repo_patterns()

    pdir = Path(packs_dir)
    if not pdir.is_dir():
        errors.append(f"packs directory does not exist: {pdir}")
    else:
        pack_files = sorted(pdir.glob("*.json"))
        if not pack_files:
            errors.append(f"no .json detection packs found in {pdir}")
        for path in pack_files:
            errors.extend(_scan_file_privacy(path, extra_patterns))
            try:
                data = detection_packs._load_structured_file(path)
                pack_type = data.get("pack_type")
                if pack_type == "saas_abuse":
                    entries = detection_packs.validate_saas_pack(data, source=str(path))
                    saas_packs.append({
                        "file": str(path),
                        "name": str(data.get("name", "")),
                        "entries": len(entries),
                    })
                elif pack_type == "tactics":
                    rules = detection_packs.validate_tactic_pack(data, source=str(path), allow_hard=False)
                    for rule in rules:
                        if rule["id"] in seen_tactic_ids:
                            raise ValueError(f"{path}: duplicate rule id {rule['id']!r} across packs")
                        seen_tactic_ids.add(rule["id"])
                    tactic_packs.append({
                        "file": str(path),
                        "name": str(data.get("name", "")),
                        "rules": len(rules),
                    })
                elif pack_type == "taxonomy":
                    parsed = detection_packs.validate_taxonomy_pack(data, source=str(path))
                    for rule in parsed["intent_rules"]:
                        if rule["name"] in seen_taxonomy_rules:
                            raise ValueError(f"{path}: duplicate taxonomy rule name {rule['name']!r} across packs")
                        seen_taxonomy_rules.add(rule["name"])
                    taxonomy_packs.append({
                        "file": str(path),
                        "name": parsed["name"],
                        "rules": len(parsed["intent_rules"]),
                        "kind_hint_categories": sorted(parsed["kind_domain_hints"].keys()),
                    })
                else:
                    errors.append(f"{path}: unknown pack_type {pack_type!r}")
            except Exception as exc:
                errors.append(f"{path}: {exc}")

    builtin_exclusive_domains: dict[str, str] = {}
    seen_brand_shorteners: dict[str, str] = {}

    def _check_brand_pack(path: Path, *, allow_brand_tlds: bool, custom: bool = False) -> None:
        errors.extend(_scan_file_privacy(path, extra_patterns))
        try:
            data = detection_packs._load_structured_file(path)
            parsed = detection_packs.validate_brand_pack(
                data,
                source=str(path),
                allow_brand_tlds=allow_brand_tlds,
            )
            for b in parsed["brands"]:
                bname = b["name"]
                b_cf = bname.casefold()
                prev_meta = seen_brand_meta.get(b_cf)
                if prev_meta is not None and not custom:
                    prev_name, prev_tier, prev_cat, prev_mode = prev_meta
                    if (
                        prev_tier != b["tier"]
                        or prev_cat != b["category"]
                        or prev_mode != b["match_mode"]
                    ):
                        raise ValueError(
                            f"{path}: brand {bname!r} disagrees with {prev_name!r} "
                            f"(tier={b['tier']!r} vs {prev_tier!r}, "
                            f"category={b['category']!r} vs {prev_cat!r}, "
                            f"match_mode={b['match_mode']!r} vs {prev_mode!r})"
                        )
                elif not custom:
                    seen_brand_meta[b_cf] = (bname, b["tier"], b["category"], b["match_mode"])
                for dom in b["domains"]:
                    prev_owner = seen_brand_domains.get(dom)
                    if prev_owner is not None and prev_owner.casefold() != b_cf:
                        raise ValueError(
                            f"{path}: domain {dom!r} claimed by both {prev_owner!r} and {bname!r}"
                        )
                    prev_short = seen_brand_shorteners.get(dom)
                    if prev_short is not None:
                        raise ValueError(
                            f"{path}: domain {dom!r} conflicts with shortener_domains of {prev_short!r}"
                        )
                    seen_brand_domains[dom] = bname
                    if not custom:
                        builtin_exclusive_domains[dom] = bname
                for dom in b["shared_service_domains"]:
                    if custom and dom in builtin_exclusive_domains:
                        raise ValueError(
                            f"{path}: custom brand {bname!r} cannot demote built-in exclusive "
                            f"domain {dom!r} (owned by {builtin_exclusive_domains[dom]!r}) into shared_service_domains"
                        )
                    prev_owner = seen_brand_domains.get(dom)
                    if prev_owner is not None and prev_owner.casefold() != b_cf:
                        raise ValueError(
                            f"{path}: domain {dom!r} claimed by both {prev_owner!r} and {bname!r}"
                        )
                    prev_short = seen_brand_shorteners.get(dom)
                    if prev_short is not None:
                        raise ValueError(
                            f"{path}: domain {dom!r} conflicts with shortener_domains of {prev_short!r}"
                        )
                    seen_brand_domains[dom] = bname
                for dom in b["shortener_domains"]:
                    prev_owner = seen_brand_domains.get(dom)
                    if prev_owner is not None:
                        raise ValueError(
                            f"{path}: shortener_domains entry {dom!r} in {bname!r} collides with "
                            f"identity domain owned by {prev_owner!r}"
                        )
                    prev_short = seen_brand_shorteners.get(dom)
                    if prev_short is not None and prev_short.casefold() != b_cf:
                        raise ValueError(
                            f"{path}: shortener domain {dom!r} claimed by both {prev_short!r} and {bname!r}"
                        )
                    seen_brand_shorteners[dom] = bname
                for tld in b["brand_tlds"]:
                    prev_owner = seen_brand_tlds.get(tld)
                    if prev_owner is not None and prev_owner.casefold() != b_cf:
                        raise ValueError(
                            f"{path}: brand TLD {tld!r} claimed by both {prev_owner!r} and {bname!r}"
                        )
                    seen_brand_tlds[tld] = bname
            entry_info = {
                "file": str(path),
                "name": parsed["name"],
                "brands": len(parsed["brands"]),
            }
            if custom:
                entry_info["custom"] = True
            brand_packs.append(entry_info)
        except Exception as exc:
            errors.append(f"{path}: {exc}")

    bdir = Path(brands_dir)
    if not bdir.is_dir():
        errors.append(f"brands directory does not exist: {bdir}")
    else:
        brand_files = sorted(bdir.glob("*.json"))
        if not brand_files:
            errors.append(f"no .json brand packs found in {bdir}")
        for path in brand_files:
            _check_brand_pack(path, allow_brand_tlds=True, custom=False)

    for cpath in custom_saas or ():
        path = Path(cpath).expanduser()
        if not path.is_file():
            errors.append(f"custom SaaS pack not found: {path}")
            continue
        errors.extend(_scan_file_privacy(path, extra_patterns))
        try:
            data = detection_packs._load_structured_file(path)
            entries = detection_packs.validate_saas_pack(data, source=str(path))
            saas_packs.append({
                "file": str(path),
                "name": str(data.get("name", "")),
                "entries": len(entries),
                "custom": True,
            })
        except Exception as exc:
            errors.append(f"{path}: {exc}")

    for cpath in custom_tactics or ():
        path = Path(cpath).expanduser()
        if not path.is_file():
            errors.append(f"custom tactics pack not found: {path}")
            continue
        errors.extend(_scan_file_privacy(path, extra_patterns))
        try:
            data = detection_packs._load_structured_file(path)
            rules = detection_packs.validate_tactic_pack(data, source=str(path), allow_hard=False)
            for rule in rules:
                if rule["id"] in seen_tactic_ids:
                    raise ValueError(f"{path}: duplicate rule id {rule['id']!r} across packs")
                seen_tactic_ids.add(rule["id"])
            tactic_packs.append({
                "file": str(path),
                "name": str(data.get("name", "")),
                "rules": len(rules),
                "custom": True,
            })
        except Exception as exc:
            errors.append(f"{path}: {exc}")

    for cpath in custom_taxonomy or ():
        path = Path(cpath).expanduser()
        if not path.is_file():
            errors.append(f"custom taxonomy pack not found: {path}")
            continue
        errors.extend(_scan_file_privacy(path, extra_patterns))
        try:
            data = detection_packs._load_structured_file(path)
            parsed = detection_packs.validate_taxonomy_pack(data, source=str(path))
            for rule in parsed["intent_rules"]:
                if rule["name"] in seen_taxonomy_rules:
                    raise ValueError(f"{path}: duplicate taxonomy rule name {rule['name']!r} across packs")
                seen_taxonomy_rules.add(rule["name"])
            taxonomy_packs.append({
                "file": str(path),
                "name": parsed["name"],
                "rules": len(parsed["intent_rules"]),
                "kind_hint_categories": sorted(parsed["kind_domain_hints"].keys()),
                "custom": True,
            })
        except Exception as exc:
            errors.append(f"{path}: {exc}")

    for cpath in custom_brands or ():
        path = Path(cpath).expanduser()
        if not path.is_file():
            errors.append(f"custom brand pack not found: {path}")
            continue
        _check_brand_pack(path, allow_brand_tlds=False, custom=True)

    return {
        "ok": len(errors) == 0,
        "packs_dir": str(pdir),
        "brands_dir": str(bdir),
        "saas_packs": saas_packs,
        "tactic_packs": tactic_packs,
        "taxonomy_packs": taxonomy_packs,
        "brand_packs": brand_packs,
        "total_saas_entries": sum(p["entries"] for p in saas_packs),
        "total_tactic_rules": sum(p["rules"] for p in tactic_packs),
        "total_taxonomy_rules": sum(p["rules"] for p in taxonomy_packs),
        "total_brands": sum(p["brands"] for p in brand_packs),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--packs-dir",
        type=Path,
        default=detection_packs.PACKS_DIR,
        help="Directory containing built-in *.json detection packs",
    )
    ap.add_argument(
        "--brands-dir",
        type=Path,
        default=BRANDS_DIR,
        help="Directory containing built-in *.json v2 brand packs",
    )
    ap.add_argument(
        "--custom-saas",
        action="append",
        type=Path,
        default=[],
        help="Optional custom SaaS abuse pack file (.json or .toml); may be repeated",
    )
    ap.add_argument(
        "--custom-tactics",
        action="append",
        type=Path,
        default=[],
        help="Optional custom tactic rules pack file (.json or .toml); may be repeated",
    )
    ap.add_argument(
        "--custom-taxonomy",
        action="append",
        type=Path,
        default=[],
        help="Optional custom taxonomy rules pack file (.json or .toml); may be repeated",
    )
    ap.add_argument(
        "--custom-brands",
        action="append",
        type=Path,
        default=[],
        help="Optional custom v2 brand pack file (.json or .toml); may be repeated",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Pretty-print JSON summary output",
    )
    args = ap.parse_args(argv)

    summary = validate_all(
        packs_dir=args.packs_dir,
        brands_dir=args.brands_dir,
        custom_saas=args.custom_saas,
        custom_tactics=args.custom_tactics,
        custom_taxonomy=args.custom_taxonomy,
        custom_brands=args.custom_brands,
    )
    indent = 2 if args.json else None
    print(json.dumps(summary, indent=indent))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
