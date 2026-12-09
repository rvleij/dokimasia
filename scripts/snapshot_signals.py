#!/usr/bin/env python3
"""Snapshot the FULL `rule_signals` dict for every fixture, for a fixed variant grid.

Why: Fase D1 adds optional `relation=`/`dev=` parameters to `rule_signals`, and the hard
constraint is that `relation is None` stays BYTE-IDENTICAL to today. The strongest proof is a
full-dict snapshot taken with the pre-change code, committed as JSON, and asserted
afterwards — a diff over every key (facts, auth, hits, hard_hits, hard, floor, covered,
bulk, spam_score, rspamd, rspamd_caught, history_hits, sent_to), not a spot check.

Regenerate only after an INTENTIONAL behaviour change (and then update the Fase D1
identity test to a new snapshot with a note); any other diff means the no-baseline path
drifted, which is exactly what this file exists to catch.

    python3 scripts/snapshot_signals.py            # writes tests/fixtures/signals_none.json
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dokimasia import features as F                      # noqa: E402
from dokimasia.signals import rule_signals               # noqa: E402

FIX = ROOT / "tests" / "fixtures"
BRANDS = ("ABN AMRO", "Kendrion")
DOMAINS = ("abnamro.nl", "kendrion.com", "ing.nl")

# The grid: every rule branch that can differ, with no relation input anywhere near it.
VARIANTS = {
    "stranger-personal":      dict(history_hits=0, sent_to=0, personal_contact=True),
    "stranger-generic":       dict(history_hits=0, sent_to=0, personal_contact=False),
    "established-in":         dict(history_hits=40, sent_to=0, personal_contact=True),
    "known-out":              dict(history_hits=0, sent_to=3, personal_contact=True),
    "two-way":                dict(history_hits=40, sent_to=3, personal_contact=True),
}


def serialisable(out: dict) -> dict:
    clean = {}
    for key, value in out.items():
        if isinstance(value, (list, dict, str, int, float, bool)) or value is None:
            clean[key] = value
        else:
            clean[key] = repr(value)     # nothing in the dict is exotic; fail loudly if it is
    return clean


def main() -> int:
    snap: dict[str, dict] = {}
    for eml in sorted(FIX.glob("*.eml")):
        msg = F.parse_message(eml.read_bytes())
        for label, extra in VARIANTS.items():
            out = rule_signals(msg, brands=BRANDS, brand_domains=DOMAINS,
                               authserv="mail.example.com", **extra)
            snap[f"{eml.name}::{label}"] = serialisable(out)
        # The own-domain exemption only has meaning on mail that claims our domain.
        if eml.name == "nextcloud_local.eml":
            out = rule_signals(msg, brands=BRANDS, brand_domains=DOMAINS,
                               authserv="mail.example.com", history_hits=0, sent_to=0,
                               own_domain="example.com")
            snap[f"{eml.name}::own-domain"] = serialisable(out)

    dest = FIX / "signals_none.json"
    dest.write_text(json.dumps(snap, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    print(f"{len(snap)} dicts -> {dest} ({dest.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
