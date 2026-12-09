#!/usr/bin/env python3
"""Fase D1 tracer: the known supplier that announces a new IBAN — old vs baseline decision.

The case invoice fraud is shaped like: a supplier with 40 prior inbound invoices, always
paid, whose next mail carries a NEW bank account number. Today's daemon answers from the
correspondent cache — `history_hits=40` — and that one number closes both gates at once:
no first-contact floor, and `should_escalate` returns False before the personalisation
test is even reached. The baseline is supposed to reopen exactly this case: the mail's
live shape (betaalverzoek, no attachment) is not in the sender's memory (factuur 38x met
bijlage), so the ONE lookup derives nieuwe_vorm + intentie_verschuiving, the floor rises
to review, and the dev gate queues a dossier where the old trigger said "bekend, geen
onderzoek".

REAL CODE PATHS, nothing mocked:

* the fixture's relation is seeded as REAL rows in a private t_tracer_<uuid> schema
  (contact + shape_seen; NO rel_dev rows — the deviation must be DERIVED by the live
  lookup, never seeded, or the tracer would prove nothing about the derivation);
* `main.process_uid` runs twice end-to-end over the .eml with only the IMAP transport
  stubbed (the probe_pipeline pattern): real rules, real prompt, real model call, real
  policy, real escalation insert — into a SCRATCH SQLite ledger, in dark mode, so
  nothing can flag, move, alert or write anywhere real;
* the verdict, token counts and trigger reasons are read back from the scratch ledger's
  real rows; the floors, hits and prompts printed beside them are recomputed with the
  SAME pure functions process_uid calls on the same inputs (deterministic — display only).

Expected: OLD = no escalation (floor safe), NEW = review + dossier. The tracer prints
whatever actually happened and says so plainly if it differs — the fixture is never
tuned to make the output look right.

    set -a; . ./.env; set +a
    export DOKIMASIA_DSN="postgresql://$PGUSER:$PGPASSWORD@127.0.0.1:5433/$PGDATABASE"
    python3 scripts/tracer_known_iban.py [--config config/mailboxes/primary.toml] [--keep]
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import io
import os
import pathlib
import sys
import tempfile
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import psycopg2
import psycopg2.extensions

from dokimasia import baseline as baseline_mod
from dokimasia import classify, escalation, features, signals
from dokimasia import main as M
from dokimasia.config import load_config
from dokimasia.store import Store

SUPPLIER = "facturatie@vliegservice-flevo.nl"
DOM = "vliegservice-flevo.nl"
HISTORY, SENT_TO = 40, 0          # today's correspondent cache for this supplier
INVOICE_SHAPES = (("factuur|a1l0|att|in", 38), ("factuur|a0l0|txt|in", 2))


def dsn_with_options(dsn: str, options: str) -> str:
    kw = psycopg2.extensions.parse_dsn(dsn)
    return psycopg2.extensions.make_dsn(**kw, options=options)


def seed_fixture(dsn: str, schema: str, mailbox: str) -> None:
    """The fixture premise as REAL rows: one supplier, 40 inbound invoices, no deviations.

    `last_seen` sits 13 days back so the relation is established AND active (not dormant);
    the 40 in_n split over the two factuur shapes is the memory the live betaalverzoek
    mail has to differ from. kind_source 'rule:tracer' keeps provenance honest.
    """
    from baseline_harvest import BaselineWriter
    writer = BaselineWriter(dsn_with_options(dsn, f"-c search_path={schema},public"),
                            schema=schema)
    cur = writer.db.cursor()
    cur.execute(
        f"INSERT INTO {schema}.contact (mailbox, addr, dom, kind, kind_source, first_seen, "
        f"last_seen, in_n, out_n, in_junk, in_trash, reply_rate, reply_latency_h, initiations) "
        f"VALUES (%s, %s, %s, 'leverancier', 'rule:tracer', %s, now() - interval '13 days', "
        f"40, 0, 0, 0, 0, NULL, 0)",
        (mailbox, SUPPLIER, DOM, datetime.date(2025, 11, 17)))
    for shape, n in INVOICE_SHAPES:
        cur.execute(
            f"INSERT INTO {schema}.shape_seen (mailbox, addr, shape, first_at, last_at, n) "
            f"VALUES (%s, %s, %s, %s, now() - interval '13 days', %s)",
            (mailbox, SUPPLIER, shape, datetime.date(2025, 11, 17), n))
    writer.db.commit()
    writer.db.close()


class StubBox:
    """Only the IMAP transport is stubbed; no decision is. `count_from`/`count_sent_to`
    return the correspondent-cache numbers today's daemon would hold for this sender."""

    def __init__(self, raw: bytes, history: int, sent_to: int):
        self.raw, self.history, self.sent_to = raw, history, sent_to

    def fetch_raw(self, uid):
        return self.raw

    def count_sent_to(self, addr, folder="Sent"):
        return self.sent_to

    def count_from(self, addr, folders, exclude_uid=None):
        return self.history

    def current_flags(self, uid):
        return []

    def select(self, folder, readonly=False):
        return 1

    def ensure_folder(self, name):
        pass

    def alive(self):
        return True

    def close(self):
        pass


def run_scenario(cfg, raw: bytes, *, dsn: str, baseline, tag: str, uid: int = 999,
                 keep: bool = False) -> dict:
    """One full `process_uid` over the fixture, into a fresh disposable PG schema (dark mode)."""
    kw = psycopg2.extensions.parse_dsn(dsn)
    sc_schema = "t_tracer_sc_" + uuid.uuid4().hex[:10]
    admin = psycopg2.connect(psycopg2.extensions.make_dsn(**kw))
    admin.autocommit = True
    try:
        admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{sc_schema}"')
    finally:
        admin.close()
    store = Store(dsn_with_options(dsn, f"-c search_path={sc_schema},public"))
    store.mailbox = cfg.imap.mailbox
    try:
        store.set_uidvalidity(cfg.imap.mailbox, 1)      # add_escalation needs it (probe lesson)
        box = StubBox(raw, HISTORY, SENT_TO)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            M.process_uid(cfg, store, box, uid, dry_run=False, baseline=baseline)
        journal = [line for line in buf.getvalue().splitlines() if line.strip()]
        row = store._one(
            "SELECT verdict, confidence, category, reasons, tokens_in, tokens_out, latency_ms "
            "FROM mail WHERE uid=%s", (uid,))
        pending = store.pending_escalations()
        return {"journal": journal, "row": dict(row) if row else None,
                "pending": [dict(r) for r in pending], "schema": sc_schema}
    finally:
        store.close()
        if not keep:
            admin = psycopg2.connect(psycopg2.extensions.make_dsn(**kw))
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{sc_schema}" CASCADE')
            finally:
                admin.close()


def deterministic_view(cfg, raw: bytes, baseline):
    """The same pure functions `process_uid` calls, on the same inputs — floors, hits,
    prompt and the trigger's answer for DISPLAY (the decisions themselves come from the
    process_uid runs and the scratch ledger above). Mirrors process_uid line for line."""
    msg = features.parse_message(raw)
    facts = features.sender_facts(msg, cfg.brands.names)
    message_id = (msg.get("Message-ID") or "").strip()
    auth = features.auth_summary(msg, cfg.imap.authserv_id, M.own_domain(cfg))
    body = features.body_text(msg, cfg.llm.max_body_chars)
    links = features.extract_links(msg, cfg.limits.max_links)
    attachments = features.attachments_summary(msg)
    personal_score, _ = escalation.personal_signals(
        facts=facts, body=body, employers=cfg.escalation.employers,
        first_name=cfg.escalation.first_name)
    relation = dev = None
    if baseline is not None:
        shape = intent = None
        if facts["from_addr"]:
            shape, intent = baseline_mod.live_shape(msg, facts["from_addr"],
                                                    facts["registrable_domain"])
        relation = baseline.lookup(cfg.imap.mailbox, facts["from_addr"],
                                   facts["registrable_domain"], shape=shape, intent=intent,
                                   mid=baseline_mod.mid_hash(message_id) if message_id else None)
        if relation is not None:
            dev = relation.get("dev_kinds") or None
    sig = signals.rule_signals(msg, brands=cfg.brands.names, brand_domains=cfg.brands.domains,
                              authserv=cfg.imap.authserv_id, history_hits=HISTORY,
                              sent_to=SENT_TO, thread_level=0, trusted=cfg.trusted_senders,
                              max_links=cfg.limits.max_links, own_senders=cfg.skip_review,
                              own_domain=M.own_domain(cfg),
                              rspamd_threshold=cfg.rspamd.review_score,
                              personal_contact=personal_score > 0,
                              relation=relation, dev=dev)
    prompt = classify.build_prompt(facts, sig["auth"], sig, body, links, attachments,
                                   cfg.llm.max_body_chars, cfg.rspamd.review_score,
                                   relation=relation)
    return {"sig": sig, "prompt": prompt, "relation": relation, "dev": dev}


def print_scenario(tag: str, result: dict, view: dict) -> None:
    print(f"--- {tag} " + "-" * max(0, 70 - len(tag)))
    for line in result["journal"]:
        print(f"  {line}")
    sig = view["sig"]
    print(f"  floor : {sig['floor']:<10} hard: {sig['hard']} "
          f"hard_hits: {sig['hard_hits'] or 'geen'}")
    print(f"  hits  : {' | '.join(sig['hits']) or 'geen'}")
    rel = view["relation"]
    if rel is not None:
        print(f"  lookup: kind={rel['kind']} in_n={rel['in_n']} out_n={rel['out_n']} "
              f"days_since={(rel['days_since'] or 0):.0f} dev={view['dev']}")
    row = result["row"]
    if row:
        print(f"  mail  : {row['verdict']} {row['confidence']:.2f} ({row['category']}) "
              f"tokens {row['tokens_in']}/{row['tokens_out']} "
              f"{row['latency_ms']} ms — redens: {row['reasons']}")
    if result["pending"]:
        for esc in result["pending"]:
            print(f"  ESCALATIE #{esc['id']} in de wachtrij — "
                  f"trigger: {esc['trigger_reasons'].replace(chr(10), ' | ')}")
    else:
        print("  escalatie: NEE — niets in de wachtrij")


def main() -> int:
    ap = argparse.ArgumentParser(description="Fase D1 tracer: bekende leverancier, nieuw IBAN")
    ap.add_argument("--config", default="config/mailboxes/primary.toml")
    ap.add_argument("--eml", default=str(ROOT / "tests" / "fixtures" / "supplier_new_iban.eml"))
    ap.add_argument("--keep", action="store_true",
                    help="bewaar de scratch-ledgers en het tracer-schema (debug)")
    ap.add_argument("--llm-base-url", default="",
                    help="alleen als de geconfigureerde endpoint platligt (bv. quota): een "
                         "ander OpenAI-compatibel endpoint. De call blijft echt en het "
                         "besluit staat erin; de vervanging wordt luid afgedrukt.")
    ap.add_argument("--llm-model", default="")
    ap.add_argument("--llm-key-env", default="")
    args = ap.parse_args()

    dsn = os.environ.get("DOKIMASIA_DSN", "").strip()
    if not dsn:
        print("DOKIMASIA_DSN ontbreekt — zet hem zoals in de docstring; de tracer bewijst "
              "juist het baseline-pad.")
        return 2

    cfg = load_config(args.config)
    cfg = dataclasses.replace(cfg, actions=dataclasses.replace(cfg.actions, mode="dark"))
    if args.llm_base_url or args.llm_model or args.llm_key_env:
        geconfigureerd = cfg.llm
        cfg = dataclasses.replace(
            cfg, llm=dataclasses.replace(
                geconfigureerd,
                base_url=args.llm_base_url or geconfigureerd.base_url,
                model=args.llm_model or geconfigureerd.model,
                key_env=args.llm_key_env or geconfigureerd.key_env))
        print(f"LET OP — model-endpoint vervangen: {cfg.llm.model} via {cfg.llm.base_url} "
              f"(sleutel uit {cfg.llm.key_env}). Geconfigureerd was {geconfigureerd.model} "
              f"via {geconfigureerd.base_url}, maar die endpoint antwoordt niet "
              "(bv. quotum op). De modelcalls zijn echt; de deterministische hekken "
              "(floor, hard, escalatie) zijn endpoint-onafhankelijk.")
    raw = pathlib.Path(args.eml).read_bytes()
    mailbox = cfg.imap.mailbox

    schema = "t_tracer_" + uuid.uuid4().hex[:10]
    kw = psycopg2.extensions.parse_dsn(dsn)
    admin = psycopg2.connect(psycopg2.extensions.make_dsn(**kw))
    admin.autocommit = True
    admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
    admin.close()
    seed_fixture(dsn, schema, mailbox)
    baseline = baseline_mod.Baseline(dsn_with_options(dsn, f"-c search_path={schema},public"),
                                     schema=schema)
    try:
        print("=" * 78)
        print("Fase D1 tracer — bekende leverancier (40 facturen, altijd betaald), NIEUW IBAN")
        print(f"fixture : {args.eml}")
        print(f"premise : {mailbox} x {SUPPLIER} — leverancier, 40 in / 0 uit, laatste "
              f"mail 13 dagen geleden, vormen: " +
              ", ".join(f"{s} ({n}x)" for s, n in INVOICE_SHAPES))
        print("pad     : main.process_uid, echte regels + echte modelcall, scratch-ledger, "
              "dark mode")

        old = run_scenario(cfg, raw, dsn=dsn, baseline=None, tag="OUDE pad", keep=args.keep)
        old_view = deterministic_view(cfg, raw, None)
        new = run_scenario(cfg, raw, dsn=dsn, baseline=baseline, tag="NIEUWE pad", keep=args.keep)
        new_view = deterministic_view(cfg, raw, baseline)

        print()
        print_scenario("OUDE pad (geen baseline — zo draait de daemon vandaag)", old, old_view)
        print()
        print_scenario("NIEUWE pad (baseline: precies één lookup per mail)", new, new_view)

        print()
        print("--- prompt VOOR (oud) " + "-" * 50)
        print(old_view["prompt"])
        print("--- prompt NA (nieuw) " + "-" * 50)
        print(new_view["prompt"])
        if old["row"] and new["row"]:
            delta = int(new["row"]["tokens_in"]) - int(old["row"]["tokens_in"])
            print(f"--- gemeten token-delta (usage.prompt_tokens van de twee echte calls): "
                  f"oud={old['row']['tokens_in']} nieuw={new['row']['tokens_in']} -> "
                  f"+{delta} ({'<200 OK' if delta < 200 else 'BOVEN DE 200!'})")

        print()
        print("--- verwachting vs werkelijkheid " + "-" * 40)
        old_escalated = bool(old["pending"])
        new_escalated = bool(new["pending"])
        print(f"  verwacht  : oud = geen escalatie (floor safe); nieuw = review + dossier")
        print(f"  werkelijk : oud = {'ESCALATIE' if old_escalated else 'geen escalatie'} "
              f"(floor {old_view['sig']['floor']}); "
              f"nieuw = {'ESCALATIE' if new_escalated else 'geen escalatie'} "
              f"(floor {new_view['sig']['floor']})")
        expected = (not old_escalated and old_view["sig"]["floor"] == "safe"
                    and new_escalated and new_view["sig"]["floor"] == "review")
        print(f"  -> {'KLOPT' if expected else 'WIJKT AF — rapporteren, de fixture is niet getuned'}")
        return 0 if expected else 1
    finally:
        baseline.close()
        if not args.keep:
            admin = psycopg2.connect(psycopg2.extensions.make_dsn(**kw))
            admin.autocommit = True
            admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            admin.close()


if __name__ == "__main__":
    raise SystemExit(main())
