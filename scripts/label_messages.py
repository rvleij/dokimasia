#!/usr/bin/env python3
"""Fase C1: label messages (rules-first, capped model calls) and derive contact kinds.

Pipeline (one invocation, resumable by design):

  Stage A  rules only: taxonomy.rule_intent() over subject_key + sender + List-Id hint +
           attachment hint. Every write records intent_source='rule:<name>'.
  Stage B  for what remains (intent IS NULL): one stateless model call per MESSAGE via
           the existing classify transport (call_structured, temperature 0, strict JSON
           schema {intent, confidence, why<=12 words}). --max-calls (default 500) is the
           shared hard cap for Stage B + the kind stage; the queue is stable (mid order),
           so re-running continues exactly where it stopped.
  Stage K  contact.kind from the rules ladder (taxonomy.kind_from_rules: domain hints +
           the 60%-intent-mix of that (mailbox, addr) conversation) — only the leftovers
           get the model; kind_source records 'rule'/'model'/'harvest'.

Idempotency + safety (all enforced at the SQL level as well as in flow):
  * a message with a non-NULL intent is never re-labelled unless --relabel;
  * contact rows with kind_source='human' are never overwritten (WHERE guard too);
  * labeling updates only kind/kind_source on contacts and preserves counters.
    Non-owner runs rely on the migrated rel_effective view;
  * --dry-run writes nothing and makes no model calls; --dryrun-estimate prints the
    per-mailbox rules/model split + the token/cost estimate BEFORE any model spend.

Body reading (only with --bodies): capped at --body-cap (default 200 per run) and
--contact-body-cap (default 3 per contact/sender), PEEK-only, fetched transiently for
the model prompt and NEVER stored; the run prints how many were read. Without --bodies
the model decides on subject_key + header facts only — the same trust boundary the live
daemon already uses, minus the body.
"""
from __future__ import annotations

import argparse
import collections
import imaplib
import os
import re
import ssl
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # baseline_harvest (scripts dir)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # the dokimasia package
from dokimasia import config, taxonomy  # noqa: E402
from dokimasia import classify as classify_mod  # noqa: E402
from dokimasia.features import registrable_domain  # noqa: E402  (one shared definition)
from baseline_harvest import (  # noqa: E402
    BaselineWriter, MissingCredentials, decode_header_value, resolve_imap_key)

DEFAULT_MAX_CALLS = 500
LABEL_BATCH = 25          # model-label flush granularity = the resumption point


class LabelWriter:
    """PostgreSQL access for the label layer. Writes ONLY msg label columns and contact
    kind/kind_source — never the counters, never rel_effective."""

    MIGRATION_SQL = (
        # schema.sql carries the same column set; these keep older live schemas correct
        # (a table CREATE IF NOT EXISTS never extends an existing table).
        "ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_source text",
        "ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_conf double precision",
        "ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_why text",
        "ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_tokens_in int",
        "ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_tokens_out int",
    )

    def __init__(self, dsn: str, schema: str = "dokimasia"):
        if not re.match(r"^[a-z_][a-z0-9_]*$", schema):
            raise ValueError(f"schema name {schema!r} is not a plain identifier")
        import psycopg2
        import psycopg2.extras
        self._psycopg2 = psycopg2
        self._extras = psycopg2.extras
        self.schema = schema
        self.db = psycopg2.connect(dsn)
        self._t = lambda name: f"{self.schema}.{name}"
        try:
            self._apply_schema()
        except BaseException:
            self.db.close()
            raise

    def _apply_schema(self) -> None:
        with self.db, self.db.cursor() as cur:
            cur.execute("SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')")
            if not cur.fetchone()[0]:
                cur.execute("SELECT to_regclass(format('%I.%I', current_schema(), 'msg_copy')) IS NOT NULL")
                if not cur.fetchone()[0]:
                    raise RuntimeError("schema not migrated; run `python -m dokimasia.migrate` as owner first")
                return
        from dokimasia.store import SCHEMA_FILE, run_schema_startup

        schema_sql = SCHEMA_FILE.read_text(encoding="utf-8")

        def apply(cur):
            cur.execute(schema_sql)
            for statement in self.MIGRATION_SQL:
                cur.execute(statement)
            # Standalone owner-created schemas use the same projection as the ordered migration.
            cur.execute(BaselineWriter.VIEW_SQL)
        run_schema_startup(self.db, apply)

    # --- reads ------------------------------------------------------------
    def known_mailboxes(self) -> list[str]:
        with self.db.cursor() as cur:
            cur.execute(f"SELECT DISTINCT mailbox FROM {self._t('msg_copy')} "
                        "WHERE mailbox IS NOT NULL ORDER BY 1")
            return [r[0] for r in cur.fetchall()]

    def scoped_messages(self, mailboxes: list[str] | None) -> list[dict]:
        """Every message in scope with its stored header facts. The real subject/body are
        never read from the DB (only subject_key is stored); model prompts get header
        facts, plus a transient subject/body only via --bodies under the caps."""
        cols = ("mid, subj_key, from_addr, split_part(from_addr, '@', 1) AS from_local, "
                "coalesce(from_dom, '') AS from_dom, is_list, has_attach, direction, "
                "(in_reply_to IS NOT NULL AND in_reply_to <> '') AS is_reply, intent")
        if mailboxes is None:
            sql = f"SELECT {cols} FROM {self._t('msg')} ORDER BY mid"
            args: tuple = ()
        else:
            sql = (f"SELECT {cols} FROM {self._t('msg')} m WHERE EXISTS ("
                   f"SELECT 1 FROM {self._t('msg_copy')} c "
                   "WHERE c.mid = m.mid AND c.mailbox = ANY(%s)) ORDER BY mid")
            args = (list(mailboxes),)
        with self.db.cursor() as cur:
            cur.execute(sql, args)
            return [dict(mid=r[0], subj_key=r[1], from_addr=r[2], from_local=r[3],
                         from_dom=r[4], is_list=r[5], has_attach=r[6], direction=r[7],
                         is_reply=r[8], intent=r[9]) for r in cur.fetchall()]

    def copies_of(self, mids: list[str], mailboxes: list[str] | None) -> dict[str, list[dict]]:
        """For the body reader: kept copies per mid (inbox → archive → other → sent);
        junk and trash are never a source."""
        keep = ("inbox", "archive", "other", "sent")
        sql = (f"SELECT mid, mailbox, folder, uidvalidity, uid, folder_class "
               f"FROM {self._t('msg_copy')} WHERE folder_class = ANY(%s)")
        args: list = [list(keep)]
        if mailboxes is not None:
            sql += " AND mailbox = ANY(%s)"
            args.append(list(mailboxes))
        if mids:
            sql += " AND mid = ANY(%s)"
            args.append(list(mids))
        with self.db.cursor() as cur:
            cur.execute(sql, tuple(args))
            out: dict[str, list[dict]] = collections.defaultdict(list)
            rank = {c: i for i, c in enumerate(keep)}
            for mid, mailbox, folder, uv, uid, fc in cur.fetchall():
                out[mid].append(dict(mailbox=mailbox, folder=folder, uidvalidity=int(uv),
                                     uid=int(uid), rank=rank.get(fc, 9)))
        for mid in out:
            out[mid].sort(key=lambda c: c["rank"])
        return out

    def recipient_domains(self, mids: list[str], mailboxes: list[str] | None = None) -> dict[str, list[str]]:
        if not mids:
            return {}
        with self.db.cursor() as cur:
            # Shared labels must never derive from a private Bcc list.
            sql = f"SELECT mid, addr FROM {self._t('msg_recip')} WHERE mid = ANY(%s) AND kind IN ('to','cc')"
            args = [list(mids)]
            if mailboxes is not None:
                sql += " AND mailbox = ANY(%s)"
                args.append(list(mailboxes))
            cur.execute(sql, tuple(args))
            out: dict[str, list[str]] = collections.defaultdict(list)
            for mid, addr in cur.fetchall():
                dom_part = addr.rpartition("@")[1].strip("<>").replace(">", "")
                dom = registrable_domain(dom_part) if dom_part else ""
                if dom and dom not in out[mid]:
                    out[mid].append(dom)
            return out

    def contacts(self, mailboxes: list[str]) -> list[dict]:
        with self.db.cursor() as cur:
            cur.execute(f"SELECT mailbox, addr, dom, in_n, out_n, kind, kind_source "
                        f"FROM {self._t('contact')} WHERE mailbox = ANY(%s) "
                        "ORDER BY mailbox, addr", (list(mailboxes),))
            return [dict(mailbox=r[0], addr=r[1], dom=r[2], in_n=int(r[3]), out_n=int(r[4]),
                         kind=r[5], kind_source=r[6]) for r in cur.fetchall()]

    def contact_mix(self, mailboxes: list[str]) -> dict[tuple[str, str], dict]:
        """vol + intent mix per (mailbox, addr): the same conversational evidence the
        contact counters use (genuine folders for the sender side; sent/draft recipients
        for the owner side). Junk and trash are never conversation evidence."""
        t_c, t_m, t_r = self._t("msg_copy"), self._t("msg"), self._t("msg_recip")
        sql = (
            "SELECT mailbox, addr, mid, intent FROM ("
            f"  SELECT c.mailbox, m.from_addr AS addr, m.mid, m.intent"
            f"    FROM {t_c} c JOIN {t_m} m ON m.mid = c.mid"
            "    WHERE c.mailbox = ANY(%s) AND c.folder_class IN ('inbox','archive','other')"
            "  UNION ALL"
            f"  SELECT c.mailbox, r.addr AS addr, r.mid, m.intent"
            f"    FROM {t_c} c JOIN {t_r} r ON r.mid = c.mid AND r.mailbox = c.mailbox JOIN {t_m} m ON m.mid = c.mid"
            "    WHERE c.mailbox = ANY(%s) AND c.folder_class IN ('sent','draft')"
            ") q"
        )
        mix: dict[tuple[str, str], dict] = collections.defaultdict(
            lambda: {"vol": set(), "intents": collections.Counter()})
        with self.db.cursor() as cur:
            cur.execute(sql, (list(mailboxes), list(mailboxes)))
            for mailbox, addr, mid, intent in cur.fetchall():
                if not addr:
                    continue
                entry = mix[(mailbox, addr)]
                entry["vol"].add(mid)
                canon = taxonomy.normalize_intent(intent)
                if canon is not None:
                    entry["intents"][canon] += 1
        for entry in mix.values():
            entry["vol"] = len(entry["vol"])
        return dict(mix)

    def rel_counts(self) -> dict:
        with self.db.cursor() as cur:
            cur.execute(f"SELECT count(*) FROM {self._t('rel_effective')}")
            rows = int(cur.fetchone()[0])
            cur.execute(f"SELECT mailbox, count(*) FROM {self._t('rel_effective')} "
                        "WHERE in_n > 0 AND out_n > 0 GROUP BY 1 ORDER BY 1")
            two_way = {r[0]: int(r[1]) for r in cur.fetchall()}
        return {"rows": rows, "two_way": two_way}

    # --- writes -----------------------------------------------------------
    def write_msg_labels(self, labels: list[dict]) -> None:
        if not labels:
            return
        try:
            with self.db.cursor() as cur:
                self._extras.execute_batch(
                    cur, MSG_LABEL_SQL.format(msg=self._t("msg")),
                    msg_label_params(labels))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def write_kinds(self, kinds: list[dict]) -> None:
        if not kinds:
            return
        try:
            with self.db.cursor() as cur:
                self._extras.execute_batch(
                    cur, KIND_SQL.format(contact=self._t("contact")),
                    kind_params(kinds))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def intent_distribution(self, mailboxes: list[str] | None) -> dict:
        if mailboxes is None:
            sql = (f"SELECT intent, count(*) FROM {self._t('msg')} "
                   "WHERE intent IS NOT NULL GROUP BY 1 ORDER BY 2 DESC")
            args: tuple = ()
        else:
            sql = ("SELECT intent, count(*) FROM "
                   f"{self._t('msg')} msg WHERE msg.intent IS NOT NULL AND EXISTS ("
                   f"SELECT 1 FROM {self._t('msg_copy')} c WHERE c.mid = msg.mid "
                   "AND c.mailbox = ANY(%s)) GROUP BY 1 ORDER BY 2 DESC")
            args = (list(mailboxes),)
        with self.db.cursor() as cur:
            cur.execute(sql, args)
            return {r[0]: int(r[1]) for r in cur.fetchall()}

    def kind_distribution(self, mailboxes: list[str]) -> list[tuple]:
        with self.db.cursor() as cur:
            cur.execute(f"SELECT kind, kind_source, count(*) FROM {self._t('contact')} "
                        "WHERE mailbox = ANY(%s) GROUP BY 1, 2 ORDER BY 3 DESC",
                        (list(mailboxes),))
            return [tuple(r) for r in cur.fetchall()]

    def close(self) -> None:
        try:
            self.db.close()
        except Exception:
            pass


def rule_context(m: dict) -> dict:
    return dict(subj_key=m.get("subj_key") or "", from_local=m.get("from_local") or "",
                from_dom=m.get("from_dom") or "", is_list=bool(m.get("is_list")),
                has_attach=bool(m.get("has_attach")), direction=m.get("direction"),
                is_reply=bool(m.get("is_reply")))


def message_facts(m: dict, to_domains: list[str] | None, body: dict | None) -> dict:
    facts = dict(from_addr=m.get("from_addr"), from_dom=m.get("from_dom"),
                 subj_key=m.get("subj_key") or "", direction=m.get("direction"),
                 is_list=bool(m.get("is_list")), has_attach=bool(m.get("has_attach")),
                 is_reply=bool(m.get("is_reply")))
    if to_domains:
        facts["to_domains"] = to_domains
    if body:
        facts["subject"] = body.get("subject")
        facts["body"] = body.get("body")
    return facts


# ---------------------------------------------------------------------------
# Orchestration over a duck-typed store (LabelWriter in production, a fake in tests).
# `model`/`kind_model` are injectable (tests capture prompts; production uses
# classify.call_structured through make_real_models()).
# ---------------------------------------------------------------------------

def run(store, *, mailboxes: list[str] | None, relabel: bool = False,
        rules_only: bool = False, max_calls: int = DEFAULT_MAX_CALLS, write: bool = True,
        model=None, kind_model=None, bodies=None, verbose: bool = True) -> dict:
    report: dict = {"rules_labeled": 0, "model_calls": 0, "kind_model_calls": 0,
                    "model_errors": 0, "tokens_in": 0, "tokens_out": 0,
                    "body_reads": 0, "body_call_budget_held": 0, "kinds_rule": 0,
                    "kinds_model": 0, "model_needed": 0, "still_unlabeled": 0,
                    "rules_by_intent": collections.Counter(),
                    "model_by_intent": collections.Counter()}
    calls = 0

    t0 = time.time()
    messages = store.scoped_messages(mailboxes)
    messages = [m for m in messages if relabel or m.get("intent") is None]
    report["queue"] = len(messages)

    # -- Stage A: rules ------------------------------------------------------
    rule_labels: list[dict] = []
    for m in messages:
        hit = taxonomy.rule_intent(rule_context(m))
        if not hit:
            continue
        intent, rule_name = hit
        rule_labels.append(dict(
            mid=m["mid"], intent=intent, intent_source=f"rule:{rule_name}",
            shape=taxonomy.shape(intent, bool(m.get("has_attach")),
                                 bool(m.get("is_list")), bool(m.get("is_reply")))))
        report["rules_by_intent"][intent] += 1
    if write and rule_labels:
        store.write_msg_labels(rule_labels)
    report["rules_labeled"] = len(rule_labels)

    remaining = [m for m in messages if not any(l["mid"] == m["mid"]
                                                for l in rule_labels)]
    report["model_needed"] = len(remaining)

    # -- Stage B: model for what the rules cannot decide (never under --rules-only,
    #    --dry-run, or without a model: those just report the split) ---------------
    if remaining and write and not rules_only and model is not None:
        mids = [m["mid"] for m in remaining if m.get("from_addr")]
        recipients_by_mid = store.recipient_domains(mids, mailboxes)
        copies_by_mid = store.copies_of(mids, mailboxes) if bodies is not None else {}
        pending: list[dict] = []
        for m in remaining:
            if calls >= max_calls:
                break
            body = None
            if bodies is not None:
                body = bodies.fetch(m, copies_by_mid.get(m["mid"], []))
                if body:
                    report["body_reads"] += 1
                else:
                    report["body_call_budget_held"] += 1
            facts = message_facts(m, recipients_by_mid.get(m["mid"]), body)
            try:
                answer = model(facts)
            except Exception:
                report["model_errors"] += 1
                continue
            if not answer:
                report["model_errors"] += 1
                continue
            raw_intent, conf, why, tin, tout = answer
            intent = taxonomy.normalize_intent(raw_intent)
            if intent is None:
                report["model_errors"] += 1
                continue
            pending.append(dict(
                mid=m["mid"], intent=taxonomy.assert_intent(intent),
                intent_source="model", intent_conf=round(conf, 3),
                intent_why=(why or "")[:140], intent_tokens_in=tin,
                intent_tokens_out=tout,
                shape=taxonomy.shape(intent, bool(m.get("has_attach")),
                                     bool(m.get("is_list")), bool(m.get("is_reply")))))
            report["model_by_intent"][intent] += 1
            calls += 1
            report["model_calls"] += 1
            report["tokens_in"] += tin
            report["tokens_out"] += tout
            if len(pending) >= LABEL_BATCH:
                store.write_msg_labels(pending)
                pending = []
            if verbose and report["model_calls"] % 100 == 0:
                _print_tokens("model", report)
        if pending:
            store.write_msg_labels(pending)
    report["still_unlabeled"] = len(remaining) - report["model_calls"]

    # -- Stage K: contact kinds ----------------------------------------------
    boxes = mailboxes
    if boxes is None:
        try:
            boxes = store.known_mailboxes()
        except Exception:
            boxes = None
    if boxes:
        mixes = store.contact_mix(boxes)
        contacts = store.contacts(boxes)
        rule_kinds: list[dict] = []
        leftovers: list[dict] = []
        for c in contacts:
            if c["kind_source"] == "human":
                report.setdefault("kinds_human", 0)
                report["kinds_human"] += 1
                continue
            entry = mixes.get((c["mailbox"], c["addr"])) or {"vol": 0, "intents": {}}
            hit = taxonomy.kind_from_rules(dict(addr=c["addr"], dom=c["dom"],
                                                vol=entry["vol"],
                                                intent_mix=entry["intents"]))
            if hit:
                kind, _name = hit
                rule_kinds.append(dict(mailbox=c["mailbox"], addr=c["addr"], kind=kind,
                                       kind_source="rule"))
            elif c["kind_source"] not in ("human", "model", "rule"):
                leftovers.append(c)
        if write and rule_kinds:
            store.write_kinds(rule_kinds)
        report["kinds_rule"] = len(rule_kinds)

        if rules_only:
            if verbose and leftovers:
                print(f"  kind stage (--rules-only): {len(leftovers)} contacts would "
                      "need a model call", flush=True)
        elif write:
            for c in leftovers:
                if calls >= max_calls or kind_model is None:
                    break
                entry = mixes.get((c["mailbox"], c["addr"])) or \
                    {"vol": 0, "intents": {}}
                facts = dict(addr=c["addr"], dom=c["dom"], in_n=c["in_n"],
                             out_n=c["out_n"], intent_mix=dict(entry["intents"]))
                try:
                    answer = kind_model(facts)
                except Exception:
                    report["model_errors"] += 1
                    continue
                if not answer:
                    report["model_errors"] += 1
                    continue
                kind, _conf, _why, tin, tout = answer
                if kind not in taxonomy.KIND_SET:
                    report["model_errors"] += 1
                    continue
                calls += 1
                report["kind_model_calls"] += 1
                report["tokens_in"] += tin
                report["tokens_out"] += tout
                if write:
                    store.write_kinds([dict(mailbox=c["mailbox"], addr=c["addr"],
                                            kind=taxonomy.assert_kind(kind),
                                            kind_source="model")])
                report["kinds_model"] += 1
                if verbose and report["kind_model_calls"] % 100 == 0:
                    _print_tokens("kind", report)

    report["seconds"] = round(time.time() - t0, 1)
    return dict(report)


def _print_tokens(stage: str, report: dict) -> None:
    cost = taxonomy.real_cost(report["tokens_in"], report["tokens_out"],
                              taxonomy.PRICE_IN_PER_M, taxonomy.PRICE_OUT_PER_M)
    print(f"  [{stage} calls: {report['model_calls'] + report['kind_model_calls']}] "
          f"tokens_in={report['tokens_in']} tokens_out={report['tokens_out']} "
          f"cost=${cost:.4f}", flush=True)


# ---------------------------------------------------------------------------
# The --dryrun-estimate: per-mailbox split BEFORE any model cost (no writes, no calls).
# ---------------------------------------------------------------------------

def compute_estimate(store, mailboxes: list[str], verbose: bool = True) -> dict:
    out: dict = {"per_mailbox": {}, "total_calls": 0, "total_tokens_in": 0,
                 "total_tokens_out": 0}
    for mailbox in mailboxes:
        messages = [m for m in store.scoped_messages([mailbox])
                    if m.get("intent") is None]
        rules = 0
        model_senders: collections.Counter = collections.Counter()
        for m in messages:
            if taxonomy.rule_intent(rule_context(m)):
                rules += 1
            else:
                model_senders[m["from_addr"]] += 1
        model_n = sum(model_senders.values())
        tokens_in = model_n * taxonomy.EST_TOKENS_IN
        tokens_out = model_n * taxonomy.EST_TOKENS_OUT
        out["per_mailbox"][mailbox] = {
            "unlabeled": len(messages), "rules": rules, "model": model_n,
            "tokens_in": tokens_in, "tokens_out": tokens_out,
            "cost_usd": taxonomy.estimate_cost(model_n)}
        out["total_calls"] += model_n
        out["total_tokens_in"] += tokens_in
        out["total_tokens_out"] += tokens_out
        out.setdefault("model_senders", {})[mailbox] = model_senders
        if verbose:
            print(f"  {mailbox}: unlabeled={len(messages)} rules={rules} "
                  f"model-needed={model_n}", flush=True)
    print(f"  ESTIMATE: {out['total_calls']} model-intent calls -> "
          f"tokens_in={out['total_tokens_in']}, tokens_out={out['total_tokens_out']} "
          f"cost≈${taxonomy.estimate_cost(out['total_calls']):.2f} "
          "(per call: ~900 input / ~120 output tokens; glm-5.3-flash "
          f"${taxonomy.PRICE_IN_PER_M}/M in, ${taxonomy.PRICE_OUT_PER_M}/M out)",
          flush=True)
    # the kind stage's own leftovers (rules ladder over currently-labeled intents)
    mixed = store.contact_mix(mailboxes)
    kinds_left = 0
    for c in store.contacts(mailboxes):
        if c["kind_source"] in ("human", "model", "rule"):
            continue
        entry = mixed.get((c["mailbox"], c["addr"])) or {"vol": 0, "intents": {}}
        if taxonomy.kind_from_rules(dict(addr=c["addr"], dom=c["dom"], vol=entry["vol"],
                                         intent_mix=entry["intents"])) is None:
            kinds_left += 1
    out["kinds_needing_model"] = kinds_left
    print(f"  contacts whose kind still needs the model (rules ladder exhausted): "
          f"{kinds_left}", flush=True)
    return out


# ---------------------------------------------------------------------------
# Pure SQL builders. The privacy-guard tests assert directly on these parameter
# tuples: a body or a real subject can never travel into SQL because the fields
# are enumerated by name below.
# ---------------------------------------------------------------------------
MSG_LABEL_SQL = ("UPDATE {msg} SET intent=%s, intent_source=%s, intent_conf=%s, "
                 "intent_why=%s, intent_tokens_in=%s, intent_tokens_out=%s, shape=%s "
                 "WHERE mid=%s")
KIND_SQL = ("UPDATE {contact} SET kind=%s, kind_source=%s "
            "WHERE mailbox=%s AND addr=%s AND kind_source <> 'human'")


def msg_label_params(labels: list[dict]) -> list[tuple]:
    """The exact parameter tuples for one label batch (provenance fields only)."""
    return [(l["intent"], l["intent_source"], l.get("intent_conf"),
             l.get("intent_why"), l.get("intent_tokens_in"),
             l.get("intent_tokens_out"), l["shape"], l["mid"]) for l in labels]


def kind_params(kinds: list[dict]) -> list[tuple]:
    """The exact parameter tuples for one contact-kind batch (kind fields only)."""
    return [(k["kind"], k["kind_source"], k["mailbox"], k["addr"]) for k in kinds]


class BodyReader:
    """PEEK-only Subject-header + TEXT reads, capped at --body-cap per run and
    --contact-body-cap per contact (keyed by sender address)."""

    def __init__(self, host: str, port: int, body_chars: int, max_run: int,
                 max_contact: int):
        self.host, self.port = host, port
        self.body_chars = body_chars
        self.max_run, self.max_contact = max_run, max_contact
        self.run_reads = 0
        self.contact_reads: collections.Counter = collections.Counter()
        self.unavailable: set[str] = set()
        self.sources: dict[str, object] = {}
        self.selected: dict[str, str | None] = {}

    def _source(self, mailbox: str):
        conn = self.sources.get(mailbox)
        if conn is not None:
            return conn
        password, _ = resolve_imap_key(mailbox.split("@", 1)[0], legacy_only=True)
        conn = imaplib.IMAP4_SSL(self.host, self.port,
                                 ssl_context=ssl.create_default_context())
        conn.login(mailbox, password)
        self.sources[mailbox] = conn
        self.selected[mailbox] = None
        return conn

    @staticmethod
    def _literal(data) -> bytes:
        parts: list[bytes] = []
        for item in data or []:
            if isinstance(item, tuple):
                parts.extend(x for x in item[1:] if isinstance(x, bytes))
            elif isinstance(item, bytes):
                parts.append(item)
        return b"".join(parts)

    def fetch(self, m: dict, copies: list[dict]) -> dict | None:
        """Returns {subject, body} or None (cap reached / unavailable / read failure).
        The caller counts `body_reads` for the returned case; a None under the caps is
        a silent no-op for the prompt."""
        from_addr = m.get("from_addr") or ""
        if not from_addr:
            return None
        if self.run_reads >= self.max_run:
            return None
        if self.contact_reads[from_addr] >= self.max_contact:
            return None
        for copy in sorted(copies, key=lambda c: c["rank"]):
            mailbox = copy["mailbox"]
            if mailbox in self.unavailable:
                continue
            try:
                conn = self._source(mailbox)
                if self.selected.get(mailbox) != copy["folder"]:
                    conn.select(f'"{copy["folder"]}"', readonly=True)
                    self.selected[mailbox] = copy["folder"]
                _typ, head = conn.uid("FETCH", str(copy["uid"]),
                                      "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
                _typ, text = conn.uid("FETCH", str(copy["uid"]),
                                      "(BODY.PEEK[TEXT]<0.{}>)".format(self.body_chars))
                head_raw = self._literal(head)
                text_raw = self._literal(text)
                match = re.search(rb"Subject:[ \t]*([^\r]*)", head_raw, re.I)
                subject = decode_header_value(
                    match.group(1).decode("utf-8", "replace")) if match else ""
                body = text_raw.decode("utf-8", "replace") if text_raw else ""
                self.run_reads += 1
                self.contact_reads[from_addr] += 1
                return dict(subject=subject[:200], body=body)
            except MissingCredentials:
                self.unavailable.add(mailbox)
                return None
            except Exception:            # IMAP refused/offline/parse: optional data only
                return None
        return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_mailboxes(spec: str, known: list[str]) -> list[str]:
    if spec.strip().lower() == "all":
        return known
    chosen = []
    for token in [t.strip().lower() for t in spec.split(",") if t.strip()]:
        match = [m for m in known if m.lower() == token
                 or m.lower().split("@", 1)[0] == token]
        if not match:
            raise ValueError(f"unknown mailbox {token!r} (known: {', '.join(known)})")
        chosen.append(match[0])
    return sorted(set(chosen))


def make_real_models(model: str):
    """The real model stages over the existing classify transport: OLLAMA_* env, the key
    resolved by env-NAME exactly like the daemon does (never printed)."""
    cfg = config.LlmCfg(model=model)
    key = classify_mod.api_key_from_env(cfg.key_env)

    def intent_model(facts: dict):
        obj, tin, tout = classify_mod.call_structured(
            cfg, taxonomy.INTENT_SYSTEM, taxonomy.intent_user_prompt(facts), key)
        if not isinstance(obj.get("intent"), str) or not isinstance(
                obj.get("confidence"), (int, float)):
            return None
        return (str(obj["intent"]).strip(), obj["confidence"],
                str(obj.get("why", "")).strip(), tin, tout)

    def kind_model(facts: dict):
        obj, tin, tout = classify_mod.call_structured(
            cfg, taxonomy.KIND_SYSTEM, taxonomy.kind_user_prompt(facts), key)
        if not isinstance(obj.get("kind"), str) or not isinstance(
                obj.get("confidence"), (int, float)):
            return None
        return (str(obj["kind"]).strip(), obj["confidence"],
                str(obj.get("why", "")).strip(), tin, tout)

    return intent_model, kind_model


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mailbox", default="all",
                    help="'all' or a comma list of mailbox labels or full addresses")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN")
    ap.add_argument("--schema", default="dokimasia")
    ap.add_argument("--rules-only", action="store_true")
    ap.add_argument("--max-calls", type=int, default=DEFAULT_MAX_CALLS)
    ap.add_argument("--relabel", action="store_true")
    ap.add_argument("--dry-run", action="store_true",
                    help="no writes, no model calls; prints what would be labelled")
    ap.add_argument("--dryrun-estimate", action="store_true",
                    help="per-mailbox rules/model split + token/cost estimate; no cost")
    ap.add_argument("--bodies", action="store_true",
                    help="capped transient body reads for the model prompt (PEEK only)")
    ap.add_argument("--body-cap", type=int, default=200)
    ap.add_argument("--contact-body-cap", type=int, default=3)
    ap.add_argument("--body-chars", type=int, default=2000)
    ap.add_argument("--imap-host", default=os.environ.get("DOKIMASIA_IMAP_HOST", ""))
    ap.add_argument("--imap-port", type=int, default=993)
    ap.add_argument("--model", default="glm-5.3-flash")
    args = ap.parse_args(argv)

    dsn = os.environ.get(args.dsn_env, "")
    if not dsn:
        print(f"missing ${args.dsn_env} — compose it from "
              "configured secrets env file (published PostgreSQL port); "
              "the DSN itself is never printed", file=sys.stderr)
        return 2
    if not re.match(r"^[a-z_][a-z0-9_]*$", args.schema):
        print(f"bad --schema {args.schema!r}", file=sys.stderr)
        return 2

    store = LabelWriter(dsn, schema=args.schema)
    try:
        known = store.known_mailboxes()
        mailboxes = parse_mailboxes(args.mailbox, known)
        if args.dryrun_estimate:
            print(f"[estimate] mailboxes: {', '.join(mailboxes)} "
                  "(no writes, no model calls)", flush=True)
            compute_estimate(store, mailboxes)
            return 0
        write = not args.dry_run
        before = store.rel_counts()
        print(f"[label] mailboxes: {', '.join(mailboxes)} rules_only={args.rules_only} "
              f"max_calls={args.max_calls} relabel={args.relabel} dry_run={args.dry_run} "
              f"bodies={args.bodies} (writes: {write})", flush=True)
        body_reader = None
        if args.bodies and write and not args.rules_only:
            body_reader = BodyReader(args.imap_host, args.imap_port, args.body_chars,
                                     args.body_cap, args.contact_body_cap)
        model = kind_model = None
        if write and not args.rules_only:
            model, kind_model = make_real_models(args.model)
        report = run(store, mailboxes=mailboxes, relabel=args.relabel,
                     rules_only=args.rules_only, max_calls=args.max_calls, write=write,
                     model=model, kind_model=kind_model, bodies=body_reader)
        after = store.rel_counts()
        cost = taxonomy.real_cost(report["tokens_in"], report["tokens_out"],
                                  taxonomy.PRICE_IN_PER_M, taxonomy.PRICE_OUT_PER_M)
        print(f"[result] queue={report['queue']} rules_labeled={report['rules_labeled']}"
              f" model_needed={report['model_needed']} model_calls="
              f"{report['model_calls']} kind_model_calls={report['kind_model_calls']} "
              f"model_errors={report['model_errors']} still_unlabeled="
              f"{report['still_unlabeled']} tokens_in={report['tokens_in']} "
              f"tokens_out={report['tokens_out']} cost=${cost:.4f} "
              f"({report['seconds']}s; measured glm-5.3-flash prices: "
              f"${taxonomy.PRICE_IN_PER_M}/M in, ${taxonomy.PRICE_OUT_PER_M}/M out)",
              flush=True)
        print(f"[bodies] reads: {report['body_reads']} "
              f"({'--bodies not set' if body_reader is None else 'capped'}) — "
              "transient only, never stored", flush=True)
        boxes = mailboxes or store.known_mailboxes()
        dist = store.intent_distribution(boxes)
        print("[intent distribution]", flush=True)
        for intent, n in dist.items():
            print(f"  {intent}: {n}", flush=True)
        print("[contact kind distribution (kind, kind_source, n)]", flush=True)
        for kind, source, n in store.kind_distribution(boxes):
            print(f"  {kind} / {source}: {n}", flush=True)
        print(f"[rel_effective] rows {before['rows']} -> {after['rows']} "
              f"unchanged={before['rows'] == after['rows']}", flush=True)
        print(f"[rel_effective two-way] before={before['two_way']} "
              f"after={after['two_way']}", flush=True)
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
