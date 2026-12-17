#!/usr/bin/env python3
"""Offline two-path comparison over already-judged mail (Fase D pre-calibration).

Why: a parallel dry container proves the procedure (IDLE, ledger, no side effects) but
can NOT compare verdicts — the live daemon runs [actions] mode with relocation and so the
dry one never sees the same mail. This instrument re-judges mail we already judged:

* re-fetch READ-ONLY by Message-ID (a judged mail has left the INBOX, so its old uid
  is gone and uids differ per folder): LIST the folders, then `UID SEARCH HEADER
  Message-ID` in each candidate, then `BODY.PEEK[]` the hit. Nothing is flagged,
  relocated or removed — readonly selects and PEEK only, enforced by a test-side AST
  guard (tests/test_replay_compare.py).
* judge every raw mail TWICE with the same pure functions process_uid calls
  (features -> signals -> escalation), once with relation=None (the pre-baseline path
  the live daemon still runs) and once with the real baseline relation. No process_uid,
  no ledger writes, no model call by default. Output per mail: floor, hard, hits,
  dev_kinds and the prompt length of BOTH paths, plus the ledger's stored verdict.
* `--model-sample N` (default 0) sends the newest N differing mails through
  classify.call with both prompts and records (verdict_old, verdict_new, confidence).
  Around the sampling run, a row count + content hash of the replayed ledger rows is
  printed before and after; any change fails the run, so the "did the ledger budge?"
  question is answered by bytes, not by hope.
* a lowered floor is a release blocker: the floor rule says the baseline may only
  raise. Every lowered row is printed first and the exit code is non-zero.

Known approximations, stated plainly: history_hits/sent_to for the old path come from
the ledger's correspondent cache when fresh (exactly what the daemon reads) and from a
FROM/TO search over INBOX + Archive + the review queue minus the mail itself otherwise
(the pre-relocation counts, reconstructed); thread_level is replayed over the ledger
rows that existed when the mail was judged (first_seen <= this row's first_seen).
Both approximations can only under-report/over-report novelty, never fabricate a hard
signal; every row records which source it used.

    set -a; . ./.env; set +a
    export DOKIMASIA_DSN="postgresql://$PGUSER:***@127.0.0.1:5433/$PGDATABASE"
    python3 scripts/replay_compare.py [--config config/mailboxes/primary.toml]
        [--ledger pg|sqlite] [--ledger-sqlite PATH] [--model-sample N] [--out PATH]
        [--table N] [--baseline-schema dokimasia] [--dsn-env DOKIMASIA_DSN]
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import ssl
import sys
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import psycopg2
import psycopg2.extras

from dokimasia import baseline as baseline_mod
from dokimasia import classify, escalation, features, signals
from dokimasia.config import load_config

ORDER = signals.ORDER
DEFAULT_LEDGER_SQLITE = ""
LIST_LINE = re.compile(
    rb'\((?P<flags>[^)]*)\)\s+"(?P<delim>[^"]*)"\s+(?P<name>("(([^"\\]|\\.)*)")|(\S+))')

# The verdict dummies for the escalation probe: no model call happens here, so the
# channel test runs on body/links/attachments alone and the category gate stays closed.
NEUTRAL_VERDICT = {"verdict": "safe", "confidence": 0.0, "category": "onbekend"}


def own_domain(cfg) -> str:
    return (cfg.imap.mailbox or "").rsplit("@", 1)[-1].strip().lower()


def mid_of(raw_mid: str) -> str:
    return baseline_mod.mid_hash(raw_mid)


# --------------------------------------------------------------------------- IMAP
class RoImap:
    """Read-only IMAP transport: LIST, SELECT (readonly), SEARCH, BODY.PEEK[]."""

    def __init__(self, conn):
        self.conn: Any = conn

    @classmethod
    def connect(cls, host: str, port: int, user: str, password: str, timeout: int = 60):
        import imaplib
        ctx = ssl.create_default_context()
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=timeout)
        conn.login(user, password)
        return cls(conn)

    def folders(self) -> list[str]:
        typ, data = self.conn.list()
        if typ != "OK":
            raise RuntimeError(f"LIST failed: {typ}")
        out = []
        for line in data or ():
            line = line if isinstance(line, bytes) else str(line).encode()
            m = LIST_LINE.match(line.strip())
            if not m:
                continue
            name = m.group("name")
            if name.startswith(b'"') and name.endswith(b'"'):
                name = name[1:-1].replace(b'\\"', b'"').replace(b"\\\\", b"\\")
            flags = m.group("flags").decode(errors="replace")
            if r"\Noselect" in flags:
                continue
            out.append(name.decode("utf-8", "surrogateescape"))
        return out

    def _select_ro(self, folder: str) -> int:
        typ, data = self.conn.select(f'"{folder}"', readonly=True)
        if typ != "OK":
            raise RuntimeError(f"SELECT {folder} failed: {data}")
        uv = self.conn.untagged_responses.get("UIDVALIDITY") or [b"0"]
        return int(uv[0])

    def search_header(self, folder: str, message_id: str) -> list[int]:
        """UID SEARCH HEADER Message-ID — one folder, readonly."""
        self._select_ro(folder)
        typ, data = self.conn.uid("SEARCH", None, "HEADER", "Message-ID", f'"{message_id}"')
        if typ != "OK" or not data:
            return []
        return [int(x) for x in data[0].split()]

    def search_field(self, folder: str, field: str, needle: str) -> int:
        try:
            self._select_ro(folder)
        except RuntimeError:
            return 0                    # a folder the daemon counts that does not exist
        typ, data = self.conn.uid("SEARCH", None, field, f'"{needle}"')
        if typ != "OK" or not data or not data[0]:
            return 0
        return len(data[0].split())

    def fetch_raw(self, folder: str, uid: int) -> bytes | None:
        """Full message via BODY.PEEK[], the flag-preserving form."""
        self._select_ro(folder)
        typ, data = self.conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
        if typ != "OK" or not data:
            return None
        for part in data:
            if isinstance(part, tuple) and len(part) > 1:
                raw = part[1]
                return raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else raw
        return None

    def find_by_mid(self, message_id: str, candidates: list[str]) -> dict | None:
        """First candidate that answers the Message-ID search, in the given order."""
        for folder in candidates:
            try:
                uids = self.search_header(folder, message_id)
            except RuntimeError:
                continue
            if uids:
                raw = self.fetch_raw(folder, uids[0])
                if raw:
                    return {"folder": folder, "uid": uids[0], "raw": raw}
        return None

    def count_from(self, folder: str, addr: str) -> int:
        return self.search_field(folder, "FROM", addr)

    def count_to(self, folder: str, addr: str) -> int:
        return self.search_field(folder, "TO", addr)

    def close(self):
        try:
            if self.conn is not None:
                self.conn.logout()
        except Exception:
            pass
        self.conn = None


def candidate_folders(listed: list[str], review: str, junk: str) -> list[str]:
    """Search order: the genuine homes first, the bins last.

    INBOX first (a mail put back), then the Archive tree — five of every six archived
    copies lived there in the harvest measure — then the review queue (where a judged
    mail sits now), then the spam folder, then Trash, then whatever else LIST returned.
    """
    listed = [f for f in listed if f]
    archive = sorted(f for f in listed if f == "Archive" or f.startswith("Archive/"))
    head = ["INBOX", review] if review else ["INBOX"]
    bins = [junk] if junk else []
    rest = sorted(f for f in listed
                  if f not in set(head) | set(archive) | set(bins) | {"Trash"}
                  and not f.startswith("Archive/"))
    out: list[str] = []
    for f in head + archive + bins + ["Trash"] + rest:
        if f and f not in out:
            out.append(f)
    return out


# ---------------------------------------------------------------------- the judge
def shared_parts(cfg, raw: bytes) -> dict:
    """Everything both paths use identically — parsed once per mail."""
    msg = features.parse_message(raw)
    facts = features.sender_facts(msg, cfg.brands.names)
    auth = features.auth_summary(msg, cfg.imap.authserv_id, own_domain(cfg))
    body = features.body_text(msg, cfg.llm.max_body_chars)
    links = features.extract_links(msg, cfg.limits.max_links, include_plain=True)
    attachments = features.attachments_summary(msg)
    personal_score, personal_reasons = escalation.personal_signals(
        facts=facts, body=body, employers=cfg.escalation.employers,
        first_name=cfg.escalation.first_name)
    return {"msg": msg, "facts": facts, "auth": auth, "body": body, "links": links,
            "attachments": attachments, "personal_score": personal_score,
            "personal_reasons": personal_reasons}


def judge_core(cfg, shared: dict, *, relation: dict | None, dev,
               history_hits: int, sent_to: int, thread_level: int,
               stored_verdict=None, virustotal=None, payment=None) -> dict:
    """One path, pure: signals -> prompt -> escalation probe. No ledger, no model."""
    facts, msg = shared["facts"], shared["msg"]
    sig = signals.rule_signals(
        msg, brands=cfg.brands.names, brand_domains=cfg.brands.domains,
        authserv=cfg.imap.authserv_id, history_hits=history_hits, sent_to=sent_to,
        thread_level=thread_level, trusted=cfg.trusted_senders,
        max_links=cfg.limits.max_links, own_senders=cfg.skip_review,
        own_domain=own_domain(cfg), rspamd_threshold=cfg.rspamd.review_score,
        personal_contact=shared["personal_score"] > 0, relation=relation, dev=dev,
        virustotal=virustotal, payment=payment)
    prompt = classify.build_prompt(
        facts, sig["auth"], sig, shared["body"], shared["links"], shared["attachments"],
        cfg.llm.max_body_chars, cfg.rspamd.review_score, relation=relation,
        brand_domains=cfg.brands.domains)
    dummy = classify.Verdict(verdict=NEUTRAL_VERDICT["verdict"],
                             confidence=NEUTRAL_VERDICT["confidence"],
                             category=NEUTRAL_VERDICT["category"], reasons=[])
    esc, esc_reasons = escalation.should_escalate(
        msg=msg, facts=facts, verdict=dummy, auth=sig["auth"], history_hits=history_hits,
        sent_to=sent_to, cfg=cfg.escalation, body=shared["body"], links=shared["links"],
        attachments=shared["attachments"], own_domain=own_domain(cfg),
        trusted=cfg.trusted_senders, personal_score=shared["personal_score"],
        relation=relation, dev=dev)
    result = {"floor": sig["floor"], "hard": sig["hard"], "hard_hits": sig["hard_hits"],
              "hits": sig["hits"], "prompt": prompt, "prompt_len": len(prompt),
              "escalate": esc, "esc_reasons": esc_reasons}
    if stored_verdict is not None:
        contact = escalation.assess_contact(signals=sig, verdict=stored_verdict, body=shared['body'],
                                            links=shared['links'], attachments=shared['attachments'],
                                            personal_score=shared['personal_score'])
        _, decision = escalation.contact_decision(stored_verdict, sig, contact)
        result.update(contact=contact, contact_level=decision.level, contact_action=decision.action)
    return result


def judge_both(cfg, raw: bytes, *, relation: dict | None, history_hits: int,
               sent_to: int, thread_level: int, shared: dict | None = None) -> dict:
    shared = shared or shared_parts(cfg, raw)
    dev = (relation.get("dev_kinds") or None) if relation is not None else None
    old = judge_core(cfg, shared, relation=None, dev=None, history_hits=history_hits,
                     sent_to=sent_to, thread_level=thread_level)
    new = judge_core(cfg, shared, relation=relation, dev=dev, history_hits=history_hits,
                     sent_to=sent_to, thread_level=thread_level)
    return {"old": old, "new": new, "dev": list(dev) if dev else []}


def delta_of(floor_old: str | None, floor_new: str | None) -> str:
    if floor_old is None or floor_new is None:
        return "unbekend"
    o, n = ORDER[floor_old], ORDER[floor_new]
    return "raised" if n > o else ("lowered" if n < o else "unchanged")


# --------------------------------------------------------------------- the ledger
def ledger_rows_sqlite(path: str) -> tuple[list[dict], list[dict]]:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        con.row_factory = sqlite3.Row
        mail = [dict(r) for r in con.execute(
            "SELECT mailbox, uidvalidity, uid, message_id, first_seen, from_addr, subject,"
            " verdict, category, reasons, status, confidence FROM mail"
            " WHERE status<>'error' AND message_id IS NOT NULL")]
        corr = [dict(r) for r in con.execute(
            "SELECT addr, sent_to, heard_from, checked_at FROM correspondents")]
    finally:
        con.close()
    return mail, corr


def ledger_rows_pg(dsn: str, schema: str) -> tuple[list[dict], list[dict]]:
    db = psycopg2.connect(dsn, connect_timeout=5)
    db.set_session(readonly=True, autocommit=True)
    try:
        cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(f"SELECT mailbox, uidvalidity, uid, message_id, first_seen, from_addr,"
                    f" subject, verdict, category, reasons, status, confidence"
                    f" FROM {schema}.mail WHERE status<>'error' AND message_id IS NOT NULL")
        mail = [dict(r) for r in cur.fetchall()]
        cur.execute(f"SELECT addr, sent_to, heard_from, checked_at"
                    f" FROM {schema}.correspondents")
        corr = [dict(r) for r in cur.fetchall()]
        cur.close()
    finally:
        db.close()
    return mail, corr


def dedupe_by_mid(rows: list[dict]) -> list[dict]:
    """One message_id -> the earliest ledger row (the original judgement)."""
    best: dict[str, dict] = {}
    for r in sorted(rows, key=lambda r: (r["first_seen"] or 0.0, r["uid"] or 0)):
        mid = (r["message_id"] or "").strip()
        if mid and mid not in best:
            best[mid] = r
    return [best[m] for m in sorted(best, key=lambda m: best[m]["first_seen"] or 0.0)]


def replay_thread_level(ledger_rows: list[dict], refs, subj_key_text, from_addr,
                        exclude_mid: str, at_ts: float, *, since_days: int = 30) -> int:
    """The ledger as it stood when the mail was judged (rows with first_seen <= at_ts)."""
    order = signals.ORDER
    best = 0
    if refs:
        refset = {str(r).strip() for r in refs}
        for r in ledger_rows:
            if (r["message_id"] in refset and r["message_id"] != exclude_mid
                    and (r["first_seen"] or 0.0) <= at_ts):
                best = max(best, order.get(r["verdict"] or "", 0))
    if best == 0 and subj_key_text and from_addr:
        cutoff = at_ts - since_days * 86400
        for r in ledger_rows:
            rs = (r["first_seen"] or 0.0)
            if (r["message_id"] != exclude_mid and cutoff <= rs <= at_ts
                    and (r["from_addr"] or "").strip().lower() == from_addr.lower()
                    and features.subject_key(r["subject"] or "") == subj_key_text):
                best = max(best, order.get(r["verdict"] or "", 0))
    return best


def history_for(addr: str, *, cache: dict, roimap, count_folders: list[str],
                sent_folder: str, self_mail_in_counts: bool,
                max_age_days: int = 30) -> tuple[int, int, str]:
    """history_hits / sent_to for the old path, with the source named."""
    if not addr:
        return 0, 0, "geen-afzender"
    c = cache.get(addr.strip().lower())
    if c is not None and (time.time() - float(c["checked_at"] or 0.0)) <= max_age_days * 86400:
        return int(c["heard_from"] or 0), int(c["sent_to"] or 0), "ledger-cache"
    heard = sum(roimap.count_from(f, addr) for f in count_folders if f)
    if self_mail_in_counts:
        heard -= 1                       # the daemon always excluded the mail itself
    sent = roimap.count_to(sent_folder, addr) if sent_folder else 0
    return max(heard, 0), max(sent, 0), "imap-search"


# ----------------------------------------------------------------- the run itself
def run_replay(cfg, ledger_rows: list[dict], roimap, *, baseline,
               correspondents: dict | None = None,
               folders: list[str] | None = None) -> list[dict]:
    rows = dedupe_by_mid(ledger_rows)
    candidates = folders if folders is not None else candidate_folders(
        roimap.folders(), cfg.folders.review, cfg.folders.spam)
    cache = correspondents or {}
    mailbox = cfg.imap.mailbox
    count_folders = ["INBOX"] + [f for f in candidates
                                 if f == "Archive" or f.startswith("Archive/")]
    if cfg.folders.review:
        count_folders.append(cfg.folders.review)
    out: list[dict] = []
    for led in rows:
        mid = led["message_id"].strip()
        from_addr = (led["from_addr"] or "").strip()
        rec = {"mailbox": led["mailbox"], "uidvalidity": led["uidvalidity"],
               "uid": led["uid"], "message_id": mid, "from_addr": from_addr,
               "subject": led["subject"], "first_seen": led["first_seen"],
               "verdict_ledger": led["verdict"], "category_ledger": led["category"],
               "status_ledger": led["status"], "reasons_ledger": led["reasons"]}
        found = roimap.find_by_mid(mid, candidates)
        rec["folder_found"] = found["folder"] if found else None
        self_in_counts = bool(found and found["folder"] in count_folders)
        history_hits, sent_to, hsrc = (0, 0, "geen-afzender") if not from_addr else \
            history_for(from_addr, cache=cache, roimap=roimap,
                        count_folders=count_folders, sent_folder="Sent",
                        self_mail_in_counts=self_in_counts)
        rec["history_hits"], rec["sent_to"], rec["history_source"] = history_hits, sent_to, hsrc
        if not found:
            rec.update({"missing_from_imap": True, "floor_old": None, "floor_new": None,
                        "hard_old": None, "hard_new": None, "dev": [], "delta": "unbekend",
                        "hits_old": [], "hits_new": [], "prompt_len_old": None,
                        "prompt_len_new": None, "escalate_old": None, "escalate_new": None,
                        "esc_reasons_new": [], "thread_level": None,
                        "no_baseline_row": None, "history_source": hsrc})
            out.append(rec)
            continue
        shared = shared_parts(cfg, found["raw"])
        shape = intent = None
        if from_addr:
            shape, intent = baseline_mod.live_shape(shared["msg"], from_addr,
                                                    shared["facts"]["registrable_domain"])
        relation = baseline.lookup(mailbox, from_addr,
                                   shared["facts"]["registrable_domain"],
                                   shape=shape, intent=intent, mid=mid_of(mid))
        rec["relation_kind"] = (relation or {}).get("kind")
        rec["relation_in_n"] = (relation or {}).get("in_n")
        rec["relation_out_n"] = (relation or {}).get("out_n")
        rec["no_baseline_row"] = relation is None
        refs = features.thread_refs(shared["msg"])
        subj_key_text = features.subject_key(str(shared["msg"].get("Subject", "")))
        thread_level = replay_thread_level(ledger_rows, refs, subj_key_text, from_addr,
                                           mid, float(led["first_seen"] or 0.0))
        rec["thread_level"] = thread_level
        both = judge_both(cfg, found["raw"], relation=relation,
                          history_hits=history_hits, sent_to=sent_to,
                          thread_level=thread_level, shared=shared)
        old, new = both["old"], both["new"]
        rec.update({
            "missing_from_imap": False,
            "floor_old": old["floor"], "floor_new": new["floor"],
            "hard_old": old["hard"], "hard_new": new["hard"],
            "hard_hits_old": old["hard_hits"], "hard_hits_new": new["hard_hits"],
            "dev": both["dev"], "delta": delta_of(old["floor"], new["floor"]),
            "hits_old": old["hits"], "hits_new": new["hits"],
            "delta_hits": [h for h in new["hits"] if h not in old["hits"]],
            "prompt_len_old": old["prompt_len"], "prompt_len_new": new["prompt_len"],
            "escalate_old": old["escalate"], "escalate_new": new["escalate"],
            "esc_reasons_new": new["esc_reasons"], "esc_reasons_old": old["esc_reasons"],
        })
        if old["hard"] != new["hard"]:
            rec["anomaly"] = "hard-signaal gewijzigd tussen de paden — rapporteer dit"
        out.append(rec)
    return out


def summarize(rows: list[dict]) -> dict:
    s = {"n": len(rows), "unchanged": 0, "raised": 0, "lowered": 0,
         "missing_from_imap": 0, "no_baseline_row": 0}
    for r in rows:
        if r.get("missing_from_imap"):
            s["missing_from_imap"] += 1
        elif r["delta"] == "raised":
            s["raised"] += 1
        elif r["delta"] == "lowered":
            s["lowered"] += 1
        elif r["delta"] == "unchanged":
            s["unchanged"] += 1
            if r.get("no_baseline_row"):
                s["no_baseline_row"] += 1
    return s


def exit_code(summary: dict) -> int:
    return 1 if summary["lowered"] else 0


# ------------------------------------------------------------ ledger drift-proof
def _row_digest(row: dict) -> str:
    blob = json.dumps([row["message_id"], row["uid"], row["verdict"],
                       row["confidence"], row["category"], row["status"],
                       row["reasons"]], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def pg_mail_state(dsn: str, schema: str, mids: list[str]) -> dict:
    db = psycopg2.connect(dsn, connect_timeout=5)
    db.set_session(readonly=True, autocommit=True)
    try:
        cur = db.cursor()
        cur.execute(f"SELECT count(*) FROM {schema}.mail")
        row = cur.fetchone()
        total = int(row[0]) if row and row[0] is not None else 0
        digests: dict[str, str] = {}
        for chunk_start in range(0, len(mids), 200):
            chunk = mids[chunk_start:chunk_start + 200]
            cur.execute(f"SELECT message_id, uidvalidity, uid, verdict, confidence,"
                        f" category, status, reasons FROM {schema}.mail"
                        f" WHERE message_id = ANY(%s)", (chunk,))
            for r in cur.fetchall():
                mid = r[0]
                digests.setdefault(mid, _row_digest({
                    "message_id": r[0], "uid": r[2], "verdict": r[3],
                    "confidence": r[4], "category": r[5], "status": r[6],
                    "reasons": r[7]}))
        cur.close()
    finally:
        db.close()
    merged = hashlib.sha256("".join(digests[m] for m in sorted(digests)).encode()).hexdigest()
    return {"total": total, "replayed_rows": len(digests), "replayed_hash": merged}


def sqlite_mail_state(path: str, mids: list[str]) -> dict:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT count(*) FROM mail").fetchone()
        total = int(row[0]) if row and row[0] is not None else 0
        want = set(mids)
        digests: dict[str, str] = {}
        for r in con.execute("SELECT message_id, uid, verdict, confidence, category,"
                             " status, reasons FROM mail WHERE message_id IS NOT NULL"):
            if r[0] in want and r[0] not in digests:
                digests[r[0]] = _row_digest({"message_id": r[0], "uid": r[1],
                                             "verdict": r[2], "confidence": r[3],
                                             "category": r[4], "status": r[5],
                                             "reasons": r[6]})
    finally:
        con.close()
    merged = hashlib.sha256("".join(digests[m] for m in sorted(digests)).encode()).hexdigest()
    return {"total": total, "replayed_rows": len(digests), "replayed_hash": merged}


def ledger_state(args, dsn: str, mids: list[str]) -> dict:
    if args.ledger == "pg":
        return pg_mail_state(dsn, args.baseline_schema, mids)
    return sqlite_mail_state(args.ledger_sqlite, mids)


# --------------------------------------------------------------- model sampling
def run_model_sample(cfg, rec: dict, *, prompt_old: str, prompt_new: str,
                     api_key: str) -> dict:
    """Both prompts through the real classifier; records verdicts, touches no ledger."""
    entry = {"message_id": rec["message_id"], "uid": rec["uid"],
             "from_addr": rec["from_addr"], "delta": rec["delta"],
             "floor_old": rec["floor_old"], "floor_new": rec["floor_new"]}
    for tag, prompt in (("old", prompt_old), ("new", prompt_new)):
        try:
            v = classify.call(cfg.llm, prompt, api_key)
            entry[f"verdict_{tag}"] = v.verdict
            entry[f"confidence_{tag}"] = v.confidence
            entry[f"category_{tag}"] = v.category
            entry[f"tokens_{tag}"] = {"in": v.tokens_in, "out": v.tokens_out,
                                      "latency_ms": v.latency_ms}
        except Exception as exc:                      # noqa: BLE001 - record, do not stop
            entry[f"error_{tag}"] = f"{type(exc).__name__}"
    entry["error"] = entry.get("error_old") or entry.get("error_new") or None
    return entry


# ------------------------------------------------------------------- the printer
def short(s, n):
    s = s or ""
    return s if len(s) <= n else s[: n - 1] + "…"


def print_table(rows: list[dict], limit: int) -> None:
    cols = ("   uid  message_id", "afzender", "oud", "nieuw", "hard", "dev", "ledger",
            "delta")
    print(f"{cols[0]:<18} {cols[1]:<32} {cols[2]:<10} {cols[3]:<10} "
          f"{cols[4]:<5} {cols[5]:<26} {cols[6]:<10} {cols[7]}")
    for r in rows[:limit]:
        dev = ",".join(r["dev"]) if r["dev"] else "-"
        hard = ("=" if r["hard_old"] == r["hard_new"]
                else f"{int(bool(r['hard_old']))}->{int(bool(r['hard_new']))}")
        print(f"{r['uid']:>6} {r['uidvalidity']:>4} {short(r['message_id'], 44):<46} "
              f"{short(r['from_addr'], 30):<32} {str(r['floor_old']):<10} "
              f"{str(r['floor_new']):<10} {hard:<5} {short(dev, 26):<26} "
              f"{str(r['verdict_ledger']):<10} {r['delta']}")


def print_block(title, rows, note=""):
    print(f"--- {title} ({len(rows)})" + (f" — {note}" if note else "") + " ---")
    for r in rows:
        extra = ""
        if r["delta"] == "raised":
            extra = "  + " + " | ".join(r["delta_hits"]) if r["delta_hits"] else ""
        elif r["delta"] == "lowered":
            extra = "  !! NIEUWE vloer LAGER"
        print(f"  uid {r['uid']:>6} {short(r['from_addr'], 36):<36} "
              f"{r['floor_old']} -> {r['floor_new']}{extra}")


# ----------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--config", default="config/mailboxes/primary.toml")
    ap.add_argument("--ledger", choices=("pg", "sqlite", "auto"), default="auto",
                    help="waar de (alleen-lees-)ledger-regels vandaan komen; "
                         "auto = pg bij een DSN, anders sqlite")
    ap.add_argument("--ledger-sqlite", default=None,
                    help=f"pad (standaard {DEFAULT_LEDGER_SQLITE})")
    ap.add_argument("--baseline-schema", default="dokimasia")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN")
    ap.add_argument("--model-sample", type=int, default=0,
                    help="aantal nieuwste verschillende mails door het echte model (0 = gratis)")
    ap.add_argument("--out", default=None, help="pad voor het JSON-rapport")
    ap.add_argument("--table", type=int, default=10, help="regels in de afgedrukte tabel")
    ap.add_argument("--table-all", action="store_true")
    args = ap.parse_args(argv)

    t0 = time.time()
    cfg = load_config(args.config)
    ledger_sqlite = args.ledger_sqlite or DEFAULT_LEDGER_SQLITE
    dsn = os.environ.get(args.dsn_env, "").strip()
    if args.ledger == "auto":
        args.ledger = "pg" if dsn else "sqlite"

    if args.ledger == "pg":
        if not dsn:
            print(f"geen DSN in ${args.dsn_env} — het nieuwe pad kan niet worden nagegaan")
            return 2
        mail, corr = ledger_rows_pg(dsn, args.baseline_schema)
        ledger_kind = f"pg:{args.baseline_schema}.mail"
    else:
        mail, corr = ledger_rows_sqlite(ledger_sqlite)
        ledger_kind = f"sqlite:{ledger_sqlite}"
    cache = {(c["addr"] or "").strip().lower(): c for c in corr}

    baseline = baseline_mod.Baseline(dsn, schema=args.baseline_schema)
    roimap = None
    try:
        roimap = RoImap.connect(cfg.imap.host, cfg.imap.port, cfg.imap.mailbox,
                                cfg.imap.password)
        listed = roimap.folders()
        candidates = candidate_folders(listed, cfg.folders.review, cfg.folders.spam)
        print(f"mappen ({len(listed)}): {', '.join(listed[:12])}"
              f"{' …' if len(listed) > 12 else ''}")
        print(f"zoekvolgorde: {' -> '.join(candidates)}")
        rows = run_replay(cfg, mail, roimap, baseline=baseline, correspondents=cache,
                          folders=candidates)
    finally:
        if roimap is not None:
            roimap.close()
        baseline.close()

    summary = summarize(rows)
    lowered = [r for r in rows if r["delta"] == "lowered"]
    raised = [r for r in rows if r["delta"] == "raised"]

    if lowered:
        print("\n*** BLOKKER: de vloer mag door de baseline alleen STIJGEN ***")
        print_block("VERLAAGD", lowered)
    print_block("GESTEGEN (de agenda van morgen)", raised[:60],
                note="alleen de eerste 60 hier; de JSON heeft er alle" if len(raised) > 60 else "")
    print_table(rows, len(rows) if args.table_all else args.table)
    print(f"\nsamenvatting: n={summary['n']} unchanged={summary['unchanged']} "
          f"raised={summary['raised']} lowered={summary['lowered']} "
          f"missing_from_imap={summary['missing_from_imap']} "
          f"no_baseline_row={summary['no_baseline_row']}")
    hsrc = {}
    for r in rows:
        hsrc[r["history_source"]] = hsrc.get(r["history_source"], 0) + 1
    print(f"historie-bron (oud pad): " + ", ".join(f"{k}={v}" for k, v in sorted(hsrc.items())))

    meta = {"generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "mailbox": cfg.imap.mailbox, "ledger": ledger_kind,
            "baseline_schema": args.baseline_schema, "config": args.config,
            "folders_searched": candidates, "folder_count": len(candidates),
            "history_sources": hsrc, "seconds": round(time.time() - t0, 1),
            "prompt_note": "prompts alleen bij gesamplede regels",
            "approximations": "historie: ledger-correspondenten-cache of IMAP FROM/TO "
                              "zoektelling over INBOX+Archive+review minus de mail zelf; "
                              "thread_level gezet op first_seen <= beoordelingstijdstip",
            "verdict_dummies": NEUTRAL_VERDICT}

    if summary["lowered"]:
        if args.out:
            _write_json(args.out, meta, rows, summary, [])
            print(f"json: {args.out}")
        return exit_code(summary)

    # --- optionele modelsampling, met een bewijs dat de ledger onaangetast bleef ----
    samples: list[dict] = []
    if args.model_sample > 0:
        differing = [r for r in rows if r["delta"] == "raised"]
        picks = sorted(differing, key=lambda r: r["first_seen"] or 0.0,
                       reverse=True)[:args.model_sample]
        mids = [r["message_id"] for r in rows]
        before = ledger_state(args, dsn, mids)
        print(f"\nmodelsampling (nieuwste {args.model_sample} van {len(differing)} "
              f"verschillende mails); ledger-staat voor: total={before['total']} "
              f"hash={before['replayed_hash'][:16]}")
        api_key = classify.api_key_from_env(cfg.llm.key_env)
        s_roimap = RoImap.connect(cfg.imap.host, cfg.imap.port, cfg.imap.mailbox,
                                  cfg.imap.password)
        try:
            for rec in picks:
                found = s_roimap.find_by_mid(rec["message_id"], candidates)
                if not found:
                    continue
                shared = shared_parts(cfg, found["raw"])
                shape = intent = None
                if rec["from_addr"]:
                    shape, intent = baseline_mod.live_shape(
                        shared["msg"], rec["from_addr"],
                        shared["facts"]["registrable_domain"])
                relation = baseline.lookup(cfg.imap.mailbox, rec["from_addr"],
                                           shared["facts"]["registrable_domain"],
                                           shape=shape, intent=intent,
                                           mid=mid_of(rec["message_id"]))
                both = judge_both(cfg, found["raw"], relation=relation,
                                  history_hits=rec["history_hits"],
                                  sent_to=rec["sent_to"],
                                  thread_level=rec["thread_level"], shared=shared)
                entry = run_model_sample(cfg, rec, prompt_old=both["old"]["prompt"],
                                         prompt_new=both["new"]["prompt"],
                                         api_key=api_key)
                entry["prompt_len_old"] = len(both["old"]["prompt"])
                entry["prompt_len_new"] = len(both["new"]["prompt"])
                entry["prompt_old"] = both["old"]["prompt"]
                entry["prompt_new"] = both["new"]["prompt"]
                rec["sample"] = entry
                samples.append(entry)
                v_old, v_new = entry.get("verdict_old"), entry.get("verdict_new")
                print(f"  {rec['uid']:>6} {short(rec['from_addr'], 34):<34} "
                      f"oud={v_old} {entry.get('confidence_old')} -> "
                      f"nieuw={v_new} {entry.get('confidence_new')} "
                      f"(floor {entry['floor_old']}->{entry['floor_new']})"
                      + (f" FOUT {entry['error']}" if entry["error"] else ""))
        finally:
            s_roimap.close()
        after = ledger_state(args, dsn, mids)
        print(f"ledger-staat na: total={after['total']} hash={after['replayed_hash'][:16]}")
        if before["replayed_hash"] != after["replayed_hash"] \
                or before["replayed_rows"] != after["replayed_rows"]:
            print("*** GEREPLAYDE LEDGER-REGELEN ZIJN VERANDERD TIJDENS DE SAMPLE RUN ***")
            return 3
        if before["total"] != after["total"]:
            print(f"LET OP: totaal aantal regels {before['total']} -> {after['total']} "
                  "(de levende daemon schrijft door; de nagekeken regelingen zijn "
                  "byte-gelijk gebleven)")

    if args.out:
        _write_json(args.out, meta, rows, summary, samples)
        print(f"json: {args.out}")
    return exit_code(summary)


def _write_json(path, meta, rows, summary, samples):
    out = {"meta": meta, "summary": summary, "rows": rows, "samples": samples}
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(path).write_text(
        json.dumps(out, ensure_ascii=False, indent=1, default=str),
        encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
