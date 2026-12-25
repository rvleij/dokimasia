#!/usr/bin/env python3
"""Fase C2: bge-m3 shape embeddings — one 1024-dim vector per (mailbox, mail) into
dokimasia.shape_vec, HNSW-indexed for cosine nearest-neighbour, so "this looks like a
conversation you had before" becomes a query.

The embedding input per mid is deliberately THIN — subject_key + intent + shape + sender
kind + the first To/Cc recipient domain (all already-derived, approved store fields). No
bodies, no full subjects, no sender identity beyond its contact kind (two different
senders' newsletters must be able to land close together — that is the point). The message
the vector encodes is the conversation type, not the sender.

Provider: DeepInfra BAAI/bge-m3 ($0.010/M tokens, 1024 dims). Batches of texts per HTTP
call, backoff on provider errors, and on final failure the batch's mids are written to
shape_vec_pending instead of failing the run — the embedding layer must never block a
rebuild. A later run drains the pending queue FIRST, then fills whatever is new; runs are
idempotent (already-embedded pairs are skipped, no second HTTP call).

Privacy: the HTTP payload can only ever contain compose_embedding_text()'s output —
subject_key (the normalised ≤6-token store field), the locked intent label, the locked
shape signature, the contact kind and a registrable domain. A test asserts a full-subject
canary can never reach it.

--dry-run    prints the pair count, the batch count and the estimated token/cost from the
             input lengths, and issues NO HTTP call and no write.
--similarity-check   picks real examples from the stored vectors and prints their top-3
             nearest neighbours with cosine similarity, plus an honest verdict: do
             different senders' newsletters cluster, does a personal mail sit apart, do
             betaalverzoeken from two parties cluster. A negative result is a valid result
             and is reported with the numbers, not dressed up.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from baseline_harvest import BaselineWriter, registrable_domain  # noqa: E402

IN_BUCKETS = ("inbox", "archive", "other")
MODEL = "BAAI/bge-m3"
DIMS = 1024
PRICE_PER_M = 0.010
DEEPINFRA_URL = "https://api.deepinfra.com/v1/openai/embeddings"
KEY_ENV = "DEEPINFRA_API_KEY"
KEY_FILES: tuple[Path, ...] = tuple(
    Path(p) for p in (os.environ.get("DOKIMASIA_ENV_FILE", ""),
                      os.environ.get("DOKIMASIA_SECRETS_FILE", "")) if p
)
SIM_NIEUWSBRIEF = "newsletter/marketing"
SIM_BETAALVERZOEK = "payment_request"
SIM_PERSOONLIJK = "personal"


def resolve_api_key() -> tuple[str, str]:
    """The provider key by env-var NAME only. The value is never logged; only the lookup
    source is printed (the baseline_harvest.resolve_imap_key pattern)."""
    value = os.environ.get(KEY_ENV, "").strip()
    if value:
        return value, f"environment ({KEY_ENV})"
    for candidate in KEY_FILES:
        p = candidate.expanduser()
        if not p.is_file():
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line.startswith(KEY_ENV + "="):
                    value = line.split("=", 1)[1].strip().strip('"').strip("'").strip()
                    if value:
                        return value, f"{KEY_ENV} ({p})"
        except OSError:
            continue
    raise SystemExit(f"error: {KEY_ENV} is not set (checked: the environment, "
                     f"{', '.join(str(c) for c in KEY_FILES)}) — stopping, not "
                     "inventing a key and not switching provider")


def compose_embedding_text(subj_key: str, intent: str, shape: str,
                           kind: str, first_dom: str) -> str:
    """The ONLY function that assembles the HTTP input. It takes the derived store fields
    verbatim — a full subject or a body has no way to reach this string."""
    return (f"{subj_key or ''} | intent={intent or '-'} | shape={shape or '-'} | "
            f"kind={kind or 'onbekend'} | first={first_dom or ''}")


class ProviderError(Exception):
    pass


class EmbeddingProvider:
    """DeepInfra /openai/embeddings, BAAI/bge-m3. Retries transport/provider failures with
    backoff (1s, 2s, 4s; three retries), counts usage.prompt_tokens per call, then raises
    — the runner queues pending and moves on."""

    def __init__(self, api_key: str, timeout: float = 60.0):
        self.api_key = api_key
        self.timeout = timeout
        self.calls = 0
        self.tokens = 0

    def post(self, batch: list[str]) -> list[list[float]]:
        payload = json.dumps({"model": MODEL, "input": batch}).encode("utf-8")
        last: Exception | None = None
        for attempt in range(4):
            req = urllib.request.Request(
                DEEPINFRA_URL, data=payload, method="POST",
                headers={"Authorization": f"Bearer {self.api_key}",
                         "Content-Type": "application/json"})
            self.calls += 1
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read())
                data = body.get("data") or []
                if len(data) != len(batch):
                    raise ProviderError(f"provider returned {len(data)} vectors for "
                                        f"{len(batch)} inputs")
                vectors = [list(d["embedding"]) for d in data]
                if any(len(v) != DIMS for v in vectors):
                    raise ProviderError(f"expected {DIMS}-dim vectors, got "
                                        f"{sorted({len(v) for v in vectors})}")
                self.tokens += int((body.get("usage") or {}).get("prompt_tokens") or 0)
                return vectors
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                    KeyError, TypeError, json.JSONDecodeError, OSError) as exc:
                code = getattr(exc, "code", None)
                if code is not None and code < 500 and code != 429:
                    break                     # a 4xx (bad key/model): retrying cannot help
                last = exc
                if attempt < 3:
                    time.sleep(2 ** attempt)
        raise ProviderError(f"bge-m3 embeddings failed after retries: {last}")


def load_pairs(writer, schema) -> list[dict]:
    """Every (mailbox, mid) pair with its embedding inputs:
    pair addr = the sender on the pair's genuine inbound copy, else the mid's first To/Cc
    recipient (outbound-only pairs); first_dom = registrable domain of that first To/Cc
    recipient; kind = contact.kind of (mailbox, pair addr), else 'onbekend'."""
    cur = writer.db.cursor()
    cur.execute(
        f"SELECT DISTINCT ON (c.mailbox, c.mid) c.mailbox, c.mid, m.subj_key, m.intent, "
        f"m.shape, m.from_addr, (c.folder_class = ANY(%s)) AS genuine "
        f"FROM {schema}.msg_copy c JOIN {schema}.msg m ON m.mid = c.mid "
        f"ORDER BY c.mailbox, c.mid, genuine DESC, c.uid",
        (list(IN_BUCKETS),))
    pairs = [dict(zip(("mailbox", "mid", "subj_key", "intent", "shape", "from_addr",
                       "genuine"), row)) for row in cur.fetchall()]
    cur.execute(
        f"SELECT DISTINCT ON (mailbox, mid) mailbox, mid, addr FROM {schema}.msg_recip "
        f"WHERE kind IN ('to','cc') AND addr <> '' ORDER BY mailbox, mid, (kind = 'to') DESC, addr")
    first_recip = {(box, mid): addr for box, mid, addr in cur.fetchall()}
    cur.execute(f"SELECT mailbox, addr, kind FROM {schema}.contact")
    kinds = {(mailbox, addr): kind for mailbox, addr, kind in cur.fetchall()}
    cur.close()
    for pair in pairs:
        recipient = first_recip.get((pair["mailbox"], pair["mid"]), "")
        pair["first_dom"] = registrable_domain(recipient.rsplit("@", 1)[-1]) if recipient else ""
        pair["addr"] = (pair["from_addr"] or "") if pair["genuine"] else recipient
        pair["kind"] = kinds.get((pair["mailbox"], pair["addr"]), "onbekend")
        pair["text"] = compose_embedding_text(pair["subj_key"], pair["intent"],
                                              pair["shape"], pair["kind"], pair["first_dom"])
    return pairs


def embed_pair_batch(writer, schema, batch_pairs, provider) -> None:
    """One HTTP batch: embed, upsert the vectors, clear the drained pending rows. Raises
    ProviderError on failure — the caller queues the batch and continues."""
    vectors = provider.post([p["text"] for p in batch_pairs])
    cur = writer.db.cursor()
    try:
        cur.executemany(
            f"INSERT INTO {schema}.shape_vec (mailbox, addr, mid, vec) VALUES (%s, %s, %s, "
            "%s::vector) ON CONFLICT (mailbox, mid) DO UPDATE SET addr = EXCLUDED.addr, "
            "vec = EXCLUDED.vec",
            [(p["mailbox"], p["addr"], p["mid"],
              "[" + ",".join(f"{x:.6f}" for x in v) + "]")
             for p, v in zip(batch_pairs, vectors)])
        cur.executemany(f"DELETE FROM {schema}.shape_vec_pending WHERE mailbox = %s AND mid = %s",
                        [(p["mailbox"], p["mid"]) for p in batch_pairs])
    finally:
        cur.close()


def run_embeddings(writer, schema, provider, *, batch_size: int = 64) -> dict:
    """Drain pending first, then the unembedded pairs. A provider failure queues its batch
    in shape_vec_pending and the run CONTINUES (never blocks anything else). The writer
    open has already applied schema.sql, so the HNSW index exists by invariant — one
    owner (schema.sql), checked in the tests."""
    cur = writer.db.cursor()
    cur.execute(f"SELECT mailbox, mid FROM {schema}.shape_vec")
    done = set(cur.fetchall())
    cur.execute(f"SELECT mailbox, mid FROM {schema}.shape_vec_pending")
    pending = set(cur.fetchall())
    pairs = load_pairs(writer, schema)
    by_key = {(p["mailbox"], p["mid"]): p for p in pairs}
    orphans = sorted(pending - set(by_key))      # pending mids whose copy is gone: clear
    resolved = sorted(pending & set(by_key) & done)   # already embedded meanwhile: clear
    if orphans or resolved:
        cur.executemany(f"DELETE FROM {schema}.shape_vec_pending WHERE mailbox = %s "
                        "AND mid = %s", orphans + resolved)
    # pending first (they failed once earlier), then the new: deterministic key order
    todo = sorted(((pending - set(orphans)) - set(resolved)) | (set(by_key) - done),
                  key=lambda k: (k not in pending, k))
    writer.db.commit()
    cur.close()

    stats = {"pairs": len(by_key), "done_before": len(done), "to_embed": len(todo),
             "pending_before": len(pending), "orphans_cleared": len(orphans),
             "resolved_cleared": len(resolved),
             "embedded": 0, "failed_batches": 0, "last_error": "",
             "batches": (len(todo) + batch_size - 1) // batch_size if todo else 0}
    for i in range(0, len(todo), batch_size):
        batch = [by_key[k] for k in todo[i:i + batch_size]]
        try:
            embed_pair_batch(writer, schema, batch, provider)
            writer.db.commit()
            stats["embedded"] += len(batch)
        except ProviderError as exc:
            stats["failed_batches"] += 1
            stats["last_error"] = str(exc)[:200]
            cur = writer.db.cursor()
            cur.executemany(
                f"INSERT INTO {schema}.shape_vec_pending (mailbox, mid) VALUES (%s, %s) "
                "ON CONFLICT (mailbox, mid) DO NOTHING",
                [(p["mailbox"], p["mid"]) for p in batch])
            writer.db.commit()
            cur.close()
    cur = writer.db.cursor()
    cur.execute(f"SELECT count(*) FROM {schema}.shape_vec")
    stats["vec_rows"] = int(cur.fetchone()[0])
    cur.execute(f"SELECT count(*) FROM {schema}.shape_vec_pending")
    stats["pending_after"] = int(cur.fetchone()[0])
    stats["calls"] = provider.calls
    stats["tokens"] = provider.tokens
    cur.close()
    return stats


def estimate_dry_run(pairs, batch_size: int) -> dict:
    """--dry-run: no HTTP, no write. tokens ≈ ceil(chars/4) per input — a stated heuristic
    (bge-m3 multilingual text, ~4 bytes/token); cost at the measured $0.010/M."""
    n_tokens = sum((len(p["text"]) + 3) // 4 for p in pairs)
    return {"pairs": len(pairs),
            "batches": (len(pairs) + batch_size - 1) // batch_size if pairs else 0,
            "est_tokens": n_tokens, "est_cost": n_tokens * PRICE_PER_M / 1e6}


# ===========================================================================
# --similarity-check: the acceptance that matters. Real examples, real numbers.
# ===========================================================================
def _best_examples(cur, schema, intent: str, how: int) -> list[tuple]:
    """(mailbox, from_dom, from_addr, mid) of the most recent mid of the `how` most
    voluminous sender domains for this intent (volume = distinct embedded in-bucket mids).
    Deterministic: pick the mailbox with the most total volume, take its top-`how` domains;
    if it has fewer than `how`, extend with other mailboxes in volume order."""
    cur.execute(
        f"WITH scored AS (SELECT DISTINCT ON (c.mailbox, m.mid) c.mailbox, m.mid, "
        f"m.from_dom, m.from_addr, m.sent_at FROM {schema}.msg m "
        f"JOIN {schema}.shape_vec v ON v.mid = m.mid JOIN {schema}.msg_copy c "
        f"ON c.mailbox = v.mailbox AND c.mid = m.mid WHERE m.intent = %s "
        f"AND c.folder_class = ANY(%s) AND m.from_dom <> '' AND m.from_addr <> '') "
        f"SELECT mailbox, from_dom, count(*) AS vol FROM scored GROUP BY 1, 2 "
        f"ORDER BY vol DESC, mailbox, from_dom",
        (intent, list(IN_BUCKETS)))
    ranked = cur.fetchall()
    if not ranked:
        return []
    leader = ranked[0][0]
    chosen: list[tuple] = []
    used_doms: set[str] = set()
    for mailbox, dom, _vol in ranked:            # ranked order; leader mailbox first
        if len(chosen) == how:
            break
        if dom in used_doms:
            continue                             # two parties, never one domain twice
        chosen.append((mailbox, dom))
        used_doms.add(dom)
    picks = []
    for mailbox, dom in chosen:
        cur.execute(
            f"SELECT m.from_addr, m.mid FROM {schema}.msg m JOIN {schema}.shape_vec v "
            f"ON v.mid = m.mid WHERE m.intent = %s AND m.from_dom = %s AND EXISTS "
            f"(SELECT 1 FROM {schema}.msg_copy c WHERE c.mailbox = %s AND c.mid = m.mid "
            f"AND c.folder_class = ANY(%s)) ORDER BY m.sent_at DESC NULLS LAST, m.mid "
            f"LIMIT 1",
            (intent, dom, mailbox, list(IN_BUCKETS)))
        row = cur.fetchone()
        if row:
            picks.append((mailbox, dom, row[0], row[1]))
    return picks


def _neighbours(cur, schema, mailbox: str, mid: str, limit: int = 3) -> list[tuple]:
    """Top-N by cosine (1 - <=>), excluding the query itself. HNSW is approximate: the
    report prints what the index returns, which is what a live query would see."""
    cur.execute(
        f"WITH q AS (SELECT vec FROM {schema}.shape_vec WHERE mailbox = %s AND mid = %s) "
        f"SELECT v.mid, m.subj_key, m.intent, m.shape, m.from_dom, c.kind, "
        f"1 - (v.vec <=> (SELECT vec FROM q)) AS sim "
        f"FROM {schema}.shape_vec v JOIN {schema}.msg m ON m.mid = v.mid "
        f"LEFT JOIN {schema}.contact c ON c.mailbox = v.mailbox AND c.addr = v.addr "
        f"WHERE v.mailbox = %s AND v.mid <> %s "
        f"ORDER BY v.vec <=> (SELECT vec FROM q) LIMIT %s",
        (mailbox, mid, mailbox, mid, limit))
    return cur.fetchall()


def _precision_at_20(cur, schema, mailbox: str, mid: str) -> tuple:
    """The threshold-free cluster measure: of the example mid's 20 nearest neighbours
    (cosine, HNSW as a live query sees them), how many share its msg.intent — against
    that intent's base rate in the same mailbox's stored vectors. Absolute cosine is
    scale-compressed (embedding anisotropy), neighbour IDENTITY is not."""
    cur.execute(
        f"WITH q AS (SELECT mid, vec FROM {schema}.shape_vec WHERE mailbox = %s "
        f"AND mid = %s), ex AS (SELECT intent FROM {schema}.msg WHERE mid = "
        f"(SELECT mid FROM q)), nn AS (SELECT m.intent, 1 - (v.vec <=> (SELECT vec "
        f"FROM q)) AS sim FROM {schema}.shape_vec v JOIN {schema}.msg m "
        f"ON m.mid = v.mid WHERE v.mailbox = %s AND v.mid <> (SELECT mid FROM q) "
        f"ORDER BY v.vec <=> (SELECT vec FROM q) LIMIT 20) "
        f"SELECT (SELECT intent FROM ex), count(*) FILTER (WHERE intent = "
        f"(SELECT intent FROM ex)), count(*), round(max(sim)::numeric, 3), "
        f"round(min(sim)::numeric, 3) FROM nn",
        (mailbox, mid, mailbox))
    intent, hits, total, hi, lo = cur.fetchone()
    cur.execute(f"SELECT round(100.0 * count(*) FILTER (WHERE intent = %s) / count(*), 1) "
                f"FROM {schema}.msg m JOIN {schema}.shape_vec v ON v.mid = m.mid "
                f"WHERE v.mailbox = %s", (intent, mailbox))
    base = float(cur.fetchone()[0])
    return intent, int(hits), int(total), float(hi), float(lo), base


def _pairwise(cur, schema, key_a, key_b) -> float | None:
    if key_a == key_b:
        return None
    cur.execute(f"SELECT 1 - (a.vec <=> b.vec) FROM {schema}.shape_vec a, "
                f"{schema}.shape_vec b WHERE a.mailbox = %s AND a.mid = %s "
                f"AND b.mailbox = %s AND b.mid = %s", (key_a + key_b))
    row = cur.fetchone()
    return float(row[0]) if row else None


def _print_neighbours(cur, schema, mailbox, mid) -> None:
    for nb_mid, subj, intent, shape, nb_dom, kind, sim in _neighbours(cur, schema, mailbox, mid):
        print(f"      sim={float(sim):.3f} dom={nb_dom or '-'} kind={kind or '-'} "
              f"intent={intent or '-'} shape={shape or '-'} subj={(subj or '')[:60]}")


def similarity_check(writer, schema) -> int:
    """The acceptance that matters: do the embeddings mean anything. Prints every number;
    the verdicts are computed from them. Not tuned, not dressed up."""
    cur = writer.db.cursor()
    cur.execute(f"SELECT count(*) FROM {schema}.shape_vec")
    n_vec = int(cur.fetchone()[0])
    if not n_vec:
        print("similarity-check: shape_vec is empty — run the embedding step first")
        cur.close()
        return 2
    print(f"similarity-check over {n_vec} stored 1024-d vectors "
          "(cosine sim = 1 - <=>; HNSW top-20/precision@20 is approximate, as a live "
          "query sees it)\n")

    newsletter = _best_examples(cur, schema, SIM_NIEUWSBRIEF, 2)
    betaal = _best_examples(cur, schema, SIM_BETAALVERZOEK, 2)
    persoonlijk = _best_examples(cur, schema, SIM_PERSOONLIJK, 1)

    pair_sims: dict[str, float | None] = {}
    rankings: list[tuple] = []
    for claim, picks in (("nieuwsbrief, two different sender domains", newsletter),
                         ("betaalverzoek, two different sender domains", betaal)):
        print(f"== {claim}")
        if len(picks) >= 2:
            key_a, key_b = (picks[0][0], picks[0][3]), (picks[1][0], picks[1][3])
            for label, pick in (("(a)", picks[0]), ("(b)", picks[1])):
                mailbox, dom, addr, mid = pick
                print(f"  {label} mid={mid[:16]}… from_dom={dom} from_addr={addr} ({mailbox})")
                intent, hits, total, hi, lo, base = _precision_at_20(cur, schema, mailbox, mid)
                print(f"      precision@20 = {hits}/{total} neighbours share intent "
                      f"{intent} (base rate {base}%); sims {lo}–{hi}")
                rankings.append((claim, label, intent, hits, total, base))
                _print_neighbours(cur, schema, mailbox, mid)
            pair_sim = _pairwise(cur, schema, key_a, key_b)
            pair_sims[claim] = pair_sim
            if pair_sim is not None:
                print(f"  mutual cosine of the two: {pair_sim:.3f}")
        else:
            print(f"  no two-party case in the data ({len(picks)} pick(s)) — claim not "
                  "evaluated, see the other numbers")
            pair_sims[claim] = None

    personal_top1: float | None = None
    if persoonlijk:
        mailbox, dom, addr, mid = persoonlijk[0]
        print(f"== persoonlijk (from_dom={dom} from_addr={addr}, {mailbox})")
        print(f"  mid={mid[:16]}…")
        intent, hits, total, hi, lo, base = _precision_at_20(cur, schema, mailbox, mid)
        print(f"      precision@20 = {hits}/{total} neighbours share intent "
              f"{intent} (base rate {base}%); sims {lo}–{hi}")
        rankings.append(("persoonlijk", "(q)", intent, hits, total, base))
        _print_neighbours(cur, schema, mailbox, mid)
        row = _neighbours(cur, schema, mailbox, mid)
        if row:
            personal_top1 = float(row[0][-1])

    print("\n== controls (same numbers, same mail: what a cross-intent distance looks like)")
    controls: dict[str, float | None] = {}
    anchor = persoonlijk[0] if persoonlijk else None
    for label, picks in (("nieuwsbrief (a) -> persoonlijk", newsletter),
                         ("betaalverzoek (a) -> persoonlijk", betaal)):
        if picks and anchor:
            sim = _pairwise(cur, schema, (picks[0][0], picks[0][3]),
                            (anchor[0], anchor[3]))
            controls[label] = sim
            print(f"  {label}: {sim:.3f}" if sim is not None else f"  {label}: n/a")
        else:
            controls[label] = None
            print(f"  {label}: NOT EVALUATED (no example pick)")

    print("\n== verdict (computed from the printed numbers above)")
    nl_pair = pair_sims.get("nieuwsbrief, two different sender domains")
    bl_pair = pair_sims.get("betaalverzoek, two different sender domains")
    for label, pair in (("nieuwsbrief cross-sender", nl_pair),
                        ("betaalverzoek cross-sender", bl_pair)):
        if pair is None:
            print(f"  {label}: NOT EVALUATED (no two-party pair in the data)")
        else:
            print(f"  {label}: pair cosine = {pair:.3f}")
    if personal_top1 is not None:
        print(f"  persoonlijk nearest neighbour = {personal_top1:.3f}")
        if nl_pair is not None:
            if nl_pair > personal_top1:
                print("  nieuwsbrief-cluster: the cross-sender pair sits ABOVE the "
                      "personal mail's nearest neighbour")
            else:
                print("  nieuwsbrief-cluster: the cross-sender pair sits BELOW the "
                      "personal mail's nearest neighbour — on these numbers the "
                      "embeddings do not cluster as claimed")
    else:
        print("  geen persoonlijk-example in the data — that anchor claim not evaluated")
    # the like-for-like separation, threshold-free: how many of each example's 20 nearest
    # neighbours share its intent, against that intent's base rate in the mailbox.
    # A-priori rule (fixed before looking at these numbers): separated if at least
    # twice the base rate AND an absolute majority of the neighbours are type-mates.
    print("  type-separation (precision@20 vs base rate — neighbour identity, not the "
          "anisotropy-compressed absolute cosine; rule: ≥2× base rate AND majority):")
    for claim, label, intent, hits, total, base in rankings:
        if base:
            lift = (hits / total) / (base / 100.0)
            lift_s = f"~{lift:.0f}× the base rate"
        else:
            lift_s = "infinite lift (base rate 0)"
        ok = hits / total >= max(2 * base / 100.0, 0.5)
        verdict = (f"well separated ({lift_s})" if ok else
                   "not usable: neighbours barely out-rank the base rate")
        print(f"    {claim} {label} [{intent}]: {hits}/{total} neighbour mails are "
              f"the same intent, base rate {base}% -> {verdict}")
    cur.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="bge-m3 shape embeddings (shape_vec + HNSW) "
                                             "with a pending queue for provider failures")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN")
    ap.add_argument("--schema", default="dokimasia", help="only used by tests")
    ap.add_argument("--batch-size", type=int, default=64,
                    help="texts per HTTP call (the fase plan says 32-64)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print pairs/batches/estimated cost; no HTTP, no write")
    ap.add_argument("--similarity-check", action="store_true",
                    help="print the top-3 nearest neighbours of real examples")
    args = ap.parse_args(argv)

    dsn = os.environ.get(args.dsn_env, "")
    if not dsn:
        print(f"error: env var {args.dsn_env} is not set; the DSN is handed over by name, "
              "never as a CLI argument", file=sys.stderr)
        return 2
    try:
        writer = BaselineWriter(dsn, schema=args.schema)
    except Exception as exc:
        print(f"error: could not open the baseline database: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2
    try:
        if args.similarity_check:
            return similarity_check(writer, args.schema)
        pairs = load_pairs(writer, args.schema)
        if args.dry_run:
            est = estimate_dry_run(pairs, args.batch_size)
            print(f"dry-run: {est['pairs']} (mailbox, mid) pairs -> {est['batches']} batches "
                  f"of ≤{args.batch_size}; est. {est['est_tokens']} tokens "
                  "(~chars/4 per input, a heuristic) ≈ "
                  f"${est['est_cost']:.4f} at ${PRICE_PER_M}/M; no HTTP call, "
                  "nothing written")
            if pairs:
                print(f"sample input: {pairs[0]['text'][:140]!r}")
            return 0
        key, source = resolve_api_key()          # prints only the lookup source
        print(f"provider: {MODEL} via {source}; batch size {args.batch_size}")
        stats = run_embeddings(writer, args.schema, EmbeddingProvider(key),
                               batch_size=args.batch_size)
        cost = stats["tokens"] * PRICE_PER_M / 1e6
        print(f"pairs={stats['pairs']} to_embed={stats['to_embed']} "
              f"(batches={stats['batches']}) embedded={stats['embedded']}")
        print(f"HTTP calls={stats['calls']} tokens={stats['tokens']} cost=${cost:.4f} "
              f"(measured usage.prompt_tokens at ${PRICE_PER_M}/M)")
        print(f"shape_vec rows={stats['vec_rows']} (was {stats['done_before']}); "
              f"pending before={stats['pending_before']} after={stats['pending_after']} "
              f"(orphans cleared={stats['orphans_cleared']}, meanwhile-resolved="
              f"{stats['resolved_cleared']}, failed batches={stats['failed_batches']})")
        if stats["failed_batches"]:
            print(f"last provider error: {stats['last_error']}")
        return 0
    finally:
        writer.close()


if __name__ == "__main__":
    sys.exit(main())
