# Contributing to Dokimasia

Thank you for contributing to **[Dokimasia](https://dokimasia.dev)**! For questions, bug reports, or feature requests, open a [GitHub Issue](https://github.com/rvleij/dokimasia/issues).

## Core Safety Invariants (Non-Negotiable)

1. **Zero SMTP / Outbound Mail:** Never add SMTP sending, auto-replies, or outbound mail credentials.
2. **Non-Destructive IMAP:**
   - Read via `EXAMINE` + `BODY.PEEK[]` — never set `\Seen`.
   - Never overwrite human-set `\Flagged`.
   - Quarantine moves must verify destination `Message-ID` before single-UID `UID EXPUNGE` (or guarded fallback).
   - Never auto-move mail to `Junk` (only an explicit human portal click queues a move to `Junk`).
3. **Deterministic Safety Floor:** Preserve `final = max(model_verdict, rule_floor)`. Untrusted email content must never lower hard invariants or changed-IBAN floors.
4. **Least-Privilege & Isolation (`v2026.12.20`+):**
   - Portal connects solely as `dokimasia_cards` (no IMAP access). Runtime containers (`dokimasia`, `ops`, `portal`, `watchdog`, `status`) never receive DB owner credentials or `/var/run/docker.sock`, and `ops` holds zero IMAP credentials.
   - New outbound endpoints must route through `dokimasia/service_env.py` and `egress-proxy` allowlists without enabling arbitrary URL fetching or DoH.
   - Never allow inline secrets in TOML (`*_env` / `*_file` only), keep mailbox isolation strict (PG17 `RESTRICTIVE` RLS, portal, alerts, A2A), and classify new runtime/non-runtime files in `dokimasia/integrity.py`.

---

## Product Vision & Anti-Hardcoding Discipline

Align every change with [`docs/architecture.md`](docs/architecture.md):

- **Deterministic rules are sensors, context, and narrow seatbelts:** Gather verified facts, lookups, mailbox profiles, baselines, and history from PostgreSQL and read-only IMAP.
- **Let AI judge contextual risk:** Route contextual/ambiguous cases to the unified Investigator with full gathered evidence.
- **Keep non-lowerable floors narrow:** Preserve documented hard invariants and compound vetoes; keep contextual cues lowerable with grounded evidence.
- **No single-case or domain-specific hacks:** Never add sender/domain allowlists or one-off rules for a single false positive; improve general sensors, context, or AI reasoning across all domains and mailbox types.

---

## Development Setup

Open feature and bugfix PRs against **`dev`** (standalone docs updates and urgent hotfixes may target `main`; see [`docs/development-flow.md`](docs/development-flow.md)). Always work in an isolated branch/worktree:

```bash
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
git fetch origin dev
git worktree add -b feat/my-change .worktrees/my-change origin/dev
cd .worktrees/my-change

# Local verification checks (`test_disposable_pg.py` runs all unit + PG tests in parallel;
# add `--no-pg` for fast non-PG unit runs without Docker)
ruff check dokimasia scripts tests
python3 scripts/test_disposable_pg.py
python3 scripts/oss_privacy_audit.py --strict-export
python3 scripts/validate_detection_packs.py --json
python3 scripts/eval_precision_recall.py --baseline tests/fixtures/eval_baseline_manifest.json
```

For scoring, baseline, or triage changes, include paired synthetic multi-turn sequences and update `tests/fixtures/eval_baseline_manifest.json` intentionally when precision improves (`--update-baseline`).

---

## Detection Packs, Brands & Translations

- **Community detection packs:** `dokimasia/packs/` (validate with `validate_detection_packs.py --json` and `replay_gap_suite.py --benchmark`).
- **Brand packs:** `dokimasia/brands/`.
- **Translations:** `dokimasia/i18n/` (`en`, `nl`, `de`, `fr`).

---

## SQL Migrations

- Ordered migrations live under `deploy/sql/`.
- Never edit an already-released migration; add the next sequential file, verify idempotency, and preserve PG17 `RESTRICTIVE` RLS and grants for `dokimasia_worker`, `dokimasia_mb_<slug>`, `dokimasia_ops`, `dokimasia_monitor`, `dokimasia_cards`, and `dokimasia_backup`.

---

## Security & License

Do **not** open public issues for vulnerabilities — follow [`SECURITY.md`](SECURITY.md). Contributions are licensed under **GNU AGPL-3.0-or-later** ([`LICENSE`](LICENSE)).
