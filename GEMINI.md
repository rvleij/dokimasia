# Dokimasia — Antigravity Workspace Rules

Follow [`docs/architecture.md`](docs/architecture.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`docs/development-flow.md`](docs/development-flow.md). If a change conflicts with a documented safety boundary, stop and raise it.

## Product Vision & Anti-Hardcoding Discipline
- **Deterministic rules are sensors, context, and narrow safety seatbelts — never a SpamAssassin-style scoring engine.** Gather message facts, authentication, lookups, mailbox profiles, baselines, and historical PostgreSQL/IMAP context deterministically.
- **Trigger investigation and let AI judge contextual risk.** When gathered context shows review is needed, route to the unified Investigator so AI weighs all evidence to judge the threat level.
- **Keep non-lowerable floors narrow and explicit.** Keep high-certainty safety invariants and compound risk vetoes small and justified; keep contextual and behavioral cues eligible for evidence-grounded AI clearance.
- **Never escape into single-case or domain-specific hardcoded rules.** Do not fix bugs or false positives with sender/domain allowlists, provider hacks, or blanket hard floors. Build general improvements to sensors, context, grounding, or AI reasoning across all domains and mailbox types.

## Detection Quality Over Conversation Lifetimes
- Cover both business email compromise (BEC) and AI-assisted relationship building. Evaluate observable changes in identity, reply routes, payment anchors, and thread behavior — never infer malicious intent from writing style or suspected AI use alone.
- Keep correspondence history scoped per mailbox. Familiarity can dampen first-contact noise, never exempt a sender from current checks or erase a hard warning.
- For scoring, baseline, or triage changes, add paired synthetic sequences (benign buildup vs. pivot to a changed beneficiary, credential ask, or new reply route, plus a compromised real account and a legitimate unusual request) and check verdicts with and without history.
- Compare before/after on the same labeled cases with counts and denominators (benign false alarms, missed harmful messages, missed review cases, first risky turn caught), investigate individual regressions, and state coverage gaps. Verify review reasons explain what changed without exposing message content.

## Core Safety & Isolation Invariants (Never Break)
- **Mailbox & verdict safety:** Preserve `final = max(model_verdict, rule_floor)`, schema validation, deterministic grounding for lowering soft warnings, hard payment floors, and `smtp.auth=` gating on `[skip_review].addresses`. Never set `\Seen`, overwrite human flags, follow embedded email links, auto-route to `Junk`, or add SMTP/outbound mail capability. Keep one writer per mailbox (`EXAMINE` + `BODY.PEEK[]`), `Message-ID`-verified `COPY` to `AI Quarantine`, and RFC 4315 single-UID `UID EXPUNGE` (or guarded fallback).
- **Least-privilege DB & RLS (`v2026.12.20`+):** Keep runtime containers free of database owner passwords (`PGPASSWORD`/`DOKIMASIA_DSN`) and preserve scoped roles (`dokimasia_worker`/`dokimasia_mb_<slug>` with PG17 `RESTRICTIVE` RLS, `dokimasia_ops`, `dokimasia_monitor`, `dokimasia_cards`, `dokimasia_backup`). Keep `ops` IMAP-free (no IMAP passwords or mailbox TOMLs) and keep SQL migrations under `deploy/sql/` sequential and idempotent.
- **Egress, socket & integrity boundaries:** Route outbound integrations through `egress-proxy` allowlists (`dokimasia/service_env.py`) and the worker-only `GET`-only broker (`/fetch/public-get`), with bounded local DNS (zero DoH). Never mount `/var/run/docker.sock` on `dokimasia`, `ops`, `portal`, `watchdog`, or `status` (Docker lifecycle stays isolated in secret-free `admin`). Preserve `deploy/seccomp-app.json`, immutable receipts with signed mailbox recovery, privacy routing in `dokimasia/lane_source.py`, and `dokimasia/integrity.py` classification (`COMPONENTS` vs `NONRUNTIME`). Never commit secrets or raw mail.

## Development & Parallel Work
- **Never develop directly in canonical `main` or `dev` checkouts.** Use isolated Git worktrees (`.worktrees/<id>` or `/swarm` workers with `workspace: "share"`), branching feature/fix worktrees from `origin/dev` (and `origin/main` only for urgent hotfixes or standalone docs-only commits).
- Always promote `dev -> main` via a **regular merge commit** (never squash `dev -> main`).
- Coordinate edits to `compose.yaml` and SQL migration numbers under `deploy/sql/`.
- Keep docs-only commits outside attested release candidates (`docs/development-flow.md`) and never fast-forward `main` ahead of building the attested candidate image (causes `unrecorded-drift`).

## Verification & Pre-Live Review
- **Tiered verification (never run both `unittest discover` and `test_disposable_pg.py` — `test_disposable_pg.py` already runs every `tests/test_*.py` module in parallel):**
  - **Tier 0 (inner loop, `<15s`):** `ruff check dokimasia scripts tests`, targeted `python3 -m unittest tests/test_<module>.py` (or `env -u HTTP_PROXY -u http_proxy python3 scripts/test_disposable_pg.py --no-pg` without Docker), and `python3 scripts/eval_precision_recall.py --baseline tests/fixtures/eval_baseline_manifest.json` when touching signals, baselines, or triage.
  - **Tier 1 (before pushing a PR to `dev`):**
    - `ruff check dokimasia scripts tests`
    - `env -u HTTP_PROXY -u http_proxy python3 scripts/test_disposable_pg.py`
    - `python3 scripts/oss_privacy_audit.py --strict-export`
    - `python3 scripts/validate_detection_packs.py --json`
    - `python3 scripts/eval_precision_recall.py --baseline tests/fixtures/eval_baseline_manifest.json` *(runs `replay_gap_suite --benchmark`, `replay_false_positives`, and anonymized field-archetype regression cases together)*
  - **Tier 2 (`dev -> main` release candidate):** Full `test_disposable_pg.py --coverage`, `measure_processing.py`, multi-arch Docker + Trivy + CodeQL, and exact-SHA batch `code-review`. Fold version bump & release notes directly onto `dev` before opening `dev -> main` (no standalone `chore/release` PR needed).
  - For attested operator verification: `python3 scripts/dokimasia-deploy.py verify`
- Run the dedicated **read-only** `code-review` skill (`.agents/skills/code-review/SKILL.md`), read-only `code-reviewer` subagent, or read-only `/swarm` verifier against the **exact candidate commit SHA** before merging into `dev` (diff-focused) and as a final batch audit on `dev -> main` before merging or releasing.
- Never push, merge to `dev` or `main`, or deploy without explicit human approval.

## Release Documentation
- Write every `docs/releases/vYYYY.M.N.md` (and `vYYYY.M.N.P`) release note from [`docs/releases/TEMPLATE.md`](docs/releases/TEMPLATE.md) (and the `dokimasia-release-notes` skill), and use that file verbatim as the GitHub Release description.
- Describe changes in **plain, concrete, friendly language grouped by functionality**, state the **total PR count** in the opening summary, include short indented **`*Example (fictional):*`** sub-bullets using RFC 2606 `.example` domains (never real people, private domains, or live-mail brands) to make user-facing changes immediately clear while showing the safety boundary that still holds, and place individual PR links only in **Pull Requests Included** at the bottom.
