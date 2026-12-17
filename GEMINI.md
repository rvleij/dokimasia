# Dokimasia — Antigravity Workspace Rules

## Development & Parallel Work
- Follow `docs/development-flow.md` (Optie B).
- **Never develop features directly in canonical `main` or `dev` checkouts.** Use isolated Git worktrees (`.worktrees/<id>`, or `/swarm` workers with `workspace: "share"`), branching feature/fix worktrees from `origin/dev` (and `origin/main` only for direct urgent hotfixes or docs-only commits).
- Always promote `dev -> main` via a **regular merge commit** (never squash `dev -> main`).
- Avoid parallel edits that collide on `deploy/compose.yaml` or unsequenced SQL migrations under `deploy/sql/`.
- Keep docs-only commits outside attested release candidates (`docs/development-flow.md` §5) and never fast-forward `main` ahead of building the attested candidate image (causes `unrecorded-drift`).

## Verification Commands
- Fast local unit tests: `python3 -m unittest discover -s tests -t .` *(PG-dependent tests skipping without `DOKIMASIA_DSN` is expected here)*
- Full isolated disposable-PG suite: `python3 scripts/test_disposable_pg.py`
- Read-only deploy verification: `python3 scripts/dokimasia-deploy.py verify`

## Core Safety Invariants (Never Break)
- Never set `\Seen` on reviewed mail and never overwrite human-set flags.
- Preserve RFC 4315 single-UID `UID EXPUNGE` (`UIDPLUS` with guarded bare `EXPUNGE` fallback) and `Message-ID`-verified `COPY` to `AI Quarantine` (or configured review folder).
- Preserve `final = max(model_verdict, rule_floor)`; never allow lowering a hard rule floor or payment floor, and never auto-route mail to `Junk`.
- Keep `[skip_review].addresses` gated on authenticated edge submission (`smtp.auth=`), never `From:` alone.
- Keep credentials IMAP-only (no SMTP send capability) and preserve privacy routing in `dokimasia/lane_source.py` (`ROUTES`).
- Never commit secrets (`.env`, `.env.*`, `config/instance.toml`, `config/mailboxes/*.toml`).

## Pre-Live Code Review Requirement
- Run the dedicated **read-only** `code-review` skill (`.agents/skills/code-review/SKILL.md`), the read-only `code-reviewer` subagent, or a read-only `/swarm` verifier against the **exact candidate commit SHA** both **before merging any feature/fix branch into `dev`** and as a **final batch audit on `dev -> main`** before merging into `main` or running `scripts/dokimasia-release-train.py release` / `scripts/dokimasia-deploy.py`.
- Never push, merge to `dev` or `main`, or deploy without explicit human approval.
