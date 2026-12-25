---
name: code-review
description: >-
  Dedicated read-only pre-live code reviewer for Dokimasia. Use this skill
  before merging any commit/branch into dev or main, or deploying via
  dokimasia-release-train.py / dokimasia-deploy.py. Audits exact commits against
  Dokimasia mailbox, policy, privacy, isolation, and attestation invariants
  without editing any files.
---

# Dokimasia Dedicated Read-Only Code Reviewer

Perform an independent, adversarial, **strictly read-only** review of Dokimasia
changes before merge to `dev`, batch promotion from `dev` to `main`, or release.

## Strict Read-Only Rules

1. **Never edit, create, or delete files.** Report findings back to the builder
   or user instead.
2. **Never run deploys, merges, pushes, Docker mutations, or live IMAP/PG writes.**
3. **Audit the exact commit SHA**, not the author's summary or an uncommitted
   dirty tree:
   - Feature / bugfix PRs targeting `dev`: `git show <sha>` / `git diff origin/dev...<sha>`
   - Promotion PRs (`dev -> main`) and direct-to-`main` hotfixes: `git diff origin/main...<sha>`,
     explicitly auditing cross-PR interactions, SQL migration ordering under
     `deploy/sql/`, `compose.yaml` overlaps, and `dokimasia/integrity.py` classification.

## Dokimasia Audit Checklist

1. **Mailbox Safety Guardrails**
   - `\Seen` is never set by Dokimasia (`EXAMINE` + `BODY.PEEK[]`).
   - Human-applied flags are never overwritten; automated upgrades/moves on already-flagged mail are allowed only when `actions.can_modify_existing_flag()` proves Dokimasia ownership (active `Dokimasia-Review`/`Dokimasia-Suspicious`/`Dokimasia-Phishing` — `Dokimasia-Checked` is never ownership proof — or legacy `$Dokimasia*`/`MGAction*`/`MGInv*`/`MGClawback*` on custom-keyword servers, or PostgreSQL ledger proof on non-keyword servers such as Gmail).
   - `COPY` to `AI Quarantine` (or configured review folder) verifies `Message-ID`; uses RFC 4315 single-UID `UID EXPUNGE` when `UIDPLUS` is advertised, and guarded bare `EXPUNGE` refuses if any other message is `\Deleted`.
   - Zero path to auto-route to `Junk` (both `policy` and `actions` locks intact).
   - No SMTP client or outbound mail sending added.
2. **Signals, Baseline & Policy Floors**
   - `final = max(model_verdict, rule_floor)` cannot be lowered.
   - Correspondent history only dampens first-contact hits, never hard signals or
     payment floors, and stays scoped per mailbox.
   - `[skip_review].addresses` still requires authenticated `smtp.auth=`.
   - LLM output remains strictly schema-validated JSON.
3. **Least-Privilege DB, Egress & Container Isolation (`v2026.12.20`+)**
   - Runtime services (`dokimasia`, `ops`, `portal`, `watchdog`, `status`) never receive DB owner credentials (`PGPASSWORD`/`DOKIMASIA_DSN`) or `/var/run/docker.sock` (Docker lifecycle stays isolated in secret-free `admin`).
   - `ops` remains IMAP-free (no IMAP passwords or mailbox TOMLs).
   - Any new SQL migration preserves PG17 `RESTRICTIVE` RLS (`028`+) and scoped grants for `dokimasia_worker`, `dokimasia_mb_<slug>`, `dokimasia_ops`, `dokimasia_monitor`, `dokimasia_cards`, and `dokimasia_backup`.
   - New outbound endpoints are wired through `dokimasia/service_env.py` and `egress-proxy` allowlists without enabling arbitrary URL fetching, DoH, or unconfigured LAN/metadata pivoting.
   - Mailbox recovery receipts (`profile_action_receipt`) stay immutable with atomic signed confirmation.
4. **Privacy & Secrets**
   - `ROUTES` in `dokimasia/lane_source.py` preserves configured child-mailbox routing and strict owner isolation (configured dynamically from `instance.toml`, never hardcoded).
   - No credentials, tokens, `.env` secrets, raw mail, or private host paths/domains leaked or committed.
5. **Integrity, Attestation & Migrations**
   - Any added/modified runtime module or script is properly classified in
     `dokimasia/integrity.py` (`COMPONENTS` vs `NONRUNTIME`).
   - SQL migrations in `deploy/sql/` are ordered, idempotent/safe, and do not
     conflict with concurrent work.
   - Release flow respects `docs/development-flow.md` (no premature `main`
     advancement before candidate `git archive` build; docs kept outside
     attested candidates).
6. **Test & Replay Evidence**
   - Verify relevant unit tests (`python3 -m unittest discover -s tests -t .`),
     disposable PG tests (`python3 scripts/test_disposable_pg.py`), `ruff check`,
     `scripts/oss_privacy_audit.py --strict-export`, `scripts/validate_detection_packs.py --json`,
     and `scripts/replay_gap_suite.py --benchmark` (plus `scripts/replay_false_positives.py`
     and paired synthetic sequences for scoring/triage/baseline changes) match the exact reviewed commit.
7. **Product Vision & Anti-Hardcoding Check**
   - Confirm deterministic rules act as sensors, context, and narrow safety seatbelts for the AI investigation layer rather than piling on SpamAssassin-style hard floors.
   - Flag any single-case, sender-specific, provider-specific, or domain-specific hardcoded rule/allowlist band-aid where a general sensor, context, or AI investigation improvement belongs instead.

## Required Output Format

- **Verdict**: `APPROVE` | `CHANGES_REQUIRED` | `BLOCKED`
- **Reviewed Commit / Ref**: exact SHA
- **Blockers (Must Fix Before Merge/Live)**: `path:line` — issue, impact, fix
- **Warnings / Suggestions**: non-blocking improvements
- **Verification Checklist**: exact commands that must be green before release
