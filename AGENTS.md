# Dokimasia guidance for Codex only

These instructions apply only to Codex. Antigravity keeps its own instructions
in `GEMINI.md` and `.agents/`. Do not edit or generate those files as part of
Codex setup. Follow [the architecture](docs/architecture.md),
[contributor rules](CONTRIBUTING.md), and [delivery process](docs/development-flow.md).
If a change conflicts with a documented safety boundary, stop and raise it.

## Product vision and anti-hardcoding discipline

Deterministic rules build reliable sensors, context, and narrow safety seatbelts
for the AI investigation layer — never a SpamAssassin-style rules engine.

- Gather message facts, authentication, lookups, mailbox profiles, baselines,
  and historical database context deterministically. When those inputs indicate
  contextual review is needed, trigger the unified Investigator so AI weighs all
  gathered context to judge the threat level.
- Keep non-lowerable safety invariants and compound risk vetoes small, explicit,
  and well-justified. Keep contextual and behavioral signals lowerable when the
  Investigator establishes grounded evidence.
- Never fix bugs or false positives with hardcoded rules, allowlists, or
  exceptions tailored to a single case, sender, provider, or domain. Prefer
  general improvements to sensors, context quality, grounding, and AI reasoning
  that work across all domains and mailbox types.

## Detection quality over the lifetime of a conversation

Dokimasia gives people a second pair of eyes on their mail over time. An
attacker can build a genuine-looking relationship for weeks before changing
the request. Cover both business email compromise (BEC) and AI-assisted
relationship building. Evaluate observable changes in the conversation; do not
infer malicious intent from writing style or suspected AI use alone.

- Compare new requests with earlier authenticated identities, reply routes,
  payment anchors, and the mailbox's own correspondence. Keep history scoped to
  that mailbox. Familiarity can dampen a first-contact signal, but it must never
  exempt a sender from current checks or erase a hard warning.
- For changes to scoring, baselines, or triage, add paired synthetic sequences:
  start both with the same benign exchanges, continue one with routine business,
  and pivot the other to a changed beneficiary, credential ask, or new reply
  route. Include a compromised real account and a legitimate unusual request.
  Check verdicts and reasons at each step, including before the pivot and with
  missing history.
- Distinguish routine mail, ambiguous requests needing human review, and clear
  threats. Verify review reasons explain what changed without exposing message
  content, and ensure repeated unverified claims cannot build a trusted baseline.
- Compare before and after on the same labeled cases. Report counts and
  denominators for benign false alarms, missed harmful messages, and missed
  review cases. Track review volume and whether the first risky turn was caught.
  Investigate individual regressions even when aggregate scores rise, and state
  coverage gaps (synthetic replay alone cannot establish field rates).

## Architecture, safety, and isolation invariants

- **Mailbox and verdict safety:** Preserve `final = max(model_verdict, rule_floor)`,
  strict schema validation, and deterministic evidence requirements for lowering
  soft warnings. Preserve hard payment floors and `smtp.auth=` gating for
  `[skip_review].addresses`. Treat mail and attachments as untrusted; never
  follow embedded links. Keep one writer per mailbox, read via `EXAMINE` and
  `BODY.PEEK[]`, preserve `\Seen` and human flags, verify destination `Message-ID`
  before single-UID `UID EXPUNGE` (or guarded fallback), never auto-route to
  `Junk`, and never add outbound mail/SMTP capability.
- **Least-privilege DB & RLS (`v2026.12.20`+):** Keep runtime services free of
  database owner passwords (`PGPASSWORD`/`DOKIMASIA_DSN`) and preserve scoped
  roles (`dokimasia_worker`/`dokimasia_mb_<slug>` with PG17 `RESTRICTIVE` RLS,
  `dokimasia_ops`, `dokimasia_monitor`, `dokimasia_cards`, `dokimasia_backup`).
  Keep `ops` IMAP-free (no IMAP passwords or mailbox TOMLs) and keep migration
  numbers sequential and idempotent under `deploy/sql/`.
- **Egress, socket, and integrity boundaries:** Route external integrations
  through `egress-proxy` allowlists (`dokimasia/service_env.py`) and the
  worker-only `GET`-only broker (`/fetch/public-get`), keeping local DNS
  bounded without DoH. Never mount `/var/run/docker.sock` on `dokimasia`, `ops`,
  `portal`, `watchdog`, or `status` (Docker lifecycle stays isolated in `admin`
  with zero app secrets). Preserve `deploy/seccomp-app.json`, immutable receipts,
  signed mailbox recovery, privacy routing in `dokimasia/lane_source.py`, and
  `dokimasia/integrity.py` classification (`COMPONENTS` vs `NONRUNTIME`). Keep
  raw mail, secrets, and live mailbox data out of persistence, logs, tests, and PRs.

## Worktree and checks

For feature and fix work, fetch `origin/dev` and work in an isolated worktree
(`git worktree add -b feat/<id>-<slug> .worktrees/<id> origin/dev`). Keep
canonical checkouts clean, coordinate SQL migration numbers and `compose.yaml`
edits, and follow `docs/development-flow.md` for standalone docs or hotfixes.

On the Linux Codex image, run `scripts/setup-codex.sh` in the worktree (requires
system Python, uv, Docker, Bubblewrap, Tesseract, and libzbar) and run the
printed `export` in each new Bash shell so the OCR sandbox sees the worktree's
packages. Run these checks before pushing (the proxy unset is scoped to tests
that bind loopback HTTP fixtures):

```bash
.venv/bin/ruff check dokimasia scripts tests
env -u HTTP_PROXY -u http_proxy python3 -m unittest discover -s tests -t .
env -u HTTP_PROXY -u http_proxy python3 scripts/test_disposable_pg.py
python3 scripts/oss_privacy_audit.py --strict-export
python3 scripts/validate_detection_packs.py --json
python3 scripts/replay_gap_suite.py --benchmark
```

For scoring, baseline, or triage changes, also run
`python3 scripts/replay_false_positives.py` (with `--compare` against base).

## Delivery

Obtain explicit human authorization for pushes, merges, and deployments. With
local checks green, push the feature branch and open a PR against `dev`. Before
merging, run the read-only review in `.agents/skills/code-review/SKILL.md`
against the exact candidate SHA. Repeat review and checks after any change and
report skipped or blocked checks.

When the batch is ready, open a `dev -> main` PR, repeat the exact-commit review
across the batch, wait for full CI, and use a regular merge commit (never
squash `dev -> main`). Follow the attested cutover order in
`docs/development-flow.md` and tag releases only when requested.

## Model selection and delegation

Keep routine development on the main agent (preferred default: Astra Medium).
Follow any explicit model or delegation preference in the current request.

When sub-agents and model overrides are available, automatically delegate:

| Work | Model | Effort |
| --- | --- | --- |
| Code review, detection logic, security decisions, architecture, and complex debugging across components | GPT-6.3 Astra (`gpt-6.3-astra`) | high |
| UX and dashboard presentation, layout, styling, and interaction changes | GPT-6.2 Sol (`gpt-6.2-sol`) | medium |

Use Astra High for mixed work when UI changes affect trust decisions, mailbox
actions, or permissions. Keep requested reviews read-only unless fixes are
requested. Give the sub-agent relevant context and acceptance criteria; the main
agent integrates and verifies results without recursive delegation. If the
requested model or delegation is unavailable, say so and continue on the
current model unless the user explicitly requires a specific model.
