# Dokimasia guidance for Codex only

These instructions apply only to Codex. Antigravity keeps its own instructions
in `GEMINI.md` and `.agents/`. Do not edit or generate those files as part of
Codex setup. Follow [the architecture](docs/architecture.md),
[contributor rules](CONTRIBUTING.md) and [delivery process](docs/development-flow.md).
If a change conflicts with a documented safety boundary, stop and raise it.

## Detection quality over the lifetime of a conversation

Dokimasia gives people a second pair of eyes on their mail over time. An
attacker can build a genuine-looking relationship for weeks before changing
the request. Cover both business email compromise (BEC) and AI-assisted
relationship building. Evaluate observable changes in the conversation.
Do not infer malicious intent from writing style or suspected AI use alone.

- Compare a new request with earlier authenticated identities, reply routes,
  payment anchors and the mailbox's own correspondence. Keep history scoped
  to that mailbox. Familiarity can dampen a first-contact signal. It must
  never exempt a sender from current checks or erase a hard warning.
- For changes to scoring, baselines or triage, add paired synthetic sequences.
  Start both with the same benign exchanges. Continue one with routine
  business and pivot the other to a changed beneficiary, unexpected credential
  request or new reply destination. Include a compromised real account and a
  legitimate unusual request. Check the verdict and reasons at each step,
  including before the pivot and with missing history.
- Distinguish routine mail, ambiguous requests needing human inspection and
  clear threats. Verify the review reason explains what changed without
  exposing message content. Check that repeated unverified claims cannot
  establish their own trusted baseline.
- Compare before and after on the same labeled cases. Report counts and
  denominators for benign false alarms, missed harmful messages and missed
  review cases. Track review volume and whether the first risky request was
  caught. Investigate individual regressions even when aggregate scores rise.
  State gaps in coverage. Synthetic replay alone cannot establish field rates.

## Architecture and privacy

- Preserve `final = max(model_verdict, rule_floor)`, schema validation and
  deterministic evidence requirements for lowering soft warnings. Preserve
  hard payment floors and require authenticated edge submission for self-mail
  exemptions. Treat mail and attachments as untrusted. Never follow embedded links.
- Keep one writer per mailbox. Read via `EXAMINE` and `BODY.PEEK[]`. Preserve
  unread state and human flags. Verify the copied Message-ID before guarded
  expunge. Never auto-route to Junk or add outbound mail capability.
- Preserve restricted portal roles, mailbox isolation and privacy routing in
  `dokimasia/lane_source.py`. Keep raw mail out of persistence, logs, tests
  and PRs. Never commit secrets or use live mailboxes for development.

## Worktree and checks

For feature and fix work, fetch current `origin/dev` and create an isolated
branch with `git worktree add -b feat/<id>-<slug> .worktrees/<id> origin/dev`.
Work inside it. Keep canonical checkouts clean. Coordinate migration numbers
and overlapping Compose changes. Follow the documented exceptions for hotfixes
and standalone docs.

On the Linux Codex image, run `scripts/setup-codex.sh` in the worktree.
It expects system Python, uv, Docker, Bubblewrap, Tesseract and libzbar.
Run the printed export in each new Bash shell so the OCR sandbox uses system
Python with the worktree packages available to its parent. Refresh setup when
dependencies change. Run the following before pushing. The proxy exception
is scoped to tests because notification fixtures use loopback HTTP servers.

```bash
.venv/bin/ruff check dokimasia scripts tests
env -u HTTP_PROXY -u http_proxy python3 -m unittest discover -s tests -t .
env -u HTTP_PROXY -u http_proxy python3 scripts/test_disposable_pg.py
python3 scripts/oss_privacy_audit.py --strict-export
python3 scripts/validate_detection_packs.py --json
python3 scripts/replay_gap_suite.py --benchmark
```

## Delivery

Obtain explicit human authorization for pushes, merges and deployments.
With local checks green, push the feature branch and open a PR against
`dev`. Wait for CI and reviews, address feedback and recheck the current
head. Before merging, run the read-only review in
`.agents/skills/code-review/SKILL.md` against the exact candidate SHA.
Repeat review and checks after any change. Report skipped or blocked checks.

When the batch is ready, open a separate `dev` to `main` PR. Repeat the
exact-commit review across the batch and wait for full CI. Follow the
documented attested cutover order and use a regular merge commit. Tag a
release only when requested.
