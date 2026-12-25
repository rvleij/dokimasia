# Dokimasia vYYYY.M.N — <Short Plain-Language Theme>

<Two to four plain sentences explaining what this release delivers for users and self-hosters, why it matters, and the total number of pull requests included (for example: "This release brings together 13 pull requests focused on ..."). Do not list individual PR numbers or internal tracking labels in the main prose; link all PRs in the "Pull Requests Included" section at the bottom.>

---

## Before You Upgrade

- **Minimum Docker Compose version:** `<version>` (check with `docker compose version`).
- **Starting version:** Fresh install or existing host on `<version>` *(state clearly if an intermediate bridge release or one-time host command is required, or write "Standard in-place upgrade from any previous `v2026.12.x` release.")*.
- **Breaking changes or manual steps:** <None, or a plain one-sentence summary of what the operator must do.>

---

## What Changed

Group changes by **user-visible functionality**, written in plain, concrete language (what works differently and why it helps). Only include the sections that apply to this release.

### <Functional Area 1 — e.g. Security & Container Isolation>

- **<Plain-language capability name>:** <One to three plain sentences describing what changed and what it protects or improves. Avoid internal commit IDs, PR labels, or unnecessary code symbols unless it is a command, file, or environment variable the user actually interacts with.>

### <Functional Area 2 — e.g. Detection & Accuracy>

- **<Plain-language capability name>:** <What improved in detection, false-positive reduction, or investigation quality.>

### <Functional Area 3 — e.g. Portal, Alerts & Operations>

- **<Plain-language capability name>:** <What changed in the web portal, notifications, backups, or upgrade flow.>

### Reliability & Fixes

- <Plain-language bullets for notable bug fixes included in the release.>

---

## How to Upgrade & Verify

See [Updating & Rollback](../updating.md) for full instructions.

```bash
# Exact minimal commands to upgrade and verify health
```

---

## Verification

- **Unit & PostgreSQL 17 suite:** <counts and status, e.g. `3,100+` unit tests and full isolated PostgreSQL 17 + pgvector suite passed.>
- **Offline detection replay (synthetic corpus):** <summarize `scripts/replay_false_positives.py` and `scripts/replay_gap_suite.py --benchmark` catch/FP results; note clearly that synthetic replay does not establish live field rates.>
- **Container & security checks:** Multi-arch (`linux/amd64`, `linux/arm64`) builds, privacy audit (`0` findings), CodeQL, and Trivy scans passed.

---

## Pull Requests Included

This release includes **<N> pull requests** since `<previous-tag>`:

- [#000](https://github.com/rvleij/dokimasia/pull/000) — <Short plain-language summary>
