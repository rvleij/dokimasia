# Dokimasia vYYYY.M.N — <Short Plain-Language Theme>

<Two to four plain sentences explaining what this release delivers for inbox users and self-hosters, why it matters, and the bold **total number of pull requests** included (for example: "This release brings together **6 pull requests** focused on ..."). Keep the tone clear, grounded, and welcoming. Do not list individual PR numbers, commit hashes, or internal tracking labels in the main prose; link all PRs in the "Pull Requests Included" section at the bottom. Use this file verbatim as the GitHub Release description.>

<!-- Optional community / milestone callout (remove if not needed):
> **<Short heading — e.g., Thank you & milestone note>**
> <One to three warm sentences thanking contributors/users or calling out a milestone.>
-->

---

## Before You Upgrade

- **Minimum Docker Compose version:** **2.24.0 or newer** (check with `docker compose version`).
- **Starting version:** Standard in-place upgrade from **`vYYYY.M.<prev>`** (or fresh install). *(State clearly if an intermediate bridge release or one-time host command is required for older versions.)*
- **Breaking changes or manual steps:** <None, or a plain one-sentence summary of what the operator must do, including any idempotent SQL migration applied automatically by `migrate`.>
  - **Optional new settings:** <Call out any new env vars, config keys, or when to re-run `python3 -m dokimasia.service_env`. Omit if none.>
  - **Defaults to know:** <Summarize any user-visible default changes in plain language. Omit if none.>

---

## What Changed

<!-- Writing style & tone rules (established in v2026.12.26):
- Group by user-visible functionality (2–5 subsections); omit sections that do not apply.
- Write in plain, concrete language focused on what works differently and why it helps.
  Avoid internal code symbols unless they are config keys, env vars, files, or CLI commands
  the operator interacts with directly.
- Under each major detection, investigation, queueing, or setup change, add an indented
  `*Example (fictional):*` (or `*Example (fictional setup):*`) sub-bullet with a concrete
  1–2 sentence inbox/operator scenario showing both the improvement and the safety boundary
  that still holds.
- Always use RFC 2606 `.example` domains (e.g. `billing@nordic-parts.example`,
  `hello@bright-bikes.example`, `news@oak-home.example`) — never real people, real private
  domains, or live-mail brands. Verify `scripts/oss_privacy_audit.py --strict-export` = 0.
- Verify every number, threshold, default, and behavior against the actual merged code.
-->

### <Functional Area 1 — e.g. Sharper Detection & Investigation Grounding>

- **<Plain-language capability name>:** <One to three plain sentences explaining what changed, why it matters, and what safety boundary remains intact.>
  - *Example (fictional):* <One to two concrete sentences painting a realistic fictional mail scenario using `.example` addresses (e.g., `billing@vendor.example` -> `accounts@vendor-pay.example`) and showing the exact outcome.>

### <Functional Area 2 — e.g. LLM Providers & Configuration>

- **<Plain-language capability name>:** <What improved for self-hosters, providers, or privacy/key isolation.>
  - *Example (fictional setup):* <Concrete example of how an operator can use the new capability.>

### <Functional Area 3 — e.g. Queueing, Portal & Operations>

- **<Plain-language capability name>:** <What changed in Stage-2 queueing, the web portal, notifications, backups, or upgrade flow.>
  - *Example (fictional):* <Concrete before/after scenario showing the practical benefit.>

### Reliability & Fixes

- <Plain-language bullets for notable bug fixes included in the release (omit subsection if folded above).>

---

## How to Upgrade & Verify

See [Updating & Rollback](../updating.md) and [Attested Operator Flow](../deployment-integrity-operations.md#schema-2-socketless--imap-free-operator_integrity-v202612201).

```bash
# Standard Compose in-place upgrade
git fetch origin tag vYYYY.M.N
git switch --detach refs/tags/vYYYY.M.N
# Set DOKIMASIA_IMAGE_TAG=YYYY.M.N in .env (or let auto-update apply)
# Re-run service_env if using isolated per-mailbox workers or adding new *_env keys:
python3 -m dokimasia.service_env
docker compose pull
docker compose run --rm --no-deps migrate
docker compose up -d
docker compose run --rm --no-deps migrate --verify
docker compose run --rm --no-deps migrate --verify-logins
docker compose ps -a
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
```

On attested operator hosts, confirm `python3 scripts/dokimasia-deploy.py verify` exits `0` with `{"failures": []}` and `python3 scripts/dokimasia-release-train.py proof` reports `ok` across all units and `schema_migration = <latest-migration-number>`.

---

## Verification

- **Unit & PostgreSQL 17 suite:** `<N>` tests passed (`0` failures, `0` errors, `<M>` skipped) under the isolated PostgreSQL 17 + pgvector suite (`scripts/test_disposable_pg.py --coverage`), highlighting new test coverage added in this release.
- **Offline detection replay & latency benchmark (synthetic corpus — does not establish live field rates or live LLM prompt compliance):**
  - Precision/recall gate (`scripts/eval_precision_recall.py --baseline tests/fixtures/eval_baseline_manifest.json`): `baseline_ok: true`, `0` violations across `<N>` total cases (`harmful`, `benign`, `review`, `0` invariant failures).
  - Gap benchmark (`scripts/replay_gap_suite.py --benchmark`): `<caught>/<total>` attack cases caught, `0/<benign>` benign hard false positives, paired sequences passed (`0` regressions).
  - False-positive replay & grounding sensitivity (`scripts/replay_false_positives.py` & `--sensitivity`): `harmful_misses`, `benign_warnings`, `first_risky_caught`, `direct_worker_disagreement`, `multi_mailbox`, `mailbox_protected`, and sensitivity modes passed.
  - Processing throughput (`scripts/measure_processing.py` vs. `<previous-tag>`): `<ms/msg>` (`p50`, `p95`, `msg/s`) vs. `<prev ms/msg>`.
- **Container & security checks:** `ruff` lint, strict privacy audit (`0` findings), detection pack validation (`0` errors), exact-SHA read-only pre-live code review on every PR and the release batch, multi-arch (`linux/amd64`, `linux/arm64`) builds, `verify-bootstrap.sh`, CodeQL, and Trivy scans.

---

## Pull Requests Included

This release includes **<N> pull requests** since `<previous-tag>`:

- [#000](https://github.com/rvleij/dokimasia/pull/000) — <Short plain-language summary>
