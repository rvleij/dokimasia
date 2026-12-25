# Component Integrity — Attested Operator Release Flow

> **Scope:** Standard self-hosters use [`compose.yaml`](../compose.yaml) without Docker socket access. This page covers optional **attested operator deployments** (`--profile operator`) using `dokimasia.integrity`, `scripts/dokimasia-release.py`, `scripts/dokimasia-deploy.py`, and `scripts/dokimasia-deploy-watch.py`.

## Evidence & Audit Trail

- `python -m dokimasia.integrity check --dry-run --json` checks runtime files read-only; normal runs write `/state/integrity.json`. Missing files, unresolved imports, invalid release journals, or missing image labels report `unproven` (exit `1`). Unrelated docs changes do not alter runtime manifests.
- `deployment-expected.json` and `deployment-expected-history.jsonl` form an append-only audit pair (`correct` invalidates an earlier expectation via SHA-256 without deleting history; `observe` logs live running identities without blocking valid releases; `record` pins an intentional rollback).
- All write commands validate `--expect-image-id sha256:<64 hex>` and `--expect-container-id <64 hex>` before and after persistence.
- Release commands serialize on cooperative `watch.lock` (`DOKIMASIA_DEPLOY_LOCK` for tests). `admin`, release CLIs, and `auto_update` open `watch.lock` read-write (`r+`) and `dokimasia-deploy-watch.py` opens it append-write (`a`) for NFSv4 `LOCK_EX` compatibility, so `watch.lock` must stay writable by UID `10001`.
- When `[features].virustotal = true`, transient `minute_limit` pacing stays silent; `ops` alerts fire only on `day_limit`/`month_limit`, sustained `429`s, or sustained outages.

## Uniform Release Policy

All managed application containers share one synchronized release revision; `release-image-mismatch` fires if live image digests differ across units (PostgreSQL remains digest-pinned). Build from a clean `git archive` with manifest args and revision labels, cut over units in order, and verify `/healthz`, `restarts=0`, and active `mode=move` polling.

## Append-Only Supervisor Authorization

Initialize an empty operator-owned `release-history.jsonl` (`DOKIMASIA_RELEASE_HISTORY`) once; never truncate it on retries.

1. `python3 scripts/dokimasia-release.py preview --tag <RELEASE> --evidence <ABSOLUTE_TEST_REPORT> > plan.json`
2. `python3 scripts/dokimasia-release.py authorize --plan plan.json`
3. `python3 scripts/dokimasia-release.py apply --user <MAILBOX>` for each configured mailbox.

`preview` and `authorize` bind image digests, revisions, overlays, and container IDs under `watch.lock`; `apply` recreates containers, checks health/mode, and `fsync`s a single chained consume event per mailbox.

## Optional Release Overlays

[`deploy/release-overlays.json`](../deploy/release-overlays.json) controls optional overlays (such as `{"attachments": true}`). Missing or non-boolean values fail closed. Previews bind the overlay policy, ordered Compose file list, and file SHA-256 digests so `authorize` and `apply` fail closed on drift. On cutover or post-start verification failure, rollback restores the prior immutable image and overlay policy automatically under `watch.lock`.

## Verification Tests

```bash
python3 -m unittest \
  tests/test_integrity.py \
  tests/test_integrity_release.py \
  tests/test_release_auth.py \
  tests/test_release_overlays.py \
  tests/test_release_train.py \
  tests/test_healthcheck.py \
  tests/test_ops.py \
  tests/test_deploy_watch.py
```
