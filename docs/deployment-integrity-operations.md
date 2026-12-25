# Component Integrity — Attested Operator Release Flow

> **Scope:** The default open-source Dokimasia stack ([`compose.yaml`](../compose.yaml)) runs without Docker socket access using prebuilt GHCR images. This document describes optional **attested operator deployments** (`--profile operator`) using `python -m dokimasia.integrity`, `scripts/dokimasia-release.py`, and the independent deploy-watch supervisor (`scripts/dokimasia-deploy-watch.py`).

## Evidence & Audit Trail

`python -m dokimasia.integrity check --dry-run --json` checks runtime files without writing anything. Normal runs write only `/state/integrity.json`. Missing registered files, unreadable code, unresolved runtime imports, invalid release journals, or missing image labels report `unproven` (exit `1`). Changes to unrelated non-runtime files do not alter application component manifests.

The `deployment-expected.json` file and `deployment-expected-history.jsonl` journal work as an audit pair:
- `correct` appends an administrative invalidation event referencing the original record's SHA-256 without deleting or overwriting prior history.
- `observe` logs the currently running image, container ID, and start timestamp as a non-blocking observation without creating a rollback pin or blocking valid future releases.
- The original expectation file stays byte-identical during both operations. Missing or corrupted journal history fails closed, and an invalidated record cannot be replayed.
- `record` is reserved for planned rollback pins, which intentionally remain degraded whenever running code trails behind rather than turning silently green.

All write commands validate `--expect-image-id sha256:<64 hex>` and `--expect-container-id <64 hex>` (including previews) and refuse stale targets by checking immutable container identities both before and after persistence.

All release lifecycle commands share the same cooperative lock (`watch.lock`, overridden via `DOKIMASIA_DEPLOY_LOCK` for offline tests) as `deploy-watch`. Holding the shared lock serializes authorized updates; never start competing rollouts or run manual Docker lifecycle changes during an attested cutover. Release and expectation CLIs (`dokimasia-deploy.py`, `dokimasia-release.py`, `dokimasia-expected-state.py`, plus `auto_update._check_watch_lock_free()`) open `watch.lock` read-write (`'r+'`) and `dokimasia-deploy-watch.py` opens it append-write (`'a'`) for direct NFSv4 (`local_lock=none`) `LOCK_EX` compatibility, so `watch.lock` must remain writable by the operator/updater UID (`10001`). An interrupted state write surfaces loudly as a history mismatch rather than repairing silently — inspect evidence and reconcile explicitly.

> **Operational alert hygiene:** When `[features].virustotal = true`, transient `minute_limit` pacing stays silent, three consecutive API failures open a 5-minute circuit breaker, brief HTTP `429` responses soft-pause 120 s, and `ops` alerts fire only on `day_limit`/`month_limit`, sustained `429`s (`>= 2` over `>= 10 m`), or sustained outages (`>= 5` failures over `>= 15 m`). Technical Matrix warnings include instance-timezone timestamps and allowlist-sanitized triggering events without leaking untrusted mail content.

## Uniform Release Policy

All managed application containers share one synchronized release lane. Full integrity checks report red (`release-image-mismatch`) if live container image digests differ across units, even when individual source file hashes match (PostgreSQL stays independently digest-pinned). Using `--unit` restricts diagnostics to a single container and is never sufficient for release sign-off; full acceptance checks every unit together. Brief red status during an active rolling cutover is expected — never silence it by altering holds, alert state, supervisor settings, or watermarks.

All application containers share the same release tag (`dokimasia:deploy-YYYYMMDD-<source sha>`) alongside the pinned PostgreSQL image. Build from a clean Git archive, pass all build manifest arguments and commit revision labels, verify non-root container tests offline, and cut over `ops`, `status`, `watchdog`, `portal`, and each mailbox worker in order while preserving UIDs, env files, mounts, and container hardening. Confirm live image identity, HTTP `/healthz`, active `mode=move` polling, and zero unexpected restarts at each step.

## Append-Only Supervisor Authorization

Normal releases never modify legacy pin settings directly; instead, the deploy-watch supervisor reads an append-only `release-history.jsonl` journal (pointed to by `DOKIMASIA_RELEASE_HISTORY`). Initialize this journal once as an empty operator-owned file before enabling supervision and never truncate or recreate it on retries. Missing or malformed journals fail closed, preserving the active image guard.

Operator workflow:
1. `python3 scripts/dokimasia-release.py preview --tag <RELEASE> --evidence <ABSOLUTE_TEST_REPORT> > plan.json`
2. `python3 scripts/dokimasia-release.py authorize --plan plan.json`
3. `python3 scripts/dokimasia-release.py apply --user <MAILBOX>` for each configured mailbox.

`preview` captures old and new image digests, commit revision, tag, evidence, and live mailbox container IDs. `authorize` re-verifies identities under `watch.lock`. `apply` holds `watch.lock` through container recreation, container health (`restarts=0`), active `mode=move` polling, mounted-config validation, and final identity checks, then `fsync`s a single chained consume event per mailbox so **only** the new image is authorized going forward. Duplicate applies or overlapping grants are refused.

If a rollout interrupts before completion, keep audit history intact and recover through supervisor rollback or explicit reconciliation rather than editing journal files by hand. Journal checks govern container images only; core IMAP safety invariants and silence monitoring stay enforced continuously, and full cluster checks remain red until every unit runs the new release image.

## Optional Release Overlays

[`deploy/release-overlays.json`](../deploy/release-overlays.json) controls optional overlays on attested operator releases (for example `{"attachments": true}`). Set `"attachments": false` explicitly when running without the attachment extractor — missing or non-boolean settings fail closed rather than silently falling back. If a supervisor safety rollback drops extraction, automated release tools refuse to re-enable extraction until you explicitly opt in again.

Release previews bind the attachment policy, ordered Compose file list, and file SHA-256 digests so `authorize` and `apply` fail closed on configuration drift. Before cutover, the combined Compose configuration must include `attachment-extractor` with full offline sandbox isolation alongside each daemon's opt-in variable and read-only IPC mount (`--no-deps` avoids recreating the shared extractor per mailbox). Disabled releases verify that no leftover extraction opt-in or mount remains.

On any cutover or post-start verification failure, rollback restores the prior immutable image and extraction policy automatically under `watch.lock`, using an ephemeral `0600` resolved config file removed immediately after rollback without printing resolved secrets.

## Schema 2 Socketless & IMAP-Free `operator_integrity` (`v2026.12.20.1+`)

Under Compose Schema 2, `/var/run/docker.sock` stays exclusively on the secret-free `admin` controller and `ops` holds zero Docker socket access, zero mailbox TOML mounts, and zero IMAP credentials:

- **`admin` (`dokimasia.admin_controller`):** When `[features].operator_integrity = true` in `/config/instance.toml` (or `DOKIMASIA_ADMIN_OPERATOR_INTEGRITY=1`), `admin` runs `dokimasia.integrity.check()` (attesting `dokimasia-egress-proxy` alongside `dokimasia-admin` and all configured units) and collects redacted deploy-watch drift, runtime code/config proof, and incremental log-cursor metadata, publishing bounded read-only snapshots to `/admin-pub/admin-integrity.json` and `/admin-pub/admin-deploy-watch.json`. Both refresh on throttled cadences, refresh immediately when `deployed.json` changes, defer while `watch.lock` is held, and fail closed loudly on errors.
  - Mount the non-secret attested files **read-only at host-identical mirror paths** into `admin` in your attested Compose overlay (`compose.prod.yaml`), and set `DOKIMASIA_INSTANCE_CONFIG: ${DOKIMASIA_CONFIG_DIR}/instance.toml` on `admin` (overriding the base `/config/instance.toml` default so `deployed.container_instance_proof()`, `config_proof()`, and `integrity.declaration_paths()` match host mount `Source` paths verbatim):
    - Host checkout (`:ro`, host-identical path) at `DOKIMASIA_HEALTH_SOURCE_ROOT` (and `DOKIMASIA_WATCH_ROOT` if different)
    - Non-secret config directory (`:ro`, host-identical path, excluding `.env` and `.service-env`) at `DOKIMASIA_CONFIG_DIR` containing `instance.toml`, `deployed.json`, `compose.prod.yaml`, `compose.attachments.yaml`, and non-secret `<mailbox>-pg.toml` files
    - `DOKIMASIA_EXPECTED_STATE` (`:ro`) if kept outside `DOKIMASIA_CONFIG_DIR`
    - Optional `:ro` mount of `DOKIMASIA_WATCH_RUN` so `admin` can probe `watch.lock` (`LOCK_SH`) and defer snapshot refreshes during active cutovers
- **Mailbox workers (`dokimasia.worker_jobs`):** When `operator_integrity = true`, each mailbox worker periodically verifies its own recently moved messages using read-only IMAP `EXAMINE` (`readonly=True`, never setting `\Seen` or modifying flags) and writes strictly redacted outcomes (no subjects, bodies, or Message-IDs) to its RLS-scoped `dokimasia.meta` key `review_verify:<mailbox>`.
- **`ops` (`health` & `deploy-watch`) and `status`/`portal`:** Read `/admin-pub/admin-integrity.json`, `/admin-pub/admin-deploy-watch.json`, and `dokimasia.meta` (`review_verify:<mailbox>`) without Docker or IMAP access. Missing or stale `/admin-pub` snapshots fail closed loudly (`admin_snapshot_missing` / `admin_snapshot_stale`), and socketless `ops` always holds automatic container rollback while raising the operator alarm.

## Verification Tests

```bash
python3 -m unittest \
  tests/test_integrity.py \
  tests/test_integrity_release.py \
  tests/test_operator_integrity_admin_pub.py \
  tests/test_release_auth.py \
  tests/test_release_overlays.py \
  tests/test_release_train.py \
  tests/test_healthcheck.py \
  tests/test_ops.py \
  tests/test_deploy_watch.py
```
