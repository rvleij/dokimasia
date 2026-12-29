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
- **Attested sidecar upgrades & post-update integrity (`v2026.12.21.1+`):** `scripts/dokimasia-deploy.py deploy` and `verify` also upgrade and drift-check `egress-proxy`, `migrate`, and `admin` alongside configured application units (`egress-proxy` is recreated before application units, `admin` is recreated last, `migrate` stays tag-only, `deployed.json` records `infra_units`, and `admin` is validated to hold zero DB/mail/LLM/portal secrets and zero published ports). Attested post-update integrity verification runs via socket-holding `dokimasia-admin` (after waiting for a fresh `/admin-pub/admin-integrity.json` whose `controller_image_id` matches the target image) or the socket-holding detached updater when `dokimasia-admin` lacks the source mount — never inside socketless `dokimasia-ops`.
- **Fail-closed schema ledger check & backup failure backoff (`v2026.12.24.1+`):** `scripts/dokimasia-deploy.py` (`review_v4_phase()`) emits explicit `t`/`f` ledger indicators and validates them fail-closed so `dokimasia.schema_migration` `MAX(version)` consistency is always enforced before rollback/phase decisions, while `auto_update` uses explicit `t`/`f`/`missing` role probing for `dokimasia_backup` and persists exponential backoff (`15m` up to `6h`, reset via `--clear-blocked`) on repeated unblocked `BackupError` (`status = "failed"`) outcomes to prevent tight updater retry loops and `watch.lock` collisions.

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
