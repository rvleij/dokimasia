# Dokimasia Release Playbook (Attested Operator Deployments)

> **Standard open-source deployments:** If you run the default GHCR Docker Compose stack (`compose.yaml`), follow [`docs/updating.md`](updating.md) instead. This playbook applies to **attested operator deployments** using `--profile operator`, manifest-verified images, deployment state tracking (`deployed.json`), and continuous integrity verification.

An attested Dokimasia release is **not** finished when `docker ps` looks green: it is complete only when the **deployment record (`deployed.json`), database migration ledger (`schema_migration`), running image, verification checks, integrity probe, and live data checks all agree**.

## Fast Release Commands

All attested release steps are automated by two non-runtime operator CLIs:

```bash
# 1. Run the fast isolated disposable PG test suite in your feature worktree (~2–4 min)
python3 scripts/test_disposable_pg.py              # full discovery
python3 scripts/test_disposable_pg.py tests/test_ops.py tests/test_signals.py

# 2. Build & non-root verify from a clean git archive BEFORE touching main
python3 scripts/dokimasia-release-train.py build --ref feat/my-feature

# 3. Uninterrupted release on canonical main checkout:
#    archive build (+ in-image contract check) -> ff-only main -> deploy -> migrate -> verify -> integrity -> proof
#    (Full test_disposable_pg.py already ran in dev & GitHub PR CI; pass --run-tests only for un-CI'd local branches.)
cd /path/to/dokimasia
python3 scripts/dokimasia-release-train.py release --branch origin/main

# 3b. Or pull & cryptographically verify prebuilt multi-arch attested GHCR images (skips local docker build):
python3 scripts/dokimasia-release-train.py release --branch origin/main --pull-image

# 4. Print a read-only Close-Out Proof anytime
python3 scripts/dokimasia-release-train.py proof
```

## Mandatory Order (Never Reorder)

1. **Feature branch only:** Build and test inside `.worktrees/<name>`. Only the final release step updates `main`. Never force-move `main`. If `main` moved, merge `main` into your feature branch first, then fast-forward `main`.
2. **Clean `git archive` build:** Always build from a committed Git archive (never a working directory, so local permissions never leak into `/app`). Supply all required build manifest arguments plus the full commit revision label, and confirm non-root UID `10001:10001` readability via the release-image contract test (`tests/test_release_image_contract.py`).
3. **Uninterrupted `main` swap + `deploy`:** Fast-forward `main` (`git merge --ff-only <branch>`) and run `python3 scripts/dokimasia-deploy.py deploy --tag dokimasia:deploy-<YYYYMMDD>-<short>` back-to-back in one step. Never leave `main` ahead of the running container image while testing or editing documentation (which causes an intentional drift alert).
4. **Apply numbered migrations explicitly:** `dokimasia-deploy.py deploy` never runs SQL migrations itself. Run `python3 scripts/dokimasia-deploy.py migrate --commit <full sha>` (or `python -m dokimasia.migrate`) and verify `SELECT version, left(commit,10) FROM dokimasia.schema_migration ORDER BY version` matches the latest numbered migration under `deploy/sql/`, and every new database object answers `to_regclass(...)`.
5. **Gate proofs:** `python3 scripts/dokimasia-deploy.py verify` must exit `0` with `{"failures": []}`, and `docker exec dokimasia-ops python3 -m dokimasia.integrity check` must report `verdict: ok` across all configured units.
6. **Verify live operation & real data:** Confirm `mode = "move"` in all configured mailbox TOML files, `restarts=0` and `errors=0` with post-start `INFO dokimasia: ok new=... mode=move` polls on all mailbox workers, and at least one real row in every new feature's data area (a clean scheduler exit code proves the job ran, not that it observed live traffic).

## Built-In Speed & Reliability Safeguards

- **Fast disposable PostgreSQL testing (`scripts/test_disposable_pg.py`):** Launches a digest-pinned `pgvector` container with `--network none`, tmpfs storage, and non-durable test-only Postgres settings (5–8× faster DDL tests). Containers use neutral names (`pg-disposable-<pid>`, never `dokimasia-*`) so live integrity probes never mistake a test database for an unregistered service.
- **Cutover-aware health checks (`ops` & `watchdog`):** On boot, `ops` clears stale prior-manifest backoff (`reset_stale_health_on_release()`) and waits a **60 s startup ramp-up** (`DOKIMASIA_HEALTH_RAMPUP_S`) so sibling containers settle cleanly. While `watch.lock` is held during a rollout, `ops` **defers** launching new `health` runs (resuming promptly on the next scheduler tick once unlocked), while an already in-flight check suppresses transient daemon alerts (`dokimasia-healthcheck-cron.py`) and retries after **15 s** instead of **600 s** if it exits non-zero. Meanwhile `watchdog` runs a **120 s boot ramp-up** (`DOKIMASIA_WATCHDOG_RAMPUP_S`, 10 s poll exiting early once healthy) plus a **10 s** steady-state `probe_failed` recheck before paging.
- **Startup lock resilience:** Simultaneous mailbox worker restarts use a short 500ms lock timeout with bounded exponential backoff so concurrent startups never fail with lock contention or container restarts.
- **Fast Docker readiness:** Container healthchecks start checking within 5–15 seconds so clean rollouts turn healthy promptly.

## Recovery If Cutover Times Out

If `deploy` ever times out after the new container image is already running:
1. **Do NOT roll back** and **do NOT hand-edit `deployed.json`**.
2. Inspect containers for any restart count > 0 (recreate if needed) and verify `ops` healthcheck status in `/state/scheduler.json`.
3. Once `health` passes (`rc=0`), re-run the **exact same** `python3 scripts/dokimasia-deploy.py deploy --tag <tag>` (which updates `deployed.json` without recreating healthy containers), followed by `migrate`, `verify`, and `proof`.

## Required Close-Out Proof (Paste Into Release Note)

Run `python3 scripts/dokimasia-release-train.py proof` and include:
- Image tag + immutable `sha256:` image ID
- Image revision matching the exact full `main` commit SHA
- Manifest SHA matching the clean `git archive main` build manifest
- Deployment record (`deployed.json`: `commit`, `tag`, `image_id`, `previous_image_id`)
- `verify` output + exit code (`0`, `{"failures": []}`)
- `integrity check` verdict per unit (`ok` across all configured units)
- Configured mailbox TOML `mode = "move"` lines plus post-start `ok new=... mode=move` polls, `restarts=0`, and zero errors since `StartedAt`
- `schema_migration` versions, latest numbered migration under `deploy/sql/`, and `to_regclass(...)` per new object
- Row count per new feature confirming live data flow
