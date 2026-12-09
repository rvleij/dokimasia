# Dokimasia Release Playbook (Attested Operator Deployments)

> **Standard open-source deployments:** If you run the default GHCR Docker Compose stack (`compose.yaml`), follow [`docs/updating.md`](updating.md) instead. This playbook applies to **attested operator deployments** using `--profile operator`, immutable manifest-labeled images, `deployed.json`, and `dokimasia.integrity`.

A Dokimasia attested deployment is **not** finished when `docker ps` looks green: it is finished only when **record (`deployed.json`), schema migration (`schema_migration`), running image, `verify`, `integrity`, and live data proofs all agree**.

## Fast Release Commands

All attested release steps are automated by two non-runtime operator CLIs:

```bash
# 1. Run the fast disposable --network none PG test suite in your feature worktree (~2–4 min)
python3 scripts/test_disposable_pg.py              # full discovery
python3 scripts/test_disposable_pg.py tests/test_ops.py tests/test_wave3_public_intel.py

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

1. **Feature branch only:** Build and test on a feature branch in `.worktrees/<name>`. Only the release step writes `main`. Never run `git update-ref refs/heads/main`. If `main` moved, run `git merge main` inside the feature branch first, then `git merge --ff-only` on `main`.
2. **Clean `git archive` build:** Always build from `git archive <sha>` (never from a working checkout, so host permissions never leak into `/app`). Supply all 7 `MANIFEST_*` build args plus `--label org.opencontainers.image.revision=<full sha>`. Verify non-root UID `10001:10001` readability (`head -c 20 /app/dokimasia/actions.py`) and `tests/test_release_image_contract.py`.
3. **Uninterrupted `main` swap + `deploy` (TRAP 2):** Run `git merge --ff-only <branch>` and `python3 scripts/dokimasia-deploy.py deploy --tag dokimasia:deploy-<YYYYMMDD>-<short>` back-to-back in one step. Never leave `main` ahead of the running image while testing or writing docs.
4. **Apply numbered migrations explicitly:** `dokimasia-deploy.py deploy` never applies `deploy/sql/0NN-*.sql`. Run `python3 scripts/dokimasia-deploy.py migrate --commit <full sha>` (or `python -m dokimasia.migrate`) and verify `SELECT version, left(commit,10) FROM dokimasia.schema_migration ORDER BY version` matches the highest `deploy/sql/0NN-*.sql` file on `main` (`001-baseline.sql` at `v1.0.0`, plus any `002+` migrations), and every new object answers `to_regclass(...)`.
5. **Gate proofs:** `python3 scripts/dokimasia-deploy.py verify` must exit `0` with `{"failures": []}`, and `docker exec dokimasia-ops python3 -m dokimasia.integrity check` must report `verdict: ok` across all configured units.
6. **Verify switches & real data:** Confirm `mode = "move"` in all configured mailbox TOML files, `restarts=0` and `errors=0` with post-start `INFO dokimasia: ok new=... mode=move` logs on all daemons, and at least one real row in every new feature's data table (`rc=0` on a scheduler job proves it ran, never that it produced data).

## Built-In Speed & Reliability Optimizations

- **Disposable PG speed (`scripts/test_disposable_pg.py`):** Runs digest-pinned `pgvector/pgvector:0.8.7-pg17-trixie` with `--network none`, tmpfs data dir, and test-only `fsync=off`, `synchronous_commit=off`, `full_page_writes=off` (5–8× faster DDL tests). Container is named `pg-disposable-<pid>` (never `dokimasia-*`, so live `integrity` never treats it as an unregistered Dokimasia unit).
- **TRAP 1 mitigation (`dokimasia/ops.py`):** When `ops` boots on a new baked `build-manifest.json`, stale `health` backoff from the prior image is cleared so a fresh check runs immediately. While `watch.lock` is held during cutover (`deployment_locked()`), transient `health` failures retry in **15 s** instead of **600 s**. Outside a cutover, the 600 s backoff and red alerting remain unchanged.
- **Startup lock resilience (`dokimasia/store.py`):** `run_schema_startup()` uses `lock_timeout = 500ms` with bounded backoff `(0.05, 0.15, 0.35, 0.75, 1.50, 2.50, 3.00, 3.00)` (11.3 s sleep sum, up to ~15.8 s including lock timeouts) so simultaneous multi-daemon restarts do not trip `LockNotAvailable` (`RestartCount > 0`).
- **Fast Docker readiness (`deploy/Dockerfile`):** `HEALTHCHECK --interval=60s --timeout=10s --start-period=15s --start-interval=5s` turns fresh containers healthy within 5–15 s instead of waiting a full 60 s interval.

## Recovery If Cutover Times Out (TRAP 1)

If `deploy` ever times out with the new image already running:
1. **Do NOT roll back** and **do NOT hand-edit `deployed.json`**.
2. Check `docker inspect` for any daemon with `RestartCount > 0` (recreate that daemon if needed) and check `ops` `health` job status in `/state/scheduler.json`.
3. Once `health` is `rc=0`, re-run the **exact same** `python3 scripts/dokimasia-deploy.py deploy --tag <tag>` (writes `deployed.json` without recreating healthy containers), then `migrate`, then `verify`, then `proof`.

## Required Close-Out Proof (Paste Into Release Note)

Run `python3 scripts/dokimasia-release-train.py proof` and include:
- Image tag + immutable `sha256:` image ID
- `org.opencontainers.image.revision` == full `main` SHA
- `org.dokimasia.build.manifest_sha` == `manifest_sha(build_manifest())` from clean `git archive main`
- `deployed.json` (`commit`, `tag`, `image_id`, `previous_image_id`)
- `verify` output + exit code (`0`, `{"failures": []}`)
- `integrity check` verdict per unit (`ok` across all configured units)
- Configured mailbox TOML `mode = "move"` lines + post-start `ok new=... mode=move` polls, `restarts=0`, and error count since `StartedAt`
- `schema_migration` versions, highest `deploy/sql/0NN-*.sql`, and `to_regclass(...)` per new object
- Row count per new feature table proving real production data
