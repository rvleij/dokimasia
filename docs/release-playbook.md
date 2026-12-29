# Dokimasia Release Playbook (Attested Operator Deployments)

> **Standard Compose deployments:** Use [`docs/updating.md`](updating.md). This playbook covers **attested operator deployments** (`--profile operator`, manifest-verified images, `deployed.json`, and continuous integrity checks).

An attested release is complete only when **`deployed.json`, `schema_migration`, running image digests, `dokimasia-deploy.py verify`, `integrity check`, and live mailbox polls all agree**.

## Fast Release Commands

```bash
# 1. Run isolated PostgreSQL + pgvector suite in your feature worktree
python3 scripts/test_disposable_pg.py

# 2. Build & verify from a clean git archive BEFORE touching main
python3 scripts/dokimasia-release-train.py build --ref feat/my-feature

# 3. Uninterrupted release on canonical main checkout:
#    archive build -> ff-only main -> deploy -> migrate -> verify -> integrity -> proof
#    (Pass --run-tests only for un-CI'd local branches.)
python3 scripts/dokimasia-release-train.py release --branch origin/main

# 3b. Or pull & verify prebuilt multi-arch attested GHCR images:
python3 scripts/dokimasia-release-train.py release --branch origin/main --pull-image

# 4. Print a read-only Close-Out Proof anytime
python3 scripts/dokimasia-release-train.py proof
```

## Mandatory Order (Never Reorder)

1. **Feature branch only:** Build and test inside `.worktrees/<name>`. Never force-move `main`; merge `main` into your branch first if needed.
2. **Clean `git archive` build:** Build from a committed Git archive (never a working directory) with all required `MANIFEST_*` args and commit revision labels, verifying non-root `10001:10001` readability (`tests/test_release_image_contract.py`). Confirm Schema 2 host variables (`DOKIMASIA_COMPOSE_SCHEMA=2`) are present before cutover.
3. **Uninterrupted `main` swap + `deploy`:** Fast-forward `main` and deploy together under `watch.lock`. Never advance `main` ahead of running containers while editing docs or testing (triggers intentional drift alerts).
4. **Apply SQL migrations explicitly:** Run `python3 scripts/dokimasia-deploy.py migrate --commit <full sha>` (`--no-deps`) and confirm `dokimasia.schema_migration` matches the latest file under `deploy/sql/` (e.g. `034` for `v2026.12.24.1`) and `migrate --verify-logins` passes.
5. **Gate proofs:** `python3 scripts/dokimasia-deploy.py verify` must exit `0` (`{"failures": []}`) and `docker exec dokimasia-admin python3 -m dokimasia.integrity check --dry-run` (or `python3 scripts/dokimasia-release-train.py proof` / `/admin-pub/admin-integrity.json` when the source checkout is not mounted into `dokimasia-admin`) must report `ok` across all units.
6. **Verify live operation:** Confirm preserved mailbox modes/pauses, `restarts=0`, `errors=0`, `egress-proxy` health, post-start IMAP polls, and live data rows.

> **One-time manual cutover from `v2026.12.21.1`–`v2026.12.23` (`auto_update`):** Attested hosts running `v2026.12.21.1` through `v2026.12.23` cannot auto-update across migrations `033`/`034` because the running image's pre-pull `dokimasia_backup` probe fails before pulling the candidate image. Run `git fetch origin tag v2026.12.24.1 && python3 scripts/dokimasia-release-train.py release --branch "$(git rev-parse --verify 'refs/tags/v2026.12.24.1^{commit}')" --pull-image` once, verify with `dokimasia-deploy.py verify`, and clear any active backoff with `docker exec dokimasia-admin python3 -m dokimasia.auto_update --clear-blocked`.

## Install the Bridge

*(Legacy `.18` / `.19` attested hosts only.)* If an attested host is still on `v2026.12.18` or `v2026.12.19`, install `v2026.12.19.1` (and `.19` first if starting from `.18`) before moving to `v2026.12.20`+:

1. Pause automatic apply, confirm clean `main`, run `python3 scripts/dokimasia-deploy.py verify`, and take a `pg_dump -Fc` backup of `dokimasia-postgres`.
2. Resolve the fixed bridge tag (`v2026.12.19` from `.18`, then `v2026.12.19.1`):
   ```bash
   release=v2026.12.19.1
   git fetch origin tag "$release" && git rev-parse "refs/tags/$release^{commit}"
   ```
3. Run the release train once without advancing `main` manually first:
   ```bash
   target=$(git rev-parse --verify "refs/tags/$release^{commit}")
   python3 scripts/dokimasia-release-train.py release --branch "$target" --pull-image
   ```
   *(Add `--registry-prefix docker.io/rvleij` for Docker Hub.)*
4. Confirm `python3 scripts/dokimasia-deploy.py verify` and `python3 scripts/dokimasia-release-train.py proof`, then transition to Schema 2 via `dokimasia-upgrade-host.py` / the verified candidate helper.

## Built-In Speed & Reliability Safeguards

- **Fast disposable PG testing (`scripts/test_disposable_pg.py`):** Runs `--network none` `pgvector/pgvector:0.8.7-pg17-trixie` with neutral names (`pg-disposable-<pid>`) so live integrity probes never see test DBs.
- **Cutover-aware health checks:** `ops` clears stale prior-manifest backoff on boot, uses a 60s ramp-up (`DOKIMASIA_HEALTH_RAMPUP_S`), and defers new health runs while `watch.lock` is held; `watchdog` uses a 120s ramp-up (`DOKIMASIA_WATCHDOG_RAMPUP_S`).
- **Startup lock resilience & fast readiness:** Concurrent worker restarts use bounded backoff; container healthchecks start within 5–15 seconds.

## Recovery If Cutover Times Out

A failure before the branch swap leaves the verified predecessor running. If `main`, `deployed.json`, running image IDs, or migration status disagree, keep both revisions and backups and inspect locally before retrying — never clear `blocked_shas`, bypass `verify`, or edit `deployed.json` by hand.

## Required Close-Out Proof (Paste Redacted Summary Only)

Keep raw proof private; never publish mailbox names, hosts, or configs. Run `python3 scripts/dokimasia-release-train.py proof` and record:
- Image tag + immutable `sha256:` image ID matching `main` commit SHA and `git archive` manifest SHA
- `deployed.json` (`commit`, `tag`, `image_id`, `previous_image_id`)
- `verify` (`rc=0`, `{"failures": []}`) and `integrity check` (`ok` across all units)
- Mailbox modes, `restarts=0`, `errors=0`, post-start polls, `schema_migration` version, and live feature row counts
