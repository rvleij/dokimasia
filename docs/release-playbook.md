# Dokimasia Release Playbook (Attested Operator Deployments)

> **Standard open-source deployments:** If you run the default GHCR Docker Compose stack (`compose.yaml`), follow [`docs/updating.md`](updating.md) instead. This playbook applies to **attested operator deployments** using `--profile operator`, manifest-verified images, deployment state tracking (`deployed.json`), and continuous integrity verification.

An attested Dokimasia release is **not** finished when `docker ps` looks green: it is complete only when the **deployment record (`deployed.json`), database migration ledger (`schema_migration`), running image, verification checks, integrity probe, and live data checks all agree**.

## Install the bridge

Use this path when your installation has a managed `deployed.json` and a
canonical Git checkout on `main`. Standard Compose users, including those
with the auto-update overlay, should use [standard recovery](updating.md#standard-compose-recovery).
Keep the existing deployment account, Docker context, configuration paths,
watch lock and Compose overrides. Run from the canonical checkout with
the same operator environment you normally use for the release train.

**Which tag first?** The .18 release-channel updater rejects four-part
tags before the new code can run. From .18, use the manual sequence below
for `v2026.12.19` first, verify it, then repeat for `v2026.12.19.1`. From .19
use only the hotfix. If already on .19.1 or later, skip these cutovers.
Older deployments should review the [intervening changes](updating.md#choose-your-update-path)
and reconcile the managed layout before starting.

**1. Confirm the predecessor and take a backup.** Follow the [common precautions](updating.md#before-you-upgrade).
Use a maintenance window with automatic apply paused and no concurrent
deployment. Confirm `main`, a clean working tree and a successful deployment
verification. Keep the report private. This backup example assumes the
bundled attested database named `dokimasia-postgres`. For a different
database use its verified backup procedure.

```bash
(
  set -eu
  test "$(git branch --show-current)" = main
  test -z "$(git status --porcelain)"
  git rev-parse HEAD
  python3 scripts/dokimasia-deploy.py verify
  umask 077
  mkdir -p backups
  dump=$(mktemp backups/pre-attested.XXXXXXXX)
  docker exec dokimasia-postgres sh -ec 'pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$dump"
  docker exec -i dokimasia-postgres pg_restore --list < "$dump" > /dev/null
  printf 'Backup archive checked %s\n' "$dump"
)
```

**2. Resolve a fixed release.** Use the official remote. For the first
pass from .18 set `release=v2026.12.19` instead. Run the next two blocks in
the same shell. Compare the printed commit to the published release. The
`^{commit}` suffix resolves an annotated tag to the commit used for the
registry image. This matters because the train accepts a Git ref and uses
its resolved SHA to select the image.

```bash
release=v2026.12.19.1
git fetch origin tag "$release" &&
  git rev-parse "refs/tags/$release^{commit}"
```

**3. Run the train once.** Stop on a missing tag, unexpected revision,
dirty checkout or diverged history. Keep `main` on the verified predecessor.
Do not run a separate `git pull`, `git switch`, Compose recreation or
`--allow-history-switch`. The following command changes the running system.
It verifies the exact attested app image and any required extractor before
advancing `main`, then deploys, migrates and runs the close-out proof.

```bash
(
  set -eu
  test "$(git branch --show-current)" = main
  test -z "$(git status --porcelain)"
  target=$(git rev-parse --verify "refs/tags/$release^{commit}")
  git merge-base --is-ancestor HEAD "$target"
  test "$(git rev-parse HEAD)" != "$target"
  python3 scripts/dokimasia-release-train.py release --branch "$target" --pull-image
  test "$(git rev-parse HEAD)" = "$target"
)
```

For the Docker Hub mirror add `--registry-prefix docker.io/rvleij` to the
release command. If the registry has not published the verified image yet,
wait. A failure before the swap should leave the old deployment intact.
If the checkout already equals the target but the deployment does not,
use [cutover recovery](#recovery-if-cutover-times-out).

**4. Check the result.** Require the image revision, `main` and deployment
record to agree, the manifest to match, `verify` to exit 0, integrity to
report `ok` and the ledger to reach 022. Check healthy workers and confirm
the original mailbox modes. For a fresh report run the following locally.

```bash
python3 scripts/dokimasia-deploy.py verify &&
  python3 scripts/dokimasia-release-train.py proof
```

Once the hotfix is verified, restore your previous update policy through
the managed configuration process. A future host layout change can use
the candidate's verified helper. For `action_required`, inspect the target
release instructions before modifying custom files. The .19.1 train
commands above apply only to these schema-1 releases.

## Fast Release Commands

The `origin/main` examples below target the latest main build for release
operators. For a pinned bridge install use [the exact release procedure](#install-the-bridge).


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
   Before the swap, confirm the attested launcher runs in the upgraded host environment with `DOKIMASIA_COMPOSE_SCHEMA` supplied by the verified Schema 2 deployment. Legacy launchers must follow the [bridge instructions](updating.md#attested-update-checks) first. The release command checks this before moving the branch.
3. **Uninterrupted `main` swap + `deploy`:** Fast-forward `main` (`git merge --ff-only <branch>`) and run `python3 scripts/dokimasia-deploy.py deploy --tag dokimasia:deploy-<YYYYMMDD>-<short>` back-to-back in one step. Never leave `main` ahead of the running container image while testing or editing documentation (which causes an intentional drift alert).
4. **Apply numbered migrations explicitly:** `dokimasia-deploy.py deploy` never runs SQL migrations itself. Run `python3 scripts/dokimasia-deploy.py migrate --commit <full sha>` (or `python -m dokimasia.migrate`) and verify `SELECT version, left(commit,10) FROM dokimasia.schema_migration ORDER BY version` matches the latest numbered migration under `deploy/sql/`, and every new database object answers `to_regclass(...)`.
5. **Gate proofs:** `python3 scripts/dokimasia-deploy.py verify` must exit `0` with `{"failures": []}`, and `docker exec dokimasia-ops python3 -m dokimasia.integrity check` must report `verdict: ok` across all configured units.
6. **Verify live operation & real data:** Confirm each mailbox kept its configured mode and any write pause, `restarts=0` and `errors=0` with successful post-start polls on all mailbox workers, and at least one real row in every new feature's data area (a clean scheduler exit code proves the job ran, not that it observed live traffic).

## Built-In Speed & Reliability Safeguards

- **Fast disposable PostgreSQL testing (`scripts/test_disposable_pg.py`):** Launches a digest-pinned `pgvector` container with `--network none`, tmpfs storage, and non-durable test-only Postgres settings (5–8× faster DDL tests). Containers use neutral names (`pg-disposable-<pid>`, never `dokimasia-*`) so live integrity probes never mistake a test database for an unregistered service.
- **Cutover-aware health checks (`ops` & `watchdog`):** On boot, `ops` clears stale prior-manifest backoff (`reset_stale_health_on_release()`) and waits a **60 s startup ramp-up** (`DOKIMASIA_HEALTH_RAMPUP_S`) so sibling containers settle cleanly. While `watch.lock` is held during a rollout, `ops` **defers** launching new `health` runs (resuming promptly on the next scheduler tick once unlocked), while an already in-flight check suppresses transient daemon alerts (`dokimasia-healthcheck-cron.py`) and retries after **15 s** instead of **600 s** if it exits non-zero. Meanwhile `watchdog` runs a **120 s boot ramp-up** (`DOKIMASIA_WATCHDOG_RAMPUP_S`, 10 s poll exiting early once healthy) plus a **10 s** steady-state `probe_failed` recheck before paging.
- **Startup lock resilience:** Simultaneous mailbox worker restarts use a short 500ms lock timeout with bounded exponential backoff so concurrent startups never fail with lock contention or container restarts.
- **Fast Docker readiness:** Container healthchecks start checking within 5–15 seconds so clean rollouts turn healthy promptly.

## Recovery If Cutover Times Out

A failure before the swap should leave the verified predecessor running.
If `main`, the deployment record, the actual image or migration status
disagree, preserve both revisions and backups. Inspect the failed stage
locally before retrying. Do not clear blocks, bypass verification or reset
the checkout. A schema-changing helper failure requires the target release's
own recovery procedure.

For a **legacy schema-1 deploy timeout only**, if the new verified image
is already running on its matching checkout:
1. **Do NOT roll back** and **do NOT hand-edit `deployed.json`**.
2. Inspect containers for any restart count > 0 (recreate if needed) and verify `ops` healthcheck status in `$DOKIMASIA_OPS_STATE/scheduler.json` (default `/state/scheduler.json` when the variable is absent).
3. Once `health` passes (`rc=0`), re-run the **exact same** `python3 scripts/dokimasia-deploy.py deploy --tag <tag>` with the original `--extractor-tag` if used (which updates `deployed.json` without recreating healthy containers), followed by `migrate`, `verify`, and `proof`.

## Required Close-Out Proof (Paste Into Release Note)

Keep raw proof private. Publish only a redacted summary with no mailbox, session, host or configuration details.

Run `python3 scripts/dokimasia-release-train.py proof` and include:
- Image tag + immutable `sha256:` image ID
- Image revision matching the exact full `main` commit SHA
- Manifest SHA matching the clean `git archive main` build manifest
- Deployment record (`deployed.json`: `commit`, `tag`, `image_id`, `previous_image_id`)
- `verify` output + exit code (`0`, `{"failures": []}`)
- `integrity check` verdict per unit (`ok` across all configured units)
- Configured mailbox modes and matching post-start polls, `restarts=0`, and zero errors since `StartedAt`
- `schema_migration` versions, latest numbered migration under `deploy/sql/`, and `to_regclass(...)` per new object
- Row count per new feature confirming live data flow
