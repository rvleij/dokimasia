# Updating and Recovering Dokimasia

**Missed the `.19.1` bridge?** If your running version is older than `2026.12.19.1`, install `v2026.12.19.1` explicitly before upgrading to `v2026.12.20`+. Floating `latest` or `edge` tags can skip the bridge. Never downgrade across database migrations.

---

## Choose your update path

Check the running version and whether `deployed.json` is present (`attested` vs. `standard` Compose):

```bash
docker compose exec -T ops python -c 'import dokimasia; from dokimasia.auto_update import detect_deployment_mode; print(dokimasia.__version__, detect_deployment_mode())'
```
*(For managed attested containers, use `docker exec dokimasia-ops` instead of `docker compose exec -T ops`.)*

| Running installation | Next step |
|---|---|
| **On `v2026.12.24`+** | Use normal tag checkout + `service_env` (required when adding new keys such as `ANTHROPIC_API_KEY` or custom packs) + `docker compose pull && docker compose run --rm --no-deps migrate && docker compose up -d` (or opt-in `auto_update`; `v2026.12.26` applies idempotent Migration `036` automatically). |
| **On `v2026.12.20`–`v2026.12.23`** | Standard manual upgrades work normally; hosts on `v2026.12.21.1`–`v2026.12.23` using `auto_update` (`mode = "apply"`) need [one manual cutover to `v2026.12.24.1`](#one-time-manual-cutover-from-v202612211-through-v20261223) across migrations `033`/`034`. |
| **On `v2026.12.19.1` or `.19.2`** | Follow [Upgrading to `v2026.12.20`](#upgrading-to-v20261220-security-isolation-compose-schema-2-egress-proxy--mailbox-rls) once to move from Schema 1 to Schema 2. |
| **On `v2026.12.18` or `.19`** | Install the `v2026.12.19.1` bridge first via [Standard Compose recovery](#standard-compose-recovery) (or [Attested bridge](release-playbook.md#install-the-bridge)), then upgrade to `v2026.12.20`+. |
| **On `v2026.12.17` or older** | Upgrade to `v2026.12.19.1` first after backing up volumes and reviewing breaking layout changes in the matching release notes. |

---

## Before you upgrade

1. **Record state & clean checkout:** Use your original deployment account and check `docker compose version` (`>= 2.24.0`), `git status --short`, and `git rev-parse HEAD`. Keep any custom overrides and secrets backed up privately outside Git.
2. **Preserve Compose flags:** Always pass the same project name, `-f` overrides, `--profile` flags, and `--env-file` across every command. Never alter mailbox write modes to force an upgrade.
3. **Pause automatic apply & `ops`:** If `[auto_update]` is enabled, pause `apply` in your config and run `docker compose stop ops` before manual upgrades so scheduled jobs do not race.
4. **Take a verified database backup:**
   ```bash
   (
     set -eu
     umask 077
     mkdir -p backups
     dump=$(mktemp backups/pre-upgrade.XXXXXXXX)
     docker compose exec -T postgres sh -ec 'pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$dump"
     docker compose exec -T postgres pg_restore --list < "$dump" > /dev/null
     printf 'Backup archive checked %s\n' "$dump"
   )
   ```

---

## Upgrading to `v2026.12.20` (Security Isolation, Compose Schema 2, Egress Proxy & Mailbox RLS)

`v2026.12.20` transitions hosts from Compose Schema 1 to **Compose Schema 2** (zero owner DB passwords in runtime containers, `egress-proxy` + `:5353` DNS, IMAP-free `ops`, PG17 `RESTRICTIVE` mailbox RLS, isolated `admin` controller, and default-on `deploy/seccomp-app.json`). See [Hardening & Isolation](hardening-isolation.md).

### Prerequisites

- **Docker Compose >= 2.24.0**
- **Fresh install OR already on `v2026.12.19.1` / `v2026.12.19.2`**

### Standard Compose Upgrade (One-Time Schema 1 -> Schema 2)

1. Complete the [pre-upgrade backup](#before-you-upgrade).
2. Switch to the release tag and run the verified host upgrade helper:
   ```bash
   git fetch origin tag v2026.12.20
   git switch --detach refs/tags/v2026.12.20
   python3 scripts/dokimasia-upgrade-host.py --plan
   python3 scripts/dokimasia-upgrade-host.py --apply
   ```
   *(Non-Git installs can run the same helper from a digest-pinned image: `docker run --rm -v "$PWD:/host-install" -w /host-install --entrypoint python ghcr.io/rvleij/dokimasia@sha256:<digest> -m dokimasia.host_upgrade --plan`.)*

What the helper does automatically (preserving `.env` and `compose.override.yaml` / `compose.isolated.yaml`):
- Generates only missing runtime role passwords, portal session keys, and egress tokens (`0600`).
- Quarantines legacy `/state-ops/backups` files into a separate private volume (`<ops-volume>_legacy_untrusted`, mode `0700`; use `--legacy-backup-dir <abs-path>` for bind mounts). Treat legacy dumps as untrusted.
- Runs `python3 -m dokimasia.service_env` to build `.service-env/*` and `.egress-allowlist.json`.
- Runs `migrate`, `migrate --verify`, and `migrate --verify-logins` with `--no-deps` (never unnecessarily recreating `postgres`), applying migrations `024`–`031`, then starts the Schema 2 stack.

> **Shared historical messages (multi-mailbox hosts):** Migration `030` archives ambiguous recipient rows in `dokimasia.msg_recip_unattributed` outside worker access. If mailboxes share historical messages, run `scripts/baseline_harvest.py --backfill-recipients` per mailbox before rebuilding derived counts.

### Attested Update Checks

Legacy `.19` attested updaters cannot run the Schema 2 handoff directly — install the `.19.1`/`.19.2` bridge first. Legacy attested deploys without valid Schema 2 markers stop with exit `75`. Never set `DOKIMASIA_COMPOSE_SCHEMA` manually to bypass checks; if custom edits exist on managed Compose files, reconcile them explicitly.

### Optional Post-Upgrade Hardening

- **Per-mailbox container & RLS isolation (multi-mailbox hosts):**
  ```bash
  python3 -m dokimasia.compose_isolation generate --write-env
  python3 scripts/dokimasia-upgrade-host.py --apply -f compose.yaml -f compose.isolated.yaml
  ```
  Include existing overrides/profiles. Revoke a removed mailbox login via `docker compose run --rm --no-deps migrate --revoke-mailbox <label>`.
- **Corporate upstream proxy:** Set `DOKIMASIA_UPSTREAM_PROXY=http://user:pass@proxy.corp:3128` in `.env` (configured LAN endpoints bypass it automatically).
- **Seccomp escape hatch:** Set `DOKIMASIA_APP_SECCOMP=unconfined` in `.env` only if an unusual kernel blocks `deploy/seccomp-app.json`.

---

## Standard Compose Recovery

Use this manual sequence for pinned/offline installs or when installing the `v2026.12.19.1` bridge from `<= .19`:

1. Complete [Before you upgrade](#before-you-upgrade).
2. Fetch and switch to the exact target tag (`v2026.12.19.1` for the bridge, or the target release tag):
   ```bash
   git fetch origin tag <RELEASE_TAG>
   git switch --detach "refs/tags/<RELEASE_TAG>"
   ```
3. Pin `DOKIMASIA_IMAGE_TAG=<VERSION>` (without `v`) in `.env` and align any `DOKIMASIA_*_IMAGE` overrides.
4. Prepare and validate service environments (pass your exact `-f` and `--profile` options):
   ```bash
   python3 -m dokimasia.service_env
   docker compose config --format json | python3 -m dokimasia.service_env --check
   ```
5. Pull, start, and verify:
   ```bash
   docker compose pull
   docker compose up -d
   docker compose run --rm --no-deps migrate --verify
   docker compose run --rm --no-deps migrate --verify-logins
   docker compose exec -T ops python -m dokimasia.ops --healthcheck
   ```

---

## Service environment migration

Whenever you add mailboxes, change TOML `*_env` names, or update provider/notification/A2A URLs, regenerate the non-secret `.service-env/*` and `.egress-allowlist.json` manifests (mode `0700`/`0600` for lists, `0644` for config manifests) and recreate affected containers:

```bash
python3 -m dokimasia.service_env
docker compose config --format json | python3 -m dokimasia.service_env --check
docker compose up -d egress-proxy dokimasia ops portal
```

Keep a dedicated `DOKIMASIA_PORTAL_ENV_FILE` (such as `.env.portal`) limited strictly to portal variables. Export `DOKIMASIA_CONFIG_DIR` or pass `--env-file` consistently if you use non-default paths.

---

## Automatic Updates (Opt-In)

Configure `[auto_update]` in `config/instance.toml` (or `DOKIMASIA_AUTO_UPDATE*` env vars when `[auto_update]` is omitted):

```toml
[auto_update]
enabled = true
channel = "releases"                 # "releases" (:latest / vYYYY.M.N[.P]) or "edge" (:edge)
mode = "notify_only"                 # "notify_only" (socketless) or "apply" (admin controller)
check_interval_minutes = 60
registry_prefix = "ghcr.io/rvleij"   # or "docker.io/rvleij"
backup_before_migration = true
backup_retain = 5
backup_timeout_seconds = 1200        # 300..7200s; raise for large databases
settle_seconds = 120
```

- **`mode = "notify_only"`:** Runs inside socketless `ops` via `egress-proxy` and notifies once per new release.
- **`mode = "apply"`:** Layer `deploy/compose.auto-update.yaml` to activate the secret-free `admin` controller (only container with `/var/run/docker.sock`). Runs a detached executor from the prior trusted image, waits for matching extractor revisions, takes an isolated `dokimasia_backup` (`BYPASSRLS`) dump into `dokimasia_admin_backups` (`0700`) before new migrations (bounded by `backup_timeout_seconds`, or `DOKIMASIA_AUTO_UPDATE_BACKUP_TIMEOUT_SECONDS` when `[auto_update]` is omitted), runs `migrate --no-deps`, backs off repeated transient backup (`15m` up to `6h`) or configuration (`30m` up to `6h`) failures on the same candidate SHA, and records permanent failures in `blocked_shas` to prevent retry loops.

#### Least-privilege `secrets/` splits and pre-migration backups

Hosts that split secrets out of a monolithic `.env` **must** include `DOKIMASIA_BACKUP_PGPASSWORD` in the `migrate` service environment (for example, via a dedicated `0600` `secrets/backup-pg.env` listed under `migrate.env_file`). Do not grant `DOKIMASIA_BACKUP_PGPASSWORD` to runtime services (`dokimasia`, `ops`, `portal`, `watchdog`, `status`, `egress-proxy`, or `admin`).

Before pulling images for a migration update when `schema_migration >= 25`, `auto_update` verifies both that `DOKIMASIA_BACKUP_PGPASSWORD` is present on `migrate` and that PostgreSQL role `dokimasia_backup` exists with `rolcanlogin = true`. If `dokimasia_backup` is missing or `NOLOGIN`, add `DOKIMASIA_BACKUP_PGPASSWORD` to `migrate` and re-run `migrate` so the role is updated to `LOGIN` + `BYPASSRLS`.

#### One-time manual cutover from `v2026.12.21.1` through `v2026.12.23`

Hosts running **`v2026.12.21.1`** through **`v2026.12.23`** with `auto_update` (`mode = "apply"`) fail pre-migration preflight with `unexpected dokimasia_backup role probe output` when upgrading across migrations `033`/`034`, because the currently running image spawns the detached updater using the old `rolcanlogin::text` probe before pulling the candidate image. Perform **one manual cutover** to `v2026.12.24.1` (future migration upgrades will then auto-update normally):

- **Standard Compose hosts:**
  ```bash
  git fetch origin tag v2026.12.24.1
  git switch --detach refs/tags/v2026.12.24.1
  # Set DOKIMASIA_IMAGE_TAG=2026.12.24.1 in .env
  docker compose pull
  docker compose run --rm --no-deps migrate
  docker compose up -d
  docker compose run --rm --no-deps migrate --verify
  docker compose run --rm --no-deps migrate --verify-logins
  ```
- **Attested operator hosts:**
  ```bash
  git fetch origin tag v2026.12.24.1
  target=$(git rev-parse --verify 'refs/tags/v2026.12.24.1^{commit}')
  python3 scripts/dokimasia-release-train.py release --branch "$target" --pull-image
  python3 scripts/dokimasia-deploy.py verify
  python3 scripts/dokimasia-release-train.py proof
  ```

If auto-update previously entered backoff or recorded a prior failure, clear it once after upgrading:
```bash
docker compose exec admin python3 -m dokimasia.auto_update --clear-blocked
```
*(On managed attested containers, use `docker exec dokimasia-admin python3 -m dokimasia.auto_update --clear-blocked`.)*

### Recover a stalled update

Check status locally:
```bash
docker compose exec -T ops python -m dokimasia.auto_update --status
```
*(When `admin` is active via `deploy/compose.auto-update.yaml` or `--profile operator`, you can also inspect via `docker compose exec -T admin python3 -m dokimasia.auto_update --status`.)*

| Status | Action |
|---|---|
| `action_required` | Host Compose schema upgrade needed — run the target release's host upgrade helper rather than editing `DOKIMASIA_COMPOSE_SCHEMA`. |
| `misconfigured` | Check channel, image pins, file permissions, `service_env --check`, and (for migrations on schema `>= 25`) `DOKIMASIA_BACKUP_PGPASSWORD` on `migrate` plus `dokimasia_backup` `LOGIN`. Repeated `misconfigured` outcomes back off automatically (30m up to 6h) instead of respawning updaters in a tight loop; after fixing the cause, run `--clear-blocked` to reset the backoff immediately. |
| `waiting_settle` / `waiting_extractor` | Wait for multi-arch/extractor images to finish publishing. |
| `blocked` / `failed` | Inspect logs, DB ledger, and backups. Repeated unblocked backup failures (`failed`) back off automatically (15m up to 6h) instead of respawning updaters in a tight loop. After fixing the cause, clear stored blocks or active backoff immediately with `docker compose exec admin python3 -m dokimasia.auto_update --clear-blocked`. |

---

## Post-Upgrade Verification Checklist

```bash
docker compose ps -a
docker compose run --rm --no-deps migrate --verify
docker compose run --rm --no-deps migrate --verify-logins
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
docker compose exec ops python -m dokimasia.ops --healthcheck
docker compose logs --since 5m dokimasia ops portal egress-proxy
```

Verify **Overview**, **Mail Stream**, **Investigations**, **Senders & Learning**, and **Statistics** in the portal. See [Case Diagnostics](case-diagnostics.md) and [Hardening & Isolation](hardening-isolation.md) for deep checks.

---

## Interrupted PostgreSQL bootstrap

If a fresh installation hit permission errors during initial `initdb`, verify whether `dokimasia, public` and `vector` exist, and replay the two init hooks only if missing:

```bash
docker compose exec -T postgres sh -c 'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SHOW search_path" -c "\dx vector"'
for hook in deploy/initdb/01-dokimasia.sql deploy/initdb/02-dokimasia-schema.sql; do
  docker compose exec -T postgres sh -c 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$hook" || exit 1
done
docker compose up -d
```

---

## Upgrading PostgreSQL Major Versions

1. Stop `dokimasia`, `ops`, and `portal`.
2. Take a custom-format dump (`pg_dump -Fc`).
3. Initialize a clean data volume on the new PostgreSQL version and run `pg_restore`.
4. Run `docker compose up -d` (`migrate` syncs all least-privilege roles automatically).

---

## Rotating Secrets

| Secret | Rotation steps |
|---|---|
| `OPENAI_API_KEY` / LLM key | Update `.env`, then `docker compose up -d dokimasia ops` |
| `DOKIMASIA_IMAP_PW_*` | Issue new IMAP-only password, update `.env`, then `docker compose up -d dokimasia` |
| `DOKIMASIA_CARD_SECRET` | Copy old key to `DOKIMASIA_CARD_SECRET_PREV`, set new key, then `docker compose up -d dokimasia ops portal` |
| `DOKIMASIA_PORTAL_SESSION_SECRET` | Copy old key to `DOKIMASIA_PORTAL_SESSION_SECRET_PREV`, set new key, then `docker compose up -d portal` |
| `DOKIMASIA_CARDS_PGPASSWORD` | Update `.env` / `.env.portal`, then `docker compose up -d` |
| `DOKIMASIA_{WORKER,OPS,MONITOR,BACKUP}_PGPASSWORD` | Update `.env`, then `docker compose up -d` |
| `DOKIMASIA_PORTAL_PW_*` | Generate hash via `python3 -m dokimasia.decision_access --hash-password`, update `.env`, then `docker compose up -d portal` |

---

## Rollback Procedure

- **Same schema version (code-only patch):** Restore the previous Git tag, matching `DOKIMASIA_IMAGE_TAG`, overrides, and `service_env` together while keeping volumes and credentials intact.
- **Across SQL migrations (e.g., `.20` migrations `024`–`031` -> `.19.x`):** Avoid image-only downgrades. Prefer a forward fix; if rollback is required, stop writers, restore your verified pre-upgrade dump into a **separate clean database** (verify via `scripts/dokimasia-restore-verify.py --sql-dir <matching-sql-dir>`), reconcile any intermediate mailbox actions, and keep `auto_update` paused. Never use `down -v`.

---

## Historical Releases (`v2026.12.16`–`v2026.12.19`)

Key milestones already integrated if upgrading from older `v2026.12.x` releases (full details live in [`docs/releases/`](releases/v2026.12.19.md) and [`CHANGELOG.md`](../CHANGELOG.md)):
- **`v2026.12.16` (`016`):** Unified `[actions].mode`, universal `hold_phase1`, manual *"This is spam"*, and default-on folder-move learning (retiring `enable_profile_guard`).
- **`v2026.12.17` (`018`):** Dedicated `DOKIMASIA_PORTAL_SESSION_SECRET`, runtime DB roles, segmented networks, split `/state*` volumes, and `MANAGE_WRITES` ACL.
- **`v2026.12.18` (`019`–`021`):** Long-tail conversation provenance, `iban_observed_clear` vs `iban_verified_clear`, opaque `iban_1` handles, and minimization toggles.
- **`v2026.12.19` / `.19.1` / `.19.2` (`022`–`023`):** RFC 8601 quoted `Authentication-Results`, 4-part hotfix tags, Compose Schema 1 bridge, and worker `lock_decision_mail` grants.
