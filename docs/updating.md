# Updating & Rollback Guide

This guide explains how to safely upgrade a Docker Compose Dokimasia deployment, including database backups, automatic schema migrations, secret rotation, and rollbacks.

> **Attested operator deployments:** If you run `--profile operator` with integrity attestation and deploy-watch supervision, also read [`docs/release-playbook.md`](release-playbook.md) alongside [`scripts/dokimasia-release-train.py`](../scripts/dokimasia-release-train.py).

---

## Before You Upgrade

1. **Check [`CHANGELOG.md`](../CHANGELOG.md)** for new optional settings in `config/instance.toml` or new release notes.
2. **Save your current commit / tag** so rollback takes one command:
   ```bash
   git rev-parse HEAD > .last-known-good-sha
   ```
3. **Take a PostgreSQL backup** before updating:
   ```bash
   set -a && source .env && set +a
   mkdir -p backups
   docker compose exec -T postgres pg_dump -U "$PGUSER" -d "$PGDATABASE" --format=custom \
     > "backups/dokimasia-$(date -u +%Y%m%dT%H%M%SZ).dump"
   ls -lh backups/ | tail -n 5
   ```

---

## Service environment migration

For the first upgrade, save the old revision, image references, configuration and backup as above. Leave the old services running while you update the checkout. Include [compose.yaml](../compose.yaml) and [deploy/env](../deploy/env). An image-only updater cannot replace files on the host. For automatic apply, perform this first host migration manually before resuming the existing schedule.

1. Check `docker compose version`. The new stack uses [optional environment files](https://docs.docker.com/compose/how-tos/environment-variables/set-environment-variables/) and requires Compose 2.24 or newer. Keep the existing project name, profiles, overlays, network routes, volumes, provider URLs, login hashes and `DOKIMASIA_CARD_SECRET`. Keep worker and extractor on the same release. Leave extraction at its current setting.
2. Keep the existing `.env`, mailbox TOML files, file references and optional dedicated `DOKIMASIA_PORTAL_ENV_FILE`. The dedicated file takes precedence for portal variables and must contain only portal settings. Keep the cards password available to migration and the signing key available to the worker and scheduler. Remove any override that imports the whole secrets file into an unrelated service.
3. Run preparation and validation from the updated checkout as the deployment account. Use Python 3.12+ with the standard library. If your configuration lives elsewhere, export `DOKIMASIA_CONFIG_DIR` with its host path for both commands. For a nonstandard project environment file, supply [`--env-file`](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/) to **every** Compose command, including pull and up. Keep `DOKIMASIA_ENV_FILE` set to the same path for automatic apply. Check for shell variables overriding your file.

```bash
python3 -m dokimasia.service_env
docker compose config --format json | python3 -m dokimasia.service_env --check
```

Use the same profiles and overrides you run in production for the check. For example, an existing attachment installation can run

```bash
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments config --format json | python3 -m dokimasia.service_env --check
```

**Stop before recreating services if either command fails.** Never save, print or paste the unfiltered Compose JSON. Check TOML paths, conflicting names, missing provider or IMAP variables, portal file contents and stale overrides. The deployment account and any apply updater must be able to read the project environment and generated lists. Fix ownership for the deployment account without making secrets world-readable. Run preparation again whenever you add a mailbox or change variable names. Repeating it preserves existing credentials and TOML.

The generator writes variable names only into `config/.service-env/` with directory mode 0700 and file mode 0600. The fixed lists under `deploy/env/` cover the standard template. A custom installation needs the generated names as well. The updater checks the prepared standard project before changing images. Independent attested layouts must carry equivalent service mappings in their own deployment files and keep their existing integrity checks.

After recreating services, check health, an ordinary synthetic message, an authorized portal decision and your existing notification route. Verify a known document if extraction is enabled. Check the [inspection status and release checks](processing-baseline.md). For [direct hosting](hosting-lan-session.md) keep the selected IP and port. For [SSO](hosting-reverse-proxy.md) verify the original URL, login and ACLs through the proxy. The default remains loopback until explicitly configured.

## Standard Upgrade Procedure (Prebuilt GHCR Images)

```bash
# 1. Fetch updated compose definitions and release tags (or check out a tag such as v2026.12.14)
git fetch origin
git pull --ff-only origin main

# 2. Prepare and validate with the same options used for startup. Stop on failure.
python3 -m dokimasia.service_env || exit 1
docker compose config --format json | python3 -m dokimasia.service_env --check || exit 1

# 3. Pull updated multi-arch images and restart
#    The one-shot `migrate` service automatically applies any pending SQL migrations
#    before `dokimasia`, `ops`, and `portal` start.
docker compose pull
docker compose up -d

# If using the offline attachment sandbox profile:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments pull
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

*(To pin a release tag, run `git checkout vYYYY.M.N`. By default `compose.yaml` tracks the stable `:latest` tag, which advances only on tagged releases. To test merged fixes on `main` between releases, set `DOKIMASIA_IMAGE_TAG=edge` or an immutable `sha-<short>` tag in `.env` before pulling. To use Docker Hub instead of GHCR, set `DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:latest` — plus `DOKIMASIA_EXTRACTOR_IMAGE` / `DOKIMASIA_OPERATOR_IMAGE` if used — in `.env`. If building locally from source, run `docker compose -f compose.yaml -f compose.build.yaml build --pull && docker compose -f compose.yaml -f compose.build.yaml up -d` so base Debian/security updates stay current.)*

> **Attested operator deployments with attachments enabled:** Standard installs pull `ghcr.io/rvleij/dokimasia-extractor` cleanly via `--profile attachments`. Attested operator fleets run `scripts/dokimasia-release-train.py release --branch origin/main --pull-image` (or `pull-extractor`), which pulls and verifies both attested images and manifests from clean `git archive` (pass `--registry-prefix docker.io/rvleij` to pull from Docker Hub). When building attested images locally, run `build-extractor` and pass `--extractor-tag` to `release` whenever extractor code or `requirements/extractor.txt` changed.

---

## Upgrading to `v2026.12.16` (Unified Mode Cutover Guide)

`v2026.12.16` retires the historical split between **Pilot Mode** (`profile_scope` / `profile_action_outbox`) and **Standard Mode**, unifying every PostgreSQL-backed mailbox onto one single, capability-adaptive architecture. **No detection rules, AI verdicts, safety floors, or mailbox actions are removed.**

### What changes automatically on upgrade (Migration `016`)

1. **Single steady-state mode (`[actions].mode` in mailbox TOML):**
   - Your mailbox TOML `[actions].mode` (`dark` | `card_only` | `flag_only` | `move`) is now the single source of truth for normal operation.
   - **Legacy Pilot mailboxes** that previously had `profile_action_policy.mode = 'flag_only'` in PostgreSQL and `mode = "move"` in their mailbox TOML cut over cleanly to TOML `move` automatically (unread high-risk phishing moves to `AI Quarantine` via the durable outbox without needing a 14-day grant; `\Seen` messages still fall back to flagging in `INBOX`).
   - **Paused mailboxes** currently in `profile_action_policy.mode = 'card_only'` remain paused in `card_only` until explicitly resumed in the Portal (or via `python3 -m dokimasia.profile_actions resume --mailbox <mailbox>`).
2. **Universal `hold_phase1` and live `review_feedback`:**
   - Soft Phase-1 reviews queued for the Stage-2 Investigator now hold flags and push alerts on **all** mailboxes (preventing cleared-mail false flags during bursts), and Migration `016` automatically deactivates legacy P0 `profile_scope.active` flags (preserving all historical P0 tables intact) so former Pilot mailboxes immediately switch onto live `review_feedback` learning.
3. **Manual *"This is spam"* + *Undo* enabled for all mailboxes:**
   - Every non-dark mailbox gets the Portal *"This is spam"* action targeting its resolved `[folders].spam` (`\Junk`, `Junk`, `Spam`, `[Gmail]/Spam`) with *Undo* (`restore_inbox`). Set `[actions].allow_manual_spam_move = false` in a mailbox TOML to disable IMAP spam moves for that mailbox.
4. **Default-on folder-move learning (`profile_behavior`):**
   - Every non-dark mailbox automatically monitors confirmed human moves into `Junk`/`Spam` and `Archive` using read-only `Message-ID` and `From` header peeks (`BODY.PEEK[HEADER.FIELDS (MESSAGE-ID FROM)]`), updating per-mailbox relation baselines (`contact.in_junk` and authenticated, non-hard `contact.in_n`) and feeding tactic/calibration learning. Set `[actions].monitor_folder_moves = false` in a mailbox TOML to opt out.
5. **Graceful `UIDVALIDITY` recovery & Portal Pause/Resume controls:**
   - An INBOX `UIDVALIDITY` reset supersedes stale pending outbox rows, pauses automatic writes (`card_only`), preserves mail history, and keeps read-only intake alive instead of crash-looping.
   - Mailbox owners (with `ANSWER_DECISIONS` on their mailbox) and operators can pause, resume, or acknowledge uncertain IMAP receipts directly from the Portal Overview (or headless CLI: `python3 -m dokimasia.profile_actions status|pause|resume --mailbox <mailbox>`).
6. **Deprecated configuration cleanup:**
   - Remove `enable_profile_guard` from `config/instance.toml` if present (it is still accepted with a deprecation warning during upgrade).
   - Legacy P0 historical tables (`profile_scope`, `profile_observation`, `profile_delivery`, `profile_behavior_pilot`) are preserved untouched in PostgreSQL for audit history and safe rollback; no manual SQL cleanup is required.

---

## Upgrading to `v2026.12.17` (Container, Network & Role Isolation Hardening)

`v2026.12.17` strengthens blast-radius containment across database roles, Docker networks, `/state` volumes, Portal session signing, and the attachment extractor without changing detection behavior or breaking existing upgrades.

### What to add in `.env` (optional on upgrade, recommended)

1. **Dedicated Portal session/CSRF secret (`DOKIMASIA_PORTAL_SESSION_SECRET`):**
   - Generate a distinct key (`openssl rand -hex 32`) and add `DOKIMASIA_PORTAL_SESSION_SECRET` to `.env` (and `.env.portal` if used). When omitted during a rolling upgrade, `portal` falls back to `DOKIMASIA_CARD_SECRET` so existing deployments keep running until rotated.
   - Zero-downtime rotation is supported via `DOKIMASIA_PORTAL_SESSION_SECRET_PREV` and `DOKIMASIA_CARD_SECRET_PREV`.
2. **Dedicated least-privilege runtime PostgreSQL roles (`dokimasia_worker`, `dokimasia_ops`, `dokimasia_monitor`):**
   - Add three distinct random passwords (`openssl rand -hex 24`) to `.env`:
     ```dotenv
     DOKIMASIA_WORKER_PGPASSWORD=<random-48-hex>
     DOKIMASIA_OPS_PGPASSWORD=<random-48-hex>
     DOKIMASIA_MONITOR_PGPASSWORD=<random-48-hex>
     ```
   - On startup, `migrate` provisions these non-owner roles (`018-runtime-db-roles.sql`), and `dokimasia`, `ops`, and `watchdog` switch automatically while stripping `PGUSER`/`PGPASSWORD` from child workers. If omitted during an upgrade, services keep working via the existing `PG*` fallback until configured.
3. **Segmented Docker networks & reverse-proxy / `network_mode: host` overrides:**
   - `compose.yaml` isolates `postgres` on internal-only networks (`db_worker_net` and `db_portal_net`), places `portal` on a dedicated `portal_ingress` bridge (so remote reverse proxies such as Traefik on another host continue reaching the published port while `dokimasia` and `ops` have zero network path to `portal`), and puts `portal <-> status` on an internal `status_net`.
   - **Host-network overrides (`network_mode: host`):** If you use a Compose override with `network_mode: host` (for example same-host `tailscale serve` or `local_single_user`), add `networks: !reset []` to that service in your override so Docker Compose clears the base `networks:` list cleanly.
4. **Single-writer `/state` volume split:**
   - The shared `dokimasia_state` volume is split into sibling single-writer volumes: `dokimasia_worker_state` (`/state`), `dokimasia_ops_state` (`/state-ops`), and `dokimasia_watchdog_state` (`/state-watchdog`). Only the owning service mounts its volume read-write; `portal` and `status` mount all three read-only. Pre-migration `pg_dump` backups now live under `/state-ops/backups/`.
5. **Write-recovery ACL (`manage_writes`), strict IBAN `Origin`, and extractor socket:**
   - Resuming mailbox writes and acknowledging uncertain IMAP receipts now require `Permission.MANAGE_WRITES` (granted to mailbox owners and operators; optionally configurable via `[portal.principals.<name>].manage_writes`), while fail-safe pausing remains available to `Permission.ANSWER_DECISIONS`.
   - IBAN management routes require a matching `Origin` header (browsers behind Traefik/Tailscale send this automatically; ensure your reverse proxy preserves `Origin` and does not force `Referrer-Policy: no-referrer`).
   - Existing deployments using `--profile attachments` can optionally recreate `dokimasia_attachment-channel` (`docker compose --profile attachments down && docker volume rm dokimasia_attachment-channel`) to adopt the tighter `uid=10001,gid=10001,mode=0770` tmpfs options (existing `mode=1777` volumes remain accepted during rolling upgrades).

---

## Upgrading to `v2026.12.18` (Long-Tail Detection, Trust Provenance & Outbound Minimization)

`v2026.12.18` upgrades smoothly from `v2026.12.17` with zero required configuration or secret changes:

1. **Idempotent SQL migrations (`019`, `020`, `021`):**
   - `migrate` automatically adds conversation origin/pretext tracking (`019-conversation-origin-and-provenance.sql`), folder-move provenance and once-per-delivery trust credit enforcement (`020-folder-move-provenance.sql`), and distinct `iban_observed_clear` outcome support (`021-iban-observed-outcome.sql`), preserving all least-privilege runtime DB role grants.
   - Historical `iban_verified_clear` rows remain readable and filterable in the Portal alongside new `iban_observed_clear` pills.
2. **Optional per-mailbox outbound minimization (`[mailbox_profile]`):**
   - Raw unverified IBANs are now automatically replaced with opaque local handles (`iban_1`) in cloud Investigator prompts with no config changes needed.
   - To additionally omit operator `role_description` or 90-day `measured_norms` from cloud LLM prompts on specific mailboxes, set `share_role_description = false` and/or `share_measured_norms = false` under `[mailbox_profile]` in `config/mailboxes/<name>.toml` (see `docs/privacy-and-outbound-data.md`).
3. **Folder-move trust provenance:**
   - Automated `INBOX -> Archive` moves (`< 15s` dwell or `>= 5` distinct-sender single-poll burst) are now recorded as `automated_suspect` (observation-only) rather than crediting `contact.in_n`; explicit Portal *"Legitimate / Trust"* decisions continue crediting immediately, and delayed adverse verdicts automatically revoke prior archive credit.

---

## Upgrading to `v2026.12.19` (RFC 8601 Quoted Authentication-Results & Runtime DB Role RLS Fix)

`v2026.12.19` is a bugfix release that upgrades smoothly from `v2026.12.18` with zero required configuration or secret changes:

1. **Idempotent SQL migration (`022`):**
   - `migrate` automatically applies `022-runtime-db-roles-decision-rls.sql`, adding the missing RLS policies on `dokimasia.decision` for `dokimasia_worker`, `dokimasia_ops`, and `dokimasia_monitor` and granting `EXECUTE` on `dokimasia.expire_decisions()` to `dokimasia_ops`.
2. **RFC 8601 quoted `Authentication-Results` headers:**
   - Mailboxes hosted on MTAs that quote `Authentication-Results` property values (such as Strato's `header.from="example.com"` and `header.d="example.com"`) now receive accurate `dmarc=pass`, `dkim_aligned`, `_signed_list`, `smtp.auth`, and `tone.extract_infra` parsing automatically with no config changes.
3. **Future `.P` hotfix release tags (`vYYYY.M.N.P`):**
   - Starting with `v2026.12.19`, both `auto_update` (`channel = "releases"`) and the container release workflow support optional 4-part hotfix tags such as `v2026.12.19.1`.

---

## Automatic Updates (Opt-In)

The `ops` scheduler can periodically inspect your configured container registry (`ghcr.io/rvleij` or `docker.io/rvleij`) for new releases or `main` builds and either notify the operator (`mode = "notify_only"`, default) or automatically apply updates via a short-lived detached updater container (`mode = "apply"`).

### Configuration (`config/instance.toml`)

```toml
[auto_update]
enabled = true
channel = "releases"                 # "releases" (:latest / vYYYY.M.N) or "edge" (main / :edge)
mode = "notify_only"                 # "notify_only" (no Docker socket) or "apply" (detached updater)
check_interval_minutes = 60          # 15..1440
registry_prefix = "ghcr.io/rvleij"   # or "docker.io/rvleij"
backup_before_migration = true       # automatic pg_dump before new SQL migrations
backup_retain = 5                    # keep last N pre-migration dumps under /state-ops/backups/
settle_seconds = 120                 # wait after publish so multi-arch + extractor images settle
```

*(If `[auto_update]` is omitted from `config/instance.toml`, `DOKIMASIA_AUTO_UPDATE*` environment variables can be used as a fallback on Compose stacks; see `.env.example`.)*

### Two Operating Modes

1. **Notifications only (`mode = "notify_only"` — zero Docker socket access):**
   - Runs inside the standard `ops` container without any Docker socket mount.
   - Polls the registry over HTTPS, enforces the settle window and extractor consistency gate, and notifies the operator once per new version.
2. **Automatic cutover (`mode = "apply"`):**
   - **Standard Docker Compose:** Layer [`deploy/compose.auto-update.yaml`](../deploy/compose.auto-update.yaml) alongside [`compose.yaml`](../compose.yaml) so `ops` runs on the `dokimasia-attested` image with `/var/run/docker.sock` access:
     ```bash
     docker compose -f compose.yaml -f deploy/compose.auto-update.yaml up -d
     ```
     Ensure `.env` stays readable by UID `10001` (or set `user:` accordingly) so `docker compose` inside the detached updater can parse `env_file`, and ensure `DOKIMASIA_IMAGE_TAG` matches your configured channel (`latest` for `releases`, `edge` for `edge`).
   - **Attested operator deployments:** When `deployed.json` is present, the detached updater automatically fetches `origin`, verifies clean `main` fast-forward and release tag constraints, runs `scripts/dokimasia-release-train.py pull` (and `pull-extractor` when needed) before touching `main`, backs up PostgreSQL before new SQL migrations, and executes `git merge --ff-only` -> `dokimasia-deploy.py deploy|migrate|verify` (plus `dokimasia.integrity check` when `[features].operator_integrity = true` or `instance.toml` is absent, respecting `[features].extractor_apparmor` / `DOKIMASIA_EXTRACTOR_APPARMOR`). Both `DOKIMASIA_WATCH_ROOT` (also passed as `DOKIMASIA_HEALTH_SOURCE_ROOT` to `integrity check`, representing the writable Git checkout) and `DOKIMASIA_CONFIG_DIR` (`/config`) must be mounted writable on `ops` (and therefore on the spawned updater), and `watch.lock` must be writable by UID `10001` (exclusive `LOCK_EX` callers open it read-write `'r+'` or `'a'` for NFSv4 compatibility).

### Built-In Safety Guardrails & Recovery

- **Detached updater isolation:** Updates run inside a temporary `auto-updater-*` container spawned from the current trusted `ops` image (no secrets passed via CLI/env) so recreating `ops` mid-cutover never aborts verification or rollback. Post-cutover notifications flush via `/state-ops/auto-update-notify-outbox.json` once `ops` boots.
- **Multi-image consistency & `:edge` rebuild matching:** If attachment extraction is active, updates wait until the extractor image matches the exact candidate commit revision. On `channel = "edge"`, same-commit `v*` release rebuilds match `:sha-<40hex>` by commit SHA and `manifest_sha` rather than raw digest so stable tag rebuilds never leave `:edge` stuck in `waiting_settle`.
- **Automatic pre-migration backups:** Whenever a candidate includes newer `deploy/sql/NNN-*.sql` migrations (currently `001`–`018`), Dokimasia writes a verified custom-format `pg_dump` to `/state-ops/backups/pre-update-*.dump` (`0600`) inside the `dokimasia_ops_state` volume (inaccessible to mail workers) and aborts before changing `main` or containers if backup fails.
- **Circuit breaker:** If a candidate fails verification, cutover, or healthchecks, its commit SHA is recorded in `blocked_shas` (`/state-ops/auto-update.json`) so Dokimasia never retry-loops on a broken build. A newer commit supersedes the block automatically, or you can clear it manually after fixing the cause:
  ```bash
  docker compose exec ops python3 -m dokimasia.auto_update --clear-blocked
  ```

---

## Post-Upgrade Verification Checklist

```bash
# 1. Confirm all expected containers are running and healthy
docker compose ps

# 2. Confirm database migration status matches the running image
docker compose run --rm migrate --verify

# 3. Use the actual host IP or proxy route for your portal
curl -fsS http://127.0.0.1:8793/healthz

# 4. Confirm ops scheduler healthcheck exits 0
docker compose exec ops python -m dokimasia.ops --healthcheck

# 5. Check recent logs for errors
docker compose logs --since 5m dokimasia ops portal
```

Open the portal and verify that **Overview**, **Mail Stream**, **Investigations**, **Senders & Learning**, and **Statistics** load cleanly.

---

## Upgrading PostgreSQL Major Versions

`compose.yaml` pins `pgvector/pgvector:0.8.7-pg17-trixie` by immutable digest. When upgrading across PostgreSQL major versions in the future:

1. Stop `dokimasia`, `ops`, and `portal` (`docker compose stop dokimasia ops portal`).
2. Take a full logical dump using `pg_dump --format=custom`.
3. Create a clean data volume on the new PostgreSQL version and restore via `pg_restore`.
4. Run `docker compose up -d` (`migrate` automatically syncs the restricted portal role and checks permissions before starting application services).

---

## Rotating Secrets

All secrets stay inside `.env` (or `.env.portal`) and are never baked into container images:

| Secret | Rotation steps |
|---|---|
| `OPENAI_API_KEY` / LLM key | Update in `.env`, then `docker compose up -d dokimasia ops` |
| `DOKIMASIA_IMAP_PW_*` | Issue a new IMAP-only app password at your provider, update `.env`, then `docker compose up -d dokimasia` |
| `DOKIMASIA_CARD_SECRET` | Copy old key to `DOKIMASIA_CARD_SECRET_PREV`, set new key (`openssl rand -hex 32`), then `docker compose up -d dokimasia ops portal` *(zero-downtime rotation for issued email card links; does not log out portal sessions when `DOKIMASIA_PORTAL_SESSION_SECRET` is set)* |
| `DOKIMASIA_PORTAL_SESSION_SECRET` | Copy old key to `DOKIMASIA_PORTAL_SESSION_SECRET_PREV`, set new key (`openssl rand -hex 32`) in `.env`/`.env.portal`, then `docker compose up -d portal` *(zero-logout portal session/CSRF rotation)* |
| `DOKIMASIA_CARDS_PGPASSWORD` | Update in `.env` / `.env.portal`, then `docker compose up -d` (`migrate` syncs the portal database password automatically before starting `portal`) |
| `DOKIMASIA_{WORKER,OPS,MONITOR}_PGPASSWORD` | Update in `.env`, then `docker compose up -d` (`migrate` syncs the non-owner runtime DB role passwords before restarting `dokimasia`, `ops`, and `watchdog`) |
| `DOKIMASIA_PORTAL_PW_*` | Generate a fresh `scrypt` hash with `python3 -m dokimasia.decision_access --hash-password`, update `.env`, then `docker compose up -d portal` |

---

## Rollback Procedure

### Image / Code-Only Rollback (No Schema Changes)

When rolling back between two releases on the **same** schema version (for example, after a code-only patch), restore the saved checkout, matching image references, overrides and original host binding together while preserving volumes and credentials. Recent releases such as `v2026.12.13` (`012-observed-iban-lifecycle.sql`) and `v2026.12.14` (`013-aligned-dkim-manual-anchor.sql`, `014-rdap-no-age-and-bimi.sql`) **do** apply schema migrations — use the **Full Database + Code Rollback** section below with your pre-upgrade dump when rolling back across those migrations. Older Compose definitions may pass the entire project environment to services again. Verify access before reopening the portal and check the worker and extractor revisions. The generated name lists can remain in place.

Set `DOKIMASIA_IMAGE_TAG=<previous-version>` in `.env` (or `git checkout "$(cat .last-known-good-sha)"`), then run:

```bash
docker compose up -d
```

### Full Database + Code Rollback

```bash
set -a && source .env && set +a

# 1. Stop application writers
docker compose stop dokimasia ops portal

# 2. Restore the pre-upgrade dump into a clean database
docker compose exec -T postgres psql -U "$PGUSER" -d postgres \
  -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$PGDATABASE' AND pid <> pg_backend_pid();"
docker compose exec -T postgres dropdb -U "$PGUSER" --if-exists "$PGDATABASE"
docker compose exec -T postgres createdb -U "$PGUSER" "$PGDATABASE"
docker compose exec -T postgres psql -U "$PGUSER" -d "$PGDATABASE" -c "CREATE EXTENSION IF NOT EXISTS vector;"
docker compose exec -T postgres pg_restore -U "$PGUSER" -d "$PGDATABASE" --no-owner \
  < backups/dokimasia-YYYYMMDDTHHMMSSZ.dump

# 3. Restore previous image tag / commit and restart
git checkout "$(cat .last-known-good-sha)"
docker compose up -d
```
