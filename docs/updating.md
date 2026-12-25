# Updating and recovering Dokimasia

**Missed the bridge?** If the running version is older than `2026.12.19.1`,
install that version explicitly before moving to `2026.12.20`. A floating
`latest` or `edge` can skip it. If you already run a newer version, **do not
downgrade**. Use that release's host upgrade and recovery instructions.

**Already on .19.1?** [v2026.12.19.2](releases/v2026.12.19.2.md) keeps the
same host layout and adds migration 023 for worker decision permissions.
Run the normal migration step even if you granted the mail lock manually.

## Choose your update path

Check **Status → Automatic Updates** and the running version. The updater
uses `deployed.json` in the active configuration directory to identify a
managed, attested deployment. The `operator` profile or an attested Ops
image alone is insufficient. Standard Compose with the auto-update overlay
still uses the standard path. If your deployment normally has a record and
it is missing, stop and investigate it as an attested deployment.

For a second check, run this inside the existing Ops container. It reads
only the installed version and deployment type. For a managed fleet use
`docker exec dokimasia-ops` in place of `docker compose exec -T ops`.
If the old image lacks the updater module, check the installed version and
original installation procedure before continuing.

```bash
docker compose exec -T ops python -c 'import dokimasia; from dokimasia.auto_update import detect_deployment_mode; print(dokimasia.__version__, detect_deployment_mode())'
```

| Running installation | Next step |
|---|---|
| Standard Compose .18 or .19 | Working `apply` can take .19.1 while it is current. For manual, pinned, offline or notification-only installs use [standard recovery](#standard-compose-recovery). |
| Attested .18, releases channel | The old updater accepts only three-part tags. Use the [attested procedure](release-playbook.md#install-the-bridge) for .19 and then .19.1. |
| Attested .19 | Working `apply` can take .19.1 while current. Otherwise use the [attested procedure](release-playbook.md#install-the-bridge) for .19.1. |
| .17 or older, or customized host layout | Read the intervening sections below first, especially .16 mailbox modes and .17 network, state volume and role changes. Back up the old volumes. Reconcile local files with the matching release templates before using either procedure. |
| Already on .19.1 | Check [updater status](#recover-a-stalled-update). Follow the target release instructions when it requires a new host layout. |

`v2026.12.19.1` is the Git tag. `2026.12.19.1` is the image tag. The final
`.1` is a hotfix number. Keep all four parts. The hotfix adds **no SQL
migration**. A move from .18 still applies .19's migration 022. Docker
Compose **>= 2.24.0**, Dokimasia's host layout level **1**, and the database
migration number **022** are three independent checks.

## Before you upgrade

1. Use the original deployment account and checkout. Check `docker compose version`,
   `git status --short` and `git rev-parse HEAD`. Save the current commit,
   running version, image IDs and original startup command. Resolve local
   changes separately. Avoid forced checkouts. Back up configuration, environment
   files, secret references and overrides privately, outside the checkout.
2. Keep the same Compose project, profiles, ordered `-f` files and `--env-file`
   options on **every** Compose command below. Examples assume the default
   project. Keep `DOKIMASIA_CONFIG_DIR` pointed at the existing host config.
   Never change mailbox write modes to complete an upgrade.
3. Schedule a quiet window. Wait for any detached updater to exit. If automatic
   apply is enabled, pause it through your usual configuration procedure
   before manual recovery. A defined `[auto_update]` table takes precedence
   over environment variables. For standard Compose set `enabled = false`
   in that table, or set `DOKIMASIA_AUTO_UPDATE=0` if the table is absent.
   For standard Compose, stop Ops with `docker compose stop ops` during
   the manual update. This pauses scheduled jobs until the startup step.
   If you abort, leave Ops stopped until you can start the compatible
   pinned version or have verified that the old container will load a
   disabled update policy. `docker compose start ops` reuses its original
   environment and can resume automatic apply despite a change to `.env`.
   On an attested host use the managed configuration workflow. Do not edit
   the deployment record.
4. Save a verified database backup. This example uses the running standard
   Compose PostgreSQL service and its existing owner settings, without
   evaluating the host environment file as shell code. On an attested host
   use the corresponding [operator backup](release-playbook.md#install-the-bridge).
   For an external database use its established backup and restore process.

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

Stop on any error. Listing the archive checks its contents index. A restore
test in a separate database is the stronger check. Keep an off-host copy
and record the filename with the saved revision.

## Standard Compose recovery

Use these steps for **standard Compose only**. They also work when the
updater was disabled or missed a release. This example targets the bridge
on a clean Git checkout. If the tag or matching images have not yet been
published, wait. Never substitute `main`, `edge` or `latest`.

**1. Select the host files.** Complete the [backup](#before-you-upgrade).
Fetch the exact tag from the official repository and check its commit
against the release. A detached checkout is expected here. For an archive
installation, use the matching release archive and preserve the original
project directory, configuration and overrides.

```bash
(
  set -eu
  git fetch origin tag v2026.12.19.1
  git rev-parse 'refs/tags/v2026.12.19.1^{commit}'
  git status --short
)
```

Proceed only if the checkout is clean, the release commit is correct and
the host is not already ahead of it. Keep custom Compose changes separate.

```bash
git switch --detach refs/tags/v2026.12.19.1
```

**2. Pin the images.** In your existing project environment file set
`DOKIMASIA_IMAGE_TAG=2026.12.19.1`. Full image references in `DOKIMASIA_IMAGE`,
`DOKIMASIA_OPERATOR_IMAGE` or `DOKIMASIA_EXTRACTOR_IMAGE` override that setting.
Align any such references and remove conflicting shell overrides. Preserve
your registry. Use the same version for Ops, the worker, portal, migration
and any enabled extractor or operator images. Preserve the PostgreSQL pin.

**3. Prepare and inspect.** Use host Python 3.12 or newer. Keep the
[existing service settings](#service-environment-migration). For example,
if your original command included `-f compose.yaml -f deploy/compose.auto-update.yaml`
or `--profile attachments`, put those options immediately after
`docker compose` throughout. Keep attachment extraction at its original setting.

```bash
(
  set -eu
  set -o pipefail
  python3 -m dokimasia.service_env
  docker compose config --format json | python3 -m dokimasia.service_env --check
  docker compose config --images
)
```

Stop if validation fails or any application image is still floating or
mismatched. Keep rendered configuration private. Do not rerun the wizard.

**4. Pull, start and verify.** Expect a brief interruption. An existing
volume stays in place. The one-shot migration must exit successfully.

```bash
(
  set -eu
  docker compose pull
  docker compose up -d
  docker compose ps -a
  docker compose exec -T ops python -c 'import dokimasia; print(dokimasia.__version__); raise SystemExit(dokimasia.__version__ != "2026.12.19.1")'
  docker compose run --rm --no-deps migrate --verify
  docker compose exec -T ops python -m dokimasia.ops --healthcheck
)
```

Expect `2026.12.19.1`, a successful verification through 022 and healthy
services. Allow time for startup and [verify scheduled work](getting-started.md#verify-scheduled-work).
Check the portal through its original URL. If PostgreSQL previously skipped
initialization, see [bootstrap recovery](#interrupted-postgresql-bootstrap).

**5. Choose how to stay current.** A fixed tag is suitable for manual updates
or `notify_only`. Automatic apply requires all active application references
to match its channel. Restore `latest` for `releases` or `edge` for `edge`
and the existing apply settings **only while that channel is compatible
with your host**. Recreate with the same Compose options and verify again.
If the channel already requires a newer layout, keep the pin and follow
that release's host procedure first. A manual `docker compose pull` bypasses
the updater's compatibility check.

## Recover a stalled update

For installations with the updater module, inspect saved state locally.
On attested installations replace `docker compose exec -T ops` with
`docker exec dokimasia-ops`. An empty result can mean no check has run.

```bash
docker compose exec -T ops python -m dokimasia.auto_update --status
```

| Status or symptom | What to do |
|---|---|
| `action_required` | Keep the current services running. Check the target release guide for host files or custom edits. A notification is sent once per revision when configured. Clearing blocks or changing `DOKIMASIA_COMPOSE_SCHEMA` cannot upgrade the host. |
| `misconfigured` or an unreadable environment | Check the selected track, pin, mounts and service preflight. For an attested .18 tag rejection use the .19 step. Preserve private file permissions. |
| `waiting_settle` or `waiting_extractor` | Wait for matching images and the next check. Avoid mixing revisions. |
| `blocked` or `failed` | Check the last result, actual running images, database ledger and backup. On attested hosts follow [cutover recovery](release-playbook.md#recovery-if-cutover-times-out). Prefer a corrected release. |
| Portal works but a job fails | Inspect [job results](getting-started.md#verify-scheduled-work). Check credentials and cutoff storage. Repeated restarts cannot repair missing settings. |
| Newer version already partly installed | Stop further changes and compare the checkout, image labels, volumes and migration history. Use the target release's recovery guide. Do not force the bridge over a newer database. |

After fixing the cause, `python -m dokimasia.auto_update --check` in Ops
refreshes registry status without applying or notifying. It updates saved
state. Inspect the returned status even if the command exits successfully.
`--apply` is a real deployment request. No universal repair command can
safely infer local edits, the intended mailbox mode or the correct database
backup. Never use `down -v`, a hard reset or an edited migration ledger as
a shortcut.

## Automatic updates through v2026.12.19.1

The hotfix teaches the updater how to recognize a future host layout.
Automatic apply can install it only while the configured channel still
offers it. Confirm the running version. Older updaters cannot enforce the stop.
An image-only update leaves host files, including the PostgreSQL readiness
probe, unchanged. Use [standard recovery](#standard-compose-recovery)
to bring a standard checkout into sync.

The updater checks `org.dokimasia.requires_compose_schema` before applying an
update. This release requires level 1. Missing or empty labels mean level 1.
Malformed labels stop the check. Standard Compose and notification-only setups
show `action_required` for newer levels and send one operator notice per revision
when notifications are configured. The current services continue running.
Follow the target release's guide to upgrade the host files. Do not set
`DOKIMASIA_COMPOSE_SCHEMA` by hand to bypass this check or clear blocked commits.

Attested apply can hand off to a verified candidate's host upgrade helper.
External Compose layouts, missing helpers and safely rolled-back local edits
require operator action. Review local customizations, preserve overrides and
credentials, then follow that release's host instructions. A failed cutover
or an unverified rollback still requires investigation before retrying.

## Interrupted PostgreSQL bootstrap

If a fresh installation previously logged permission errors for the database
init scripts, take a backup first. A healthy restart can skip those scripts
on an existing volume. Use the fixed checkout and check the owner session.

```bash
python3 -m dokimasia.service_env
docker compose exec -T postgres sh -c 'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SHOW search_path" -c "\\dx vector"'
```

For the bundled database expect `dokimasia, public` and the vector extension.
Only for an interrupted stock installation with missing defaults, review
the two shipped hooks and replay them in order using the bootstrap owner.
Keep any intentional custom search path and consult your database administrator
for externally managed databases.

```bash
for hook in deploy/initdb/01-dokimasia.sql deploy/initdb/02-dokimasia-schema.sql; do
  docker compose exec -T postgres sh -c 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$hook" || exit 1
done
docker compose up -d
docker compose ps -a
```

Recheck in a new session and [verify scheduled work](getting-started.md#verify-scheduled-work).
Keep the existing volume, mailbox settings and alert watermark. An image update
alone cannot replay host init scripts. For an unreadable or damaged alert cutoff,
restore the last known good value from backup before resuming delivery.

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

Use [standard Compose recovery](#standard-compose-recovery) for the bridge.
For a subsequent upgrade, read the target release instructions **before**
changing host files. Keep the Git tag and all images on one release.
A Git checkout alone does not pin images. The default `latest` advances
independently, and `edge` tracks builds between releases. Immutable commit
tags use `sha-` and the full 40-character commit. Docker Hub users can
keep the `docker.io/rvleij` prefix. For local builds use the matching
source revision and your existing `compose.build.yaml` override.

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

## Upgrading to `v2026.12.20` (Security Isolation, Compose Schema 2, Egress Proxy & Mailbox RLS)

`v2026.12.20` introduces **Compose Schema 2**, zero runtime owner DB credentials, the isolated `admin` Docker controller, IMAP-free `ops`, PostgreSQL 17 `RESTRICTIVE` mailbox RLS (`028`), default-on `egress-proxy` + bounded local DNS forwarder (zero DoH), and multi-arch `deploy/seccomp-app.json`. See [Container, Database, Egress & Host Isolation](hardening-isolation.md) for the full architecture.

### Prerequisites

1. **Docker Compose >= 2.24.0** (`docker compose version`).
2. **Fresh install OR already upgraded to `v2026.12.19.1` or `v2026.12.19.2`.** Hosts on `.19.1`/`.19.2` hold cleanly on Compose Schema 2 until the one-time host upgrade helper runs (or bridge automatically on verified managed attested deployments without custom Compose edits).

### Attested update checks

The updater installed on .19 does not understand the Schema 2 handoff. Install the documented bridge release first. A direct legacy attested deploy or migration with missing or obsolete schema evidence stops with exit 75 before service changes or database writes. Do not set the marker manually to skip the transition.

The attested bridge expects the operator's managed base and attachment overlay, including a daemon per mailbox label, cards, ops, status, watchdog, extractor and the Schema 2 migration service. The standard public runner and portal use the standard helper below. An absent overlay, private Compose path or incompatible service set requires operator review. Do not create an empty overlay to bypass this check.

Preflight stages credentials and checks the effective layout before publishing new settings. If backup fails after a fast-forward, the helper can return a clean checkout to its recorded predecessor only after verifying the original deployment and unchanged files. If verification fails or cutover has started, inspect Git HEAD, the deployment record, running image IDs, migration ledger and backups before retrying. Treat a blocked SHA as requiring investigation even when the previous checkout was restored.

### Standard Compose Upgrade (One-Time Schema 1 -> Schema 2 Helper)

1. Complete the [pre-upgrade backup](#before-you-upgrade).
2. Fetch and inspect `v2026.12.20`, then preview and apply with the verified host upgrade helper:
   ```bash
   git fetch origin tag v2026.12.20
   git switch --detach refs/tags/v2026.12.20
   python3 scripts/dokimasia-upgrade-host.py --plan
   python3 scripts/dokimasia-upgrade-host.py --apply
   ```
   *(Non-Git installations can run the exact same helper from a digest-pinned `ghcr.io/rvleij/dokimasia` image: `docker run --rm -v "$PWD:/host-install" -w /host-install --entrypoint python ghcr.io/rvleij/dokimasia@sha256:<digest> -m dokimasia.host_upgrade --plan`.)*
3. What the helper does automatically (preserving your `.env` credentials and custom `compose.override.yaml` / `compose.isolated.yaml`):
   - Generates only missing runtime DB role passwords, portal keys, and per-role egress tokens (`0600`).
   - Moves old `/state-ops/backups` files into a separate volume named `<ops-volume-name>_legacy_untrusted`, under `backups-legacy-untrusted/` (mode `0700`). No runtime service mounts this volume. For custom bind mounts, specify `--legacy-backup-dir /absolute/path/to/backups` to quarantine files in the installation's `./backups-legacy-untrusted/`. Inspect skipped links or unexpected entries before retrying. Treat these dumps as untrusted.
   - Runs `python3 -m dokimasia.service_env` to generate `.service-env/*`, `.ops-manifest.json`, `.portal-manifest.json`, and `.egress-allowlist.json` (`0644` for non-root UID `10001`).
   - Runs `migrate`, `migrate --verify`, and `migrate --verify-logins` with `--no-deps` so your existing PostgreSQL container is never recreated unnecessarily across differing Compose versions (while failing closed before cutover if PostgreSQL is unreachable).
   - Applies migrations `024`–`031` and starts the Compose Schema 2 stack (including `egress-proxy`).

Migration `030` keeps recipient rows with a single identifiable mailbox. It archives ambiguous rows in `dokimasia.msg_recip_unattributed` outside worker access. For shared historical messages, run the existing `scripts/baseline_harvest.py --backfill-recipients` workflow per mailbox to recover headers still available over IMAP before rebuilding derived counts. Review archived entries separately if the original copies are gone.

### Optional Post-Upgrade Hardening

- **Per-mailbox container isolation (multi-mailbox hosts):**
  ```bash
  python3 -m dokimasia.compose_isolation generate --write-env
  python3 scripts/dokimasia-upgrade-host.py --apply -f compose.yaml -f compose.isolated.yaml
  ```
  Include your existing override files and profiles in this command. The helper verifies each active mailbox login and stops the shared worker before it starts isolated workers. If the stop check fails, it leaves the isolated workers stopped. Keep using the same Compose files for subsequent operations.

  Revoke a removed mailbox's DB role via `docker compose run --rm --no-deps migrate --revoke-mailbox <label>`.
- **Corporate upstream proxy:** Set `DOKIMASIA_UPSTREAM_PROXY=http://user:pass@proxy.corp:3128` in `.env`; configured LAN Ollama/IMAP endpoints bypass the upstream proxy automatically.
- **App seccomp escape hatch:** All 8 runtime services enforce `deploy/seccomp-app.json` by default (`linux/amd64` and `linux/arm64`). If an older or custom kernel requires disabling it, set `DOKIMASIA_APP_SECCOMP=unconfined` in `.env`.

---

## Automatic Updates (Opt-In)

Dokimasia supports either socketless update notifications (`mode = "notify_only"`, default when enabled) or unattended updates via the isolated **`admin` controller** (`mode = "apply"`).

### Configuration (`config/instance.toml`)

```toml
[auto_update]
enabled = true
channel = "releases"                 # "releases" (:latest / vYYYY.M.N or vYYYY.M.N.P) or "edge" (main / :edge)
mode = "notify_only"                 # "notify_only" (no Docker socket) or "apply" (isolated admin controller)
check_interval_minutes = 60          # 15..1440
registry_prefix = "ghcr.io/rvleij"   # or "docker.io/rvleij"
backup_before_migration = true       # automatic BYPASSRLS pg_dump into dokimasia_admin_backups
backup_retain = 5                    # keep last N pre-migration dumps under /admin-backups/
settle_seconds = 120                 # wait after publish so multi-arch + extractor images settle
```

*(If `[auto_update]` is omitted from `config/instance.toml`, `DOKIMASIA_AUTO_UPDATE*` environment variables can be used as a fallback on Compose stacks; see `.env.example`.)*

### Two Operating Modes

1. **Notifications only (`mode = "notify_only"` — zero Docker socket access):**
   - Runs inside `ops` without any Docker socket mount.
   - Polls the registry through `egress-proxy`, enforces the settle window and extractor consistency gate, and notifies the operator once per new version.
2. **Automatic cutover (`mode = "apply"`):**
   - **Standard Docker Compose:** Layer [`deploy/compose.auto-update.yaml`](../deploy/compose.auto-update.yaml) alongside [`compose.yaml`](../compose.yaml). This activates the single Compose-managed **`admin`** controller (`profiles: !reset []`, requires Docker Compose >= 2.24.0) with `/var/run/docker.sock` and **zero IMAP, LLM, DB, portal, or notification secrets** — `ops`, `watchdog`, `status`, `portal`, and workers never mount the Docker socket:
     ```bash
     docker compose -f compose.yaml -f deploy/compose.auto-update.yaml up -d
     ```
     Ensure `DOKIMASIA_IMAGE_TAG` matches your configured channel (`latest` for `releases`, `edge` for `edge`).
   - **Attested operator deployments:** When `deployed.json` is present, `admin`'s detached executor fetches `origin`, verifies digest-pinned OCI provenance and release tag constraints, runs `scripts/dokimasia-release-train.py pull` (and `pull-extractor` when needed) before touching `main`, runs an isolated `dokimasia.backup_job` (`BYPASSRLS`) dump into `dokimasia_admin_backups` before new SQL migrations, and executes `git merge --ff-only` -> socketless `migrate` (`--no-deps`) -> `dokimasia-deploy.py deploy|verify`.

### Built-In Safety Guardrails & Recovery

- **Detached executor outside the replacement set:** Updates run inside a temporary executor spawned from the previous trusted `admin` image (zero application secrets) so replacing `admin` itself mid-cutover never aborts verification or rollback. Status snapshots and notification events publish read-only via `dokimasia_admin_pub` (`admin_snapshot_stale` alerts if `admin` stops updating).
- **Non-destructive PostgreSQL migrations (`--no-deps`):** Both `migrate` and `migrate --verify` run with `--no-deps` so differing host vs. container Compose versions never trigger unnecessary PostgreSQL recreation, while still failing closed if PostgreSQL is unreachable.
- **Multi-image consistency & `:edge` rebuild matching:** If attachment extraction is active, updates wait until the extractor image matches the exact candidate commit revision.
- **Restoring across releases** requires the trusted `deploy/sql` directory matching the source database. Pass it to `scripts/dokimasia-restore-verify.py` via `--sql-dir` and use a disposable PostgreSQL cluster. The verifier checks the restored ledger before grant replay. For source schemas below `025`, the backup job uses a read-only owner connection and preserves legacy privileges. From `025` onward, configure a distinct `DOKIMASIA_BACKUP_PGPASSWORD` and keep that credential out of runtime services.
- **Automatic private pre-migration backups:** Whenever a candidate includes newer `deploy/sql/NNN-*.sql` migrations (currently `001`–`031`), an isolated `dokimasia_backup` (`BYPASSRLS`) job writes a verified custom-format `pg_dump` to private `dokimasia_admin_backups` (`0700`, invisible to runtime services) and aborts before cutover if backup fails.
- **Circuit breaker:** If a candidate fails verification, cutover, or healthchecks, its commit SHA is recorded in `blocked_shas` inside `dokimasia_admin_private` so Dokimasia never retry-loops on a broken build. A newer commit supersedes the block automatically, or after reviewing the cause you can clear stored blocks via `admin`:
  ```bash
  docker compose exec admin python3 -m dokimasia.auto_update --clear-blocked
  ```

---

## Post-Upgrade Verification Checklist

For standard Compose, use your original deployment options. For attested
deployments use [the release proof](release-playbook.md#install-the-bridge).
Keep diagnostic output private.

```bash
# 1. Confirm all expected containers (including egress-proxy) are running and healthy
docker compose ps -a

# 2. Confirm database migration status and least-privilege runtime logins match the running image
docker compose run --rm --no-deps migrate --verify
docker compose run --rm --no-deps migrate --verify-logins

# 3. Use the actual host IP or proxy route for your portal
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz

# 4. Confirm ops scheduler healthcheck exits 0
docker compose exec ops python -m dokimasia.ops --healthcheck

# 5. Check recent logs for errors
docker compose logs --since 5m dokimasia ops portal egress-proxy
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

Pause automatic apply and record the actual running versions and migration
state. Use [attested cutover recovery](release-playbook.md#recovery-if-cutover-times-out)
for managed deployments. The following guidance is for standard Compose.

### Image / Code-Only Rollback (No Schema Changes)

When rolling back between two releases on the **same** schema version (for example, after a code-only patch), restore the saved checkout, matching image references, overrides and original host binding together while preserving volumes and credentials. Recent releases such as `v2026.12.13` (`012-observed-iban-lifecycle.sql`) and `v2026.12.14` (`013-aligned-dkim-manual-anchor.sql`, `014-rdap-no-age-and-bimi.sql`) **do** apply schema migrations — use the **Full Database + Code Rollback** section below with your pre-upgrade dump when rolling back across those migrations. Older Compose definitions may pass the entire project environment to services again. Verify access before reopening the portal and check the worker and extractor revisions. The generated name lists can remain in place.

For example, .19.1 and .19 share migration 022. Restore **both** the saved
host revision and the matching image tags, including overrides. Repeat
the preparation, validation and health checks from [standard recovery](#standard-compose-recovery).
Keep automatic apply paused if you return to a version without the bridge.

### Full Database + Code Rollback

A return from .19.1 to .18 crosses migration 022. Avoid an image-only
downgrade. Prefer a forward fix when possible. A database restore can
discard newer messages, decisions and mailbox receipts. Arrange a maintenance
window, stop writers, preserve the current database and snapshot all state
volumes. Restore the verified pre-upgrade dump into a **separate clean
database** with the corresponding roles, extensions and permissions.
Validate it against the saved application version before switching the
connection. Reconcile any mailbox changes and uncertain write receipts
since the backup before resuming writes. Never drop the running database
to troubleshoot an update.
