# Updating & Rollback Guide

This guide covers safe, repeatable upgrades for Docker Compose Dokimasia installations, including database backups, automatic schema migrations, pre-v1.0.0 baseline adoption, secret rotation, and rollbacks.

> **Operator attested deployments:** If you run Dokimasia with `--profile operator`, attested image manifests, and `deploy-watch`, see [`docs/release-playbook.md`](release-playbook.md) and [`scripts/dokimasia-release-train.py`](../scripts/dokimasia-release-train.py) in addition to this guide.

---

## Before You Upgrade

1. **Read [`CHANGELOG.md`](../CHANGELOG.md)** for any new optional settings in `config/instance.toml` or new SQL migrations under `deploy/sql/`.
2. **Record the current release tag / Git SHA** so you can roll back cleanly if needed:
   ```bash
   git rev-parse HEAD > .last-known-good-sha
   ```
3. **Take a PostgreSQL backup** before upgrading:
   ```bash
   set -a && source .env && set +a
   mkdir -p backups
   docker compose exec -T postgres pg_dump -U "$PGUSER" -d "$PGDATABASE" --format=custom \
     > "backups/dokimasia-$(date -u +%Y%m%dT%H%M%SZ).dump"
   ls -lh backups/ | tail -n 5
   ```

---

## Standard Upgrade Procedure (Prebuilt GHCR Images)

```bash
# 1. Pull the latest repo compose/docs (or checkout a specific tag e.g. v1.0.1)
git fetch origin
git pull --ff-only origin main

# 2. Pull updated multi-arch images and restart
#    The one-shot `migrate` service automatically applies any pending 002+ SQL migrations
#    before `dokimasia`, `ops`, and `portal` start.
docker compose pull
docker compose up -d

# If you run the offline attachment extractor profile:
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments pull
DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d
```

*(If pinning to a release tag, run `git checkout vX.Y.Z` instead. Building locally from source? Use `docker compose -f compose.yaml -f compose.build.yaml build --pull && docker compose -f compose.yaml -f compose.build.yaml up -d` so base-image digests and Debian security updates (`libpq5`, OpenSSL, `libc6`, `bubblewrap`, `libzbar0`) are never served from a stale local cache.)*

> **Operator attested deployments with an attachments overlay:** Standard open-source installs pull prebuilt `ghcr.io/rvleij/dokimasia-extractor` images via `compose.yaml --profile attachments`. In attested operator deployments, run `scripts/dokimasia-release-train.py release --branch origin/main --pull-image` (or `pull-extractor` standalone): it automatically pulls `ghcr.io/rvleij/dokimasia-attested:sha-<40hex>` and `ghcr.io/rvleij/dokimasia-extractor-attested:sha-<40hex>`, cryptographically verifies all 7 `MANIFEST_*` labels, `EXTRACTOR_SOURCE_SHA`, `org.opencontainers.image.revision`, and UID `10001` contract against clean `git archive`, and deploys without a local Docker build. *(Building locally without GHCR? Use `build-extractor` and pass `--extractor-tag` to `release` whenever any of the 6 registered extractor files, `deploy/Dockerfile.extractor`, or `requirements/extractor.txt` changed.)*

---

## Upgrading a Pre-v1.0.0 Private Database (`017`–`031` -> `001-baseline.sql`)

If you ran an earlier pre-v1.0.0 development build whose `dokimasia.schema_migration` ledger tracks migrations `017` through `031`, preview and run the one-time idempotent baseline adoption **once** (after backing up PostgreSQL):

```bash
# 1. Read-only dry-run plan (mutates nothing)
docker compose run --rm migrate --adopt-v1-baseline --dry-run

# 2. Apply atomic baseline adoption
docker compose run --rm migrate --adopt-v1-baseline --commit v1.0.0
```

`--adopt-v1-baseline` verifies that migration `31` and all v1.0.0 schema objects/views are already present, relaxes `schema_migration_version_check` from `version >= 17` to `version >= 1`, and atomically replaces rows `17..31` with row `1` (`001-baseline.sql` + SHA-256). Subsequent upgrades apply `002+` migrations cleanly.

Verify migration status anytime (read-only):

```bash
docker compose run --rm migrate --verify
```

---

## Post-Upgrade Verification Checklist

```bash
# 1. All expected containers are running and healthy
docker compose ps

# 2. Verify schema migration ledger matches the image
docker compose run --rm migrate --verify

# 3. Portal health check responds 200 OK
curl -fsS http://127.0.0.1:8793/healthz

# 4. Ops scheduler healthcheck passes (exit code 0)
docker compose exec ops python -m dokimasia.ops --healthcheck

# 5. Inspect recent logs for errors or crash loops
docker compose logs --since 5m dokimasia ops portal
```

Open the portal and verify that **Overview**, **Mail Stream**, **Investigated** (query route `/?weergave=onderzocht`), **Senders & Learning**, and **Statistics** load cleanly.

---

## Upgrading PostgreSQL Major Versions

`compose.yaml` pins `pgvector/pgvector:0.8.7-pg17-trixie` by immutable digest. When upgrading across PostgreSQL major versions in the future:

1. Stop `dokimasia`, `ops`, and `portal` (`docker compose stop dokimasia ops portal`).
2. Take a full logical dump with `pg_dump --format=custom`.
3. Create a fresh PG data volume on the new major version and restore with `pg_restore`.
4. Run `docker compose up -d` (the one-shot `migrate` service automatically syncs the `dokimasia_cards` role password and verifies grants before starting `dokimasia`, `ops`, and `portal`).

---

## Rotating Secrets

All secrets live in `.env` (or `.env.portal`) and are never baked into images:

| Secret | Rotation steps |
|---|---|
| `OPENAI_API_KEY` / LLM key | Update in `.env`, then `docker compose up -d dokimasia ops` |
| `DOKIMASIA_IMAP_PW_*` | Generate a new IMAP-only app password at your mail provider, update `.env`, then `docker compose up -d dokimasia` |
| `DOKIMASIA_CARD_SECRET` | Update in `.env` (`openssl rand -hex 32`), then `docker compose up -d dokimasia ops portal` *(invalidates active browser sessions and previously minted action links)* |
| `DOKIMASIA_CARDS_PGPASSWORD` | Update in `.env` / `.env.portal`, then `docker compose up -d` (`migrate` syncs the `dokimasia_cards` PG role password automatically before restarting `portal`) |
| `DOKIMASIA_PORTAL_PW_*` | Regenerate `scrypt` hash with `python3 -m dokimasia.decision_access --hash-password`, update `.env`, then `docker compose up -d portal` |

---

## Rollback Procedure

### Image / Code-Only Rollback (No Schema Changes)

Pin `DOKIMASIA_IMAGE_TAG=<previous-version>` in `.env` (or `git checkout "$(cat .last-known-good-sha)"`), then:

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
