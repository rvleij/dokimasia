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

## Standard Upgrade Procedure (Prebuilt GHCR Images)

```bash
# 1. Fetch updated compose definitions and release tags (or check out a tag such as v2026.12.4)
git fetch origin
git pull --ff-only origin main

# 2. Pull updated multi-arch images and restart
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

## Post-Upgrade Verification Checklist

```bash
# 1. Confirm all expected containers are running and healthy
docker compose ps

# 2. Confirm database migration status matches the running image
docker compose run --rm migrate --verify

# 3. Confirm portal health check returns 200 OK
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
| `DOKIMASIA_CARD_SECRET` | Update in `.env` (`openssl rand -hex 32`), then `docker compose up -d dokimasia ops portal` *(logs out active portal sessions and invalidates previously issued email card links)* |
| `DOKIMASIA_CARDS_PGPASSWORD` | Update in `.env` / `.env.portal`, then `docker compose up -d` (`migrate` syncs the portal database password automatically before starting `portal`) |
| `DOKIMASIA_PORTAL_PW_*` | Generate a fresh `scrypt` hash with `python3 -m dokimasia.decision_access --hash-password`, update `.env`, then `docker compose up -d portal` |

---

## Rollback Procedure

### Image / Code-Only Rollback (No Schema Changes)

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
