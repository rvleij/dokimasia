# Dokimasia multi-stage image:
#   --target runtime  (default): lean stdlib + source-built psycopg2 (system libpq5), no pip, no Docker CLI
#   --target attested          : operator release-train image with Docker CLI + build-manifest attestation

# ---------------------------------------------------------------------------
# Builder stage: compile psycopg2 from hash-verified sdist against Debian libpq
# so OS security upgrades patch OpenSSL/libpq (unlike psycopg2-binary wheels).
# ---------------------------------------------------------------------------
FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS builder

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libc6-dev libpq-dev && \
    rm -rf /var/lib/apt/lists/*

COPY requirements/runtime.txt /tmp/runtime.txt
RUN python -m pip wheel --no-cache-dir --no-deps --require-hashes --no-binary psycopg2 \
      --wheel-dir /wheels -r /tmp/runtime.txt

# ---------------------------------------------------------------------------
# Shared hardened runtime base (no compiler, no headers, no pip/ensurepip)
# ---------------------------------------------------------------------------
FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS base

ARG MIN_UPGRADE_FROM="2026.12.19.1"
ARG STEPPING_STONE_TAG="2026.12.19.1"

LABEL org.dokimasia.requires_compose_schema="2" \
      org.dokimasia.compose_schema="2" \
      org.dokimasia.min_upgrade_from=$MIN_UPGRADE_FROM \
      org.dokimasia.stepping_stone_tag=$STEPPING_STONE_TAG

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Keep OS security packages current (e.g. libpq5, openssl, libc6, zlib1g, libzstd1).
# hadolint ignore=DL3008
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libpq5 postgresql-client-17 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /wheels /tmp/wheels
RUN python -m pip install --no-cache-dir --no-index --no-deps /tmp/wheels/*.whl && \
    python -m pip uninstall -y pip && \
    rm -rf /tmp/wheels /usr/local/lib/python3.14/ensurepip /root/.cache

# Non-root runtime user (uid 10001) and writable sibling state / admin mountpoint defaults
RUN groupadd -g 10001 dokimasia && useradd -u 10001 -g dokimasia -m dokimasia && \
    mkdir -p /state /state-ops /state-watchdog /admin-private /admin-pub /admin-backups && \
    chown -R dokimasia:dokimasia /state /state-ops /state-watchdog /admin-private /admin-pub /admin-backups && \
    chmod 0700 /admin-private /admin-backups && \
    chmod 0755 /admin-pub

WORKDIR /app
COPY dokimasia/ /app/dokimasia/
COPY scripts/ /app/scripts/
COPY deploy/sql/ /app/deploy/sql/
COPY deploy/tactics/ /app/deploy/tactics/
COPY deploy/public-tactics.json /app/deploy/public-tactics.json
# A local checkout under umask 077 has owner-only source files. Keep root
# ownership while allowing the runtime UID to read only the packaged assets.
RUN chmod -R a+rX /app/dokimasia /app/scripts /app/deploy

ARG BUILD_REVISION=""
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DOKIMASIA_ENFORCE_COMPOSE_SCHEMA=1 \
    DOKIMASIA_BUILD_REVISION=${BUILD_REVISION}

LABEL org.opencontainers.image.title="Dokimasia" \
      org.opencontainers.image.description="Self-hosted AI + deterministic IMAP email security reviewer" \
      org.opencontainers.image.url="https://dokimasia.dev" \
      org.opencontainers.image.source="https://github.com/rvleij/dokimasia" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

# ---------------------------------------------------------------------------
# Operator attested target (used by scripts/dokimasia-release-train.py)
# ---------------------------------------------------------------------------
FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-tools

FROM base AS attested

# git + ca-certificates enable attested auto-update (`git fetch` / `--ff-only`) inside the operator image.
# hadolint ignore=DL3008
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Baked CLI + Compose, not host-mounted binaries. Only the unified admin controller gets the socket.
COPY --from=docker-tools /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-tools /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY deploy/ /app/deploy/
COPY tests/ /app/tests/

# Supplied from the same source tree by the documented build command. Missing
# or stale ARGs abort the build: Docker cannot derive LABELs from a RUN layer.
ARG MANIFEST_SHA
ARG MANIFEST_DAEMON
ARG MANIFEST_PLUMBING
ARG MANIFEST_HEALTH
ARG MANIFEST_CARDS
ARG MANIFEST_STATUS
ARG MANIFEST_WATCHDOG
RUN chmod -R a+rX /app/deploy /app/tests && \
    python -m dokimasia.integrity build --root /app --out /app/build-manifest.json && \
    python -c 'import sys; from dokimasia.integrity import read_json,manifest_sha,validate_bundle; b=validate_bundle(read_json("/app/build-manifest.json")); expected=[manifest_sha(b)]+[b["components"][c]["sha"] for c in ("daemon","plumbing","health","cards","status","watchdog")]; assert sys.argv[1:]==expected, "missing/stale manifest build args"' \
    "$MANIFEST_SHA" "$MANIFEST_DAEMON" "$MANIFEST_PLUMBING" "$MANIFEST_HEALTH" "$MANIFEST_CARDS" "$MANIFEST_STATUS" "$MANIFEST_WATCHDOG" && \
    chmod 0444 /app/build-manifest.json
LABEL org.dokimasia.build.manifest_sha=$MANIFEST_SHA \
      org.dokimasia.manifest.daemon=$MANIFEST_DAEMON \
      org.dokimasia.manifest.plumbing=$MANIFEST_PLUMBING \
      org.dokimasia.manifest.health=$MANIFEST_HEALTH \
      org.dokimasia.manifest.cards=$MANIFEST_CARDS \
      org.dokimasia.manifest.status=$MANIFEST_STATUS \
      org.dokimasia.manifest.watchdog=$MANIFEST_WATCHDOG

USER 10001:10001

HEALTHCHECK --interval=60s --timeout=10s --start-period=15s --start-interval=5s CMD ["python", "-m", "dokimasia.healthcheck", "--in-container"]
ENTRYPOINT ["python", "-m", "dokimasia.main"]

# ---------------------------------------------------------------------------
# Default open-source runtime target (`docker build -f deploy/Dockerfile .`)
# ---------------------------------------------------------------------------
FROM base AS runtime

USER 10001:10001

HEALTHCHECK --interval=60s --timeout=10s --start-period=20s --start-interval=5s CMD ["python", "-m", "dokimasia.runner", "--healthcheck"]
ENTRYPOINT ["python", "-m", "dokimasia.runner"]

