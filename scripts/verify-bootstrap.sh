#!/usr/bin/env bash
# End-to-end sandbox verification of docs/getting-started.md (Option A, Option B,
# and 20 consecutive scrypt hash generations across Compose + docker run --env-file).
#
# Uses a random Compose project name, free loopback port, isolated temp sandbox,
# and dummy IMAP/LLM credentials (imap.example.com — never real credentials).
# Tears down all containers, volumes, and temp files automatically on exit.
#
# Environment variables:
#   DOKIMASIA_IMAGE  Container image to test (default: builds deploy/Dockerfile --target runtime)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAND_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
SANDBOX="$(mktemp -d "/tmp/dokimasia-bootstrap-${RAND_ID}-XXXXXX")"
PROJ_A="dk-verify-a-${RAND_ID}"
PROJ_B="dk-verify-b-${RAND_ID}"
PROJ_20="dk-verify-h-${RAND_ID}"
BUILT_LOCAL_IMAGE=""

cleanup() {
  local rc=$?
  set +e
  for spec in "${SANDBOX}/opt-a:${PROJ_A}" "${SANDBOX}/opt-b:${PROJ_B}" "${SANDBOX}/hash20:${PROJ_20}"; do
    dir="${spec%%:*}"
    proj="${spec##*:}"
    if [[ -f "${dir}/compose.yaml" ]]; then
      (cd "${dir}" && DOKIMASIA_IMAGE="${IMAGE:-ghcr.io/rvleij/dokimasia:latest}" \
        docker compose -p "${proj}" down -v --remove-orphans >/dev/null 2>&1) || true
    fi
  done
  if [[ -n "${BUILT_LOCAL_IMAGE}" ]]; then
    docker rmi -f "${BUILT_LOCAL_IMAGE}" >/dev/null 2>&1 || true
  fi
  rm -rf "${SANDBOX}"
  exit "${rc}"
}
trap cleanup EXIT

free_port() {
  python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
}

stage_repo_skeleton() {
  local dest="$1"
  mkdir -p "${dest}/config" "${dest}/deploy"
  cp -a "${ROOT_DIR}/compose.yaml" "${dest}/compose.yaml"
  cp -a "${ROOT_DIR}/.env.example" "${dest}/.env.example"
  cp -a "${ROOT_DIR}/config/instance.example.toml" "${dest}/config/instance.example.toml"
  cp -a "${ROOT_DIR}/config/mailbox.example.toml" "${dest}/config/mailbox.example.toml"
  cp -a "${ROOT_DIR}/deploy/env" "${dest}/deploy/env"
  cp -a "${ROOT_DIR}/deploy/initdb" "${dest}/deploy/initdb"
  cp -a "${ROOT_DIR}/dokimasia" "${dest}/dokimasia"
}

assert_mode() {
  local path="$1"
  local expected="$2"
  local actual
  actual="$(python3 -c 'import os, stat, sys; print(f"{stat.S_IMODE(os.stat(sys.argv[1]).st_mode):o}")' "${path}")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "FAIL: expected mode ${expected} on ${path}, got ${actual}" >&2
    exit 1
  fi
}

wait_for_healthz() {
  local port="$1"
  local dir="$2"
  local proj="$3"
  local i
  for i in $(seq 1 45); do
    if body="$(curl -fsS "http://127.0.0.1:${port}/healthz" 2>/dev/null)" && [[ "${body}" == "ok" ]]; then
      return 0
    fi
    sleep 1
  done
  echo "FAIL: http://127.0.0.1:${port}/healthz never returned ok" >&2
  (cd "${dir}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${port}" docker compose -p "${proj}" ps -a) >&2 || true
  (cd "${dir}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${port}" docker compose -p "${proj}" logs --tail=40 dokimasia ops portal) >&2 || true
  exit 1
}

wait_for_service_healthy() {
  local container="$1"
  local i status
  for i in $(seq 1 60); do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${container}" 2>/dev/null || echo missing)"
    if [[ "${status}" == "healthy" ]]; then
      return 0
    fi
    sleep 1
  done
  echo "FAIL: container ${container} did not become healthy (last status: ${status})" >&2
  docker logs --tail=40 "${container}" >&2 || true
  exit 1
}

verify_portal_login() {
  local port="$1"
  local pw="$2"
  python3 - "${port}" "${pw}" <<'PY'
import http.cookiejar, re, sys, urllib.error, urllib.parse, urllib.request

port, pw = sys.argv[1], sys.argv[2]
base = f"http://127.0.0.1:{port}"

def attempt(password):
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    login_html = op.open(base + "/login", timeout=10).read().decode("utf-8")
    m = re.search(r'name="csrf" value="([^"]+)"', login_html)
    assert m, "missing CSRF token on /login"
    data = urllib.parse.urlencode({"csrf": m.group(1), "username": "admin", "password": password}).encode("utf-8")
    req = urllib.request.Request(
        base + "/login",
        data=data,
        method="POST",
        headers={"Origin": base, "Referer": base + "/login"},
    )
    return op, op.open(req, timeout=10)

# Wrong password must fail closed with 401
try:
    attempt(pw + "-wrong")
    raise SystemExit("FAIL: wrong password unexpectedly succeeded")
except urllib.error.HTTPError as exc:
    if exc.code != 401:
        raise SystemExit(f"FAIL: wrong password returned {exc.code}, expected 401")

# Valid password must return 200 and allow authenticated portal views
op, resp = attempt(pw)
assert resp.status == 200, f"expected 200 after login, got {resp.status}"
for path in ("/", "/?weergave=mailstroom", "/?weergave=statistiek"):
    r = op.open(base + path, timeout=10)
    body = r.read().decode("utf-8", errors="replace")
    assert r.status == 200, f"{path} returned {r.status}"
    assert "/login" not in r.geturl(), f"{path} redirected back to /login"
    assert "<title>" in body, f"{path} missing HTML title"
print(f"portal login + Overview/Mail Stream/Statistics OK on port {port}")
PY
}

IMAGE="${DOKIMASIA_IMAGE:-}"
if [[ -z "${IMAGE}" ]]; then
  IMAGE="dokimasia:verify-bootstrap-${RAND_ID}"
  BUILT_LOCAL_IMAGE="${IMAGE}"
  echo "[0/3] Building local runtime image ${IMAGE} from deploy/Dockerfile ..."
  docker build --target runtime -f "${ROOT_DIR}/deploy/Dockerfile" -t "${IMAGE}" "${ROOT_DIR}" >/dev/null
else
  echo "[0/3] Using provided image ${IMAGE}"
fi

# ---------------------------------------------------------------------------
# Phase 1: Option A — dokimasia.init_cli (--non-interactive under umask 0077)
# ---------------------------------------------------------------------------
echo "[1/3] Verifying Option A (dokimasia.init_cli + Compose + portal login) ..."
DIR_A="${SANDBOX}/opt-a"
stage_repo_skeleton "${DIR_A}"
chmod 700 "${DIR_A}/config"
PORT_A="$(free_port)"

INIT_JSON="$(
  cd "${DIR_A}" && (
    umask 0077
    PYTHONPATH="${DIR_A}" python3 -m dokimasia.init_cli --non-interactive
  )
)"

PW_A="$(python3 -c 'import json, sys; d = json.loads(sys.stdin.read()); assert d.get("ok") is True and d.get("generated_portal_password") is True and d.get("portal_password"), f"Defect 3 regression: {d}"; print(d["portal_password"])' <<< "${INIT_JSON}")"

assert_mode "${DIR_A}/.env" "600"
assert_mode "${DIR_A}/config" "755"
assert_mode "${DIR_A}/config/mailboxes" "755"
assert_mode "${DIR_A}/config/instance.toml" "644"
assert_mode "${DIR_A}/config/mailboxes/primary.toml" "644"

python3 - "${DIR_A}/.env" <<'PY'
import os, pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = []
for line in p.read_text(encoding="utf-8").splitlines(keepends=True):
    if line.startswith("DOKIMASIA_IMAP_PW_PRIMARY="):
        lines.append("DOKIMASIA_IMAP_PW_PRIMARY=dummy-imap-app-password\n")
    elif line.startswith("OPENAI_API_KEY="):
        lines.append("OPENAI_API_KEY=dummy-llm-api-key\n")
    else:
        lines.append(line)
p.write_text("".join(lines), encoding="utf-8")
os.chmod(p, 0o600)
PY
assert_mode "${DIR_A}/.env" "600"
HASH_A="$(grep '^DOKIMASIA_PORTAL_PW_ADMIN=' "${DIR_A}/.env" | cut -d= -f2-)"
if [[ "${HASH_A}" == *'$'* ]]; then
  echo "FAIL: generated hash contains unescaped \$: ${HASH_A}" >&2
  exit 1
fi

# Check projection before container creation without emitting rendered secrets.
(cd "${DIR_A}" && docker compose -p "${PROJ_A}" config --format json |
  PYTHONPATH="${DIR_A}" python3 -m dokimasia.service_env --check)

UP_ERR_A="${SANDBOX}/up-a.stderr"
if ! (cd "${DIR_A}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_A}" \
  docker compose -p "${PROJ_A}" up -d 2>"${UP_ERR_A}"); then
  echo "FAIL: Option A docker compose up -d failed:" >&2
  cat "${UP_ERR_A}" >&2 || true
  (cd "${DIR_A}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_A}" docker compose -p "${PROJ_A}" ps -a) >&2 || true
  (cd "${DIR_A}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_A}" docker compose -p "${PROJ_A}" logs --tail=40) >&2 || true
  exit 1
fi
if grep -qi "variable is not set" "${UP_ERR_A}"; then
  echo "FAIL: Compose emitted variable-interpolation warning:" >&2
  cat "${UP_ERR_A}" >&2
  exit 1
fi

wait_for_healthz "${PORT_A}" "${DIR_A}" "${PROJ_A}"
wait_for_service_healthy "${PROJ_A}-postgres-1"
wait_for_service_healthy "${PROJ_A}-portal-1"

# Confirm zero PermissionError across services (Defect 1 regression check)
LOGS_A="$(cd "${DIR_A}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_A}" \
  docker compose -p "${PROJ_A}" logs dokimasia ops portal)"
if grep -Eiq "PermissionError|Permission denied: '/config" <<< "${LOGS_A}"; then
  echo "FAIL: Defect 1 regression — container hit PermissionError reading /config" >&2
  exit 1
fi

# Confirm dokimasia stays running (fail-closed on dummy imap.example.com)
DK_STATUS_A="$(docker inspect --format '{{.State.Status}}' "${PROJ_A}-dokimasia-1")"
if [[ "${DK_STATUS_A}" != "running" ]]; then
  echo "FAIL: dokimasia container status is ${DK_STATUS_A}, expected running" >&2
  docker logs --tail=40 "${PROJ_A}-dokimasia-1" >&2
  exit 1
fi

# Confirm container env matches generated hash verbatim (Defect 2 regression check)
CONT_HASH_A="$(docker exec "${PROJ_A}-portal-1" python -c "import os; print(os.environ['DOKIMASIA_PORTAL_PW_ADMIN'])")"
if [[ "${CONT_HASH_A}" != "${HASH_A}" ]]; then
  echo "FAIL: Defect 2 regression — portal env hash mismatch (expected ${HASH_A}, got ${CONT_HASH_A})" >&2
  exit 1
fi

verify_portal_login "${PORT_A}" "${PW_A}"

(cd "${DIR_A}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_A}" \
  docker compose -p "${PROJ_A}" down -v >/dev/null 2>&1)

# ---------------------------------------------------------------------------
# Phase 2: 20 consecutive hash generations through Compose + docker run --env-file
# ---------------------------------------------------------------------------
echo "[2/3] Verifying 20 consecutive scrypt hashes through Compose (.env + DOKIMASIA_PORTAL_ENV_FILE) and docker run --env-file ..."
DIR_20="${SANDBOX}/hash20"
stage_repo_skeleton "${DIR_20}"
cp "${DIR_20}/.env.example" "${DIR_20}/.env"
chmod 600 "${DIR_20}/.env"

SAW_ALPHA_SALT=0
SAW_ALPHA_DK=0
for idx in $(seq 1 20); do
  PW_I="bootstrap-test-pw-${idx}"
  HASH_I="$(printf '%s\n' "${PW_I}" | PYTHONPATH="${DIR_20}" python3 -m dokimasia.decision_access --hash-password)"
  python3 - "${HASH_I}" <<'PY'
import sys
h = sys.argv[1]
parts = h.split(":")
assert "$" not in h, f"unexpected $ in {h}"
assert [len(s) for s in parts] == [6, 5, 1, 1, 32, 64], f"unexpected segment lengths: {parts}"
PY
  SALT_FIRST="$(python3 -c 'import sys; print(sys.argv[1].split(":")[4][0])' "${HASH_I}")"
  DK_FIRST="$(python3 -c 'import sys; print(sys.argv[1].split(":")[5][0])' "${HASH_I}")"
  [[ "${SALT_FIRST}" =~ [a-f] ]] && SAW_ALPHA_SALT=1
  [[ "${DK_FIRST}" =~ [a-f] ]] && SAW_ALPHA_DK=1

  printf 'DOKIMASIA_PORTAL_PW_ADMIN=%s\n' "${HASH_I}" > "${DIR_20}/.env.portal"
  chmod 600 "${DIR_20}/.env.portal"

  ERR_20="${SANDBOX}/compose20.stderr"
  if ! CONT_HASH_I="$(
    cd "${DIR_20}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_ENV_FILE=".env.portal" \
      docker compose -p "${PROJ_20}" run --rm --no-deps --entrypoint python portal \
      -c "import os; from dokimasia.decision_access import verify_password; h=os.environ['DOKIMASIA_PORTAL_PW_ADMIN']; assert verify_password('${PW_I}', h); print(h)" \
      2>"${ERR_20}"
  )"; then
    echo "FAIL: Compose run failed on generation ${idx}:" >&2
    cat "${ERR_20}" >&2 || true
    exit 1
  fi
  if grep -qi "variable is not set" "${ERR_20}"; then
    echo "FAIL: Compose warned on generation ${idx}:" >&2
    cat "${ERR_20}" >&2
    exit 1
  fi
  if [[ "${CONT_HASH_I}" != "${HASH_I}" ]]; then
    echo "FAIL: generation ${idx} mismatch (expected ${HASH_I}, got ${CONT_HASH_I})" >&2
    exit 1
  fi
  if [[ "${idx}" -eq 1 || "${idx}" -eq 20 ]]; then
    RUN_HASH_I="$(docker run --rm --env-file "${DIR_20}/.env.portal" --entrypoint python "${IMAGE}" \
      -c "import os; from dokimasia.decision_access import verify_password; h=os.environ['DOKIMASIA_PORTAL_PW_ADMIN']; assert verify_password('${PW_I}', h); print(h)")"
    if [[ "${RUN_HASH_I}" != "${HASH_I}" ]]; then
      echo "FAIL: docker run --env-file mismatch on generation ${idx}" >&2
      exit 1
    fi
  fi
done
echo "20/20 consecutive container hashes matched verbatim (alpha_salt=${SAW_ALPHA_SALT}, alpha_dk=${SAW_ALPHA_DK})"
(cd "${DIR_20}" && DOKIMASIA_IMAGE="${IMAGE}" docker compose -p "${PROJ_20}" down -v >/dev/null 2>&1) || true

# ---------------------------------------------------------------------------
# Phase 3: Option B — manual template setup + DOKIMASIA_PORTAL_ENV_FILE=.env.portal
# ---------------------------------------------------------------------------
echo "[3/3] Verifying Option B (manual setup + DOKIMASIA_PORTAL_ENV_FILE=.env.portal + portal login) ..."
DIR_B="${SANDBOX}/opt-b"
stage_repo_skeleton "${DIR_B}"
PORT_B="$(free_port)"
PW_B="manual-option-b-pw-${RAND_ID}"

(
  cd "${DIR_B}"
  mkdir -p config/mailboxes && chmod 755 config config/mailboxes
  cp .env.example .env && chmod 600 .env
  cp config/instance.example.toml config/instance.toml && chmod 644 config/instance.toml
  cp config/mailbox.example.toml config/mailboxes/primary.toml && chmod 644 config/mailboxes/primary.toml
)

PG_PW_B="$(openssl rand -hex 24)"
CARDS_PW_B="$(openssl rand -hex 24)"
CARD_SEC_B="$(openssl rand -hex 32)"
HASH_B="$(printf '%s\n' "${PW_B}" | PYTHONPATH="${DIR_B}" python3 -m dokimasia.decision_access --hash-password)"

cat > "${DIR_B}/.env" <<EOF
PGDATABASE=dokimasia
PGUSER=dokimasia
POSTGRES_PASSWORD=${PG_PW_B}
PGPASSWORD=${PG_PW_B}
DOKIMASIA_CARDS_PGPASSWORD=${CARDS_PW_B}
DOKIMASIA_CARD_SECRET=${CARD_SEC_B}
DOKIMASIA_PORTAL_PW_ADMIN=${HASH_B}
OPENAI_API_KEY=dummy-llm-api-key
DOKIMASIA_IMAP_PW_PRIMARY=dummy-imap-app-password
DOKIMASIA_PORTAL_ENV_FILE=.env.portal
EOF
chmod 600 "${DIR_B}/.env"

cat > "${DIR_B}/.env.portal" <<EOF
DOKIMASIA_CARDS_PGPASSWORD=${CARDS_PW_B}
DOKIMASIA_CARD_SECRET=${CARD_SEC_B}
DOKIMASIA_PORTAL_PW_ADMIN=${HASH_B}
EOF
chmod 600 "${DIR_B}/.env.portal"

UP_ERR_B="${SANDBOX}/up-b.stderr"
if ! (cd "${DIR_B}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_B}" \
  docker compose -p "${PROJ_B}" up -d 2>"${UP_ERR_B}"); then
  echo "FAIL: Option B docker compose up -d failed:" >&2
  cat "${UP_ERR_B}" >&2 || true
  (cd "${DIR_B}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_B}" docker compose -p "${PROJ_B}" ps -a) >&2 || true
  (cd "${DIR_B}" && DOKIMASIA_IMAGE="${IMAGE}" DOKIMASIA_PORTAL_PORT="${PORT_B}" docker compose -p "${PROJ_B}" logs --tail=40) >&2 || true
  exit 1
fi
if grep -qi "variable is not set" "${UP_ERR_B}"; then
  echo "FAIL: Option B Compose emitted variable-interpolation warning:" >&2
  cat "${UP_ERR_B}" >&2
  exit 1
fi

wait_for_healthz "${PORT_B}" "${DIR_B}" "${PROJ_B}"
wait_for_service_healthy "${PROJ_B}-postgres-1"
wait_for_service_healthy "${PROJ_B}-portal-1"

# Confirm DOKIMASIA_PORTAL_ENV_FILE kept writer PGPASSWORD out of portal container
PORTAL_HAS_PGPW="$(docker exec "${PROJ_B}-portal-1" python -c "import os; print('YES' if os.environ.get('PGPASSWORD') else 'NO')")"
if [[ "${PORTAL_HAS_PGPW}" != "NO" ]]; then
  echo "FAIL: writer PGPASSWORD leaked into portal despite DOKIMASIA_PORTAL_ENV_FILE=.env.portal" >&2
  exit 1
fi

CONT_HASH_B="$(docker exec "${PROJ_B}-portal-1" python -c "import os; print(os.environ['DOKIMASIA_PORTAL_PW_ADMIN'])")"
if [[ "${CONT_HASH_B}" != "${HASH_B}" ]]; then
  echo "FAIL: Option B portal env hash mismatch" >&2
  exit 1
fi

verify_portal_login "${PORT_B}" "${PW_B}"

echo "ALL BOOTSTRAP CHECKS PASSED (Option A, 20-gen Compose/env-file, Option B + .env.portal)"
