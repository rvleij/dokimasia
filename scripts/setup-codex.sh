#!/usr/bin/env bash
# Prepare one Dokimasia worktree on the Linux Codex image. No live services needed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

for tool in /usr/bin/python3 uv docker bwrap tesseract; do
    command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 1; }
done
docker info >/dev/null

if [[ ! -x .venv/bin/python ]]; then
    uv venv --no-cache --python /usr/bin/python3 .venv
fi
if [[ ! .venv/bin/python -ef /usr/bin/python3 ]]; then
    echo "Use a clean worktree or a .venv linked to /usr/bin/python3" >&2
    exit 1
fi

# The default home cache may be read-only in a cloud task.
export UV_CACHE_DIR="${UV_CACHE_DIR:-$PWD/.venv/.uv-cache}"
uv pip install --python .venv/bin/python --require-hashes --no-deps --only-binary :all: \
    -r requirements/extractor.txt -r requirements/ci.txt
# Development wheel avoids needing libpq headers. Leave production requirements intact.
driver=$(sed -n 's/^psycopg2==\([0-9.]*\).*/\1/p' requirements/runtime.txt)
uv pip install --python .venv/bin/python --only-binary :all: "psycopg2-binary==$driver" ruff==0.17.8

# Bubblewrap mounts /usr but cannot see a worktree's interpreter path.
export PYTHONPATH="$(.venv/bin/python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
/usr/bin/python3 -c 'import coverage, psycopg2, pymupdf, pyzbar.pyzbar'
.venv/bin/ruff --version

# Reuse the runner's pinned image and honor its local image override.
image=$(/usr/bin/python3 -c 'import runpy; print(runpy.run_path("scripts/test_disposable_pg.py")["PG_IMAGE"])')
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
printf 'Ready. In each Bash shell run:\nexport PYTHONPATH=%q PATH="/usr/bin:$PATH"\n' "$PYTHONPATH"
