#!/usr/bin/env bash
# Isolated real restore. No live DB, secrets, production mounts or network.
# Usage: deploy/restore_test.sh [dump] [evidence-dir]
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
backup_dir=${DOKIMASIA_BACKUP_DIR:-/var/backups/dokimasia}
dump=${1:-}
if [[ -z "$dump" ]]; then
  shopt -s nullglob
  dumps=("$backup_dir"/dokimasia-*.dump)
  ((${#dumps[@]})) || { printf 'No dump in %s\n' "$backup_dir" >&2; exit 1; }
  dump=${dumps[${#dumps[@]}-1]}
fi
evidence=${2:-"$here/restore-evidence-$(date +%Y%m%d-%H%M%S)-$$"}
exec python3 "$here/restore_test.py" "$dump" --evidence-dir "$evidence"
