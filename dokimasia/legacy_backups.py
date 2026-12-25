"""Standard-library-only quarantine shared by the host upgrade and backup CLI."""
from __future__ import annotations

import os
from pathlib import Path
import secrets
import shutil
import stat


class BackupError(RuntimeError):
    """Raised when backup creation, verification, quarantine, or restore fails."""


def quarantine_legacy_backups(legacy_dir: Path, quarantine_dir: Path) -> dict:
    """Copy regular files privately across volumes before removing the legacy copy."""
    if legacy_dir.is_symlink() or quarantine_dir.is_symlink():
        raise BackupError("backup directories must not be symlinks")
    if not legacy_dir.exists():
        return {"ok": True, "moved": [], "skipped": []}
    if not legacy_dir.is_dir() or legacy_dir.resolve() == quarantine_dir.resolve():
        raise BackupError("invalid legacy backup directory")
    quarantine_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(quarantine_dir, 0o700)
    moved, skipped = [], []
    for item in sorted(legacy_dir.iterdir()):
        if item.is_symlink() or not item.is_file():
            skipped.append(item.name)
            continue
        dest = quarantine_dir / item.name
        if dest.is_symlink():
            raise BackupError("quarantine destination must not be a symlink")
        if dest.exists():
            dest = quarantine_dir / f"{secrets.token_hex(8)}-{item.name}"
        with os.fdopen(os.open(item, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                               | getattr(os, "O_NONBLOCK", 0)), "rb") as src:
            info = os.fstat(src.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise BackupError("unsafe legacy backup file")
            with dest.open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
            if not os.path.samestat(info, item.lstat()):
                raise BackupError("legacy backup changed during quarantine")
            item.unlink()
        moved.append(dest.name)
    return {"ok": True, "moved": moved, "skipped": skipped, "quarantine_dir": str(quarantine_dir)}
