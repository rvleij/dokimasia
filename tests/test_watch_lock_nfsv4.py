"""Regression tests for NFSv4-compatible watch.lock exclusive locking ('r+')."""
from __future__ import annotations

import ast
import errno
import fcntl
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from dokimasia import auto_update as au

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _strict_nfsv4_flock():
    """Simulate Linux NFSv4 (local_lock=none): LOCK_EX on O_RDONLY raises EBADF."""
    real_flock = fcntl.flock

    def wrapped(fd, operation):
        raw_fd = fd.fileno() if hasattr(fd, "fileno") else int(fd)
        if (operation & fcntl.LOCK_EX) and (fcntl.fcntl(raw_fd, fcntl.F_GETFL) & os.O_ACCMODE) == os.O_RDONLY:
            raise OSError(errno.EBADF, "Bad file descriptor")
        return real_flock(fd, operation)

    return wrapped


def _has_readonly_exclusive_flock(tree: ast.AST) -> list[int]:
    """Return line numbers of `with ...open('r') ...: ... flock(..., LOCK_EX)` blocks."""
    bad: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.With):
            continue
        opens_readonly = any(
            isinstance(item.context_expr, ast.Call)
            and isinstance(item.context_expr.func, ast.Attribute)
            and item.context_expr.func.attr == "open"
            and item.context_expr.args
            and isinstance(item.context_expr.args[0], ast.Constant)
            and item.context_expr.args[0].value == "r"
            for item in node.items
        )
        if not opens_readonly:
            continue
        for inner in ast.walk(node):
            if (
                isinstance(inner, ast.Call)
                and isinstance(inner.func, ast.Attribute)
                and inner.func.attr == "flock"
                and len(inner.args) >= 2
                and any(
                    isinstance(a, ast.Attribute) and a.attr == "LOCK_EX"
                    for a in ast.walk(inner.args[1])
                )
            ):
                bad.append(inner.lineno)
    return bad


class TestWatchLockNfsv4(unittest.TestCase):
    def test_auto_update_watch_lock_check_works_under_nfsv4_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            lock_path = run_dir / "watch.lock"
            with (
                mock.patch.dict(os.environ, {"DOKIMASIA_WATCH_RUN": str(run_dir)}),
                mock.patch("dokimasia.auto_update.fcntl.flock", side_effect=_strict_nfsv4_flock()),
            ):
                # Missing lockfile is allowed and must not be created.
                au._check_watch_lock_free()
                self.assertFalse(lock_path.exists())

                # Unlocked existing lockfile succeeds under strict NFSv4 LOCK_EX.
                lock_path.touch()
                au._check_watch_lock_free()

                # Contended lockfile raises MisconfiguredError.
                with lock_path.open("r+") as holder:
                    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(au.MisconfiguredError):
                        au._check_watch_lock_free()

    def test_dokimasia_deploy_main_locking_under_nfsv4_semantics(self) -> None:
        mod = _load_script("dokimasia-deploy")
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            lock_path = run_dir / "watch.lock"
            with (
                mock.patch.object(mod.d, "RUN", run_dir),
                mock.patch.object(mod.d, "read_record", return_value={}),
                mock.patch.object(mod.d, "observe", return_value={}),
                mock.patch.object(mod.d, "differences", return_value=[]),
                mock.patch.object(mod, "verify_migrations_in_ops", return_value=[]),
                mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}),
                mock.patch.object(mod, "deploy") as mock_deploy,
                mock.patch.object(mod.fcntl, "flock", side_effect=_strict_nfsv4_flock()),
            ):
                # Missing watch.lock fails closed without creating it.
                with mock.patch.object(sys, "argv", ["dokimasia-deploy.py", "deploy", "--tag", "dokimasia:t1"]):
                    err = io.StringIO()
                    with mock.patch("sys.stderr", err):
                        self.assertEqual(mod.main(), 1)
                self.assertFalse(lock_path.exists())
                mock_deploy.assert_not_called()

                # Read-only watch.lock still works for `verify` (LOCK_SH).
                lock_path.touch()
                lock_path.chmod(0o444)
                try:
                    with mock.patch.object(sys, "argv", ["dokimasia-deploy.py", "verify"]):
                        out = io.StringIO()
                        with mock.patch("sys.stdout", out):
                            self.assertEqual(mod.main(), 0)
                    self.assertIn('"failures": []', out.getvalue())

                    # Exclusive `deploy` works on writable watch.lock via 'r+'.
                    lock_path.chmod(0o600)
                    with mock.patch.object(sys, "argv", ["dokimasia-deploy.py", "deploy", "--tag", "dokimasia:t1"]):
                        self.assertEqual(mod.main(), 0)
                    mock_deploy.assert_called_once()
                finally:
                    lock_path.chmod(0o600)

    def test_expected_state_and_release_fail_closed_and_lock_writable(self) -> None:
        exp_mod = _load_script("dokimasia-expected-state")
        rel_mod = _load_script("dokimasia-release")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_lock = root / "missing.lock"

            # expected-state refuses missing lockfile without creating it.
            argv = [
                "observe", "--unit", "ops", "--reason", "test",
                "--evidence", str(root / "ev.txt"), "--recorded-by", "tester",
                "--expect-image-id", "sha256:" + ("a" * 64),
                "--expect-container-id", "b" * 64,
            ]
            with (
                mock.patch.dict(os.environ, {"DOKIMASIA_DEPLOY_LOCK": str(missing_lock)}),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                self.assertEqual(exp_mod.main(argv), 1)
            self.assertFalse(missing_lock.exists())

            # expected-state acquires LOCK_EX via writable fd under strict NFSv4 wrapper.
            real_lock = root / "watch.lock"
            real_lock.touch()
            with (
                mock.patch.dict(os.environ, {"DOKIMASIA_DEPLOY_LOCK": str(real_lock)}),
                mock.patch.object(exp_mod.fcntl, "flock", side_effect=_strict_nfsv4_flock()),
                mock.patch.object(exp_mod.i, "Docker", side_effect=RuntimeError("stop-after-lock")),
                mock.patch("sys.stderr", io.StringIO()) as err,
            ):
                self.assertEqual(exp_mod.main(argv), 1)
            self.assertIn("stop-after-lock", err.getvalue())

            # dokimasia-release refuses missing lockfile and locks writable when present.
            run_dir = root / "rel_run"
            run_dir.mkdir()
            (run_dir / "watch-settings.json").write_text('{"new_image": "sha256:' + ("0" * 64) + '"}')
            plan_file = root / "plan.json"
            plan_file.write_text("{}")
            with (
                mock.patch.object(rel_mod, "RUN", run_dir),
                mock.patch.object(sys, "argv", ["dokimasia-release.py", "authorize", "--plan", str(plan_file)]),
            ):
                with self.assertRaises(FileNotFoundError):
                    rel_mod.main()
                self.assertFalse((run_dir / "watch.lock").exists())

                (run_dir / "watch.lock").touch()
                with (
                    mock.patch.object(rel_mod.fcntl, "flock", side_effect=_strict_nfsv4_flock()),
                    mock.patch.object(rel_mod, "image", side_effect=RuntimeError("stop-after-lock")),
                    mock.patch.dict(os.environ, {"DOKIMASIA_CONFIG_DIR": str(root / "cfg")}),
                    mock.patch("sys.argv", ["dokimasia-release.py", "authorize", "--plan", str(plan_file)]),
                ):
                    with self.assertRaises(KeyError):
                        rel_mod.main()

    def test_no_readonly_open_with_lock_ex_in_watch_lock_modules(self) -> None:
        targets = [
            ROOT / "dokimasia" / "auto_update.py",
            ROOT / "scripts" / "dokimasia-deploy.py",
            ROOT / "scripts" / "dokimasia-release.py",
            ROOT / "scripts" / "dokimasia-expected-state.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            self.assertEqual(_has_readonly_exclusive_flock(tree), [], msg=f"readonly LOCK_EX in {path}")
        deploy_mod = _load_script("dokimasia-deploy")
        migrate_tree = ast.parse(deploy_mod.MIGRATE_OWNER, filename="MIGRATE_OWNER")
        self.assertEqual(_has_readonly_exclusive_flock(migrate_tree), [], msg="readonly LOCK_EX in MIGRATE_OWNER")


if __name__ == "__main__":
    unittest.main()
