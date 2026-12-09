#!/usr/bin/env python3
"""Fast, isolated disposable PostgreSQL test runner (NONRUNTIME).

Starts a network-isolated (`--network none`) pgvector/pgvector:0.8.7-pg17-trixie container with a
neutral name (`pg-disposable-<pid>`, never `dokimasia-*`) and non-durable test-only
settings (`fsync=off`, `synchronous_commit=off`, `full_page_writes=off`) so DDL-heavy
PG test classes run 5-8x faster without touching or disturbing live production.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import site
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PG_IMAGE = os.environ.get(
    "DOKIMASIA_TEST_PG_IMAGE",
    "pgvector/pgvector:0.8.7-pg17-trixie@sha256:89947206f52eac3a9df9b663df7e76987cbdc623be6576b3a524953d568700d7",
)


def build_docker_run_cmd(container_name: str, sock_dir: Path, image: str = PG_IMAGE) -> list[str]:
    if container_name.startswith("dokimasia"):
        raise ValueError("disposable PG container must never start with 'dokimasia' (triggers live integrity)")
    return [
        "docker", "run", "-d", "--rm",
        "--name", container_name,
        "--network", "none",
        "--tmpfs", "/var/lib/postgresql/data:rw,noexec,nosuid,size=1g",
        "-e", "POSTGRES_USER=postgres",
        "-e", "POSTGRES_DB=decisions_test",
        "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
        "-v", f"{sock_dir}:/var/run/postgresql",
        image,
        "-c", "fsync=off",
        "-c", "synchronous_commit=off",
        "-c", "full_page_writes=off",
        "-c", "max_connections=200",
    ]


def _wait_pg_ready(container_name: str, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    init_done = False
    while time.monotonic() < deadline:
        if not init_done:
            logs = subprocess.run(
                ["docker", "logs", container_name],
                capture_output=True, text=True, check=False,
            )
            if "PostgreSQL init process complete" in (logs.stdout + logs.stderr):
                init_done = True
            else:
                time.sleep(0.3)
                continue
        probe = subprocess.run(
            ["docker", "exec", container_name, "pg_isready", "-h", "/var/run/postgresql",
             "-U", "postgres", "-d", "decisions_test"],
            capture_output=True, text=True, check=False,
        )
        if probe.returncode == 0:
            time.sleep(0.5)
            return
        time.sleep(0.3)
    raise TimeoutError(f"disposable PostgreSQL {container_name} did not become ready within {timeout_s}s")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run Dokimasia unittest suite on fast disposable --network none PG.")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    ap.add_argument("--root", type=Path, default=ROOT, help="Checkout/archive root to test (default: repo root)")
    ap.add_argument("targets", nargs="*", help="Optional specific test modules/files (defaults to full discovery)")
    args = ap.parse_args(argv)

    target_root = args.root.resolve()
    cname = f"pg-disposable-{os.getpid()}"
    # DecisionFixture requires the socket directory to live under target_root.parent.
    sock_dir = Path(tempfile.mkdtemp(prefix=".pg-sock-", dir=target_root.parent))
    fake_home = Path(tempfile.mkdtemp(prefix="mg-test-home-"))
    os.chmod(sock_dir, 0o777)

    t0 = time.monotonic()
    started = False
    try:
        subprocess.run(build_docker_run_cmd(cname, sock_dir), check=True, stdout=subprocess.DEVNULL)
        started = True
        _wait_pg_ready(cname)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        usite = site.getusersitepackages()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{usite}:{existing_pp}" if existing_pp else usite
        env["DOKIMASIA_DECISIONS_TEST_SOCKET"] = str(sock_dir)
        for key in ("DOKIMASIA_DSN", "DOKIMASIA_PG_DSN"):
            env.pop(key, None)

        cmd = [sys.executable, "-m", "unittest"]
        if args.targets:
            if args.verbose:
                cmd.append("-v")
            cmd.extend(args.targets)
        else:
            cmd.extend(["discover", "-s", "tests", "-p", "test_*.py"])
            if args.verbose:
                cmd.append("-v")

        proc = subprocess.run(cmd, cwd=target_root, env=env)
        elapsed = time.monotonic() - t0
        print(f"[test_disposable_pg] finished rc={proc.returncode} in {elapsed:.1f}s", flush=True)
        return int(proc.returncode)
    finally:
        if started:
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        shutil.rmtree(fake_home, ignore_errors=True)
        shutil.rmtree(sock_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
