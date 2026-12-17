#!/usr/bin/env python3
"""Fast, isolated disposable PostgreSQL test runner (NONRUNTIME).

Starts a network-isolated (`--network none`) pgvector/pgvector:0.8.7-pg17-trixie container with a
neutral name (`pg-disposable-<pid>`, never `dokimasia-*`) and non-durable test-only
settings (`fsync=off`, `synchronous_commit=off`, `full_page_writes=off`), pre-migrates a
template database once, clones per-worker databases, and executes test modules across a
dynamic work-stealing pool of persistent worker processes without touching live production.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import json
import os
from pathlib import Path
import queue
import re
import shutil
import site
import subprocess
import sys
import tempfile
import time
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
PG_IMAGE = os.environ.get(
    "DOKIMASIA_TEST_PG_IMAGE",
    "pgvector/pgvector:0.8.7-pg17-trixie@sha256:89947206f52eac3a9df9b663df7e76987cbdc623be6576b3a524953d568700d7",
)
# Test modules that mutate cluster-global PostgreSQL roles (e.g. ALTER ROLE dokimasia_cards LOGIN/NOLOGIN)
# and therefore must run serially after parallel workers complete.
SERIAL_TEST_NAMES = frozenset({"test_v1_release_bootstrap_pg.py"})
_PG_MARKER_RE = re.compile(r"DecisionFixture|DOKIMASIA_DECISIONS_TEST_SOCKET")
_HEAVY_SUBPROC_RE = re.compile(r"extract_sandboxed|pymupdf|tesseract|bwrap|attachment_text")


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


def default_jobs(target_count: int | None = None) -> int:
    if target_count is not None and target_count <= 1:
        return 1
    cpus = os.cpu_count() or 1
    auto = min(6, max(1, cpus))
    if target_count is not None:
        return max(1, min(auto, target_count))
    return auto


def is_serial_target(target: str) -> bool:
    norm = str(target or "").strip().replace("\\", "/")
    base = norm.rsplit("/", 1)[-1]
    if base in SERIAL_TEST_NAMES:
        return True
    for name in SERIAL_TEST_NAMES:
        stem = name.removesuffix(".py")
        if stem in norm.split("."):
            return True
    return False


def target_to_unittest_name(target: str, *, root: Path | None = None) -> str:
    raw = str(target or "").strip()
    norm = raw.replace("\\", "/")
    if norm.endswith(".py"):
        if root is not None and Path(raw).is_absolute():
            try:
                norm = Path(raw).resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                pass
        norm = norm[:-3]
        if norm.startswith("./"):
            norm = norm[2:]
        return norm.replace("/", ".")
    return norm


def discover_test_files(root: Path) -> list[str]:
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return []
    return sorted(f"tests/{p.name}" for p in tests_dir.glob("test_*.py") if p.is_file())


_SLOW_TEST_BOOST: dict[str, float] = {
    "test_integrity.py": 120000.0,
    "test_campaign_pg.py": 250000.0,
    "test_portal_review_learning_pg.py": 250000.0,
    "test_campaign_metadata.py": 220000.0,
    "test_signals.py": 220000.0,
    "test_decision_http.py": 200000.0,
    "test_release_train.py": 200000.0,
    "test_simple_deploy.py": 180000.0,
    "test_store_schema_startup.py": 180000.0,
    "test_relation_projection_v2.py": 180000.0,
}


def _target_weight(target: str, root: Path) -> float:
    path = Path(target) if Path(target).is_absolute() else (root / target)
    base = Path(str(target)).name
    boost = _SLOW_TEST_BOOST.get(base, 0.0)
    if not path.is_file():
        return 5000.0 + boost
    try:
        size = float(path.stat().st_size)
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 5000.0 + boost
    weight = size + 2000.0 + boost
    if _PG_MARKER_RE.search(text):
        weight = size * 2.5 + 15000.0 + boost
    if _HEAVY_SUBPROC_RE.search(text):
        weight += 120000.0
    return weight


def schedule_targets(targets: list[str], *, root: Path) -> tuple[list[str], list[str]]:
    """Separate role-mutating serial tests and order parallel targets heaviest-first."""
    parallel: list[str] = []
    serial: list[str] = []
    for t in targets:
        if is_serial_target(t):
            serial.append(t)
        else:
            parallel.append(t)
    parallel.sort(key=lambda t: (-_target_weight(t, root), t))
    return parallel, serial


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
            time.sleep(0.3)
            return
        time.sleep(0.3)
    raise TimeoutError(f"disposable PostgreSQL {container_name} did not become ready within {timeout_s}s")


_TEMPLATE_MARKER = "DOKIMASIA_TEMPLATE_JSON:"


def _init_template_and_worker_dbs(
    target_root: Path,
    sock_dir: Path,
    worker_dbs: list[str],
    env: dict[str, str],
    *,
    dsn_dbs: list[str] | None = None,
    schema_test_db: str | None = None,
) -> str:
    """Migrate `decisions_test` once, compute its schema fingerprint, and clone worker/DSN DBs."""
    extra_dbs = [db for db in worker_dbs if db != "decisions_test"]
    extra_dsn_dbs = list(dsn_dbs or ())
    if schema_test_db and schema_test_db not in extra_dsn_dbs:
        extra_dsn_dbs.append(schema_test_db)
    code = (
        "import json, sys\n"
        "import psycopg2\n"
        "from psycopg2 import sql as pgsql\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "sock = sys.argv[2]\n"
        "extra_dbs = json.loads(sys.argv[3])\n"
        "marker = sys.argv[4]\n"
        "extra_dsn_dbs = json.loads(sys.argv[5])\n"
        "from dokimasia import migrate\n"
        "from dokimasia.store import migrate_schema\n"
        "conn = psycopg2.connect(host=sock, dbname='decisions_test', user='postgres', options='-c search_path=dokimasia,public')\n"
        "conn.autocommit = True\n"
        "fp = ''\n"
        "try:\n"
        "    migrate.ensure_roles_and_schema(conn, allow_nologin_cards=True)\n"
        "    migrate_schema(conn, commit='test-baseline')\n"
        "    try:\n"
        "        from tests.test_decisions_pg import schema_fingerprint\n"
        "        with conn.cursor() as cur:\n"
        "            cur.execute('SET search_path = dokimasia, public')\n"
        "            fp = schema_fingerprint(cur)\n"
        "    except Exception:\n"
        "        fp = ''\n"
        "finally:\n"
        "    conn.close()\n"
        "if extra_dbs or extra_dsn_dbs:\n"
        "    admin = psycopg2.connect(host=sock, dbname='postgres', user='postgres')\n"
        "    admin.autocommit = True\n"
        "    try:\n"
        "        with admin.cursor() as cur:\n"
        "            for dbname in extra_dbs:\n"
        "                cur.execute(pgsql.SQL('CREATE DATABASE {} TEMPLATE decisions_test').format(pgsql.Identifier(dbname)))\n"
        "            if extra_dsn_dbs:\n"
        "                cur.execute('CREATE DATABASE dsn_template')\n"
        "        if extra_dsn_dbs:\n"
        "            tpl = psycopg2.connect(host=sock, dbname='dsn_template', user='postgres')\n"
        "            tpl.autocommit = True\n"
        "            try:\n"
        "                with tpl.cursor() as cur:\n"
        "                    cur.execute('CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public')\n"
        "            finally:\n"
        "                tpl.close()\n"
        "            with admin.cursor() as cur:\n"
        "                for dbname in extra_dsn_dbs:\n"
        "                    cur.execute(pgsql.SQL('CREATE DATABASE {} TEMPLATE dsn_template').format(pgsql.Identifier(dbname)))\n"
        "    finally:\n"
        "        admin.close()\n"
        "print(marker + json.dumps({'schema_fp': fp}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code, str(target_root), str(sock_dir), json.dumps(extra_dbs), _TEMPLATE_MARKER, json.dumps(extra_dsn_dbs)],
        cwd=target_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"failed to initialize disposable PG template database: {detail}")
    for line in reversed((proc.stdout or "").splitlines()):
        if line.startswith(_TEMPLATE_MARKER):
            payload = json.loads(line[len(_TEMPLATE_MARKER):])
            return str(payload.get("schema_fp") or "")
    return ""


def _worker_main(target_root: Path, result_fd: int, verbose: bool) -> int:
    """Persistent worker loop: reads test targets from stdin and writes JSON results to result_fd."""
    resolved_root = target_root.resolve()
    script_dir = str(Path(__file__).resolve().parent)
    if resolved_root != ROOT.resolve():
        sys.path[:] = [p for p in sys.path if p != script_dir]
    root_str = str(resolved_root)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    loader = unittest.TestLoader()
    with os.fdopen(result_fd, "w", encoding="utf-8", buffering=1) as result_out:
        for raw_line in sys.stdin:
            target = raw_line.strip()
            if not target:
                continue
            os.chdir(resolved_root)
            name = target_to_unittest_name(target, root=resolved_root)
            buf = io.StringIO()
            t0 = time.monotonic()
            ok = False
            tests_run = 0
            skipped = 0
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                    try:
                        suite = loader.loadTestsFromName(name)
                    except unittest.SkipTest as skip_exc:
                        buf.write(f"SKIPPED ({name}): {skip_exc}\n")
                        ok = True
                        skipped = 1
                    else:
                        runner = unittest.TextTestRunner(stream=buf, verbosity=2 if verbose else 1)
                        res = runner.run(suite)
                        ok = bool(res.wasSuccessful())
                        tests_run = int(res.testsRun)
                        skipped = len(getattr(res, "skipped", ()))
            except BaseException as exc:
                if isinstance(exc, KeyboardInterrupt):
                    raise
                buf.write(traceback.format_exc())
                ok = False
            elapsed = time.monotonic() - t0
            payload = {
                "target": target,
                "ok": ok,
                "tests": tests_run,
                "skipped": skipped,
                "elapsed": round(elapsed, 3),
                "output": buf.getvalue() if (not ok or verbose) else "",
            }
            result_out.write(json.dumps(payload) + "\n")
            result_out.flush()
    return 0


def _run_pool_worker(
    worker_id: int,
    work_q: queue.Queue[str],
    *,
    dbname: str,
    sock_dir: Path,
    dsn_dbname: str,
    schema_test_db: str = "mg_schema_test",
    schema_fp: str,
    target_root: Path,
    base_env: dict[str, str],
    home_dir: Path,
    verbose: bool,
) -> list[dict]:
    env = dict(base_env)
    env["HOME"] = str(home_dir)
    env["DOKIMASIA_DECISIONS_TEST_DB"] = dbname
    env["DOKIMASIA_DSN"] = f"host={sock_dir} dbname={dsn_dbname} user=postgres"
    env["DOKIMASIA_SCHEMA_TEST_DSN"] = f"host={sock_dir} dbname={schema_test_db} user=postgres"
    if schema_fp:
        env["DOKIMASIA_DECISIONS_TEST_SCHEMA_FP"] = schema_fp
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--_worker",
        "--root", str(target_root),
    ]
    if verbose:
        cmd.append("-v")

    r_fd = w_fd = -1
    proc: subprocess.Popen[str] | None = None
    records: list[dict] = []
    # Use a temp file instead of stderr=PIPE so native C/subprocess writes to fd 2
    # can never fill the 64 KiB pipe buffer and deadlock the persistent worker.
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as err_file:
        try:
            r_fd, w_fd = os.pipe()
            os.set_inheritable(w_fd, True)
            proc = subprocess.Popen(
                [*cmd, "--_result-fd", str(w_fd)],
                cwd=target_root,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=err_file,
                text=True,
                bufsize=1,
                pass_fds=(w_fd,),
            )
            os.close(w_fd)
            w_fd = -1

            assert proc.stdin is not None
            with os.fdopen(r_fd, "r", encoding="utf-8") as result_in:
                r_fd = -1
                while True:
                    try:
                        target = work_q.get_nowait()
                    except queue.Empty:
                        break
                    proc.stdin.write(target + "\n")
                    proc.stdin.flush()
                    line = result_in.readline()
                    if not line:
                        err_file.flush()
                        err_file.seek(0)
                        err = err_file.read().strip()
                        records.append({
                            "worker": worker_id,
                            "target": target,
                            "ok": False,
                            "tests": 0,
                            "skipped": 0,
                            "elapsed": 0.0,
                            "output": f"worker-{worker_id} exited unexpectedly while running {target}\n{err}",
                        })
                        break
                    rec = json.loads(line)
                    rec["worker"] = worker_id
                    records.append(rec)
                    if not rec["ok"] or float(rec["elapsed"]) >= 3.0 or verbose:
                        lbl = "serial" if worker_id < 0 else f"w{worker_id}"
                        st = "OK" if rec["ok"] else "FAIL"
                        print(
                            f"[test_disposable_pg] {lbl} {st} {rec['target']} "
                            f"({rec['tests']} tests, {rec['elapsed']:.1f}s)",
                            flush=True,
                        )
        finally:
            if w_fd >= 0:
                os.close(w_fd)
            if r_fd >= 0:
                os.close(r_fd)
            if proc is not None:
                if proc.stdin is not None:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
    return records


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run Dokimasia unittest suite on fast disposable --network none PG.")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    ap.add_argument(
        "-j", "--jobs", type=int, default=0,
        help="Parallel worker count (0 = auto based on CPU cores; 1 = serial)",
    )
    ap.add_argument("--root", type=Path, default=ROOT, help="Checkout/archive root to test (default: repo root)")
    ap.add_argument("--_worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--_result-fd", type=int, default=-1, help=argparse.SUPPRESS)
    ap.add_argument("targets", nargs="*", help="Optional specific test modules/files (defaults to full discovery)")
    args = ap.parse_args(argv)

    target_root = args.root.resolve()
    if args._worker:
        if args._result_fd < 0:
            raise ValueError("--_result-fd is required with --_worker")
        return _worker_main(target_root, args._result_fd, args.verbose)

    explicit_targets = list(args.targets)
    all_targets = explicit_targets if explicit_targets else discover_test_files(target_root)
    if args.jobs < 0:
        raise ValueError("--jobs must be >= 0")
    jobs = args.jobs if args.jobs > 0 else default_jobs(len(all_targets) if explicit_targets else None)

    cname = f"pg-disposable-{os.getpid()}"
    # DecisionFixture requires the socket directory to live under target_root.parent.
    sock_dir = Path(tempfile.mkdtemp(prefix=".pg-sock-", dir=target_root.parent))
    fake_home_root = Path(tempfile.mkdtemp(prefix="dokimasia-test-home-"))
    os.chmod(sock_dir, 0o777)

    t0 = time.monotonic()
    started = False
    try:
        subprocess.run(build_docker_run_cmd(cname, sock_dir), check=True, stdout=subprocess.DEVNULL)
        started = True
        _wait_pg_ready(cname)

        base_env = dict(os.environ)
        usite = site.getusersitepackages()
        existing_pp = base_env.get("PYTHONPATH", "")
        base_env["PYTHONPATH"] = f"{usite}:{existing_pp}" if existing_pp else usite
        base_env["DOKIMASIA_DECISIONS_TEST_SOCKET"] = str(sock_dir)
        for key in (
            "DOKIMASIA_DSN",
            "DOKIMASIA_PG_DSN",
            "DOKIMASIA_SCHEMA_TEST_DSN",
            "DOKIMASIA_DECISIONS_TEST_DB",
            "DOKIMASIA_DECISIONS_TEST_SCHEMA_FP",
        ):
            base_env.pop(key, None)

        if jobs == 1 or len(all_targets) <= 1:
            t_tpl = time.monotonic()
            schema_fp = _init_template_and_worker_dbs(
                target_root,
                sock_dir,
                ["decisions_test"],
                base_env,
                dsn_dbs=["dsn_test_w0"],
                schema_test_db="mg_schema_test",
            )
            tpl_elapsed = time.monotonic() - t_tpl

            env = dict(base_env)
            env["HOME"] = str(fake_home_root)
            env["DOKIMASIA_DECISIONS_TEST_DB"] = "decisions_test"
            env["DOKIMASIA_DSN"] = f"host={sock_dir} dbname=dsn_test_w0 user=postgres"
            env["DOKIMASIA_SCHEMA_TEST_DSN"] = f"host={sock_dir} dbname=mg_schema_test user=postgres"
            if schema_fp:
                env["DOKIMASIA_DECISIONS_TEST_SCHEMA_FP"] = schema_fp
            cmd = [sys.executable, "-m", "unittest"]
            if explicit_targets:
                if args.verbose:
                    cmd.append("-v")
                cmd.extend(explicit_targets)
            else:
                cmd.extend(["discover", "-s", "tests", "-p", "test_*.py"])
                if args.verbose:
                    cmd.append("-v")
            proc = subprocess.run(cmd, cwd=target_root, env=env)
            elapsed = time.monotonic() - t0
            print(
                f"[test_disposable_pg] finished rc={proc.returncode} in {elapsed:.1f}s "
                f"(serial, template={tpl_elapsed:.1f}s)",
                flush=True,
            )
            return int(proc.returncode)

        parallel_targets, serial_targets = schedule_targets(all_targets, root=target_root)
        worker_n = max(1, min(jobs, len(parallel_targets))) if parallel_targets else 1
        worker_dbs = ["decisions_test"] + [f"decisions_test_w{i}" for i in range(1, worker_n)]
        dsn_dbs = [f"dsn_test_w{i}" for i in range(worker_n)]

        t_tpl = time.monotonic()
        schema_fp = _init_template_and_worker_dbs(
            target_root,
            sock_dir,
            worker_dbs,
            base_env,
            dsn_dbs=dsn_dbs,
            schema_test_db="mg_schema_test",
        )
        tpl_elapsed = time.monotonic() - t_tpl

        all_records: list[dict] = []
        if parallel_targets:
            work_q: queue.Queue[str] = queue.Queue()
            for t in parallel_targets:
                work_q.put(t)
            with ThreadPoolExecutor(max_workers=worker_n) as pool:
                futs = []
                for idx in range(worker_n):
                    home_dir = fake_home_root / f"w{idx}"
                    home_dir.mkdir(parents=True, exist_ok=True)
                    futs.append(
                        pool.submit(
                            _run_pool_worker,
                            idx,
                            work_q,
                            dbname=worker_dbs[idx],
                            sock_dir=sock_dir,
                            dsn_dbname=dsn_dbs[idx],
                            schema_fp=schema_fp,
                            target_root=target_root,
                            base_env=base_env,
                            home_dir=home_dir,
                            verbose=args.verbose,
                        )
                    )
                for fut in futs:
                    all_records.extend(fut.result())

        if serial_targets:
            serial_q: queue.Queue[str] = queue.Queue()
            for t in serial_targets:
                serial_q.put(t)
            home_dir = fake_home_root / "serial"
            home_dir.mkdir(parents=True, exist_ok=True)
            all_records.extend(
                _run_pool_worker(
                    -1,
                    serial_q,
                    dbname=worker_dbs[0],
                    sock_dir=sock_dir,
                    dsn_dbname=dsn_dbs[0],
                    schema_fp=schema_fp,
                    target_root=target_root,
                    base_env=base_env,
                    home_dir=home_dir,
                    verbose=args.verbose,
                )
            )

        failures = [r for r in all_records if not r["ok"]]
        total_tests = sum(int(r["tests"]) for r in all_records)
        total_skipped = sum(int(r["skipped"]) for r in all_records)
        by_worker: dict[int, list[dict]] = {}
        for rec in all_records:
            by_worker.setdefault(int(rec["worker"]), []).append(rec)

        for wid in sorted(by_worker):
            recs = by_worker[wid]
            lbl = "serial" if wid < 0 else f"worker-{wid}"
            w_tests = sum(int(r["tests"]) for r in recs)
            w_time = sum(float(r["elapsed"]) for r in recs)
            w_fail = sum(1 for r in recs if not r["ok"])
            state = "OK" if w_fail == 0 else f"FAILED({w_fail} file(s))"
            print(
                f"[test_disposable_pg] {lbl}: {state} "
                f"({w_tests} tests across {len(recs)} files, cpu_wall={w_time:.1f}s)",
                flush=True,
            )

        if args.verbose:
            for rec in all_records:
                if rec["output"].strip():
                    print(f"--- {rec['target']} ({rec['elapsed']:.2f}s) ---\n{rec['output']}", flush=True)
        for rec in failures:
            print(f"=== FAILED: {rec['target']} ({rec['elapsed']:.2f}s) ===", file=sys.stderr, flush=True)
            if rec["output"].strip():
                print(rec["output"], file=sys.stderr, flush=True)

        slowest = sorted(all_records, key=lambda r: -float(r["elapsed"]))[:5]
        slow_str = ", ".join(f"{Path(r['target']).name}:{r['elapsed']:.1f}s" for r in slowest)
        rc = 1 if failures else 0
        elapsed = time.monotonic() - t0
        print(
            f"[test_disposable_pg] finished rc={rc} ({total_tests} tests, {total_skipped} skipped, "
            f"{worker_n} parallel workers + {len(serial_targets)} serial file(s), "
            f"template={tpl_elapsed:.1f}s, slowest=[{slow_str}]) in {elapsed:.1f}s",
            flush=True,
        )
        return rc
    finally:
        if started:
            subprocess.run(["docker", "stop", "-t", "2", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        shutil.rmtree(fake_home_root, ignore_errors=True)
        shutil.rmtree(sock_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
