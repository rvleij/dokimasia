"""Run from the checkout root with DOKIMASIA_IMAGE set to the locally built runtime."""
import argparse
import datetime
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

OPS_JOBS = ("digest",)
WORKER_JOBS = ("baseline", "profile-backfill")
JOBS = OPS_JOBS + WORKER_JOBS
OVERLAY = """
networks:
  worker_egress:
    internal: true
services:
  fixture:
    image: ${DOKIMASIA_IMAGE}
    entrypoint: [python, -B, /fixture/server.py]
    networks:
      worker_egress:
        aliases: [fixture.test]
    environment:
      POPULATED: "{populated}"
    volumes: ["./fixture:/fixture:ro"]
    read_only: true
    cap_drop: [ALL]
    healthcheck:
      test: ["CMD", "python", "-c", "import socket; socket.create_connection(('localhost', 8080), 2)"]
      interval: 2s
      timeout: 5s
      retries: 20
  dokimasia:
    depends_on:
      fixture:
        condition: service_healthy
    environment:
      SSL_CERT_FILE: /fixture-ca.pem
    volumes: ["./fixture/ca.pem:/fixture-ca.pem:ro"]
  ops:
    depends_on:
      fixture:
        condition: service_healthy
    environment:
      SSL_CERT_FILE: /fixture-ca.pem
    volumes: ["./fixture/ca.pem:/fixture-ca.pem:ro"]
"""


def portal(base, password):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    form = client.open(base + "/login", timeout=10).read().decode()
    token = re.search('name="csrf" value="([^"]+)"', form)[1]
    data = urllib.parse.urlencode(dict(username="admin", password=password, csrf=token)).encode()
    client.open(urllib.request.Request(base + "/login", data, {"Origin": base, "Referer": base + "/login"}),
                timeout=10).close()
    for page in ("", "mailstroom", "onderzocht", "leren", "statistiek", "status"):
        with client.open(base + ("/?weergave=" + page if page else "/"), timeout=15) as response:
            if "/login" in response.url or response.status != 200 or b"<title>" not in response.read():
                raise RuntimeError(f"portal authentication or view failed: {page}")


def jobs_complete(jobs, started=0, expected_jobs=JOBS):
    ready = True
    for name in expected_jobs:
        job = jobs.get(name, {})
        if job.get("returncode", 0):
            raise RuntimeError(f"{name} exited {job['returncode']}")
        if (job.get("returncode") != 0 or job.get("running_since")
                or not job.get("success_at") or job["success_at"] < started
                or job["success_at"] != job.get("finished_at")):
            ready = False
    return ready


def run_install(root, image, mask, ref):
    project = "dkfresh" + secrets.token_hex(6)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("DOKIMASIA_", "COMPOSE_", "PG", "POSTGRES_", "OPENAI_", "PYTHONPATH"))}
    env.update(DOKIMASIA_IMAGE=image, DOKIMASIA_PORTAL_PORT="0")

    def run(*cmd, **kwargs):
        return subprocess.run(cmd, check=True, capture_output=True, text=True, env=env, cwd=root,
                              timeout=300, **kwargs).stdout.strip()

    def compose(*cmd, **kwargs):
        return run("docker", "compose", "-p", project, "-f", "compose.yaml", "-f", "fixture.yaml", *cmd, **kwargs)

    def query(sql):
        return compose("exec", "-T", "postgres", "psql", "-XAt", "-U", "dokimasia", "-d", "dokimasia",
                       "-v", "ON_ERROR_STOP=1", "-c", sql)

    # Recreate Git files under the requested mask BEFORE running the installer.
    archive = subprocess.check_output(["git", "archive", ref])
    subprocess.run(["tar", "-xf", "-", "--no-same-permissions"], cwd=root, input=archive, umask=mask, check=True)
    for hook in (root / "deploy/initdb").glob("*.sql"):
        if hook.stat().st_mode & 0o777 != 0o666 & ~mask:
            raise RuntimeError("incorrect pre-install hook mode")
    # Keep the real scheduler in its digest window, away from local midnight.
    hour = datetime.datetime.now(datetime.timezone.utc).hour
    zone = f"Etc/GMT{hour - 12:+d}" if hour != 12 else "UTC"
    result = run(sys.executable, "-m", "dokimasia.init_cli", "--non-interactive", "--timezone", zone,
                 "--email", "new@example.invalid", "--imap-host", "fixture.test", "--imap-port", "1993",
                 "--authserv-id", "mx.example.invalid", "--llm-base-url", "http://fixture.test:8080/v1", umask=mask)
    password = json.loads(result)["portal_password"]
    dotenv = root / ".env"
    if dotenv.stat().st_mode & 0o777 != 0o600:
        raise RuntimeError("insecure .env")
    settings = dotenv.read_text()
    for name, value in (("DOKIMASIA_IMAP_PW_PRIMARY", "synthetic-imap"), ("OPENAI_API_KEY", "synthetic-model")):
        settings, count = re.subn("^" + name + "=.*", name + "=" + value, settings, flags=re.MULTILINE)
        if count != 1:
            raise RuntimeError("missing wizard setting " + name)
    dotenv.write_text(settings)
    populated = int(mask == 0o077)
    (root / "fixture.yaml").write_text(OVERLAY.replace("{populated}", str(populated)))
    fixture = root / "fixture"
    fixture.mkdir()
    shutil.copyfile(Path(__file__).with_name("quickstart_services.py"), fixture / "server.py")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=fixture.test", "-addext", "subjectAltName=DNS:fixture.test",
        "-keyout", "fixture/key.pem", "-out", "fixture/ca.pem")
    # Ephemeral test-only material inside the mode 0700 sandbox, readable by container UID 10001.
    fixture.chmod(0o755)
    for path in fixture.iterdir():
        path.chmod(0o644)
    image_id = run("docker", "image", "inspect", "-f", "{{.Id}}", image)
    print(f"Fresh project {project}, mask {mask:03o}, Archive items {populated}, image {image_id[:19]}", flush=True)

    started = time.time()

    def verify(previous_idle=0):
        healthy_since = None
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            ids = compose("ps", "-aq").splitlines()
            containers = json.loads(run("docker", "inspect", *ids))
            nodes = {item["Config"]["Labels"]["com.docker.compose.service"]: item for item in containers}
            if nodes["postgres"]["RestartCount"]:
                raise RuntimeError("postgres restarted during initialization")
            if any(nodes[name]["Image"] != image_id for name in ("migrate", "egress-proxy", "ops", "dokimasia", "portal")):
                raise RuntimeError("unexpected runtime image")
            migrate = nodes["migrate"]["State"]
            if migrate["Status"] != "exited" or migrate["ExitCode"] != 0:
                raise RuntimeError("migration did not complete successfully")
            ops_env = nodes["ops"]["Config"].get("Env") or []
            if any(e.startswith("DOKIMASIA_IMAP_PW_") for e in ops_env):
                raise RuntimeError("Option B regression: ops container received IMAP credentials")
            ops_jobs = json.loads(compose("exec", "-T", "ops", "python", "-c",
                                  "import json,pathlib; p=pathlib.Path('/state-ops/scheduler.json'); "
                                  "print(json.dumps(json.loads(p.read_text())['jobs'] if p.exists() else {}))"))
            worker_jobs = json.loads(compose("exec", "-T", "dokimasia", "python", "-c",
                                     "import json,pathlib; p=pathlib.Path('/state/worker-scheduler.json'); "
                                     "print(json.dumps(json.loads(p.read_text())['jobs'] if p.exists() else {}))"))
            health = {n: nodes[n]["State"]["Health"]["Status"] for n in ("postgres", "egress-proxy", "dokimasia", "ops", "portal")}
            if (jobs_complete(ops_jobs, started, OPS_JOBS)
                    and jobs_complete(worker_jobs, started, WORKER_JOBS)
                    and all(v == "healthy" for v in health.values())):
                events = compose("logs", "fixture")
                if "unexpected operation" in events:
                    raise RuntimeError("unexpected IMAP operation")
                if events.count("worker idle") > previous_idle:
                    if healthy_since is None:
                        healthy_since = time.monotonic()
                    elif time.monotonic() - healthy_since >= 10:
                        compose("exec", "-T", "ops", "python", "-m", "dokimasia.ops", "--healthcheck")
                        break
            else:
                healthy_since = None
            time.sleep(2)
        else:
            raise RuntimeError(
                f"timeout {health}, ops_jobs {[(n, ops_jobs.get(n, {}).get('returncode')) for n in OPS_JOBS]}, "
                f"worker_jobs {[(n, worker_jobs.get(n, {}).get('returncode')) for n in WORKER_JOBS]}"
            )
        base = "http://" + compose("port", "portal", "8793")
        portal(base, password)
        if query("SHOW search_path") != "dokimasia, public" or not query(
                "SELECT extversion FROM pg_extension WHERE extname='vector'"):
            raise RuntimeError("incomplete bootstrap")
        ledger = query("SELECT name,sha256 FROM dokimasia.schema_migration ORDER BY version")
        expected = [p.name + "|" + hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted((root / "deploy/sql").glob("[0-9][0-9][0-9]-*.sql"))]
        if not expected or ledger.splitlines() != expected:
            raise RuntimeError("migration ledger mismatch")
        cursors = query("SELECT folder,last_uid FROM dokimasia.cursor ORDER BY folder")
        if set(cursors.splitlines()) != {f"Archive|{populated}", "INBOX|0", "Sent|0"}:
            raise RuntimeError("missing or incorrect baseline progress")
        if query("SELECT count(*) FROM dokimasia.msg_copy") != str(populated):
            raise RuntimeError("unexpected message count")
        if populated and query("SELECT addr,in_n,out_n FROM dokimasia.rel_effective "
                               "WHERE mailbox='new@example.invalid'") != "sender@example.invalid|1|0":
            raise RuntimeError("incorrect sender history or stale inbound recipient after baseline rebuild")
        stamp = compose("exec", "-T", "ops", "cat", "/state-ops/alerts-watermark")
        if not float(stamp) > 0:
            raise RuntimeError("missing cutoff")
        return cursors, stamp

    try:
        try:
            compose("up", "-d")
        except subprocess.CalledProcessError as exc:
            print(compose("ps", "-a", "--format", "{{.Service}} {{.State}} {{.Health}} {{.ExitCode}}"))
            # Only show lifecycle errors, never container output, credentials or rendered config.
            for line in exc.stderr.splitlines():
                if project in line and ("failed" in line.lower() or "error" in line.lower()):
                    print(line[:220])
            raise
        initial = verify()
        print("First scheduled jobs, authenticated pages and database verified", flush=True)
        previous_idle = compose("logs", "fixture").count("worker idle")
        compose("up", "-d", "--force-recreate", "--no-deps", "dokimasia", "ops", "portal")
        if verify(previous_idle) != initial:
            raise RuntimeError("baseline or alert cutoff changed during recreation")
        print("Recreation verified", flush=True)
    finally:
        compose("down", "-v", "--remove-orphans")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--mask", choices=("022", "077"))
    args = parser.parse_args()
    for setting in ([args.mask] if args.mask else ["022", "077"]):
        with tempfile.TemporaryDirectory() as tmp:
            run_install(Path(tmp), os.environ["DOKIMASIA_IMAGE"], int(setting, 8), args.ref)
