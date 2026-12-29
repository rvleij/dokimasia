#!/usr/bin/env python3
"""Standardized Dokimasia release-train CLI (NONRUNTIME).

Enforces the exact Dokimasia release order and traps:
  build           -> clean `git archive <ref>` + 7 MANIFEST_* args + revision/version labels + non-root checks
  build-extractor -> clean `git archive <ref>` + EXTRACTOR_SOURCE_SHA label + offline sandbox check
  pull            -> pull prebuilt attested GHCR app image + verify 7 MANIFEST_* & revision labels + non-root checks -> tag locally
  pull-extractor  -> pull prebuilt attested GHCR extractor image + verify EXTRACTOR_SOURCE_SHA & revision -> tag locally
  release         -> build (or --pull-image) app (+ extractor if changed) BEFORE touching main (opt-in --run-tests)
                     -> ff-only (or audited --allow-history-switch) main -> deploy -> migrate -> verify -> integrity -> proof
  proof           -> read-only Close-Out Proof block for the live deployment
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(os.environ.get("DOKIMASIA_ROOT", Path(__file__).resolve().parents[1])).resolve()
CONFIG_DIR = Path(os.environ.get("DOKIMASIA_CONFIG_DIR", "/config"))
DEPLOYED_JSON = CONFIG_DIR / "deployed.json"
DEFAULT_REGISTRY_PREFIX = os.environ.get("DOKIMASIA_GHCR_PREFIX", "ghcr.io/rvleij")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
DAEMONS = ("primary",)


def _active_daemons(*, cwd: Path = ROOT) -> tuple[str, ...]:
    inst_path = os.environ.get("DOKIMASIA_INSTANCE_CONFIG", "").strip()
    cand = Path(inst_path) if inst_path else (CONFIG_DIR / "instance.toml")
    if cand.is_file():
        script_root = str(Path(__file__).resolve().parents[1])
        for p in (script_root, str(cwd)):
            if p not in sys.path:
                sys.path.insert(0, p)
        from dokimasia.instance import load_instance
        return load_instance(cand).mailbox_labels
    return DAEMONS


def _run(cmd: list[str], *, cwd: Path = ROOT, capture: bool = False, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=capture, check=check, env=env)


def _git_sha(ref: str, *, cwd: Path = ROOT) -> str:
    return _run(["git", "rev-parse", ref], cwd=cwd, capture=True).stdout.strip()


def _extract_archive(ref: str, *, cwd: Path = ROOT) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="mg-archive-"))
    try:
        arch = subprocess.Popen(["git", "archive", ref], cwd=cwd, stdout=subprocess.PIPE)
        assert arch.stdout is not None
        subprocess.run(["tar", "-x", "-C", str(tmp)], stdin=arch.stdout, check=True)
        arch.stdout.close()
        if arch.wait() != 0:
            raise RuntimeError(f"git archive {ref} failed")
        return tmp
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _archive_version(tmp: Path) -> str:
    """Read dokimasia.__version__ from an extracted archive directory."""
    code = "import sys; sys.path.insert(0, sys.argv[1]); import dokimasia; print(getattr(dokimasia, '__version__', ''))"
    proc = _run([sys.executable, "-c", code, str(tmp)], cwd=tmp, capture=True, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def compute_archive_manifest(ref: str, *, cwd: Path = ROOT) -> tuple[str, dict[str, str], Path]:
    """Extract clean git archive of `ref` to a temp dir and compute all 7 MANIFEST_* values."""
    tmp = _extract_archive(ref, cwd=cwd)
    try:
        code = (
            "import json, sys; sys.path.insert(0, sys.argv[1]); "
            "from dokimasia.integrity import build_manifest, manifest_sha; "
            "b = build_manifest(sys.argv[1]); "
            "out = {'MANIFEST_SHA': manifest_sha(b)}; "
            "[out.__setitem__('MANIFEST_' + c.upper(), b['components'][c]['sha']) "
            "for c in ('daemon','plumbing','health','cards','status','watchdog')]; "
            "print(json.dumps(out))"
        )
        raw = _run([sys.executable, "-c", code, str(tmp)], cwd=tmp, capture=True).stdout
        args = json.loads(raw)
        return args["MANIFEST_SHA"], args, tmp
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def compute_extractor_source_sha(ref: str, *, cwd: Path = ROOT) -> tuple[str, Path]:
    """Extract clean git archive of `ref` and compute attested EXTRACTOR_SOURCE_SHA."""
    tmp = _extract_archive(ref, cwd=cwd)
    try:
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from dokimasia.integrity import EXTRACTOR_FILES, file_manifest, manifest_sha; "
            "print(manifest_sha(file_manifest(sys.argv[1], EXTRACTOR_FILES)))"
        )
        sha = _run([sys.executable, "-c", code, str(tmp)], cwd=tmp, capture=True).stdout.strip()
        return sha, tmp
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def default_tag(sha: str) -> str:
    day = dt.datetime.now().strftime("%Y%m%d")
    return f"dokimasia:deploy-{day}-{sha[:7]}"


def default_extractor_tag(ext_sha: str) -> str:
    day = dt.datetime.now().strftime("%Y%m%d")
    return f"dokimasia:extractor-{day}-{ext_sha[:7]}"


def default_remote_image(sha: str, *, registry_prefix: str = DEFAULT_REGISTRY_PREFIX) -> str:
    return f"{registry_prefix.rstrip('/')}/dokimasia-attested:sha-{sha}"


def default_remote_extractor_image(sha: str, *, registry_prefix: str = DEFAULT_REGISTRY_PREFIX) -> str:
    return f"{registry_prefix.rstrip('/')}/dokimasia-extractor-attested:sha-{sha}"


def _inspect_image(img_ref: str) -> tuple[str, dict[str, str]]:
    raw = _run(["docker", "image", "inspect", img_ref], capture=True).stdout
    data = json.loads(raw)[0]
    img_id = str(data.get("Id") or "")
    if not IMAGE_ID_RE.fullmatch(img_id):
        raise RuntimeError(f"invalid Docker image ID for {img_ref!r}: {img_id!r}")
    labels = dict((data.get("Config") or {}).get("Labels") or {})
    return img_id, labels


def _extract_image_app(img_id: str) -> Path:
    """Copy `/app` out of an immutable image ID without executing any code inside it."""
    dest = Path(tempfile.mkdtemp(prefix="mg-img-verify-"))
    cid = ""
    try:
        cid = _run(["docker", "create", "--entrypoint", "/bin/true", img_id], capture=True).stdout.strip()
        if not cid:
            raise RuntimeError(f"failed to create inspection container for {img_id}")
        _run(["docker", "cp", f"{cid}:/app/.", str(dest)], capture=True)
        return dest
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    finally:
        if cid:
            _run(["docker", "rm", "-f", cid], capture=True, check=False)


def _verify_extracted_app_contents(extracted: Path, margs: dict[str, str], *, archive_dir: Path) -> None:
    """Verify `/app/build-manifest.json` and every component file on the host against clean `git archive`."""
    code = "\n".join([
        "import json, os, stat, sys",
        "from pathlib import Path",
        "sys.path.insert(0, sys.argv[1])",
        "from dokimasia.integrity import build_manifest, manifest_sha, read_json, validate_bundle",
        "root = Path(sys.argv[2])",
        "expected = json.loads(sys.argv[3])",
        "bm = root / 'build-manifest.json'",
        "st = os.lstat(bm)",
        "assert stat.S_ISREG(st.st_mode), 'build-manifest.json is not a regular file'",
        "assert (st.st_mode & 0o777) == 0o444, f'build-manifest.json mode {oct(st.st_mode & 0o777)} != 0o444'",
        "baked = validate_bundle(read_json(bm))",
        "assert manifest_sha(baked) == expected['MANIFEST_SHA'], 'baked build-manifest.json SHA mismatch'",
        "actual = build_manifest(root)",
        "assert manifest_sha(actual) == expected['MANIFEST_SHA'], 'extracted /app manifest SHA mismatch'",
        "for comp in ('daemon', 'plumbing', 'health', 'cards', 'status', 'watchdog'):",
        "    assert actual['components'][comp]['sha'] == expected['MANIFEST_' + comp.upper()], f'component {comp} SHA mismatch'",
        "print('host_app_verified')",
    ])
    proc = _run([sys.executable, "-c", code, str(archive_dir), str(extracted), json.dumps(margs)], capture=True, check=False)
    if proc.returncode != 0 or proc.stdout.strip() != "host_app_verified":
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"host-side /app content verification failed: {detail}")


def _verify_extracted_extractor_contents(extracted: Path, ext_sha: str, *, archive_dir: Path) -> None:
    """Verify extracted extractor source files on the host against clean `git archive`."""
    code = "\n".join([
        "import sys",
        "sys.path.insert(0, sys.argv[1])",
        "from dokimasia.integrity import EXTRACTOR_FILES, file_manifest, manifest_sha",
        "actual = manifest_sha(file_manifest(sys.argv[2], EXTRACTOR_FILES))",
        "assert actual == sys.argv[3], f'extracted extractor SHA {actual} != {sys.argv[3]}'",
        "print('host_extractor_verified')",
    ])
    proc = _run([sys.executable, "-c", code, str(archive_dir), str(extracted), ext_sha], capture=True, check=False)
    if proc.returncode != 0 or proc.stdout.strip() != "host_extractor_verified":
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"host-side extractor content verification failed: {detail}")


def _verify_attested_app_image(img_id: str, sha: str, margs: dict[str, str], *, archive_dir: Path) -> str:
    """Verify exact revision, all 7 manifest labels, host-side /app bytes, and hardened UID 10001 runtime."""
    resolved_id, labels = _inspect_image(img_id)
    expected_labels = {
        "org.opencontainers.image.revision": sha,
        "org.dokimasia.build.manifest_sha": margs["MANIFEST_SHA"],
        **{
            f"org.dokimasia.manifest.{comp}": margs[f"MANIFEST_{comp.upper()}"]
            for comp in ("daemon", "plumbing", "health", "cards", "status", "watchdog")
        },
    }
    mismatches = [
        f"{k}: got {labels.get(k)!r} != expected {v!r}"
        for k, v in expected_labels.items()
        if labels.get(k) != v
    ]
    if mismatches:
        raise RuntimeError(
            f"attested app image verification failed for {resolved_id}: " + "; ".join(mismatches)
        )

    extracted = _extract_image_app(resolved_id)
    try:
        _verify_extracted_app_contents(extracted, margs, archive_dir=archive_dir)
    finally:
        shutil.rmtree(extracted, ignore_errors=True)

    hardened = [
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--user", "10001:10001",
    ]
    read_out = _run([
        *hardened, "--entrypoint", "sh", resolved_id,
        "-c", "head -c 20 /app/dokimasia/actions.py >/dev/null && echo readable",
    ], capture=True).stdout.strip()
    if read_out != "readable":
        raise RuntimeError(f"non-root readability check failed: {read_out!r}")

    _run([
        *hardened, "--entrypoint", "python", resolved_id,
        "-m", "unittest", "tests/test_release_image_contract.py",
    ])
    return resolved_id


def _verify_attested_extractor_image(
    img_id: str,
    ext_sha: str,
    *,
    expected_rev: str | None = None,
    archive_dir: Path,
) -> str:
    """Verify extractor source manifest label, optional revision, host-side /app bytes, and hardened UID 10001 imports."""
    resolved_id, labels = _inspect_image(img_id)
    lbl = labels.get("org.dokimasia.extractor.source_sha", "")
    if lbl != ext_sha:
        raise RuntimeError(f"extractor source_sha label mismatch: {lbl!r} != {ext_sha!r}")
    if expected_rev is not None:
        rev = labels.get("org.opencontainers.image.revision", "")
        if rev != expected_rev:
            raise RuntimeError(f"extractor revision label mismatch: {rev!r} != {expected_rev!r}")

    extracted = _extract_image_app(resolved_id)
    try:
        _verify_extracted_extractor_contents(extracted, ext_sha, archive_dir=archive_dir)
    finally:
        shutil.rmtree(extracted, ignore_errors=True)

    read_out = _run([
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--user", "10001:10001", "--entrypoint", "python", resolved_id,
        "-c", "import dokimasia.bills, dokimasia.attachment_server; print('extractor_ok')",
    ], capture=True).stdout.strip()
    if read_out != "extractor_ok":
        raise RuntimeError(f"extractor non-root import check failed: {read_out!r}")
    return resolved_id


def _live_extractor_state() -> tuple[bool, str]:
    """Return (container_present, org.dokimasia.extractor.source_sha label)."""
    proc = _run(
        ["docker", "inspect", "-f", "{{.Image}}", "dokimasia-attachment-extractor"],
        capture=True, check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return False, ""
    img = proc.stdout.strip()
    lbl = _run(
        ["docker", "image", "inspect", "-f", '{{index .Config.Labels "org.dokimasia.extractor.source_sha"}}', img],
        capture=True, check=False,
    )
    val = lbl.stdout.strip() if lbl.returncode == 0 else ""
    if val == "<no value>":
        val = ""
    return True, val


def cmd_build(ref: str, tag: str | None = None, *, cwd: Path = ROOT) -> dict:
    sha = _git_sha(ref, cwd=cwd)
    img_tag = tag or default_tag(sha)
    msha, margs, tmp = compute_archive_manifest(sha, cwd=cwd)
    try:
        ver = _archive_version(tmp)
        build_cmd = ["docker", "build", "--pull", "-q", "--target", "attested", "-f", str(tmp / "deploy/Dockerfile")]
        build_cmd.extend(["--build-arg", f"BUILD_REVISION={sha}"])
        for k, v in sorted(margs.items()):
            build_cmd.extend(["--build-arg", f"{k}={v}"])
        build_cmd.extend(["--label", f"org.opencontainers.image.revision={sha}"])
        if ver:
            build_cmd.extend(["--label", f"org.opencontainers.image.version={ver}"])
        build_cmd.extend(["-t", img_tag, str(tmp)])
        _run(build_cmd, cwd=tmp, capture=True)
        built_id, _ = _inspect_image(img_tag)
        img_id = _verify_attested_app_image(built_id, sha, margs, archive_dir=tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    info = {"sha": sha, "tag": img_tag, "image_id": img_id, "manifest_sha": msha}
    print(json.dumps({"event": "built_and_verified", **info}, sort_keys=True), flush=True)
    return info


def cmd_build_extractor(ref: str, tag: str | None = None, *, cwd: Path = ROOT) -> dict:
    sha = _git_sha(ref, cwd=cwd)
    ext_sha, tmp = compute_extractor_source_sha(sha, cwd=cwd)
    img_tag = tag or default_extractor_tag(ext_sha)
    try:
        ver = _archive_version(tmp)
        build_cmd = [
            "docker", "build", "--pull", "-q", "--target", "attested",
            "-f", str(tmp / "deploy/Dockerfile.extractor"),
            "--build-arg", f"EXTRACTOR_SOURCE_SHA={ext_sha}",
            "--label", f"org.opencontainers.image.revision={sha}",
        ]
        if ver:
            build_cmd.extend(["--label", f"org.opencontainers.image.version={ver}"])
        build_cmd.extend(["-t", img_tag, str(tmp)])
        _run(build_cmd, cwd=tmp, capture=True)
        built_id, _ = _inspect_image(img_tag)
        img_id = _verify_attested_extractor_image(built_id, ext_sha, expected_rev=sha, archive_dir=tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    info = {"sha": sha, "tag": img_tag, "image_id": img_id, "extractor_source_sha": ext_sha}
    print(json.dumps({"event": "extractor_built_and_verified", **info}, sort_keys=True), flush=True)
    return info


def cmd_pull(
    ref: str,
    tag: str | None = None,
    *,
    image_ref: str | None = None,
    registry_prefix: str = DEFAULT_REGISTRY_PREFIX,
    cwd: Path = ROOT,
) -> dict:
    """Pull a prebuilt attested GHCR app image, verify its immutable image ID & `/app` bytes against `git archive <ref>`, and tag locally."""
    sha = _git_sha(ref, cwd=cwd)
    img_tag = tag or default_tag(sha)
    msha, margs, tmp = compute_archive_manifest(sha, cwd=cwd)
    try:
        remote_ref = image_ref or default_remote_image(sha, registry_prefix=registry_prefix)
        pull_proc = _run(["docker", "pull", remote_ref], capture=True, check=False)
        if pull_proc.returncode != 0:
            raise RuntimeError(
                f"failed to pull attested image {remote_ref} (wait for GHCR Publish Container Images workflow or omit --pull-image to build locally)"
            )

        pulled_id, _ = _inspect_image(remote_ref)
        img_id = _verify_attested_app_image(pulled_id, sha, margs, archive_dir=tmp)
        _run(["docker", "tag", img_id, img_tag])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    info = {
        "sha": sha,
        "tag": img_tag,
        "image_id": img_id,
        "manifest_sha": msha,
        "pulled_from": remote_ref,
    }
    print(json.dumps({"event": "pulled_and_verified", **info}, sort_keys=True), flush=True)
    return info


def cmd_pull_extractor(
    ref: str,
    tag: str | None = None,
    *,
    image_ref: str | None = None,
    registry_prefix: str = DEFAULT_REGISTRY_PREFIX,
    cwd: Path = ROOT,
) -> dict:
    """Pull a prebuilt attested GHCR extractor image, verify its immutable image ID & `/app` bytes against `git archive <ref>`, and tag locally."""
    sha = _git_sha(ref, cwd=cwd)
    ext_sha, tmp = compute_extractor_source_sha(sha, cwd=cwd)
    img_tag = tag or default_extractor_tag(ext_sha)
    try:
        remote_ref = image_ref or default_remote_extractor_image(sha, registry_prefix=registry_prefix)
        pull_proc = _run(["docker", "pull", remote_ref], capture=True, check=False)
        if pull_proc.returncode != 0:
            raise RuntimeError(
                f"failed to pull attested extractor image {remote_ref} (wait for GHCR Publish Container Images workflow or omit --pull-image to build locally)"
            )

        pulled_id, _ = _inspect_image(remote_ref)
        img_id = _verify_attested_extractor_image(pulled_id, ext_sha, expected_rev=sha, archive_dir=tmp)
        _run(["docker", "tag", img_id, img_tag])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    info = {
        "sha": sha,
        "tag": img_tag,
        "image_id": img_id,
        "extractor_source_sha": ext_sha,
        "pulled_from": remote_ref,
    }
    print(json.dumps({"event": "extractor_pulled_and_verified", **info}, sort_keys=True), flush=True)
    return info


def _deploy_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("DOKIMASIA_CONFIG_DIR", str(CONFIG_DIR))
    inst = CONFIG_DIR / "instance.toml"
    if inst.is_file() and not env.get("DOKIMASIA_INSTANCE_CONFIG", "").strip():
        env["DOKIMASIA_INSTANCE_CONFIG"] = str(inst)
    return env


def _clean_untracked_overlap(target_sha: str, *, cwd: Path = ROOT) -> None:
    """Remove untracked working-tree files/symlinks tracked in `target_sha` so reset succeeds cleanly."""
    untracked = set(_run(["git", "ls-files", "--others", "--exclude-standard"], cwd=cwd, capture=True).stdout.splitlines())
    if not untracked:
        return
    tracked_target = set(_run(["git", "ls-tree", "-r", "--name-only", target_sha], cwd=cwd, capture=True).stdout.splitlines())
    root_resolved = cwd.resolve()
    for rel in sorted(untracked & tracked_target):
        raw = cwd / rel
        if not raw.parent.resolve().is_relative_to(root_resolved):
            continue
        if raw.is_symlink() or raw.is_file():
            raw.unlink()


_PROOF_REGCLASS_OBJECTS = (
    "dokimasia.public_threat_host",
    "dokimasia.public_threat_url_hash",
    "dokimasia.public_feed_sync",
    "dokimasia.public_tactic_memory",
    "dokimasia.sender_infra",
    "dokimasia.mailbox_profile",
    "dokimasia.decision_mail_explanation",
    "dokimasia.portal_mail_stream",
    "dokimasia.portal_tactic_memory",
    "dokimasia.portal_behavior_readiness",
    "dokimasia.portal_decision_mailclient_state",
    "dokimasia.portal_payment_anchor_candidate",
    "dokimasia.portal_payment_anchors",
    "dokimasia.portal_link_host_candidate",
    "dokimasia.portal_trusted_link_hosts",
    "dokimasia.portal_sister_domain_candidate",
    "dokimasia.portal_trusted_sister_domains",
)

_PROOF_PG_SQL = (
    "BEGIN READ ONLY; "
    "SET LOCAL statement_timeout=10000; "
    "SELECT json_build_object("
    "'migrations', COALESCE(("
    "SELECT json_agg(json_build_array(version, left(commit, 10)) ORDER BY version) "
    "FROM dokimasia.schema_migration"
    "), '[]'::json), "
    "'regclass', json_build_object("
    + ", ".join(f"'{obj}', to_regclass('{obj}')::text" for obj in _PROOF_REGCLASS_OBJECTS)
    + "), "
    "'counts', json_build_object("
    "'public_threat_host_active', COALESCE(("
    "SELECT json_agg(json_build_array(feed, cnt) ORDER BY feed) "
    "FROM (SELECT feed, count(*)::int AS cnt FROM dokimasia.public_threat_host WHERE active GROUP BY feed) s"
    "), '[]'::json), "
    "'public_threat_url_hash_active', COALESCE(("
    "SELECT json_agg(json_build_array(feed, cnt) ORDER BY feed) "
    "FROM (SELECT feed, count(*)::int AS cnt FROM dokimasia.public_threat_url_hash WHERE active GROUP BY feed) s"
    "), '[]'::json), "
    "'public_feed_sync', COALESCE(("
    "SELECT json_agg(json_build_array(feed, item_count, status) ORDER BY feed) "
    "FROM dokimasia.public_feed_sync"
    "), '[]'::json), "
    "'public_tactic_memory_active', COALESCE(("
    "SELECT json_agg(json_build_array(cnt)) "
    "FROM (SELECT count(*)::int AS cnt FROM dokimasia.public_tactic_memory WHERE active) s"
    "), '[]'::json), "
    "'sender_infra', COALESCE(("
    "SELECT json_agg(json_build_array(cnt, total_n)) "
    "FROM (SELECT count(*)::int AS cnt, coalesce(sum(n), 0)::bigint AS total_n FROM dokimasia.sender_infra) s"
    "), '[]'::json), "
    "'mailbox_profile', COALESCE(("
    "SELECT json_agg(json_build_array(mailbox, total_mails, coalesce(cold_rate::float, -1)) ORDER BY mailbox) "
    "FROM dokimasia.mailbox_profile"
    "), '[]'::json), "
    "'portal_mail_stream_verdicts', COALESCE(("
    "SELECT json_agg(json_build_array(verdict, cnt) ORDER BY verdict) "
    "FROM (SELECT verdict, count(*)::int AS cnt FROM dokimasia.portal_mail_stream GROUP BY verdict) s"
    "), '[]'::json)"
    ")"
    ")::text; "
    "ROLLBACK;"
)


def _proof_ops_instance() -> dict:
    """Read redacted InstanceConfig summary inside dokimasia-ops (zero DB credentials)."""
    ops_code = """
import json
from dokimasia import instance
out = {'explicit_instance': instance.has_explicit_instance()}
if out['explicit_instance']:
    inst = instance.current_instance()
    out['instance_summary'] = {
        'language': inst.instance.language,
        'timezone': inst.instance.timezone,
        'auth_mode': inst.portal.auth_mode,
        'notify_backend': inst.notifications.backend,
        'mailboxes': list(inst.mailbox_labels),
    }
print(json.dumps(out))
"""
    raw = _run(["docker", "exec", "dokimasia-ops", "python3", "-c", ops_code], capture=True).stdout
    return json.loads(raw)


def _proof_pg_summary() -> dict:
    """Read migration ledger, regclass presence, and aggregate counts via operator-side read-only psql."""
    raw = _run(
        [
            "docker", "exec", "dokimasia-postgres", "psql",
            "-X", "-U", "dokimasia", "-d", "dokimasia",
            "-v", "ON_ERROR_STOP=1", "-Atqc", _PROOF_PG_SQL,
        ],
        capture=True,
    ).stdout.strip()
    return json.loads(raw)


def cmd_proof(*, cwd: Path = ROOT) -> int:
    sha = _git_sha("main", cwd=cwd)
    deployed = json.loads(DEPLOYED_JSON.read_text())
    tag = deployed["tag"]
    img_id = _run(["docker", "inspect", "-f", "{{.Id}}", tag], capture=True).stdout.strip()
    rev_lbl = _run(["docker", "inspect", "-f", '{{index .Config.Labels "org.opencontainers.image.revision"}}', tag], capture=True).stdout.strip()
    msha_lbl = _run(["docker", "inspect", "-f", '{{index .Config.Labels "org.dokimasia.build.manifest_sha"}}', tag], capture=True).stdout.strip()
    arch_msha, _, tmp = compute_archive_manifest("main", cwd=cwd)
    shutil.rmtree(tmp, ignore_errors=True)

    env = _deploy_env()
    ver = _run([sys.executable, "scripts/dokimasia-deploy.py", "verify"], cwd=cwd, capture=True, check=False, env=env)
    integ_raw = _run(
        [sys.executable, "-m", "dokimasia.integrity", "check", "--dry-run", "--root", str(cwd)],
        cwd=cwd, capture=True, check=False, env=env,
    )
    integ = json.loads(integ_raw.stdout) if integ_raw.stdout.strip().startswith("{") else {"verdict": "error", "units": {}}
    units = {k: v.get("state") for k, v in sorted((integ.get("units") or {}).items())}

    daemons = _active_daemons(cwd=cwd)
    toml_modes = {}
    for u in daemons:
        p = CONFIG_DIR / f"{u}-pg.toml"
        mode_line = next(
            (ln.strip() for ln in p.read_text().splitlines()
             if "=" in ln and ln.split("=", 1)[0].strip() == "mode"),
            "missing",
        ) if p.exists() else "missing"
        toml_modes[u] = mode_line

    polls = {}
    for u in daemons:
        c = f"dokimasia-{u}"
        st = _run(["docker", "inspect", "-f", "{{.State.StartedAt}}", c], capture=True).stdout.strip()
        rc = _run(["docker", "inspect", "-f", "{{.RestartCount}}", c], capture=True).stdout.strip()
        logs = _run(["docker", "logs", "--since", st, c], capture=True, check=False)
        combined = (logs.stdout or "") + "\n" + (logs.stderr or "")
        ok_lines = [ln for ln in combined.splitlines() if "INFO dokimasia: ok " in ln]
        err_n = sum(1 for ln in combined.splitlines() if any(tok in ln for tok in ("ERROR", "Traceback", "CRITICAL")))
        polls[u] = {"started": st, "restarts": int(rc), "errors": err_n, "last_poll": ok_lines[-1] if ok_lines else ""}

    sql_files = sorted(
        f for f in _run(["git", "ls-tree", "--name-only", "main", "deploy/sql/"], cwd=cwd, capture=True).stdout.splitlines()
        if Path(f).name[:3].isdigit()
    )
    highest_sql = sql_files[-1] if sql_files else ""

    ops_info = _proof_ops_instance()
    pg = _proof_pg_summary()

    print("\n## Close-Out Proof")
    print(f"- **Commit (`main`)**: `{sha}`")
    print(f"- **Image**: `{tag}` (`{img_id}`)")
    print(f"- **Revision label == full SHA**: `{rev_lbl}` (`{'MATCH' if rev_lbl == sha else 'MISMATCH'}`)")
    print(f"- **Manifest label == clean `git archive main`**: `{msha_lbl}` (`{'MATCH' if msha_lbl == arch_msha else 'MISMATCH'}`)")
    print(f"- **`deployed.json`**: commit=`{deployed.get('commit')}` tag=`{deployed.get('tag')}` prev=`{deployed.get('previous_image_id')}` instance_config=`{str(deployed.get('instance_config') or '')[:12]}`")
    print(f"- **`InstanceConfig` in `ops`**: explicit=`{ops_info.get('explicit_instance')}` summary=`{ops_info.get('instance_summary')}`")
    print(f"- **`verify`**: exit=`{ver.returncode}` output=`{ver.stdout.strip()}`")
    print(f"- **`integrity check`**: verdict=`{integ.get('verdict')}` units=`{units}`")
    print("- **`*-pg.toml` modes**: " + "; ".join(f"{u}: `{m}`" for u, m in toml_modes.items()))
    print("- **Post-start daemon polls & errors**:")
    for u, info in polls.items():
        print(f"  - `dokimasia-{u}` started=`{info['started']}` restarts=`{info['restarts']}` errors=`{info['errors']}` poll=`{info['last_poll']}`")
    print(f"- **Migrations**: highest=`{highest_sql}` applied=`{pg['migrations']}`")
    print(f"- **`to_regclass`**: `{pg['regclass']}`")
    print(f"- **Feature data counts**: `{pg['counts']}`")
    return 0 if (ver.returncode == 0 and integ.get("verdict") == "ok" and rev_lbl == sha and msha_lbl == arch_msha) else 1


def cmd_release(
    branch: str,
    *,
    run_tests: bool = False,
    skip_tests: bool | None = None,
    tag: str | None = None,
    extractor_tag: str | None = None,
    pull_image: bool = False,
    registry_prefix: str = DEFAULT_REGISTRY_PREFIX,
    image_ref: str | None = None,
    extractor_image_ref: str | None = None,
    allow_history_switch: bool = False,
    cwd: Path = ROOT,
) -> int:
    if skip_tests is not None:
        if run_tests and skip_tests:
            raise ValueError("cannot set both run_tests=True and skip_tests=True")
        run_tests = run_tests or (not skip_tests)
    if (image_ref or extractor_image_ref) and not pull_image:
        raise ValueError("--image-ref and --extractor-image-ref require --pull-image")

    cur_branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd, capture=True).stdout.strip()
    if cur_branch != "main":
        raise RuntimeError(f"release must run on canonical checkout on 'main' (currently on {cur_branch!r})")

    is_ancestor = _run(["git", "merge-base", "--is-ancestor", "main", branch], cwd=cwd, check=False).returncode == 0
    history_switch = False
    backup_branch = ""
    old_main = _git_sha("main", cwd=cwd)
    if not is_ancestor:
        if not allow_history_switch:
            raise RuntimeError(
                f"main has diverged from {branch}: run `git merge main` inside {branch} first "
                "(or pass --allow-history-switch for an intentional squashed-upstream history cutover)"
            )
        dirty = [
            ln for ln in _run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=cwd, capture=True).stdout.splitlines()
            if ln.strip() and not ln.endswith(" deploy/compose.yaml")
        ]
        if dirty:
            raise RuntimeError(f"refusing history switch with modified tracked files on main: {dirty}")
        history_switch = True
        day = dt.datetime.now().strftime("%Y%m%d")
        backup_branch = f"attic/pre-cutover-{day}-{old_main[:7]}"

    if run_tests:
        _, _, test_tmp = compute_archive_manifest(branch, cwd=cwd)
        try:
            rc = _run([sys.executable, str(test_tmp / "scripts/test_disposable_pg.py"),
                       "--root", str(test_tmp)], cwd=test_tmp, check=False).returncode
        finally:
            shutil.rmtree(test_tmp, ignore_errors=True)
        if rc != 0:
            raise RuntimeError(f"disposable-PG test suite failed (rc={rc}); main untouched")

    # Step 2 (TRAP 2): Build (or pull + verify) app (+ extractor if changed) against clean git archive BEFORE touching main!
    if pull_image:
        built = cmd_pull(branch, tag=tag, image_ref=image_ref, registry_prefix=registry_prefix, cwd=cwd)
    else:
        built = cmd_build(branch, tag=tag, cwd=cwd)

    cand_ext_sha, ext_tmp = compute_extractor_source_sha(branch, cwd=cwd)
    shutil.rmtree(ext_tmp, ignore_errors=True)
    ext_present, live_ext_sha = _live_extractor_state()
    ext_built = None
    if extractor_tag is not None or extractor_image_ref is not None or (ext_present and cand_ext_sha != live_ext_sha):
        if pull_image:
            ext_built = cmd_pull_extractor(
                branch,
                tag=extractor_tag,
                image_ref=extractor_image_ref,
                registry_prefix=registry_prefix,
                cwd=cwd,
            )
        else:
            ext_built = cmd_build_extractor(branch, tag=extractor_tag, cwd=cwd)

    # Reject a legacy host before moving main, just as the candidate deploy CLI does.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from dokimasia.deployed import require_host_schema
    env = _deploy_env()
    require_host_schema(env.get("DOKIMASIA_COMPOSE_SCHEMA"))
    if history_switch:
        _run(["git", "branch", "-f", backup_branch, old_main], cwd=cwd)
        _clean_untracked_overlap(built["sha"], cwd=cwd)
        _run(["git", "reset", "--hard", built["sha"]], cwd=cwd)
        print(json.dumps({"event": "history_switched", "backup_branch": backup_branch, "old_main": old_main, "new_main": built["sha"]}, sort_keys=True), flush=True)
    else:
        _run(["git", "merge", "--ff-only", branch], cwd=cwd)

    deploy_cmd = [sys.executable, "scripts/dokimasia-deploy.py", "deploy", "--tag", built["tag"]]
    if ext_built is not None:
        deploy_cmd.extend(["--extractor-tag", ext_built["tag"]])
    _run(deploy_cmd, cwd=cwd, env=env)
    time.sleep(3)
    mig = _run([sys.executable, "scripts/dokimasia-deploy.py", "migrate", "--commit", built["sha"]], cwd=cwd, check=False, env=env)
    if mig.returncode != 0:
        time.sleep(4)
        _run([sys.executable, "scripts/dokimasia-deploy.py", "migrate", "--commit", built["sha"]], cwd=cwd, env=env)

    return cmd_proof(cwd=cwd)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Dokimasia standardized release-train CLI.")
    ap.add_argument("--root", type=Path, default=None, help="Target Dokimasia repository checkout (defaults to DOKIMASIA_ROOT or script repo)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="Build & non-root verify app image from clean git archive")
    b.add_argument("--root", type=Path, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    b.add_argument("--ref", default="HEAD")
    b.add_argument("--tag", default=None)

    be = sub.add_parser("build-extractor", help="Build & verify attested offline attachment extractor from clean git archive")
    be.add_argument("--root", type=Path, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    be.add_argument("--ref", default="HEAD")
    be.add_argument("--tag", default=None)

    pu = sub.add_parser("pull", help="Pull & verify prebuilt attested app image from GHCR against clean git archive")
    pu.add_argument("--root", type=Path, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    pu.add_argument("--ref", default="HEAD")
    pu.add_argument("--tag", default=None)
    pu.add_argument("--image-ref", default=None, help="Explicit remote image ref (default: <registry-prefix>/dokimasia-attested:sha-<full_sha>)")
    pu.add_argument("--registry-prefix", default=DEFAULT_REGISTRY_PREFIX, help=f"Registry prefix (default: {DEFAULT_REGISTRY_PREFIX})")

    pe = sub.add_parser("pull-extractor", help="Pull & verify prebuilt attested extractor image from GHCR against clean git archive")
    pe.add_argument("--root", type=Path, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    pe.add_argument("--ref", default="HEAD")
    pe.add_argument("--tag", default=None)
    pe.add_argument("--image-ref", default=None, help="Explicit remote extractor image ref (default: <registry-prefix>/dokimasia-extractor-attested:sha-<full_sha>)")
    pe.add_argument("--registry-prefix", default=DEFAULT_REGISTRY_PREFIX, help=f"Registry prefix (default: {DEFAULT_REGISTRY_PREFIX})")

    r = sub.add_parser("release", help="Uninterrupted build/pull -> main swap -> deploy -> migrate -> verify -> proof")
    r.add_argument("--root", type=Path, default=argparse.SUPPRESS, help="Canonical Dokimasia checkout on 'main' (overrides script location)")
    r.add_argument("--branch", required=True, help="Candidate branch to release onto main")
    r.add_argument("--tag", default=None)
    r.add_argument("--extractor-tag", default=None, help="Optional explicit extractor image tag (auto-built/pulled when extractor sources changed)")
    r.add_argument(
        "--pull-image",
        action="store_true",
        help="Pull prebuilt attested image(s) from GHCR and verify manifest/revision/non-root contract instead of building locally",
    )
    r.add_argument("--registry-prefix", default=DEFAULT_REGISTRY_PREFIX, help=f"Registry prefix for --pull-image (default: {DEFAULT_REGISTRY_PREFIX})")
    r.add_argument("--image-ref", default=None, help="Explicit remote attested app image ref (requires --pull-image)")
    r.add_argument("--extractor-image-ref", default=None, help="Explicit remote attested extractor image ref (requires --pull-image)")
    test_group = r.add_mutually_exclusive_group()
    test_group.add_argument(
        "--run-tests",
        action="store_true",
        help="Run full disposable-PG suite on clean archive before building (off by default; dev & PR CI already run it)",
    )
    test_group.add_argument(
        "--skip-tests",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    r.add_argument("--allow-history-switch", action="store_true", help="Allow atomic cutover onto a clean/squashed upstream history (saves old main under attic/)")

    pr = sub.add_parser("proof", help="Print read-only Close-Out Proof for the live deployment")
    pr.add_argument("--root", type=Path, default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    repo_root = (getattr(args, "root", None) or ROOT).resolve()

    if args.cmd == "build":
        cmd_build(args.ref, tag=args.tag, cwd=repo_root)
        return 0
    if args.cmd == "build-extractor":
        cmd_build_extractor(args.ref, tag=args.tag, cwd=repo_root)
        return 0
    if args.cmd == "pull":
        cmd_pull(
            args.ref,
            tag=args.tag,
            image_ref=args.image_ref,
            registry_prefix=args.registry_prefix,
            cwd=repo_root,
        )
        return 0
    if args.cmd == "pull-extractor":
        cmd_pull_extractor(
            args.ref,
            tag=args.tag,
            image_ref=args.image_ref,
            registry_prefix=args.registry_prefix,
            cwd=repo_root,
        )
        return 0
    if args.cmd == "release":
        return cmd_release(
            args.branch,
            run_tests=args.run_tests,
            tag=args.tag,
            extractor_tag=args.extractor_tag,
            pull_image=args.pull_image,
            registry_prefix=args.registry_prefix,
            image_ref=args.image_ref,
            extractor_image_ref=args.extractor_image_ref,
            allow_history_switch=args.allow_history_switch,
            cwd=repo_root,
        )
    return cmd_proof(cwd=repo_root)


if __name__ == "__main__":
    raise SystemExit(main())
