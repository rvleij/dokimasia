#!/usr/bin/env python3
"""Deterministic clean public release exporter & privacy audit gate for Dokimasia.

Builds a clean snapshot directory (no `.git` history, no private operational
runbooks or personal host compose files) and runs `scripts/oss_privacy_audit.py
--strict-export` on the staged output, failing closed on any finding.

Usage:
    python3 scripts/export_public_release.py --out /tmp/dokimasia-v1.0.0
    python3 scripts/export_public_release.py --out /tmp/dokimasia-v1.0.0 --from-worktree
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

# Private-only operational files and dated historical notes that belong in a
# private ops repository / archive rather than the public open-source tree.
EXCLUDED_PATHS = (
    # Personal multi-container prod compose, firewall rules, host cron/systemd wrappers
    "deploy/compose.yaml",
    "deploy/compose.attachments.yaml",
    "deploy/backup.sh",
    "deploy/README.md",
    "deploy/dokimasia-cards-origin.nft",
    "deploy/dokimasia-tier3-queue-host.py",
    "deploy/dokimasia-tier3-run.sh",
    "deploy/cron",
    "deploy/systemd",
    "deploy/alert-once-t_c310d468.md",
    "deploy/brand-domains-t_121ded5e.md",
    "deploy/decision-research-runner.md",
    "deploy/matrix-owner-guard-t_3c91f39d.md",
    "deploy/restore-test-2026-11-17.md",
    "deploy/virustotal-t_d9e53b1f.md",
    # Historical dated/private planning & acceptance docs
    "docs/alert-mailbox-label-acceptance.md",
    "docs/architecture-2026-11-17.md",
    "docs/brand-domains.md",
    "docs/card-incident-dedupe-acceptance.md",
    "docs/card-links-security.md",
    "docs/component-deployment-integrity-2026-11-16.md",
    "docs/decision-advice-lifecycle.md",
    "docs/flag-investigation.md",
    "docs/folder-coverage-acceptance.md",
    "docs/gap-remediation-acceptance.md",
    "docs/host-containers-implementation-2026-11-16.md",
    "docs/host-to-containers-2026-11-16.md",
    "docs/improved-card-links.md",
    "docs/junk-rspamd-besluit.md",
    "docs/live-2026-11-25.md",
    "docs/model-keuze-dev-2026-11-16.md",
    "docs/mvp-review-2026-11-16.md",
    "docs/ontwerp-tier3-antwoord-intake-2026-11-17.md",
    "docs/open-source-decoupling-plan.md",
    "docs/plan-payment-qr-false-positives-2026-12-06.md",
    "docs/portal-ux-2026-11.md",
    "docs/portal-ux-mockup",
    "docs/profile-actions-p1.md",
    "docs/rank2-relation-v2.md",
    "docs/release-flow.html",
    "docs/release-p2-2026-11-25.md",
    "docs/release-schaduwgedrag-2026-11-25.md",
    "docs/requirements-2026-11-25.md",
    "docs/roadmap-self-learning-gaps-2026-11-25.md",
    "docs/silence-watchdog-acceptance.md",
    "docs/typed-feedback.md",
    # Private host backup wrapper unit and its test (deploy/backup.sh is excluded above)
    "systemd/dokimasia-backup.service",
    "tests/test_backup.py",
)

SKIP_TOP_DIRS = frozenset({
    ".git",
    ".worktrees",
    "__pycache__",
    ".venv",
    "backups",
    ".p0-runtime",
    ".ruff_cache",
    ".pytest_cache",
    ".mypy_cache",
    "htmlcov",
})


def _copy_worktree(src: Path, dst: Path) -> None:
    def _ignore(directory: str, names: list[str]) -> set[str]:
        rel = Path(directory).relative_to(src)
        ignored: set[str] = set()
        for name in names:
            if name in SKIP_TOP_DIRS or name.endswith(".pyc"):
                ignored.add(name)
            elif rel == Path(".") and name.startswith(".env") and name != ".env.example":
                ignored.add(name)
            elif rel == Path(".") and (name == ".coverage" or name.startswith(".coverage.")):
                ignored.add(name)
            elif rel == Path("config") and name != "instance.example.toml" and name != "mailbox.example.toml":
                ignored.add(name)
        return ignored

    shutil.copytree(src, dst, ignore=_ignore, symlinks=False)


def _export_git_ref(src: Path, dst: Path, ref: str) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    arch = subprocess.Popen(
        ["git", "-C", str(src), "archive", "--format=tar", ref],
        stdout=subprocess.PIPE,
    )
    try:
        subprocess.run(["tar", "-x", "-C", str(dst)], stdin=arch.stdout, check=True)
        if arch.wait() != 0:
            raise RuntimeError(f"git archive failed for ref {ref!r}")
    finally:
        if arch.stdout is not None:
            arch.stdout.close()


def export_public_tree(
    out_dir: Path,
    *,
    source_root: Path = ROOT,
    ref: str = "HEAD",
    from_worktree: bool = False,
    run_tests: bool = False,
) -> dict:
    dst = Path(out_dir).resolve()
    if dst.exists():
        shutil.rmtree(dst)

    if from_worktree:
        _copy_worktree(source_root, dst)
    else:
        _export_git_ref(source_root, dst, ref)

    removed: list[str] = []
    for rel in EXCLUDED_PATHS:
        target = dst / rel
        if target.is_dir():
            shutil.rmtree(target)
            removed.append(rel)
        elif target.exists():
            target.unlink()
            removed.append(rel)

    # Always run the strict privacy audit against the exported snapshot.
    audit_proc = subprocess.run(
        [sys.executable, str(source_root / "scripts/oss_privacy_audit.py"), "--root", str(dst), "--strict-export", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    audit_report = json.loads(audit_proc.stdout) if audit_proc.stdout.strip() else {"count": -1, "findings": []}
    if audit_proc.returncode != 0 or audit_report.get("count", 0) != 0:
        raise RuntimeError(
            f"strict privacy audit failed on exported tree ({audit_report.get('count')} findings): "
            + json.dumps(audit_report.get("findings", [])[:20], indent=2)
        )

    tests_rc = None
    if run_tests:
        test_proc = subprocess.run(
            [sys.executable, str(dst / "scripts/test_disposable_pg.py")],
            cwd=str(dst),
            check=False,
        )
        tests_rc = int(test_proc.returncode)
        if tests_rc != 0:
            raise RuntimeError(f"disposable-PG test suite failed in exported tree (rc={tests_rc})")

    return {
        "ok": True,
        "out_dir": str(dst),
        "source": "worktree" if from_worktree else ref,
        "excluded_removed": len(removed),
        "audit_findings": 0,
        "tests_rc": tests_rc,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True, help="Output directory for the clean public snapshot")
    ap.add_argument("--ref", default="HEAD", help="Git ref to archive (default: HEAD)")
    ap.add_argument("--from-worktree", action="store_true", help="Copy current working tree instead of git archive")
    ap.add_argument("--run-tests", action="store_true", help="Run scripts/test_disposable_pg.py inside exported tree")
    args = ap.parse_args(argv)

    try:
        summary = export_public_tree(
            args.out,
            source_root=ROOT,
            ref=args.ref,
            from_worktree=args.from_worktree,
            run_tests=args.run_tests,
        )
    except Exception as exc:
        print(f"export_public_release: FAILED: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
