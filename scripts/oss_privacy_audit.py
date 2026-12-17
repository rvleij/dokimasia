#!/usr/bin/env python3
"""Open-source privacy & secrets audit scanner for Dokimasia.

Two modes:
- Default (CI mode): audits the open-source distribution surface (README, SECURITY,
  LICENSE, pyproject.toml, compose.yaml, .env.example, config/*.example.toml,
  deploy/Dockerfile*, deploy/tactics/*, dokimasia/brands/*, dokimasia/i18n/*,
  .github/workflows/*, and open-source docs) for secrets, real IBANs, private home
  paths, personal domains, and internal LAN IPs.
- Strict export mode (`--strict-export`): audits EVERY tracked/regular text file
  under `--root` so before creating a clean squashed public v0.1.0 repository, any
  remaining private reference in legacy code/docs/fixtures is surfaced explicitly.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Open-source user-facing surface that must ALWAYS be 100% clean even in the private repo.
OSS_SURFACE_PATHS = (
    "README.md",
    "SECURITY.md",
    "LICENSE",
    "pyproject.toml",
    "compose.yaml",
    ".env.example",
    ".gitignore",
    "config/instance.example.toml",
    "config/mailbox.example.toml",
    "deploy/Dockerfile",
    "deploy/Dockerfile.extractor",
    "deploy/tactics",
    "requirements",
    "dokimasia/brands",
    "dokimasia/i18n",
    ".github/workflows",
    ".github/dependabot.yml",
    "docs/getting-started.md",
    "docs/updating.md",
    "docs/imap-providers.md",
    "docs/architecture.md",
    "docs/threat-model.md",
    "docs/hosting-tailscale.md",
    "docs/hosting-lan-session.md",
    "docs/hosting-reverse-proxy.md",
    "docs/public-release-checklist.md",
)

SKIP_DIRS = frozenset({
    ".git",
    ".worktrees",
    "__pycache__",
    ".ruff_cache",
    ".pytest_cache",
    ".mypy_cache",
    "htmlcov",
    ".venv",
    "backups",
    ".p0-runtime",
})

BINARY_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".tar", ".gz", ".zip", ".pyc", ".so",
})

# High-confidence secret detectors (always fail in any mode).
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("real_scrypt_hash", re.compile(r"scrypt([:$])\d+\1\d+\1\d+\1[0-9a-f]{16,}\1[0-9a-f]{32,}")),
    ("matrix_room_id", re.compile(r"![A-Za-z0-9]{12,}:[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
)

# Generic private-host / accidental local-path detectors (zero personal PII hardcoded).
# Operators can supply additional local patterns (personal domains, LAN subnets, etc.)
# outside the public repo via `--extra-patterns-file` or `DOKIMASIA_AUDIT_EXTRA_PATTERNS`.
PRIVATE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_home_path", re.compile(r"/home/(?!dokimasia\b|runner\b|ubuntu\b|user\b|app\b)[a-z_][a-z0-9._-]{0,31}\b")),
    ("private_macos_home", re.compile(r"/Users/(?!Shared\b|runner\b|user\b)[A-Za-z_][A-Za-z0-9._-]{0,31}\b")),
    ("private_secret_dir", re.compile(r"(?:[~/'\"])\.(?:hermes|ssh|aws|gnupg)\b", re.I)),
    ("private_systemd_user", re.compile(r"^\s*User=(?!dokimasia\b|root\b|nobody\b)[a-z_][a-z0-9._-]{0,31}\b")),
)

IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b")
SYNTHETIC_IBAN_PREFIXES = ("XX00", "NL00TEST", "NL99TEST", "NL01TEST", "DE00", "GB00")
# Well-known public ISO 13616 / synthetic documentation test IBANs allowed ONLY inside tests/.
SYNTHETIC_TEST_IBANS = frozenset({
    "NL91ABNA0417164300",
    "NL20INGB0001234567",
    "NL02ABNA0123456789",
})


def load_extra_patterns(path: Path) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Load optional operator-local regex patterns (`kind=regex` lines or JSON object)."""
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return ()
    out: list[tuple[str, re.Pattern[str]]] = []
    if raw.startswith("{"):
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("extra patterns JSON must be an object mapping kind -> regex")
        for kind, expr in data.items():
            out.append((str(kind), re.compile(str(expr), re.I)))
        return tuple(out)
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" in s:
            kind, expr = s.split("=", 1)
            out.append((kind.strip(), re.compile(expr.strip(), re.I)))
        else:
            out.append(("custom_private_pattern", re.compile(s, re.I)))
    return tuple(out)


def _iban_mod97_valid(iban: str) -> bool:
    """Return True if an IBAN string passes ISO 7064 mod-97 checksum validation."""
    s = iban.strip().upper()
    if len(s) < 15 or len(s) > 34 or not s.isalnum():
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(digits) % 97 == 1


def _iter_files(root: Path, *, strict_export: bool) -> list[Path]:
    files: list[Path] = []
    if strict_export:
        for path in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if path.is_file() and path.suffix.lower() not in BINARY_SUFFIXES:
                files.append(path)
        return files

    for rel in OSS_SURFACE_PATHS:
        target = root / rel
        if not target.exists():
            continue
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for path in sorted(target.rglob("*")):
                if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                    continue
                if path.is_file() and path.suffix.lower() not in BINARY_SUFFIXES:
                    files.append(path)
    return files


def audit_tree(
    root: Path,
    *,
    strict_export: bool = False,
    extra_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (),
) -> list[dict]:
    """Scan files under `root` and return structured privacy/secret findings."""
    root = Path(root).resolve()
    findings: list[dict] = []
    private_patterns = PRIVATE_PATTERNS + tuple(extra_patterns)

    # Check for accidentally present .env files anywhere in the tree (excluding .env.example)
    for env_file in sorted(root.rglob(".env*")):
        rel_parts = env_file.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if env_file.is_file() and env_file.name != ".env.example":
            findings.append({
                "path": str(env_file.relative_to(root)),
                "line": 0,
                "kind": "committed_env_file",
                "detail": f"unexpected env file present: {env_file.name}",
            })

    for path in _iter_files(root, strict_export=strict_export):
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for kind, pat in SECRET_PATTERNS:
                if pat.search(line):
                    findings.append({
                        "path": rel,
                        "line": lineno,
                        "kind": kind,
                        "detail": f"matched secret pattern {kind}",
                    })
            for kind, pat in private_patterns:
                if pat.search(line):
                    findings.append({
                        "path": rel,
                        "line": lineno,
                        "kind": kind,
                        "detail": f"matched private reference {kind}",
                    })
            for m in IBAN_RE.finditer(line):
                cand = m.group(1)
                if cand.startswith(SYNTHETIC_IBAN_PREFIXES):
                    continue
                if rel.startswith("tests/") and cand in SYNTHETIC_TEST_IBANS:
                    continue
                if rel == "scripts/oss_privacy_audit.py" and cand in SYNTHETIC_TEST_IBANS:
                    continue
                if _iban_mod97_valid(cand):
                    findings.append({
                        "path": rel,
                        "line": lineno,
                        "kind": "valid_iban",
                        "detail": f"mod-97 valid IBAN detected ({cand[:4]}...)",
                    })
    return findings


def main(argv: list[str] | None = None) -> int:
    import os
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=ROOT, help="Repository or staged export directory to scan")
    ap.add_argument("--strict-export", action="store_true",
                    help="Scan all text files (not just the open-source distribution surface)")
    ap.add_argument("--extra-patterns-file", type=Path,
                    default=(Path(os.environ["DOKIMASIA_AUDIT_EXTRA_PATTERNS"])
                             if os.environ.get("DOKIMASIA_AUDIT_EXTRA_PATTERNS") else None),
                    help="Optional operator-local file of extra `kind=regex` (or JSON) patterns")
    ap.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = ap.parse_args(argv)

    extra = load_extra_patterns(args.extra_patterns_file) if args.extra_patterns_file else ()
    findings = audit_tree(args.root, strict_export=args.strict_export, extra_patterns=extra)
    if args.json:
        print(json.dumps({"root": str(args.root), "strict_export": args.strict_export,
                          "count": len(findings), "findings": findings}, indent=2))
    else:
        mode = "strict-export" if args.strict_export else "oss-surface"
        if not findings:
            print(f"oss_privacy_audit ({mode}): OK (0 findings)")
        else:
            print(f"oss_privacy_audit ({mode}): FOUND {len(findings)} issue(s):", file=sys.stderr)
            for item in findings[:100]:
                print(f"  {item['path']}:{item['line']} [{item['kind']}] {item['detail']}", file=sys.stderr)
            if len(findings) > 100:
                print(f"  ... and {len(findings) - 100} more", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
