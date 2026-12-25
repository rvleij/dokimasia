# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report suspected vulnerabilities privately via **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability*). Include:

- Description of the issue and impact.
- Minimal reproduction steps or synthetic fixture (never include real emails, credentials, or IBANs).
- Affected commit SHA or release tag.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

---

## Core Security Invariants

Any violation of these code-level boundaries is treated as a high-severity defect:

1. **Zero SMTP / Outbound Mail:** Dokimasia contains no SMTP client and can never reply, forward, or send mail. Use **IMAP-only** app passwords where supported (Mailcow, Fastmail); on Gmail App Passwords, zero-send enforcement rests on Dokimasia's zero-SMTP codebase.
2. **Non-Destructive Mailbox Operations:**
   - All IMAP reads use `EXAMINE` + `BODY.PEEK[]` — never modifies `\Seen`.
   - Human-set `\Flagged` markers are never overwritten; automated unflagging or Investigator upgrades require Dokimasia ownership proof (IMAP keywords `Dokimasia-Review`/`-Suspicious`/`-Phishing` — never `Dokimasia-Checked` — or PostgreSQL ledger proof on servers like Gmail).
   - Moves to `AI Quarantine` verify destination `Message-ID` before deleting the source copy via RFC 4315 single-UID `UID EXPUNGE` (or guarded bare `EXPUNGE`).
   - Never auto-routes mail to `Junk` or `Trash` — localized `\Junk`/`\Trash` folders are refused for automated scanning/moves, and only an explicit human click in the portal queues a `Junk` move.
3. **Prompt-Injection Floor Protection & Shared-Domain Guard:** Enforces `final = max(model_verdict, rule_floor)` independently of untrusted model output. Shared consumer/ISP and multi-tenant domains (`gmail.com`, `onmicrosoft.com`, etc.) never acquire private own-domain trust.
4. **Authenticated Bypass Gate:** `[skip_review].addresses` skips mail only when authenticated by your receiving edge (`smtp.auth=`), never by `From:` alone.
5. **Least-Privilege Roles, RLS & Signed Recovery (`v2026.12.20`+):**
   - Runtime containers (`dokimasia`, `ops`, `portal`, `watchdog`, `status`) hold zero DB owner passwords (`PGPASSWORD`/`DOKIMASIA_DSN`) and zero Docker socket mounts. `ops` holds zero IMAP credentials, and `portal` connects solely as `dokimasia_cards` (no IMAP access).
   - PostgreSQL 17 `RESTRICTIVE` RLS (`028`, `030`) isolates mailbox data per login (`dokimasia_mb_<slug>` in isolated container mode).
   - Inline secrets in TOML are rejected fail-closed (`*_env` / `*_file` only).
   - Resuming a paused mailbox requires `MANAGE_WRITES`, `Origin`, CSRF, and an expiring HMAC confirmation over every unacknowledged receipt (`profile_action_receipt_resolution`).
6. **Constrained Egress, Offline Attachment Sandbox & Seccomp:**
   - Runtime services run non-root (`10001`), read-only, `cap_drop: [ALL]`, under `deploy/seccomp-app.json` (`amd64`/`arm64`), and behind per-role `egress-proxy` allowlists + bounded `:5353` DNS (zero DoH).
   - Optional PDF/QR/OCR attachment extraction runs in a `network_mode: none`, read-only container (`deploy/seccomp-extractor.json`) without persisting raw OCR text.
7. **Privacy-Safe Alerts:** Push alerts, quiet-hours summaries, digests, and scorecards pass aggregate-only PII filters (`dokimasia/lane_source.py`).

---

## When Inspection Is Incomplete

Check **Inspection coverage** alongside any verdict. Review messages with processing limits, incomplete attachment checks, invalid model replies, or incomplete investigations before acting on sensitive requests. See [intake limits and coverage](docs/architecture.md#intake-limits-and-inspection-coverage).

## Hardening Recommendations

- Use **IMAP-only** app passwords wherever supported; keep `.env` and secret files at `chmod 600` (`DOKIMASIA_PORTAL_ENV_FILE` for portal-only inputs when separated).
- Expose the portal over **Tailscale Serve** (`auth_mode = "tailscale"`) or a trusted TLS reverse proxy (`forward_auth`) rather than plain HTTP on untrusted networks.
- Keep default `compose.yaml` (no Docker socket anywhere). Only `--profile operator` or `deploy/compose.auto-update.yaml` mounts `/var/run/docker.sock`, restricted solely to the secret-free `admin` controller.
- Update regularly (`docker compose pull && docker compose up -d`) to pick up scanned `python:3.14-slim-trixie` / system `libpq5` builds with hash-pinned dependencies and stripped `pip`.
- On **Ubuntu 24.04+** hosts with `kernel.apparmor_restrict_unprivileged_userns=1` using `--profile attachments`, see [`docs/getting-started.md`](docs/getting-started.md#offline-attachment-sandbox---profile-attachments) for the scoped AppArmor override.
