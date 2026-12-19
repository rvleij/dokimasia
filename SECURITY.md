# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately using **GitHub Security Advisories** (*Security → Advisories → Report a vulnerability* in this repository). Include:

- A clear description of the issue and potential impact.
- Minimal reproduction steps or a synthetic test fixture (never include real personal emails, credentials, or IBANs).
- The commit SHA or release tag affected.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

---

## Core Security Invariants

Dokimasia enforces strict, code-level safety boundaries. Any violation of an invariant below is treated as a high-severity security defect:

1. **Zero SMTP / Outbound Mail Capability:** Dokimasia contains no SMTP client and can never reply, forward, or send email. Wherever your mail provider supports **IMAP-only** app passwords (e.g., Mailcow, Fastmail), use them; for providers that only offer account-wide App Passwords (such as Gmail), zero-send enforcement relies on Dokimasia's zero-SMTP codebase rather than server-side token scoping.
2. **Non-Destructive Mailbox Operations:**
   - All IMAP fetches use `BODY.PEEK[]` — Dokimasia never modifies the `\Seen` (read/unread) flag.
   - Human-set `\Flagged` markers are never overwritten; automated unflagging and Investigator/Tier-3 in-place flag upgrades (`\Flagged` recolouring and quarantine moves on unread threats) require proof of Dokimasia ownership via IMAP warning keywords (`Dokimasia-Review`/`-Suspicious`/`-Phishing`, or legacy `$Dokimasia*`, `MGAction*`, `MGInv*`, `MGClawback*`; the opt-in `Dokimasia-Checked` marker never counts) on custom-keyword servers — or via Dokimasia's PostgreSQL ledger on servers without `PERMANENTFLAGS \*` (such as Gmail) — so user-starred mail always stays intact.
   - Moving mail into `AI Quarantine` (or your configured review folder) always verifies the destination `Message-ID` before deleting the source copy via RFC 4315 single-UID `UID EXPUNGE` when `UIDPLUS` is advertised (or guarded bare `EXPUNGE`, which refuses to expunge if any other message in the folder is `\Deleted`).
   - Dokimasia never auto-routes messages to `Junk` or `Trash` — localized `\Junk`/`\Trash` folders are refused for automated reads/moves, and only an explicit human decision in the portal may queue a move to `Junk`.
3. **Prompt-Injection Floor Protection & Shared-Domain Guard:** Deterministic rules and payment/IBAN checks enforce `final = max(model_verdict, rule_floor)`. Treat model replies as untrusted recommendations. The application enforces hard rule and payment floors independently of model output. Shared consumer mailbox domains (`gmail.com`, `googlemail.com`, etc.) never earn private own-domain trust, ensuring DMARC-passing `@gmail.com` strangers never bypass first-contact, hidden-HTML, impersonation, or escalation checks.
4. **Authenticated Bypass Gate:** `[skip_review].addresses` skips mail only when authenticated by the local receiving server (`smtp.auth=`), never by an unauthenticated `From:` header alone.
5. **Least-Privilege Portal & Isolation:**
   - The web portal connects to PostgreSQL solely under the restricted `dokimasia_cards` role (`DOKIMASIA_CARDS_PGPASSWORD` / `DOKIMASIA_CARDS_DSN`) and never opens IMAP connections.
   - Inline secrets in `instance.toml` are rejected fail-closed; only `*_env` and `*_file` references are accepted.
   - Optional PDF/QR/OCR attachment extraction runs inside an isolated `network_mode: none`, non-root, read-only container with a custom seccomp profile.
6. **Privacy-Safe Push Notifications:** Push notifications, daily digests, and weekly calibration summaries are validated against strict aggregate-only filters so raw email bodies, IBANs, currency amounts, and untrusted URLs remain behind authenticated portal access.

---

## When inspection is incomplete

Check **Inspection coverage** alongside the verdict. Review messages with a processing limit, incomplete attachment check, invalid model reply or incomplete investigation before acting on sensitive requests. If an intake limit stops processing before a decision, the worker records a manual-review error with the mailbox UID. See [processing limits and worker health](docs/architecture.md#intake-limits-and-inspection-coverage) for the distinction between an error, a partial result and disabled extraction.

## Hardening Recommendations for Self-Hosters

- Always issue **IMAP-only** app passwords wherever supported (Mailcow, Fastmail); for Gmail App Passwords (which Google does not scope to IMAP-only), restrict `.env` permissions (`chmod 600`) and rotate App Passwords periodically.
- Keep `.env` and secret files at mode `0600` (`chmod 600 .env`) and [validate service access before upgrades](docs/updating.md#service-environment-migration). The standard Compose stack selects portal credentials automatically. Dedicated portal files must contain only portal inputs.
- Expose the portal over **Tailscale Serve** (`auth_mode = "tailscale"`) or a trusted TLS reverse proxy (`forward_auth`) rather than plain HTTP on an untrusted network.
- Keep `docker.sock` unmounted unless explicitly enabling `--profile operator`.
- Update regularly with `docker compose pull && docker compose up -d` to pick up freshly scanned multi-arch GHCR images (or `docker compose -f compose.yaml -f compose.build.yaml build --pull` when building from source). Dokimasia pins base images by immutable SHA-256 digest on Debian 13 Trixie / Python 3.14, builds against system `libpq5` so OS security upgrades cover OpenSSL/`libpq`, verifies Python packages with `--require-hashes`, and strips `pip` from runtime images.
- When enabling `--profile attachments` on **Ubuntu 24.04+** hosts with `kernel.apparmor_restrict_unprivileged_userns=1`, see [`docs/getting-started.md`](docs/getting-started.md#enable-hardened-offline-attachment-sandbox-pdfqrocr-svg-ics-office-xml) for the scoped `attachment-extractor` AppArmor override keeping `seccomp-extractor.json`, `cap_drop: [ALL]`, `read_only: true`, and `network_mode: none` enforced.
