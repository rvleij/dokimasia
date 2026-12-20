# Dokimasia

Self-hosted AI + deterministic email security reviewer for personal, family, and small-team IMAP mailboxes (**Mailcow/Dovecot, Fastmail, Gmail via App Password, and standard IMAP servers**).

**Website:** [dokimasia.dev](https://dokimasia.dev) · **Issues:** [GitHub Issues](https://github.com/rvleij/dokimasia/issues) · **Security:** [`SECURITY.md`](SECURITY.md) · **License:** AGPL-3.0-or-later

Dokimasia watches your IMAP inbox over `IDLE` (or polling), combines **deterministic security checks**, **per-mailbox conversation, identity, and style baselines**, **local threat intelligence**, a **fast initial AI triage**, and a **background multi-step Investigator**, taking only two bounded actions on your mailbox: **flagging suspicious mail** and optionally **moving high-risk threats into an `AI Quarantine` folder** (existing `AI Reviewed` folders stay supported).

> **Zero SMTP capability, zero autonomous replies, zero silent deletion.**
> Dokimasia never marks your mail as `\Seen`, never overwrites flags you set yourself, and never auto-moves messages to `Junk` — only an explicit human click can move mail to `Junk`.
> *(Works with standard IMAP servers and **Gmail via App Password**; **Outlook.com / Hotmail / Microsoft 365** requires OAuth2 and is not supported unless requested.)*

---

## Why Dokimasia?

- **Deterministic safety floor:** Prompt injection hidden inside an untrusted email (including hidden HTML, zero-width Unicode, embedded AI instructions, or encapsulated `message/rfc822` bounce payloads with plain-text URLs) can never weaken a hard security check (SPF/DKIM/DMARC failure, brand or personal-contact lookalike, bank account change, malicious link, or risky attachment). Consumer shared domains (`gmail.com`, `googlemail.com`, etc.) are automatically isolated so unknown `@gmail.com` senders never inherit own-domain trust.
- **Non-destructive IMAP behavior:**
  - Read-only `EXAMINE` + `BODY.PEEK[]` for all inbox reads, thread and Sent context lookups, 180-day profile backfills, live-first initial 30-day silent catch-up, and outbound Sent monitoring — never marks messages `\Seen`.
  - Live-first onboarding protects newly arriving mail in `< 2 s`, quietly catches up the newest 30 days of `INBOX` with push notifications suppressed while populating Portal Decision Cards, and gives operators scoped portal controls (defaulting to observe-only) for older mail.
  - Automatic `SPECIAL-USE` folder discovery across localized Mailcow/Dovecot/Fastmail and `[Gmail]` / `[Google Mail]` mailboxes (`Sent`, `Archive` / `All Mail`, `Spam`), strictly skipping localized `Trash` and `Junk` folders.
  - Never overwrites flags you set yourself (`\Flagged`); only provably Dokimasia-owned flags can be unflagged on approval or upgraded in place when Investigator/Tier-3 elevates an unread `suspicious` message to `phishing`.
  - Quarantine moves verify the destination copy's `Message-ID` before running single-UID `UID EXPUNGE` (`UIDPLUS`, or guarded `EXPUNGE` fallback) to `AI Quarantine` — never deleting a message without proving the copy landed.
  - Automatic server capability detection: applies Apple Mail color flags (`$MailFlagBit*`) plus one `Dokimasia-Review`/`-Suspicious`/`-Phishing` ownership keyword on Dovecot/Mailcow/Fastmail, `Dokimasia/<State>` labels on Gmail, an opt-in `Dokimasia-Checked` marker for mail found clean, optional Thunderbird tags (`$label1`/`$label2`/`$label4`), and falls back cleanly to standard `\Flagged` with PostgreSQL ledger ownership verification on Gmail IMAP so your own stars stay untouched.
- **Conversation, identity, style & payment memory:** Learns compact per-mailbox baselines from live mail and a resumable 180-day read-only IMAP backfill (including outbound `Sent` recipients) — protected against profile poisoning and reinforced only when a human confirms an email is legitimate. Detects personal display-name impersonation, vendor cousin-domain lookalikes, mid-thread full or partial `Cc` drops, dormant-thread revivals, `Reply-To` shifts, first-time sensitive requests from established two-way senders, combined subtle behavioral shifts, email-bombing floods, linkless callback phishing (TOAD), abused cloud-service links, and invoice/IBAN changes while keeping **zero raw email bodies, raw phone numbers, or raw OCR text** in PostgreSQL.
- **Background Investigator & strict lowering safeguards:** Automatically escalates uncertain emails (~5–15% of traffic) to a deeper reasoning model with read-only IMAP thread/Sent/body search, historical sender and mailbox baselines, cached RDAP/DNS/Certificate Transparency domain checks (including hosts extracted from images via OCR), and optional web/IBAN verification against the sender's official HTTPS site. Investigator upgrades to `suspicious` keep an orange inbox flag. A `phishing` upgrade keeps a red warning and requests quarantine for unread mail when the previous level was suspicious or independent evidence supports the upgrade. [The action policy](docs/architecture.md#investigator-upgrades) preserves hard security warnings and immediate payment-change and flood-buried security alerts. The portal's **Investigations** view records outcomes and supports one-click trusted IBAN pinning.
- **Opt-in A2A integration with personal & specialist agents ([`docs/a2a-agents.md`](docs/a2a-agents.md)):** Lets the Investigator query your own self-hosted **personal AI assistant** (or external specialist agents) over standard **A2A JSON-RPC 2.0 (`SendMessage`)** for real-world context — such as whether you actually expect an invoice, shipment, or appointment from a sender. Scoped strictly per mailbox with two explicit privacy tiers, daily call budgets, injection isolation, and **advisory-only** authority.
- **Outbound `Sent` Watch:** Read-only monitoring of your `Sent` folder (seeding the newest 7 days up to 200 messages on first run) fires urgent *"You replied to a suspected phishing thread"* alerts (both immediately when you reply and retroactively if an investigation later flags the thread) and spots unusual outbound account-takeover bursts against a 7-day baseline without polluting contact profiles.
- **Offline attachment sandbox, offline OCR & community detection packs:** Optional offline container (`network_mode: none` + `bubblewrap` + seccomp) inspects PDF active content structures, PDF text/links/QR codes, PNG/JPEG QR codes, **offline Tesseract OCR (`eng`/`nld`/`deu`)** on images and scanned PDFs, `.svg` scripts/links, `.ics` calendar invites, and Office XML remote templates/links. Ships validated, ReDoS-free declarative packs for abused cloud platforms, social-engineering tactics, and regional intent rules alongside a 28-case offline replay benchmark.
- **Trilingual (`en` default + `nl` + `de`):** English by default for the web portal, alerts, digests, AI prompts, and detection packs, with complete Dutch (`nl`) and German (`de`) translations built in.
- **Flexible alerts & zero-exposure portal:** Push alerts via `ntfy`, `webhook` ([Home Assistant](docs/home-assistant.md), Discord, Slack, Gotify), `telegram`, `matrix`, or `none` (portal-only), with per-recipient routing, severity thresholds, and optional overnight quiet hours. Access the portal over **Tailscale Serve**, **built-in password login** (`basic_session`), **reverse-proxy authentication** (`forward_auth` for Traefik/Authelia/Authentik/Caddy), or localhost.
- **Hardened by design:** Non-root read-only containers (`cap_drop: ALL`, `no-new-privileges`), a dedicated least-privilege PostgreSQL role (`dokimasia_cards`) for the web portal, and offline attachment isolation.

---

## Portal at a Glance

*Click any thumbnail to open the full-size screenshot (mailbox names, senders, domains, and personal email subjects redacted).*

<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-overview.png"><img src="docs/images/portal-overview.png" width="420" alt="Dokimasia Portal — Overview dashboard showing pending decisions, daily volume, investigation activity, investigated warnings, and mailbox status"></a><br>
      <sub><b>Overview</b> — Pending decisions, daily volume, deep investigation activity, investigated warnings, and mailbox status</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mail-stream.png"><img src="docs/images/portal-mail-stream.png" width="420" alt="Dokimasia Portal — Mail Stream showing 7-day mail volume, verdict filters, SPF/DKIM/DMARC and Rspamd telemetry, and campaign indicators"></a><br>
      <sub><b>Mail Stream</b> — 7-day mail volume, verdict filters, SPF/DKIM/DMARC &amp; Rspamd telemetry, and campaign indicators</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigations.png"><img src="docs/images/portal-investigations.png" width="420" alt="Dokimasia Portal — Investigations hub with Deep AI, IBAN Receipts, and Flag Checks tabs, execution telemetry, and Investigator reasoning"></a><br>
      <sub><b>Investigations (Deep AI)</b> — Deep AI, IBAN Receipts, and Flag Checks hub with execution telemetry and Investigator reasoning</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-statistics.png"><img src="docs/images/portal-statistics.png" width="420" alt="Dokimasia Portal — Statistics view with mail and decision KPIs, tactic memory, RDAP and clawbacks, and 7-day verdict breakdown"></a><br>
      <sub><b>Statistics</b> — Mail &amp; decision KPIs, tactic memory, RDAP &amp; clawbacks, behavioral baselines, and 7-day verdict breakdown</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigator-metrics.png"><img src="docs/images/portal-investigator-metrics.png" width="420" alt="Dokimasia Portal — 30-day Investigator outcomes, top trigger signals, Outbound Sent Watch, and contact maturity tiers"></a><br>
      <sub><b>Investigator, Triggers &amp; Sent Watch</b> — 30-day Investigator outcomes, top trigger cues, Outbound Sent Watch, and contact maturity tiers</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mailbox-baselines.png"><img src="docs/images/portal-mailbox-baselines.png" width="420" alt="Dokimasia Portal — Mailbox Baselines showing auto-learned archetype, two-way ratio, arrival p95 and flood baseline, languages, and top intents"></a><br>
      <sub><b>Mailbox Baselines</b> — Auto-learned mailbox archetype, two-way ratio, arrival p95 / flood baseline, languages, and top intents</sub>
    </td>
  </tr>
</table>

---

**Upgrading an existing deployment?** Follow the [service environment migration](docs/updating.md#service-environment-migration) before recreating containers. Keep your existing credentials, provider, mailbox modes and portal identity settings. This release needs the updated Compose files on the host as well as matching images.

## 5-Minute Quick Start

You need **Docker Compose 2.24 or newer**, an **IMAP mailbox** (your own IMAP server / Fastmail with an IMAP-only app password, or Gmail with a Google App Password), and an **OpenAI-compatible LLM API key** (Ollama Cloud, OpenAI, DeepInfra, OpenRouter, or local Ollama).

Prebuilt multi-arch (`linux/amd64` + `linux/arm64`) images are published on GitHub Container Registry (`ghcr.io/rvleij/dokimasia` and `ghcr.io/rvleij/dokimasia-extractor`, default) and mirrored on Docker Hub (`docker.io/rvleij/dokimasia` and `docker.io/rvleij/dokimasia-extractor`). Database setup and schema migrations run automatically on startup.

```bash
# 1. Clone the repository
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia

# 2. Generate .env (chmod 600), config/instance.toml, and config/mailboxes/primary.toml
#    (requires Python 3.12+; add `--provider gmail` for Gmail's preset defaults)
python3 -m dokimasia.init_cli
# Then fill in DOKIMASIA_IMAP_PW_PRIMARY and OPENAI_API_KEY inside .env

# 3. Start PostgreSQL, run automatic DB setup/migrations, and launch Dokimasia + Ops + Portal
docker compose up -d
docker compose ps && curl -fsS http://127.0.0.1:8793/healthz
```

*(Prefer to build from local source instead of pulling GHCR images? Run `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.)*

For a headless server, use [authenticated LAN or VPN access](docs/hosting-lan-session.md) with `--portal-host-ip` and `--public-url`, or keep your [SSO proxy](docs/hosting-reverse-proxy.md). Use your configured URL in place of loopback in the examples.

Start safely in `mode = "dark"` (observe-only), verify verdicts in the portal at `http://127.0.0.1:8793/`, then ramp up to `flag_only` and `move`.

👉 **Follow the full step-by-step guide:** [**Getting Started & Installation (`docs/getting-started.md`)**](docs/getting-started.md)

---

## Documentation

| Guide | What it covers |
|---|---|
| [**Getting Started & Installation**](docs/getting-started.md) | Complete installation with `init_cli`, Docker Compose, automatic PostgreSQL + pgvector setup, `instance.toml`, mailbox config, portal login, alerts, and safe rollout |
| [**Updating & Rollback**](docs/updating.md) | Safe upgrades (`docker compose pull && docker compose up -d`), backups, automatic database migrations, 180-day profile backfill, secret rotation, and rollback |
| [**IMAP Provider Setup**](docs/imap-providers.md) | Configuring Mailcow/Dovecot, Fastmail, Gmail (App Password), and generic IMAP servers (`authserv_id`, optional Rspamd, color flags vs `\Flagged`) |
| [**LLM Models & Providers**](docs/llm-providers.md) | Choosing fast initial triage (`[llm]`) vs. reasoning investigation (`[investigator_llm]`) models, provider configs (Ollama Cloud, OpenAI, OpenRouter, DeepInfra, local Ollama/vLLM), tuning tips, and cost estimates |
| [**Architecture**](docs/architecture.md) | System overview, single-writer safety model, two-tier triage + background Investigator pipeline, Sent Watch, and privacy-minimized storage |
| [**Agent Harness Design**](docs/target-architecture-agent-harness.md) | Architectural design decisions, anti-injection safeguards, tool belt design, evidence verification guarantees, and configuration options |
| [**A2A Personal & Specialist Agents**](docs/a2a-agents.md) | Connecting your own self-hosted personal AI assistant (or external specialist) over A2A JSON-RPC 2.0 (`SendMessage`) for real-world case context, privacy tiers, quotas, and wire format |
| [**Home Assistant Alerts**](docs/home-assistant.md) | Official multi-device Home Assistant Blueprint for Android & iOS push alerts with severity channels, 1-tap decision links, and optional Matrix side-by-side delivery |
| [**Comparison vs. Commercial Solutions**](docs/commercial-comparison.md) | Feature matrix and trade-off analysis comparing Dokimasia with Abnormal AI, Darktrace/Email, Cisco/Armorblox, Sublime Security, and SEGs |
| [**Attachment Extraction Sandbox**](docs/attachment-extraction.md) | Hardened offline `network_mode: none` + `bubblewrap` inspection for PDF/QR/URI, offline Tesseract OCR, `.svg`, `.ics`, and Office XML |
| [**Message Analysis Timeline and Case Diagnostics**](docs/case-diagnostics.md) | Investigate processing delays, OCR failures and repeated reviews, then copy a metadata-only issue report |
| [**Threat Model**](docs/threat-model.md) | Threats mitigated, prompt-injection protections, lowering guarantees, trust boundaries, and non-goals |
| [**Hosting with Tailscale Serve**](docs/hosting-tailscale.md) | Recommended zero-port homelab deployment with automatic HTTPS |
| [**Hosting on LAN (`basic_session`)**](docs/hosting-lan-session.md) | Built-in password login with `scrypt` + HMAC session cookies |
| [**Hosting behind Reverse Proxy**](docs/hosting-reverse-proxy.md) | Traefik / Caddy / Authelia / Authentik ForwardAuth setup |
| [**Security Policy**](SECURITY.md) | Responsible disclosure and core security invariants |
| [**Contributing**](CONTRIBUTING.md) | Safety invariants, local tests, detection/brand pack guidelines, and migration rules |

---

## License

Dokimasia is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [`LICENSE`](LICENSE) for the full text.

---

## Stack Profiles & Container Images

Dokimasia ships with a single root [`compose.yaml`](compose.yaml) (pulling multi-arch GHCR images by default), [`compose.build.yaml`](compose.build.yaml) for local builds, and optional profiles:

| Command | Services started |
|---|---|
| `docker compose up -d` | **Default:** `postgres` (pgvector/pg17), `migrate` (one-shot DB role & schema setup), `dokimasia` (multi-mailbox monitor + background Investigator + Sent Watch), `ops` (scheduled jobs + automatic profile backfill), `portal` (defaults to `127.0.0.1:8793`, configurable host IP) |
| `DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d` | Adds the hardened offline `attachment-extractor` (`network_mode: none`, `bubblewrap`, seccomp, PDF text/QR/URIs, offline Tesseract OCR `eng`/`nld`/`deu`, SVG/ICS/Office XML) |
| `docker compose --profile operator up -d` | Adds `watchdog` + `status` (uses prebuilt `ghcr.io/rvleij/dokimasia-attested`, powers the portal Status view; opt-in read-only Docker socket) |

### Standard (`runtime`) vs. Attested (`attested`) Images (GHCR default + Docker Hub mirror)

All four published multi-arch (`linux/amd64` + `linux/arm64`) images are built on the same digest-pinned `python:3.14-slim-trixie` base (non-root `uid 10001`, no `pip`/`ensurepip`). GHCR is the default registry; every image and tag is mirrored with identical digests on Docker Hub:

| Image (GHCR default) | Docker Hub mirror | Target | Key difference | When to use |
|---|---|---|---|---|
| `ghcr.io/rvleij/dokimasia` | `rvleij/dokimasia` | `runtime` | Lean core image, **no Docker CLI**, zero Docker socket access | **Standard self-hosters** (default in `compose.yaml`) |
| `ghcr.io/rvleij/dokimasia-extractor` | `rvleij/dokimasia-extractor` | `runtime` | Offline `network_mode: none` + `bubblewrap` + Tesseract OCR attachment sandbox | **Standard self-hosters** enabling `--profile attachments` |
| `ghcr.io/rvleij/dokimasia-attested` | `rvleij/dokimasia-attested` | `attested` | Adds baked `docker`/`docker-compose` CLI, build manifest, and signed image integrity labels | **Operator / integrity setups:** `--profile operator` (`watchdog` + `status`) or attested operator fleets ([`docs/release-playbook.md`](docs/release-playbook.md)) |
| `ghcr.io/rvleij/dokimasia-extractor-attested` | `rvleij/dokimasia-extractor-attested` | `attested` | Same offline sandbox + OCR + source-verified integrity label | **Attested operator fleets** enabling the attachment overlay via `scripts/dokimasia-release-train.py` |

*(To pull from the Docker Hub mirror instead of GHCR, set `DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:latest`, `DOKIMASIA_EXTRACTOR_IMAGE=docker.io/rvleij/dokimasia-extractor:latest`, and optionally `DOKIMASIA_OPERATOR_IMAGE=docker.io/rvleij/dokimasia-attested:latest` in `.env`.)*

---

## Repository Structure

```text
dokimasia/               Core application package (IMAP monitoring, detection rules, behavioral baselines, AI triage & investigation, web portal, notifications, and trilingual catalogs)
config/                  Example instance and per-mailbox configuration templates
scripts/                 Operator utilities, scheduled jobs, pack validator, 28-case replay benchmark, and isolated PostgreSQL test runner
deploy/                  Dockerfiles, PostgreSQL initialization scripts, ordered SQL migrations, and public scam pattern packs
docs/                    Installation, updating, IMAP providers, hosting, threat model, and architecture guides
tests/                   Unit and isolated PostgreSQL integration test suites
```

---

## Development & Verification

```bash
# Lint checks (Ruff)
ruff check dokimasia scripts tests

# Fast unit tests (no PostgreSQL required)
python3 -m unittest discover -s tests -t .

# Full isolated disposable PostgreSQL + pgvector suite (requires Docker)
python3 scripts/test_disposable_pg.py

# Validate community detection packs & run offline 28-case replay benchmark
python3 scripts/validate_detection_packs.py --json
python3 scripts/replay_gap_suite.py --benchmark
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/development-flow.md`](docs/development-flow.md) for contribution and release workflows.
