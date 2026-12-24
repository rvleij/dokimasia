# Dokimasia

Self-hosted AI + deterministic email security reviewer for personal, family, and small-team IMAP mailboxes (**Mailcow/Dovecot, Fastmail, Gmail via App Password, and standard IMAP servers**).

**Website:** [dokimasia.dev](https://dokimasia.dev) · **Issues:** [GitHub Issues](https://github.com/rvleij/dokimasia/issues) · **Security:** [`SECURITY.md`](SECURITY.md) · **License:** AGPL-3.0-or-later

Dokimasia watches your IMAP inbox over `IDLE` (or polling), combines **deterministic security checks**, **per-mailbox conversation, identity, and style baselines**, **local threat intelligence**, a **fast initial AI triage**, and a **background multi-step Investigator**, taking only two bounded actions on your mailbox: **flagging suspicious mail** and optionally **moving high-risk threats into an `AI Quarantine` folder** (existing `AI Reviewed` folders stay supported).

> **Zero SMTP capability, zero autonomous replies, zero silent deletion.**
> Dokimasia never marks your mail as `\Seen`, never overwrites flags you set yourself, and never auto-moves messages to `Junk` — only an explicit human click can move mail to `Junk`.
> *(Works with standard IMAP servers and **Gmail via App Password**; **Outlook.com / Hotmail / Microsoft 365** requires OAuth2 and is not supported unless requested.)*

---

## Why Dokimasia?

- **AI judgment backed by a universal safety seatbelt:** Every message is gathered with rich, factual context (authentication headers, conversation history, domain age, link structure, attachment findings, and payment baselines) and evaluated by a fast initial AI triage plus a unified, tool-using background Investigator. Prompt injection hidden inside an email can never override a hard security safeguard (such as a failed brand authentication check, a changed bank account number, a malicious link, a punycode spoof, or an active-content attachment), nor can it bypass high-risk combinations like an unauthenticated payment demand or an off-channel credential request. At the same time, noisy heuristics and soft lookalike cues feed the Investigator as context instead of locking legitimate mail behind permanent false alarms.
- **Context-aware bank account (IBAN) protection:** Dokimasia separates routine mentions of bank details from genuine payment risk. Passive account numbers printed in newsletters, promotional footers, legal signatures, or automatic-debit confirmations are ignored instead of interrupting you. When a real correspondent or an established, authenticated business sends a logical first-time invoice, the Investigator verifies the conversation context (and optionally checks the sender's official website) before clearing the message quietly in an explicit **`observed`** state (`012`) — distinct from independently **`verified`** and **`revoked`** accounts — with one-click *Verify* and *Revoke* controls in **Investigations**. Explicit manual portal anchoring is also permitted for `dmarc=none` senders with aligned DKIM (`013`), while automatic observation and website verification remain gated on `dmarc=pass`. Any *different* account number from an observed or verified sender, or any sender with a revoked account, stays strictly locked for human review.
- **Adapts to any mailbox type:** Works with full parity on standard IMAP servers (Mailcow/Dovecot, Fastmail, Gmail via App Password, and generic IMAP — with or without Rspamd). Each mailbox automatically learns its own normal traffic pattern and can optionally declare a role description and policy preset (`strict_personal`, `balanced`, `business_ap`, or `inbound_support`) so personal inboxes, billing desks, and support queues get sensible defaults without relaxing core security guarantees.
- **Non-destructive IMAP behavior:**
  - Uses read-only inbox reads for all screening, conversation lookups, 180-day history backfills, initial 30-day catch-up, and outbound `Sent` monitoring — never marks your messages as read.
  - Live-first onboarding protects newly arriving mail in under two seconds, quietly catches up the newest 30 days of your inbox without push-notification noise while populating Portal Decision Cards, and gives you simple controls for older mail.
  - Automatically discovers your provider's standard folders (`Sent`, `Archive` or `All Mail`, `Spam`) across localized servers while strictly skipping `Trash` and `Junk`.
  - Never overwrites flags or stars you set yourself; only flags created by Dokimasia can be cleared on approval or upgraded in place when the Investigator elevates an unread suspicious message to phishing.
  - Quarantine moves verify that the copied message landed with the exact same message identity before removing the inbox copy — never deleting a message without proof.
  - Adapts automatically to each mail server: applies Apple Mail colour flags and Dokimasia keywords on Dovecot/Mailcow/Fastmail, `Dokimasia/<State>` labels on Gmail, an opt-in `Dokimasia-Checked` tag for clean mail, optional Thunderbird tags, and ledger-backed ownership tracking on Gmail so your own stars stay untouched.
- **Conversation, identity, style & payment memory:** Learns compact per-mailbox baselines from live mail and a resumable 180-day read-only backfill (including people you write to in `Sent`), protected against poisoning and reinforced only when mail passes cleanly or you confirm it is legitimate. Detects display-name impersonation, supplier lookalike domains, mid-thread recipient drops, dormant-thread revivals, reply-address shifts, first-time sensitive requests from established contacts, subtle multi-cue behavioral drift, email-bombing floods, linkless callback phishing, abused cloud-service links, and invoice or IBAN changes — while storing **zero raw email bodies, raw phone numbers, or raw OCR text** in PostgreSQL.
- **Unified background Investigator with nine read-only tools:** Automatically routes uncertain emails (~5–15% of traffic) to a deeper reasoning model equipped with read-only thread, sender, colleague, and full-body mailbox search, historical baselines, cached domain-age and DNS posture checks (including links recovered from images via OCR), optional official-website IBAN verification, and optional personal or specialist A2A agents. Confirmed suspicious mail keeps an orange inbox flag; phishing upgrades add a red warning and request quarantine for unread mail when independent evidence supports the move ([see how upgrades work](docs/architecture.md#investigator-upgrades)). The portal's **Investigations** view records every outcome and lets you pin or revoke bank accounts in one click.
- **Opt-in A2A integration with personal & specialist agents ([`docs/a2a-agents.md`](docs/a2a-agents.md)):** Lets the Investigator ask your own self-hosted personal AI assistant or external specialist agent for real-world context — such as whether you are actually expecting an invoice, shipment, or appointment. Strictly scoped per mailbox with two privacy tiers, daily call budgets, injection isolation, and advisory-only authority.
- **Outbound `Sent` Watch:** Read-only monitoring of your `Sent` folder (seeding the newest 7 days up to 200 messages on first run) sends urgent *"You replied to a suspected phishing thread"* alerts — both immediately when you reply and retroactively if an investigation later flags the thread — and detects unusual outbound account-takeover bursts against a 7-day baseline.
- **Offline attachment sandbox, offline OCR & community detection packs:** Optional offline container (no network access, inner sandbox, strict system-call filter) inspects PDF active content, PDF text/links/QR codes, image QR codes, offline Tesseract OCR (`eng`/`nld`/`deu`) on images and scanned PDFs, SVG scripts/links, calendar invites, and Office remote templates/links. Ships validated declarative packs for abused cloud platforms, social-engineering tactics, and regional intent rules alongside offline replay benchmarks.
- **Trilingual (`en` default + `nl` + `de`):** English by default for the web portal, alerts, digests, AI prompts, and detection packs, with complete Dutch and German translations built in.
- **Flexible alerts & zero-exposure portal:** Push alerts via `ntfy`, `webhook` ([Home Assistant](docs/home-assistant.md), Discord, Slack, Gotify), `telegram`, `matrix`, or `none` (portal-only), with per-recipient routing, severity thresholds, and optional overnight quiet hours. Access the portal over **Tailscale Serve**, built-in password login, reverse-proxy single sign-on, or localhost.
- **Hardened by design:** Non-root read-only containers, a dedicated least-privilege database role for the web portal, and offline attachment isolation.

---

## Portal at a Glance

*Click any thumbnail to open the full-size screenshot (illustrative sample data rendered from the v2026.12.14 portal — zero real mailbox data).*

<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-overview.png"><img src="docs/images/portal-overview.png" width="420" alt="Dokimasia Portal — Overview dashboard showing an open decision, daily counters, 14-day investigated warning chart, recent receipts, and mailbox health"></a><br>
      <sub><b>Overview</b> — Pending decisions, daily volume, 14-day investigated warnings, recent receipts, and mailbox status</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mail-stream.png"><img src="docs/images/portal-mail-stream.png" width="420" alt="Dokimasia Portal — Mail Stream showing 7-day mail volume, verdict filters, SPF/DKIM/DMARC telemetry, and expandable decision details"></a><br>
      <sub><b>Mail Stream</b> — 7-day verdict filters, SPF/DKIM/DMARC telemetry, and links to Message Analysis Timeline &amp; Case Diagnostics</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigations.png"><img src="docs/images/portal-investigations.png" width="420" alt="Dokimasia Portal — Investigations hub with Deep AI, IBAN Receipts, and Flag Checks tabs, execution telemetry, and Investigator reasoning cards"></a><br>
      <sub><b>Investigations (Deep AI)</b> — Deep AI, IBAN Receipts (<code>observed</code>/<code>verified</code>/<code>revoked</code>), and Flag Checks hub with execution telemetry</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-statistics.png"><img src="docs/images/portal-statistics.png" width="420" alt="Dokimasia Portal — Statistics view with mail and decision KPIs, tactic memory, behavioral calibration meters, and 7-day verdict breakdown"></a><br>
      <sub><b>Statistics</b> — Mail &amp; decision KPIs, agent harness metrics, 7-day verdict breakdown, and calibration meters</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigator-metrics.png"><img src="docs/images/portal-investigator-metrics.png" width="420" alt="Dokimasia Portal — 30-day Investigator outcomes, top trigger gates, Outbound Sent Watch, and contact maturity tiers"></a><br>
      <sub><b>Investigator, Triggers &amp; Sent Watch</b> — 30-day Investigator outcomes, top gate triggers, Outbound Sent Watch, and identity maturity</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mailbox-baselines.png"><img src="docs/images/portal-mailbox-baselines.png" width="420" alt="Dokimasia Portal — Mailbox Baselines showing mailbox profile cards, two-way ratio, arrival baseline, and conversation identity graph"></a><br>
      <sub><b>Mailbox Baselines</b> — Mailbox profile baselines, two-way ratio, arrival thresholds, and conversation identity graph</sub>
    </td>
  </tr>
</table>

---

**Already installed?** [Choose the correct upgrade path](docs/updating.md#choose-your-update-path)
before pulling images. Install the **v2026.12.19.1** bridge before v2026.12.20.
For a missed release, use [standard Compose recovery](docs/updating.md#standard-compose-recovery)
or the [attested release train](docs/release-playbook.md#install-the-bridge).
Attested v2026.12.18 release-channel installations need the v2026.12.19 step first.

## 5-Minute Quick Start

You need **Docker Compose >= 2.24.0**, an **IMAP mailbox** (your own IMAP server / Fastmail with an IMAP-only app password, or Gmail with a Google App Password), and an **OpenAI-compatible LLM API key** (Ollama Cloud, OpenAI, DeepInfra, OpenRouter, or local Ollama).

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
docker compose ps -a
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
```

A ready portal confirms HTTP access. [Check the first scheduled jobs](docs/getting-started.md#verify-scheduled-work) to confirm mailbox monitoring.

*(Prefer to build from local source instead of pulling GHCR images? Run `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.)*

For a headless server, use [authenticated LAN or VPN access](docs/hosting-lan-session.md) with `--portal-host-ip` and `--public-url`, or keep your [SSO proxy](docs/hosting-reverse-proxy.md). Use your configured URL in place of loopback in the examples.

Start safely in `mode = "dark"` (observe-only), verify verdicts in the portal at `http://127.0.0.1:8793/`, then ramp up to `flag_only` and `move`.

👉 **Follow the full step-by-step guide:** [**Getting Started & Installation (`docs/getting-started.md`)**](docs/getting-started.md)

---

## Documentation

| Guide | What it covers |
|---|---|
| [**Getting Started & Installation**](docs/getting-started.md) | Complete installation with the interactive setup wizard, Docker Compose, automatic PostgreSQL + pgvector setup, `instance.toml`, mailbox config, portal login, alerts, and safe rollout |
| [**Updating & Rollback**](docs/updating.md) | Pinned upgrades and recovery for both deployment types, backups, automatic database migrations, 180-day profile backfill, secret rotation, and rollback |
| [**IMAP Provider Setup**](docs/imap-providers.md) | Configuring Mailcow/Dovecot, Fastmail, Gmail (App Password), and generic IMAP servers (`authserv_id`, optional Rspamd, color flags vs `\Flagged`) |
| [**LLM Models & Providers**](docs/llm-providers.md) | Choosing fast initial triage (`[llm]`) vs. reasoning investigation (`[investigator_llm]`) models, provider configs (Ollama Cloud, OpenAI, OpenRouter, DeepInfra, local Ollama/vLLM), tuning tips, and cost estimates |
| [**Architecture**](docs/architecture.md) | System overview, single-writer safety model, two-tier triage + background Investigator pipeline, Sent Watch, and privacy-minimized storage |
| [**Decision Flow**](docs/decision-flow.md) | End-to-end mail-processing decision flowchart across intake, rules, Stage 1, Stage 2, IBAN contracts, and IMAP actions |
| [**Agent Harness Design**](docs/target-architecture-agent-harness.md) | Architectural design decisions, anti-injection safeguards, tool belt design, evidence verification guarantees, and configuration options |
| [**A2A Personal & Specialist Agents**](docs/a2a-agents.md) | Connecting your own self-hosted personal AI assistant (or external specialist) over A2A JSON-RPC 2.0 (`SendMessage`) for real-world case context, privacy tiers, quotas, and wire format |
| [**Home Assistant Alerts**](docs/home-assistant.md) | Official multi-device Home Assistant Blueprint for Android & iOS push alerts with severity channels, 1-tap decision links, and optional Matrix side-by-side delivery |
| [**Comparison vs. Commercial Solutions**](docs/commercial-comparison.md) | Feature matrix and trade-off analysis comparing Dokimasia with Abnormal AI, Darktrace/Email, Cisco/Armorblox, Sublime Security, and SEGs |
| [**Attachment Extraction Sandbox**](docs/attachment-extraction.md) | Hardened offline `network_mode: none` + `bubblewrap` inspection for PDF/QR/URI, offline Tesseract OCR, `.svg`, `.ics`, and Office XML |
| [**Message Analysis Timeline and Case Diagnostics**](docs/case-diagnostics.md) | Investigate processing delays, OCR failures and repeated reviews, then copy a metadata-only issue report |
| [**Portal Decision Choices**](docs/flag-answers.md) | What each confirmation button does, aligned-DKIM manual bank-account verification eligibility, and audit guarantees |
| [**False-Positive Replay Suite**](docs/false-positive-replay.md) | Offline regression fixtures and paired conversation-pivot replay benchmark for scoring, baseline, and triage changes |
| [**Threat Model**](docs/threat-model.md) | Threats mitigated, prompt-injection protections, lowering guarantees, trust boundaries, and non-goals |
| [**Hosting with Tailscale Serve**](docs/hosting-tailscale.md) | Recommended zero-port homelab deployment with automatic HTTPS |
| [**Hosting on LAN (`basic_session`)**](docs/hosting-lan-session.md) | Built-in password login with `scrypt` + HMAC session cookies |
| [**Hosting behind Reverse Proxy**](docs/hosting-reverse-proxy.md) | Traefik / Caddy / Authelia / Authentik ForwardAuth setup |
| [**Changelog**](CHANGELOG.md) & [**v2026.12.19.2 Release Notes**](docs/releases/v2026.12.19.2.md) | Full release history and `v2026.12.19.2` summary, verification results, and upgrade steps |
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
