# Dokimasia

**Dokimasia** is a self-hosted email security reviewer for personal, family, and small-team IMAP mailboxes (Mailcow/Dovecot, Fastmail, Gmail via App Password, and standard IMAP servers).

**Website:** [dokimasia.dev](https://dokimasia.dev) · **Issues:** [GitHub Issues](https://github.com/rvleij/dokimasia/issues) · **Security:** [`SECURITY.md`](SECURITY.md) · **License:** AGPL-3.0-or-later

Think of Dokimasia as a private second pair of eyes on your inbox. It watches incoming mail over IMAP, combines deterministic security checks with AI review and per-mailbox history, and catches phishing, business email compromise (BEC), fake invoices, bank-account (IBAN) swaps, malicious attachments, and multi-message scams that build trust before pivoting.

> **Hard safety boundary:** Zero SMTP sending, zero replies, and zero silent deletion. Dokimasia never marks mail as read (`\Seen`), never overwrites flags or stars you set yourself, and never auto-moves mail to `Junk`. It only flags suspicious messages and optionally moves confirmed high-risk threats to `AI Quarantine` after verifying the copy landed safely.
> *(Outlook.com / Hotmail / Microsoft 365 requires OAuth2 and is not currently supported.)*

---

## What It Does

- **Fast screening with deep follow-up:** Every arriving email is screened in under ~2 seconds using deterministic checks and a fast triage model. Uncertain messages (~5–15% of traffic) are handed to a background AI Investigator equipped with read-only mailbox search, DNS/domain-age checks, and optional website IBAN verification.
- **Deterministic safety seatbelt:** Prompt injection hidden inside an email can never clear hard security findings—such as a failed brand authentication check, a changed bank account number, a lookalike domain, a malicious link, or an active attachment payload.
- **Conversation, contact & payment memory:** Learns each mailbox's normal correspondents, writing patterns, and bank accounts (including a read-only 180-day backfill) without storing raw email bodies or OCR text in PostgreSQL. Spots reply-address shifts, dormant-thread revivals, display-name impersonation, and swapped IBANs while staying quiet on routine mail and newsletters.
- **Offline attachment inspection & `Sent` Watch:** An optional offline sandbox (no network access) inspects PDFs, QR codes, images via offline OCR (`eng`/`nld`/`deu`/`fra`), SVGs, calendar invites, and Office files. Outbound `Sent` Watch alerts you immediately if you reply to a suspected phishing thread.
- **Private web portal & flexible alerts:** Review flagged mail, approve or revoke bank accounts, and inspect timelines in English, Dutch, German, or French. Push alerts via `ntfy`, Home Assistant/webhooks, Telegram, or Matrix; expose the portal privately via Tailscale Serve, built-in password login, or a reverse proxy.

---

## Measured Detection Performance

Dokimasia ships reproducible offline replay suites (`scripts/replay_false_positives.py` and `scripts/replay_gap_suite.py --benchmark`) to test detection quality and false alarms before every release:

| Offline Benchmark (Deterministic Synthetic Corpus) | Result | What It Measures |
|---|---|---|
| **Safety seatbelt & false-positive replay** (200 cases) | **67 / 67** harmful caught (**0** missed)<br>**3 / 81** benign false alarms (**3.7%**, down from 21/81 after Investigator review) | End-to-end rules + triage + Investigator lowering across invoices, auth, brands, payments, newsletters, and threads |
| **Multi-mailbox policy & IMAP safety probes** | **8 / 8** preset probes passed<br>**14 / 14** mailbox safety checks passed | Adaptation across personal, billing, and support mailboxes; zero `\Seen` or human-flag mutations |
| **Attack & benign gap suite** (28 cases) | **20 / 20** attacks caught (**100%**)<br>**0 / 8** benign false alarms | QR/OCR lookalikes, Office remote templates, abused SaaS links, callback phishing, dormant threads, email bombing |
| **Multi-turn conversation-pivot replay** (5 paired sequences, 17 turns) | **7 / 7** first risky turns caught<br>**0 / 7** missed harmful · **0 / 7** benign false alarms | Benign relationship buildup that later pivots to BEC, credential theft, or scam vs. routine continuation (with and without history) |
| **Automated test suite** | **3,370+** unit & PostgreSQL 17 integration tests | Includes a 2,304-case deterministic lowering contract matrix and real non-superuser DB role isolation tests |

*Note: Offline replay suites use synthetic fixtures with fixed model opinions to prevent regressions and cannot by themselves establish live field rates across every real mailbox.*

---

## Architecture: How It Works

Dokimasia runs as a small set of isolated, non-root, read-only Docker containers (multi-arch `linux/amd64` + `linux/arm64`) with Linux seccomp filtering enabled by default:

```text
  IMAP Server (read-only IDLE / BODY.PEEK)
        │
        ▼ (via egress-proxy)
  ┌──────────────────────────┐      Unix socket       ┌──────────────────────────┐
  │  dokimasia (worker)      │ ◄────────────────────► │  attachment-extractor    │
  │  - deterministic checks  │  (optional profile)    │  (offline, no network,   │
  │  - baselines & Stage 1   │                        │   bubblewrap + OCR)      │
  │  - Stage 2 Investigator  │                        └──────────────────────────┘
  │  - Sent Watch            │
  └───────┬──────────┬───────┘
          │          │  internal egress_net (no direct internet/LAN route)
          │          ▼
          │   ┌──────────────────────────┐
          │   │  egress-proxy            │ ──► Allowlisted IMAP, LLM, alerts,
          │   │  - per-role allowlists   │     public GET broker (RDAP/IBAN),
          │   │  - local DNS forwarder   │     and your host DNS (zero DoH)
          │   └──────────────────────────┘
          ▼  db_worker_net (least-privilege DB logins, zero owner creds)
  ┌──────────────────────────┐      db_portal_net     ┌──────────────────────────┐
  │  PostgreSQL 17 + pgvector│ ◄────────────────────► │  portal (web UI)         │
  │  (metadata & baselines;  │                        │  - read-only views & RPC │
  │   optional per-mailbox   │      db_worker_net     ├──────────────────────────┤
  │   Row-Level Security)    │ ◄────────────────────► │  ops (digests & feeds;   │
  └──────────────────────────┘                        │   zero IMAP credentials) │
                                                      └──────────────────────────┘
```

- **Compartmentalized by default:** Runtime containers never hold database owner passwords, `ops` holds zero IMAP passwords, and ordinary services (`dokimasia`, `ops`, `portal`, `watchdog`, `status`) have zero Docker socket access.
- **Controlled outbound traffic:** Workers and background jobs sit on an internal Docker network behind `egress-proxy`, which automatically allows your configured IMAP, LLM (including local LAN Ollama), and notification endpoints while blocking unexpected LAN or internet pivoting.
- **Optional per-mailbox isolation:** Multi-mailbox setups can run one container, state volume, and PostgreSQL 17 Row-Level Security login per mailbox (`python3 -m dokimasia.compose_isolation generate --write-env`) so Mailbox A cannot read or modify Mailbox B's data.
- **Optional profiles:** Add `--profile attachments` for the offline attachment sandbox and `--profile operator` for host/container health monitoring via a single secret-free `admin` controller. See [`docs/architecture.md`](docs/architecture.md) and [`docs/hardening-isolation.md`](docs/hardening-isolation.md).

---

## Portal at a Glance

*Click any screenshot to view full size (sample data only — zero real mailbox data).*

<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-overview.png"><img src="docs/images/portal-overview.png" width="420" alt="Dokimasia Portal — Overview dashboard"></a><br>
      <sub><b>Overview</b> — Pending decisions, daily volume, 14-day warnings, and mailbox health</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mail-stream.png"><img src="docs/images/portal-mail-stream.png" width="420" alt="Dokimasia Portal — Mail Stream"></a><br>
      <sub><b>Mail Stream</b> — Verdict filters, SPF/DKIM/DMARC telemetry, and case timelines</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigations.png"><img src="docs/images/portal-investigations.png" width="420" alt="Dokimasia Portal — Investigations hub"></a><br>
      <sub><b>Investigations</b> — Deep AI reasoning cards, IBAN receipts, and flag checks</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-statistics.png"><img src="docs/images/portal-statistics.png" width="420" alt="Dokimasia Portal — Statistics view"></a><br>
      <sub><b>Statistics</b> — Mail &amp; decision KPIs, tactic memory, and calibration meters</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigator-metrics.png"><img src="docs/images/portal-investigator-metrics.png" width="420" alt="Dokimasia Portal — Investigator & Sent Watch metrics"></a><br>
      <sub><b>Investigator &amp; Sent Watch</b> — 30-day outcomes, trigger gates, and contact maturity</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mailbox-baselines.png"><img src="docs/images/portal-mailbox-baselines.png" width="420" alt="Dokimasia Portal — Mailbox Baselines"></a><br>
      <sub><b>Mailbox Baselines</b> — Per-mailbox traffic profile and conversation identity graph</sub>
    </td>
  </tr>
</table>

---

## 5-Minute Quick Start

**Requirements:** Docker Compose **2.24.0+**, Python **3.12+** (for the setup wizard), an IMAP mailbox password, and an OpenAI-compatible LLM API key (OpenAI, Ollama Cloud, DeepInfra, OpenRouter, or local Ollama).

```bash
# 1. Clone the repository
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia

# 2. Generate .env (chmod 600), config/instance.toml, and config/mailboxes/primary.toml
#    (add `--provider gmail` for Gmail presets)
python3 -m dokimasia.init_cli
# Fill in DOKIMASIA_IMAP_PW_PRIMARY and OPENAI_API_KEY in .env

# 3. Start PostgreSQL, run automatic DB setup/migrations, and launch Dokimasia
docker compose up -d
docker compose ps -a
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
```

Start in `mode = "dark"` (observe-only), review verdicts at `http://127.0.0.1:8793/`, then move to `flag_only` and `move` when ready.

- **Upgrading an existing install?** Check [`docs/updating.md`](docs/updating.md#choose-your-update-path) before pulling new images (install the `v2026.12.19.1` bridge before upgrading to `v2026.12.20`).
- **Building from source or mirroring from Docker Hub?** Use `docker compose -f compose.yaml -f compose.build.yaml up -d --build` or set `DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:latest` in `.env`.
- **Full setup guide:** [`docs/getting-started.md`](docs/getting-started.md)

---

## Documentation

| Guide | What It Covers |
|---|---|
| [**Getting Started**](docs/getting-started.md) | Step-by-step install, setup wizard, Compose profiles, alerts, and safe rollout |
| [**Updating & Rollback**](docs/updating.md) | Safe upgrades, host schema transitions, backups, secret rotation, and rollback |
| [**Architecture**](docs/architecture.md) & [**Decision Flow**](docs/decision-flow.md) | System design, two-tier AI pipeline, single-writer IMAP model, and decision flowcharts |
| [**Hardening & Isolation**](docs/hardening-isolation.md) & [**Threat Model**](docs/threat-model.md) | Container/network/DB/seccomp isolation, egress proxy, per-mailbox RLS, and [outbound data matrix](docs/privacy-and-outbound-data.md) |
| [**IMAP Providers**](docs/imap-providers.md) & [**LLM Providers**](docs/llm-providers.md) | Mailcow/Dovecot, Fastmail, Gmail setup; triage & investigator model selection and costs |
| [**Attachment Sandbox**](docs/attachment-extraction.md) & [**A2A Agents**](docs/a2a-agents.md) | Offline PDF/OCR/Office extraction sandbox and optional personal/specialist agent integration |
| [**Hosting Guides**](docs/hosting-tailscale.md) | [Tailscale Serve](docs/hosting-tailscale.md), [LAN password login](docs/hosting-lan-session.md), [Reverse Proxy / SSO](docs/hosting-reverse-proxy.md), and [Home Assistant Alerts](docs/home-assistant.md) |
| [**Detection, Benchmarks & Diagnostics**](docs/false-positive-replay.md) | [Campaigns & Floods](docs/campaign-metadata.md), [False-positive replay](docs/false-positive-replay.md), [Case Diagnostics](docs/case-diagnostics.md), [Portal Choices](docs/flag-answers.md), and [Commercial Comparison](docs/commercial-comparison.md) |
| [**Changelog**](CHANGELOG.md) & [**Release Notes**](docs/releases/v2026.12.26.1.md) | Release history, latest notes, and [`docs/releases/TEMPLATE.md`](docs/releases/TEMPLATE.md) |
| [**Security Policy**](SECURITY.md) & [**Contributing**](CONTRIBUTING.md) | Responsible disclosure, safety invariants, tests, and [`docs/development-flow.md`](docs/development-flow.md) |

---

## Local Verification

```bash
ruff check dokimasia scripts tests
python3 -m unittest discover -s tests -t .
python3 scripts/test_disposable_pg.py
python3 scripts/replay_false_positives.py
python3 scripts/replay_gap_suite.py --benchmark
```

---

## Thanks

I want to thank Dokimasia’s first two contributors.

Bernd Ziegenhagen, thank you for testing Dokimasia so thoroughly and telling me what it caught and what it got wrong. I couldn’t have brought Dokimasia’s detection and precision to where they are today without your feedback.

[@Enach](https://github.com/Enach), thank you for opening the [first pull request for French support](https://github.com/rvleij/dokimasia/pull/226). I especially appreciate that you went beyond translation and included phishing tactics specific to France.

— Robin Vleij

---

Licensed under **GNU AGPL-3.0-or-later** ([`LICENSE`](LICENSE)).
