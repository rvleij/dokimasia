# Dokimasia

Self-hosted AI + deterministic email security reviewer for personal, family, and small-team IMAP mailboxes (**Mailcow/Dovecot, Fastmail, Gmail (App Password), and generic IMAP servers**).

**Website:** [dokimasia.dev](https://dokimasia.dev) · **Issues:** [GitHub Issues](https://github.com/rvleij/dokimasia/issues) · **Security:** [`SECURITY.md`](SECURITY.md) · **License:** AGPL-3.0-or-later

Dokimasia watches your IMAP inbox over `IDLE` (or polling), combines **deterministic security rules**, **conversation-aware identity & style profiles**, **local threat intelligence**, a **fast Phase-1 LLM triage**, and an **async multi-step Investigator agent harness**, and takes only two bounded actions on your mailbox: **flagging suspicious mail** and optionally **moving high-risk threats into an `AI Quarantine` folder** (existing `AI Reviewed` setups stay supported).

> **Zero SMTP capability, zero autonomous replies, zero silent deletion.**
> Dokimasia never marks your mail as `\Seen`, never overwrites flags you set yourself, and never auto-moves messages to `Junk` — only an explicit human click can move mail to `Junk`.
> *(Works with standard IMAP servers and **Gmail via App Password**; **Outlook.com / Hotmail / Microsoft 365** requires OAuth2 and is not supported unless requested.)*

---

## Why Dokimasia?

- **Deterministic safety floor:** Prompt injection inside an untrusted email (including hidden HTML, zero-width Unicode, or embedded prompt-injection directives) can never lower a hard rule floor (SPF/DKIM/DMARC failure, brand or personal-contact lookalike, IBAN change, malicious link, risky attachment). Consumer shared mailbox domains (`gmail.com`, `googlemail.com`, etc.) are automatically guarded so stranger `@gmail.com` senders never receive `own_domain` trust.
- **Non-destructive IMAP invariants:**
  - Read-only `EXAMINE` + `BODY.PEEK[]` for all inbox reads, thread/Sent context lookups, 180-day profile backfills, and outbound Sent monitoring — never sets `\Seen`.
  - Automatic RFC 6154 `SPECIAL-USE` folder discovery across localized Mailcow/Dovecot/Fastmail and `[Gmail]` / `[Google Mail]` mailboxes (`Sent`, `Archive` / `All Mail`, `Spam`), strictly refusing localized `Trash` and `Junk` folders.
  - Never overwrites human-set `\Flagged`.
  - Message-ID-verified `COPY` + RFC 4315 single-UID `UID EXPUNGE` (`UIDPLUS`, with guarded bare `EXPUNGE` fallback) to `AI Quarantine` (never deletes without proving the copy landed).
  - Automatic `PERMANENTFLAGS` detection: uses Apple Mail color flags (`$MailFlagBit*` + `$Dokimasia*` ownership keywords) on Dovecot/Mailcow/Fastmail, optional Thunderbird tags (`$label1/$label2/$label4`), and gracefully falls back to standard `\Flagged` + PostgreSQL ledger-backed safe unflagging on Gmail IMAP.
- **Behavioral Profiling — identity, mailbox-role, style & payment memory (PostgreSQL + pgvector):** Builds compact per-mailbox profiles via live traffic and resumable 180-day read-only IMAP backfill — with anti-poisoning guards and closed-loop `review_valid` learning. Catches personal display-name impersonation, vendor cousin-domain lookalikes, mid-thread full/partial `Cc`-drops, dormant-thread revivals, `Reply-To` shifts, first-time sensitive asks on `mature_two_way` senders, 6-cue composite weak-signal drift, multi-signal adaptive email-bombing floods, linkless callback phishing (TOAD), abused SaaS links, and BEC/invoice IBAN swaps while keeping **zero raw email bodies, raw phone numbers, or raw OCR text** in PostgreSQL.
- **Async Investigator agent harness & evidence contracts:** Routes the ~5–15% Doubt/Pivot slice to a bounded two-tier `[investigator_llm]` worker with read-only IMAP full-body `TEXT` search, extended PG baseline reads, passive RDAP/DNS/CNAME/CT domain intel (including OCR-extracted hosts), and optional SSRF-hardened web/IBAN provenance verification. Deterministic Python evidence contracts enforce all lowering rules, never holding back `payment.changed` or `flood_buried_alert_candidate` warnings, and logging outcomes in the portal's **Investigated** view with 1-click IBAN anchor receipts.
- **Opt-in A2A interface to personal & specialist agents ([`docs/a2a-agents.md`](docs/a2a-agents.md)):** Lets the Investigator query your own self-hosted **personal AI agent** (or external specialist agents) over standard **A2A JSON-RPC 2.0 (`SendMessage`)** for real-world case context — such as whether you actually expect an invoice, shipment, or appointment from a sender. Bound strictly per mailbox with two explicit privacy tiers, atomic daily quotas, nonce-wrapped prompt-injection isolation, and strictly **advisory-only** authority.
- **Outbound `Sent` Watch:** Read-only `EXAMINE` monitoring of `Sent` fires urgent *"You replied to a suspected phishing thread"* alerts (on both forward replies and retroactive investigator/clawback upgrades) and detects outbound account-takeover bursts against a 7-day baseline without poisoning contact profiles.
- **Deep offline sandbox + offline Tesseract OCR & community detection packs:** Optional `network_mode: none` + `bubblewrap` + seccomp extractor inspects granular structural PDF active content, PDF text/QR/URI annotations, PNG/JPEG QR, **offline Tesseract OCR (`eng`/`nld`/`deu`)** on PNG/JPEG attachments and scanned PDFs, `.svg` scripts/links, `.ics` external links, and Office XML remote templates/hyperlinks. Pure-stdlib declarative detection packs (`dokimasia/packs/`) ship 47 abused SaaS domains, 12 ReDoS-free community tactic rules (including TOAD and VEC document lures), and 62 regional taxonomy rules with a validator CLI and 28-case offline replay benchmark.
- **Trilingual (`en` default + `nl` + `de`):** English by default for UI, alerts, digests, LLM prompts, and public scam packs, with full Dutch (`nl`) and German (`de`) support built in.
- **Pluggable alerts & zero-exposure portal:** Push alerts via `ntfy`, `webhook` ([Home Assistant](docs/home-assistant.md), Discord, Slack, Gotify), `telegram`, `matrix`, or `none` (portal-only), with per-recipient routing and severity thresholds. Access the decision portal over **Tailscale Serve**, **built-in password login** (`basic_session`), **reverse-proxy ForwardAuth** (Traefik/Authelia/Authentik/Caddy), or localhost.
- **Hardened by design:** Non-root read-only containers (`cap_drop: ALL`, `no-new-privileges`), least-privilege PostgreSQL role for the portal (`dokimasia_cards`) with `SECURITY BARRIER` views, and isolated offline attachment extraction.

---

## Portal at a Glance

*Click any thumbnail to open the full-size screenshot (mailbox names, senders, domains, and personal email subjects redacted).*

<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-overview.png"><img src="docs/images/portal-overview.png" width="420" alt="Dokimasia Portal — Overview dashboard showing pending decisions, daily volume, Agent Harness activity, investigated warnings, and mailbox status"></a><br>
      <sub><b>Overview</b> — Pending decisions, daily volume, Agent Harness activity, investigated warnings, and mailbox status</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mail-stream.png"><img src="docs/images/portal-mail-stream.png" width="420" alt="Dokimasia Portal — Mail Stream showing 7-day mail volume, verdict filters, SPF/DKIM/DMARC and Rspamd telemetry, and campaign indicators"></a><br>
      <sub><b>Mail Stream</b> — 7-day mail volume, verdict filters, SPF/DKIM/DMARC &amp; Rspamd telemetry, and campaign indicators</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigations.png"><img src="docs/images/portal-investigations.png" width="420" alt="Dokimasia Portal — Investigations hub with Deep AI, IBAN Receipts, and Flag Checks tabs, outbox/tool telemetry, and Investigator reasoning"></a><br>
      <sub><b>Investigations (Deep AI)</b> — Unified Deep AI, IBAN Receipts, and Flag Checks hub with outbox/tool telemetry and Investigator reasoning</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-statistics.png"><img src="docs/images/portal-statistics.png" width="420" alt="Dokimasia Portal — Statistics view with mail and decision KPIs, tactic memory, RDAP and clawbacks, Agent Harness and profile metrics, and 7-day verdict breakdown"></a><br>
      <sub><b>Statistics</b> — Mail &amp; decision KPIs, tactic memory, RDAP &amp; clawbacks, Agent Harness &amp; profile metrics, and 7-day verdict breakdown</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="docs/images/portal-investigator-metrics.png"><img src="docs/images/portal-investigator-metrics.png" width="420" alt="Dokimasia Portal — 30-day Investigator outcomes, top Doubt/Pivot gate triggers, Outbound Sent Watch, and contact maturity tiers"></a><br>
      <sub><b>Investigator, Triggers &amp; Sent Watch</b> — 30-day Investigator outcomes, top Doubt/Pivot gate triggers, Outbound Sent Watch, and contact maturity tiers</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/images/portal-mailbox-baselines.png"><img src="docs/images/portal-mailbox-baselines.png" width="420" alt="Dokimasia Portal — Behavioral Profiling v2 Mailbox Baselines showing auto-learned archetype, two-way ratio, arrival p95 and flood baseline, languages, and top intents"></a><br>
      <sub><b>Mailbox Baselines</b> — Behavioral Profiling v2 auto-learned mailbox archetype, two-way ratio, arrival p95 / flood baseline, languages, and top intents</sub>
    </td>
  </tr>
</table>

---

## 5-Minute Quick Start

You only need **Docker Compose**, an **IMAP mailbox** (your own IMAP server / Fastmail with an IMAP-only app password, or Gmail with a Google App Password), and an **OpenAI-compatible LLM API key** (Ollama Cloud, OpenAI, DeepInfra, OpenRouter, or local Ollama).

Prebuilt multi-arch (`linux/amd64` + `linux/arm64`) images are published on GitHub Container Registry (`ghcr.io/rvleij/dokimasia` and `ghcr.io/rvleij/dokimasia-extractor`, default) and mirrored on Docker Hub (`docker.io/rvleij/dokimasia` and `docker.io/rvleij/dokimasia-extractor`), and database bootstrap + schema migrations run automatically on startup.

```bash
# 1. Clone the repository
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia

# 2. Generate .env (chmod 600), config/instance.toml, and config/mailboxes/primary.toml
#    (requires Python 3.12+; add `--provider gmail` for Gmail's preset defaults)
python3 -m dokimasia.init_cli
# Then fill in DOKIMASIA_IMAP_PW_PRIMARY and OPENAI_API_KEY inside .env

# 3. Start PostgreSQL, run automatic DB bootstrap/migrations, and launch Dokimasia + Ops + Portal
docker compose up -d
docker compose ps && curl -fsS http://127.0.0.1:8793/healthz
```

*(Prefer to build from local source instead of pulling GHCR images? Run `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.)*

Start safely in `mode = "dark"` (observe-only), verify verdicts in the portal at `http://127.0.0.1:8793/`, then ramp up to `flag_only` and `move`.

👉 **Follow the full step-by-step guide:** [**Getting Started & Installation (`docs/getting-started.md`)**](docs/getting-started.md)

---

## Documentation

| Guide | What it covers |
|---|---|
| [**Getting Started & Installation**](docs/getting-started.md) | Complete installation with `dokimasia-init`, Docker Compose, automatic PostgreSQL + pgvector bootstrap, `instance.toml`, mailbox config, portal auth, notifications, and `dark -> flag_only -> move` ramp |
| [**Updating & Rollback**](docs/updating.md) | Safe upgrades (`docker compose pull && docker compose up -d`), `pg_dump` backups, ordered SQL migrations (`001+`), 180-day profile backfill, secret rotation, and rollback |
| [**IMAP Provider Setup**](docs/imap-providers.md) | Configuring Mailcow/Dovecot, Fastmail, Gmail (App Password), and generic IMAP servers (`authserv_id`, optional Rspamd, color flags vs `\Flagged`) |
| [**LLM Models & Providers**](docs/llm-providers.md) | Choosing fast Phase-1 (`[llm]`) vs. reasoning Phase-2 (`[investigator_llm]`) models, provider configs (Ollama Cloud, OpenAI, OpenRouter, DeepInfra, local Ollama/vLLM), reasoning-model tips, and cost estimates |
| [**Architecture**](docs/architecture.md) | Runtime topology, single-writer safety model, Phase-1 + Async Investigator pipeline, Sent Watch, and PostgreSQL + pgvector storage |
| [**Agent Harness Architecture & Roadmap**](docs/target-architecture-agent-harness.md) | Full design spec & implemented Phases 1–4 architecture (conversation context, Investigator evidence contracts, web/A2A verification, deep sandbox, Sent Watch, packs) |
| [**A2A Personal & Specialist Agents**](docs/a2a-agents.md) | Connecting your own self-hosted personal AI agent (or external specialist) over A2A JSON-RPC 2.0 (`SendMessage`) for real-world case context, privacy tiers, quotas, and wire format |
| [**Home Assistant Alerts**](docs/home-assistant.md) | Official multi-device Home Assistant Blueprint for Android & iOS push alerts with severity channels, 1-tap decision links, and optional Matrix side-by-side fan-out |
| [**Comparison vs. Commercial Solutions**](docs/commercial-comparison.md) | Post-Phase-4 feature matrix and trade-off analysis comparing Dokimasia with Abnormal AI, Darktrace/Email, Cisco/Armorblox, Sublime Security, and SEGs |
| [**Attachment Extraction Sandbox**](docs/attachment-extraction.md) | Hardened offline `network_mode: none` + `bubblewrap` inspection for PDF/QR/URI, `.svg`, `.ics`, and Office XML |
| [**Threat Model**](docs/threat-model.md) | Adversaries, prompt-injection floors, deterministic lowering provenance contracts, trust boundaries, and non-goals |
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
| `docker compose up -d` | **Default:** `postgres` (pgvector/pg17), `migrate` (one-shot DB role & schema bootstrap), `dokimasia` (multi-mailbox runner + async Investigator + Sent Watch), `ops` (socketless scheduler + automatic profile backfill), `portal` (loopback `127.0.0.1:8793`) |
| `DOKIMASIA_ATTACHMENT_EXTRACTION=1 docker compose --profile attachments up -d` | Adds the hardened offline `attachment-extractor` (`network_mode: none`, `bubblewrap`, seccomp, PyMuPDF + QR + PDF URIs + offline Tesseract OCR `eng`/`nld`/`deu` + SVG/ICS/Office XML) |
| `docker compose --profile operator up -d` | Adds `watchdog` + `status` (uses prebuilt `ghcr.io/rvleij/dokimasia-attested`, powers the portal Status dashboard; opt-in read-only Docker socket) |

### Normal (`runtime`) vs. Attested (`attested`) Images (GHCR default + Docker Hub mirror)

All four published multi-arch (`linux/amd64` + `linux/arm64`) images are built on the same digest-pinned `python:3.14-slim-trixie` base (non-root `uid 10001`, no `pip`/`ensurepip`). GHCR is the default registry; every image and tag is mirrored with identical digests on Docker Hub:

| Image (GHCR default) | Docker Hub mirror | Target | Key difference | When to use |
|---|---|---|---|---|
| `ghcr.io/rvleij/dokimasia` | `rvleij/dokimasia` | `runtime` | Lean core image, **no Docker CLI**, zero Docker socket access | **Standard self-hosters** (default in `compose.yaml`) |
| `ghcr.io/rvleij/dokimasia-extractor` | `rvleij/dokimasia-extractor` | `runtime` | Offline `network_mode: none` + `bubblewrap` + Tesseract OCR attachment sandbox | **Standard self-hosters** enabling `--profile attachments` |
| `ghcr.io/rvleij/dokimasia-attested` | `rvleij/dokimasia-attested` | `attested` | Adds baked `docker`/`docker-compose` CLI, `/app/build-manifest.json`, and 7 build-verified manifest labels (`org.dokimasia.build.manifest_sha` + 6 `org.dokimasia.manifest.*`) | **Operator / integrity setups:** `--profile operator` (`watchdog` + `status`) or attested release-train fleets ([`docs/release-playbook.md`](docs/release-playbook.md)) |
| `ghcr.io/rvleij/dokimasia-extractor-attested` | `rvleij/dokimasia-extractor-attested` | `attested` | Same offline sandbox + OCR + build-verified `org.dokimasia.extractor.source_sha` label | **Attested release-train fleets** enabling the attachment overlay via `scripts/dokimasia-release-train.py` |

*(To pull from the Docker Hub mirror instead of GHCR, set `DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:latest`, `DOKIMASIA_EXTRACTOR_IMAGE=docker.io/rvleij/dokimasia-extractor:latest`, and optionally `DOKIMASIA_OPERATOR_IMAGE=docker.io/rvleij/dokimasia-attested:latest` in `.env`.)*

---

## Repository Layout

```text
dokimasia/               Core Python package (stdlib + psycopg2)
  runner.py              Multi-mailbox supervisor (1 isolated subprocess per mailbox)
  main.py                Per-mailbox daemon: IDLE -> signals -> profiles -> LLM -> Doubt/Pivot Gate -> outbox
  migrate.py             Automated PostgreSQL + pgvector role bootstrapper & ordered migration runner
  init_cli.py            First-run setup wizard generating .env (0600), instance.toml, and primary.toml
  instance.py            Central instance.toml loader (fail-closed, zero inline secrets)
  config.py              Per-mailbox TOML loader ([llm], [investigator_llm], [web_search], [a2a], [detection_packs])
  signals.py             Deterministic rules: auth, brands, VEC/thread pivots, TOAD, OCR, hidden-HTML/PI, SaaS, tactics
  conversation.py        Per-mailbox contact_identity_graph, decayed sender/domain style profiles, thread_state
  tone.py                Sender infra drift + auto-learned mailbox_profile v2 archetypes & arrival p95 baselines
  campaign_metadata.py   Privacy-preserving campaign correlation, arrival anomalies & email-bombing flood detection
  imap_context.py        Bounded read-only EXAMINE/BODY.PEEK thread, Sent, sender, and full-body TEXT search
  backfill.py            Resumable read-only 180-day historical IMAP backfill into conversation & mailbox profiles
  investigator.py        Bounded multi-step Investigator harness + Python deterministic evidence contracts
  investigator_worker.py Background job runner + single-writer CONDSTORE outbox drainer
  passive_intel.py       Cached RDAP + DNS MX/SPF/DMARC/CNAME + CT log domain posture
  web_verify.py          Opt-in SSRF-hardened web search API + canonical HTTPS IBAN provenance verifier
  a2a_client.py          Opt-in per-mailbox A2A JSON-RPC 2.0 client (entity_only / trusted_local_excerpt)
  sent_watch.py          Read-only Sent watcher: post-reply phishing alerts & outbound ATO burst detection
  detection_packs.py     Pure-stdlib declarative SaaS-abuse, tactic, and regional taxonomy pack loader
  attachment_*.py        Offline bwrap sandbox channel/server/worker (PDF/QR/URIs, Tesseract OCR, SVG, ICS, Office XML)
  baseline.py            Per-correspondent relationship & behavioral baselines (PostgreSQL)
  policy.py              Monotonic severity floor: final = max(model, rule_floor)
  actions.py             Flagging (color bits / Thunderbird tags / \Flagged + ledger unflagging) + Message-ID-verified COPY + UIDPLUS/guarded EXPUNGE
  imap_client.py         IMAP client with BODY.PEEK[], RFC 6154 SPECIAL-USE discovery, PERMANENTFLAGS detection, UIDPLUS/guarded EXPUNGE
  classify.py            Stateless OpenAI-compatible LLM classifier + Phase-2 AI second opinion
  card_server.py         Web portal (Overview, Mail Stream, Investigated, Senders & Learning, Statistics)
  card_intents.py        Daemon-side human intent executor + DMARC-gated closed-loop review_valid learning
  decision_access.py     Multi-mode auth: forward_auth, tailscale, basic_session, local_single_user
  notify/                Pluggable notifications: ntfy, webhook, telegram, matrix, none
  i18n/                  Trilingual catalogs (en default, nl, de)
  brands/                Split brand domain packs (global.json, nl.json)
  packs/                 Community declarative packs (saas_abuse_global, tactics_community, taxonomy_{global,nl,de})
scripts/                 Scheduled jobs, profile backfill CLI, pack validator, 28-case benchmark, isolated PG runner
deploy/                  Dockerfiles (runtime + attested + extractor), initdb, SQL migrations (001–004+), tactic packs
docs/                    Installation, updating, IMAP providers, hosting, threat model, and architecture guides
tests/                   Unit & PostgreSQL integration tests
```

---

## Development & Verification

```bash
# Fast unit tests (no PostgreSQL required)
python3 -m unittest discover -s tests -t .

# Full isolated disposable PostgreSQL + pgvector suite (requires Docker)
python3 scripts/test_disposable_pg.py

# Validate community detection packs & run offline 28-case replay benchmark
python3 scripts/validate_detection_packs.py --json
python3 scripts/replay_gap_suite.py --benchmark
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/development-flow.md`](docs/development-flow.md) for contribution and release workflows.
