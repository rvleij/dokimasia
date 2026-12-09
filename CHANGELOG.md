# Changelog

All notable changes to **[Dokimasia](https://dokimasia.dev)** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] — Initial Public Release

First public production-ready open-source release under **GNU AGPL-3.0-or-later**.

### Highlights
- **Deterministic + AI Email Security Pipeline:**
  - Monotonic safety floor (`final = max(model_verdict, rule_floor)`) protecting against prompt injection in untrusted mail.
  - Non-destructive IMAP engine (`EXAMINE` + `BODY.PEEK[]`, zero `\Seen` mutation, human-flag preservation, `PERMANENTFLAGS` auto-detection for `$MailFlagBit*` color flags / `\Flagged` / optional Thunderbird labels, Message-ID-verified `COPY` + guarded `EXPUNGE` to `AI Quarantine`, never auto-moving to `Junk`).
  - Per-correspondent behavioral & payment baselines in **PostgreSQL + pgvector**, including IBAN anchor verification, domain/thread history, and 180-day resumable read-only IMAP conversation profile backfill.
- **Async Investigator Agent Harness & Outbound `Sent` Watch:**
  - Bounded two-tier `[investigator_llm]` harness for the Doubt/Pivot slice with deterministic Python evidence contracts, read-only IMAP full-body `TEXT` search, passive RDAP/DNS/CT domain posture, optional SSRF-hardened web/IBAN provenance checks, and optional per-mailbox A2A specialist agents (`entity_only` default).
  - Read-only `Sent` Watch alerting on replies to suspected phishing threads and outbound account-takeover bursts.
- **Hardened Offline Attachment Sandbox & Declarative Detection Packs:**
  - Optional `network_mode: none` + `bubblewrap` + custom seccomp extractor container (`--profile attachments`) for PDF text, QR codes, PDF URI annotations, `.svg`, `.ics`, and Office XML remote templates/links.
  - Pure-stdlib declarative SaaS-abuse and ReDoS-free community tactic packs (`dokimasia/packs/`), split brand packs (`dokimasia/brands/`), and offline replay benchmark.
- **Zero-Exposure Web Portal, Operator Status Dashboard & Pluggable Notifications:**
  - Multi-mode fail-closed portal auth (`basic_session`, `tailscale`, `forward_auth`, `local_single_user`, `disabled`) backed by least-privilege `dokimasia_cards` PostgreSQL role and `SECURITY BARRIER` views.
  - Operator-gated trilingual **Status** dashboard (`/?weergave=status`) backed by read-only `GET /cluster` on `dokimasia-status` (keeping `dokimasia-cards` completely free of Docker socket access), plus version badges (`v1.0.0`) across portal header, footer, and status JSON endpoints.
  - Pluggable privacy-safe push notifications (`none`, `ntfy`, `webhook`, `telegram`, `matrix`) with per-recipient routing and severity thresholds.
  - Trilingual UI, alerts, digests, and prompts (`en` default, `nl`, `de`).
- **Turnkey Self-Hosting, Multi-Arch Attested GHCR Images & `instance.toml`-Only Operations:**
  - Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) GHCR images (`ghcr.io/rvleij/dokimasia`, `ghcr.io/rvleij/dokimasia-extractor`, plus operator-attested `ghcr.io/rvleij/dokimasia-attested` and `ghcr.io/rvleij/dokimasia-extractor-attested`) with `compose.build.yaml` local-build override and cryptographically verified `scripts/dokimasia-release-train.py release --pull-image`.
  - Unified `deploy/sql/001-baseline.sql` schema with automated one-shot `migrate` init service (`python -m dokimasia.migrate`), read-only `--dry-run` planning, and `instance.toml`-first resolution across healthcheck, baseline harvest/update, silence sampler, and migrate CLIs.
  - Built-in `dokimasia-init` (`python -m dokimasia.init_cli`) setup helper generating `chmod 600 .env`, `config/instance.toml`, and `config/mailboxes/primary.toml`.
