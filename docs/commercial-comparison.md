# Dokimasia vs. Commercial Email Security Solutions

**Benchmark:** Commercial Integrated Cloud Email Security (ICES) platforms (**Abnormal AI**, **Darktrace/Email**, **Cisco/Armorblox**, **Sublime Security**) and Secure Email Gateways (**Proofpoint**, **Mimecast**, **Microsoft Defender for Office 365**).

See [`docs/target-architecture-agent-harness.md`](target-architecture-agent-harness.md) for harness design and [`docs/threat-model.md`](threat-model.md) for trust boundaries.

---

## 1. Capability Matrix

- **Parity:** Equivalent core capability for personal, family, and small-team mailboxes.
- **Differentiator:** Structural advantage held by Dokimasia over typical SaaS ICES platforms.
- **Partial / Narrower:** Covered statically or at single-instance scope rather than enterprise multi-tenant scale.
- **Commercial-Only:** Requires cross-customer SaaS telemetry or enterprise IdP/SOAR integrations.

| Capability | Commercial ICES / SEG | Dokimasia | Status |
|---|---|---|---|
| **Identity & Social Graph** | Org-wide communication graph via M365/Google APIs | Per-mailbox contact graphs and threads from live mail + 180-day read-only backfill; lookalike/cross-TLD calibration; shared consumer-domain isolation; revocable trusted link hosts & sister domains | **Parity** |
| **Stylometry & Sender Norms** | Per-sender *"Pattern of Life"* and behavioral baselines | Decaying 60-day per-sender and org baselines, anti-poisoning post-verdict updates, signature/phone/infra/language drift, 6-cue combined drift, and 5 relationship maturity tiers | **Parity** |
| **Mailbox-Role Baselines & VEC** | Role-aware baselines and compromised-vendor detection | Auto-learned 90-day mailbox archetypes + `[mailbox_profile]` presets (`strict_personal`, `balanced`, `business_ap`, `inbound_support`); catches dormant revivals, `Cc` drops, first-time sensitive asks, and mature-contact lures | **Parity** |
| **Conversation & `Sent` Context** | Multi-turn thread awareness via cloud indexing | Bounded read-only `EXAMINE`/`BODY.PEEK[]` across `INBOX`, `Archive`, and `Sent` (skips `Trash`/`Junk`; zero raw bodies in PostgreSQL) | **Parity** |
| **Agentic Triage & Investigation** | Autonomous multi-step AI analyst | Two-stage pipeline (`[llm]` `< 2s` intake + `[investigator_llm]` on ~5–15% uncertain slice) with **10 read-only tools** across IMAP, baselines, tactic memory, and passive DNS/BIMI/RDAP/CT | **Parity** |
| **Prompt-Injection & Lowering Guardrails** | Proprietary LLM guardrails | Programmatic floor (`final = max(model_verdict, rule_floor)`), randomized per-run delimiters, and deterministic verification of every downgrade (compound vetoes + affirmative tool grounding) | **Differentiator** |
| **Invoice / BEC / IBAN Fraud** | Cross-tenant vendor payment verification | 4-state IBAN lifecycle (`unknown`/`observed`/`verified`/`revoked`), footer suppression, body/PDF/Office/OCR extraction, non-lowerable changed/revoked IBANs, opt-in IP-pinned official-site HTTPS lookup, 1-click portal *Verify*/*Revoke* | **Parity** |
| **Self-Learning & Feedback** | Vendor ML retraining & tenant feedback | Per-mailbox + public `pgvector` tactic memory, 15-intent taxonomy + 3 regional packs, closed-loop approval reinforcement, shadow folder-move observation, 5-gate brand discovery, weekly scorecards | **Parity** |
| **Campaigns, Bursts & Email-Bombing** | Multi-tenant clustering, floods & callback lures | Offline PSL cross-mailbox metadata correlation (zero raw content shared), rolling burst checks, adaptive email-bombing flood detector elevating buried MFA/bank alerts, linkless callback (TOAD) detection | **Parity** |
| **Attachments, Quishing & OCR** | Cloud VM detonation + computer-vision logo detection | Offline `network_mode: none` + `bubblewrap` + seccomp sandbox: PDF active content/text/QR/URI, PNG/JPEG QR, offline Tesseract OCR (`eng`/`nld`/`deu`), `.svg`, `.ics`, Office XML. *No dynamic VM detonation, legacy `.doc`/`.xls`, or logo vision.* | **Partial / Narrower** |
| **Abused SaaS & Link Inspection** | Live URL crawling & click-time URL rewriting | 47-domain abused SaaS novelty pack, cached RDAP/DNS/BIMI/CT/CNAME, pull-only threat feeds, optional VT. *Deliberately never fetches untrusted email URLs or rewrites links.* | **Partial / Narrower** |
| **Post-Delivery Clawback & Outbound ATO** | Auto-pull + inbox-rule tampering + IdP revocation | Conditional-store cleanup + read-only `Sent` Watch (live & retroactive reply alerts + outbound bursts). *No Sieve inspection or IdP session revocation.* | **Partial / Narrower** |
| **Programmable Rules & Hunting** | Full MQL query language & retained-body data lake | Declarative JSON/TOML packs (47 SaaS domains, 12 tactic rules, 62 intent rules, brand packs) with ReDoS/schema validation and 28-case replay benchmark. *No retained-body data lake.* | **Partial / Narrower** |
| **External Agent Extensibility (A2A)** | Proprietary SOAR playbooks | Open **A2A JSON-RPC 2.0** client per mailbox with `entity_only` (zero-PII default) / `trusted_local_excerpt`, daily budgets, and advisory-only authority | **Differentiator** |
| **Portal, Alerts & Quiet Hours** | Vendor SaaS console & enterprise SIEM webhooks | Verdict-first portal (`en`/`nl`/`de`), `ntfy`/`webhook`/`telegram`/`matrix`, quiet hours + morning summaries, aggregate-only PII filters, 5 fail-closed auth modes | **Differentiator** |
| **Container, Egress & DB Isolation (`v2026.12.20`+)** | Multi-tenant SaaS cloud isolation | Non-root read-only containers, default-on `seccomp`, zero DB owner creds in runtime, PG17 `RESTRICTIVE` RLS + optional per-mailbox containers, IMAP-free `ops`, socketless runtime behind `egress-proxy` + `:5353` DNS (zero DoH) | **Differentiator** |
| **Cross-Tenant Threat Telemetry** | Real-time telemetry across millions of tenants | Single-instance / family / small-team correlation + public feeds + community packs + optional VT/web | **Commercial-Only** |
| **Mail Platform & Client Support** | Mostly M365 & Google Workspace APIs | Any standard **IMAP** server with `Dokimasia-*` keywords, Apple Mail colors (`$MailFlagBit*`), Thunderbird tags, and Gmail `Dokimasia/<State>` labels (`X-GM-EXT-1`) | **Differentiator** |
| **Mailbox Safety & Privacy** | Can hard-quarantine, inject HTML banners, or ingest bodies | Zero SMTP, never sets `\Seen`, never overwrites human `\Flagged`, proves `Message-ID` before guarded `EXPUNGE`, never auto-routes to `Junk`, zero raw bodies/OCR in PostgreSQL, supports 100% local Ollama/vLLM, AGPL-3.0 | **Differentiator** |

---

## 2. Summary Positioning

- **Best fit for Dokimasia:** Personal, family, and small-team IMAP mailboxes (Mailcow/Dovecot, Fastmail, Gmail, generic IMAP) wanting strong BEC, vendor-hijack, impersonation, quishing, offline OCR, and email-bombing protection with full data sovereignty, container/egress isolation, and zero per-seat SaaS fees.
- **When commercial enterprise ICES/SEG wins:** Large M365/Workspace organizations needing cross-tenant zero-day telemetry, live cloud VM detonation, click-time URL rewriting, visual logo detection, and automated IdP/DLP/SOAR remediation.
