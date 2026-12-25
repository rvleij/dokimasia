# Dokimasia Agent Harness Design & Security Architecture

**Scope:** Pivot-detection principles against social engineering, Business Email Compromise (BEC), and Vendor Email Compromise (VEC), alongside Dokimasia's conversation-aware investigation architecture.

See [`docs/architecture.md`](architecture.md) for container topology, [`docs/decision-flow.md`](decision-flow.md) for exact Stage 1/Stage 2 decision flowcharts, [`docs/commercial-comparison.md`](commercial-comparison.md) for market comparisons, and [`docs/threat-model.md`](threat-model.md) for trust boundaries.

---

## Product Vision & Development Guardrails

1. **Deterministic code builds sensors, memory, and guardrails:** Rules, extractors, passive lookups, and PostgreSQL baselines supply structured facts — not brittle scoring heuristics.
2. **AI judges contextual risk with full evidence:** When sensors, profiles, or history show deeper review is needed, Dokimasia routes the email to the unified Investigator.
3. **Only narrow safety invariants stay non-lowerable:** Cryptographic spoofing, confirmed threat feeds, active attachments, prompt injection, deceptive link conflicts, changed IBANs, and three compound risk combinations stay locked; contextual cues stay eligible for grounded AI clearance.
4. **No single-domain or single-case band-aids:** Improve sensors, mailbox context, or AI reasoning across all domains and mailbox roles rather than adding hardcoded exceptions.

---

## 1. Core Architectural Choices

| Area | Design Choice |
|---|---|
| **Unified Investigator** | One in-process background Investigator per mailbox worker (retiring legacy inline second-opinion and external Tier-3 hooks), extended with an optional per-mailbox A2A JSON-RPC 2.0 client. |
| **Two-Stage AI Split** | Fast `[llm]` evaluates arriving mail in under ~2 seconds; reasoning `[investigator_llm]` investigates the uncertain or behavioral-pivot ~5–15% slice (inheriting `[llm]` when omitted). |
| **Read-Only IMAP Context** | Header and bounded full-body search across `INBOX`, `Archive`, and `Sent` via `EXAMINE` + `BODY.PEEK[]`, never marking `\Seen` and strictly skipping `Trash` and `Junk`. |
| **Outbound Web & Egress** | All outbound traffic passes through `egress-proxy`; opt-in search and `dmarc=pass` official-site HTTPS IBAN verification use a `GET`-only public broker that never follows email URLs or touches private/metadata IPs. |
| **Universal Safety Seatbelt** | Hard invariants and three compound vetoes (webmail reply redirect + sensitive ask, off-channel move + sensitive ask, unauthenticated payment demand) never lower. Grounded clears require `safe` at `>= 0.85` confidence and affirmative tool proof; upgrades require `>= 0.75` confidence. |
| **Smart IBAN Lifecycle** | Passive footer/newsletter IBANs stay quiet; logical first-time invoices clear quietly as `observed` under strict auth + corroboration; portal manual anchoring accepts aligned DKIM (`dmarc != fail`); changed or `revoked` IBANs stay locked. |
| **Mailbox Role Profiles** | `[mailbox_profile]` (`strict_personal`, `balanced`, `business_ap`, `inbound_support` + `role_description`) sets accurate expectations without relaxing hard invariants. |
| **Single-Writer Execution** | Clear high-risk threats protect `INBOX` immediately; ambiguous pushes hold quietly (`hold_phase1`) until Stage 2 finishes; each mailbox's dedicated worker executes conditional IMAP updates. |
| **Storage & Privacy** | Compact identity, style, thread, and payment metadata live in PostgreSQL (with PG17 `RESTRICTIVE` RLS for per-mailbox isolation); raw email bodies and OCR text stay transient and are never persisted. |
| **A2A Trust Boundary** | Disabled by default per mailbox; `entity_only` (zero PII) by default, or explicit `trusted_local_excerpt` for self-hosted personal agents; responses are strictly advisory. |

---

## 2. Pivot-Detection Principles & Red-Team Controls

Dokimasia follows **Kerckhoffs's Principle**: publishing all rules and prompts reveals nothing about your private mailbox history, `Sent` messages, saved IBAN baselines, or contact graphs — and every social-engineering attack hits the **action bottleneck (the pivot)** when shifting from benign chat to a link, login, file, data request, off-channel move, or payment change.

Key adversarial strategies blocked by design:

1. **Off-Channel Pivot (Grooming to WhatsApp/phone):** Moving a conversation to an unrecognized phone/chat triggers deep investigation; pairing it with a payment, credential, or personal-data request stays locked for human review.
2. **"No-Topic-Pivot" Hijack (Compromised real vendor):** Caught via locked IBAN baselines (including `observed`), partial `Cc`/recipient drops, signature/phone shifts, and infrastructure or timing drift.
3. **Indirect Prompt Injection (HTML, PDF, OCR, quoted replies, websites):** Blocked by hard injection detection, per-run randomized untrusted delimiters, read-only tools, and deterministic seatbelt checks that AI output cannot weaken.
4. **Baseline Poisoning ("Boiling the Frog"):** One-way or cold-inbound threads stay capped below mature two-way trust (`relationship_origin` + Turn-1 root pinning), baselines update only after clean delivery or human approval, and a different IBAN never overwrites an existing baseline.
5. **Cloud-Document Indirection (SharePoint, Google Docs, Canva, DocuSign):** Flagged when paired with an action request from an unfamiliar sender or a contact who has never used that cloud service with you.

---

## 3. System Flow

```mermaid
flowchart TD
    IMAP["IMAP Server (INBOX / Archive / Sent)"] -->|"Read-only fetch (Single Mailbox Writer)"| P1["Stage 1 Intake: Layered Signals + Baselines + Offline Attachment/OCR Sandbox"]
    P1 --> FastLLM["Stage 1 Fast AI Triage: [llm] + Compact Baselines + Mailbox Role Profile"]
    FastLLM --> Gate{"Doubt / Pivot Gate (~5-15% of mail)"}

    Gate -->|"High-Conf Safe, No Pivot, No Floor"| FastSafe["Done Safe (<1-2s)"]
    Gate -->|"Hard Threat or Stage-1 Phishing"| Immediate["Immediate Flag/Move (INBOX Protected) + Queue Async Enrichment"]
    Gate -->|"Soft Warning, Model-Only Suspicious, Low-Conf Safe, or Pivot"| Hold["Hold Alert + Queue Background Investigation"]

    Immediate --> Worker["Unified Background Investigator ([investigator_llm])"]
    Hold --> Worker

    subgraph ToolBelt["Read-Only Bounded Tool Belt (10 Tools, Scoped per Mailbox)"]
        T1["Mailbox Context (4): Thread, Sender, Colleague, and Full-Body Search"]
        T2["Baselines & Memory (2): Contact Graph, Style Profiles, Payment Anchors, Tactic Memory"]
        T3["Passive Domain Intel (1): Cached RDAP + DNS MX/SPF/DMARC/BIMI/CNAME + CT Logs + Optional VT"]
        T4["Web Verification (2, Opt-In): Search API + IP-Pinned Official-Site Fetch (Never Email URLs)"]
        T5["A2A Client (1, Opt-In): External Personal/Specialist Agents"]
    end

    Worker <--> ToolBelt
    Worker --> Contract["Universal Safety Seatbelt (Hard Invariants + 3 Compound Risk Checks)"]

    Contract -->|"Upgrade (Conf >= 0.75)"| OutboxUp["Queue Outbox: Owned-Flag Upgrade/Move + Alert"]
    Contract -->|"Grounded Safe Clear (Conf >= 0.85, Tool-Verified, No Seatbelt Veto)"| OutboxSoft["Quiet Clear in INBOX + Portal Investigations Log"]
    Contract -->|"Verified or Logical First-Time IBAN"| OutboxIban["Clear INBOX Flag + Save Locked IBAN Baseline + Portal Receipt"]
    Contract -->|"Hard Invariant, Compound Risk, Changed IBAN, or Unresolved Doubt"| OutboxHuman["Keep INBOX Warning + Portal Decision Card"]

    OutboxUp --> DaemonExec["Single-Writer Mailbox Worker (Conditional Execution)"]
    OutboxSoft --> DaemonExec
    OutboxIban --> DaemonExec
    OutboxHuman --> DaemonExec
```

For sample configuration snippets, see [`config/instance.example.toml`](../config/instance.example.toml), [`config/mailbox.example.toml`](../config/mailbox.example.toml), [`docs/llm-providers.md`](llm-providers.md), and [`docs/a2a-agents.md`](a2a-agents.md).
