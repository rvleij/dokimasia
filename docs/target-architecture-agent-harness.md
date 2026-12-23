# Dokimasia Agent Harness Design & Security Architecture

**Scope:** Pivot-detection principles against social engineering, Business Email Compromise (BEC), and Vendor Email Compromise (VEC), alongside the implemented conversation-aware email security agent architecture.

For a side-by-side comparison with commercial ICES platforms, see [`docs/commercial-comparison.md`](commercial-comparison.md). For trust boundaries and non-goals, see [`docs/threat-model.md`](threat-model.md).

---

## Product Vision & Future Development Guardrails

Every future feature, detection improvement, and bug fix must honor Dokimasia's core division of labor:

1. **Deterministic code builds sensors, memory, and guardrails:** Rules, extractors, passive lookups, and PostgreSQL baselines exist to supply structured, trustworthy facts — not to accumulate brittle, domain-specific scoring rules.
2. **AI judges contextual risk with full evidence:** When signals, lookups, profiles, or historical data show that an email needs deeper review, Dokimasia routes it to the unified Investigator so the AI can weigh all gathered context and determine the threat level.
3. **Only narrow safety invariants stay non-lowerable:** High-certainty threats (cryptographic spoofing, confirmed threat-feed hits, active-content attachments, prompt injection, deceptive link conflicts, changed bank accounts) and explicit high-risk combinations stay locked. Everything else stays open to evidence-grounded AI clearance.
4. **No single-domain or single-case band-aids:** Never fix a false positive or edge case by adding a hardcoded domain exception, provider-specific workaround, or blanket hard floor. Improve the underlying sensor quality, mailbox context, or AI reasoning so the improvement generalizes across all domains and mailbox roles.

---

## 1. Core Architectural Decisions

| Area | Design Choice |
|---|---|
| **Unified Background Investigator** | **One in-process background Investigator** integrated with each mailbox worker, retiring legacy inline second-opinion LLM calls and legacy external Tier-3 hooks, and extended with an open **A2A (Agent-to-Agent) JSON-RPC 2.0 client** for optional personal or specialist agents. |
| **Two-Stage AI Model Split** | Fast, low-cost `[llm]` evaluates every arriving message in under two seconds, while a stronger reasoning `[investigator_llm]` investigates the uncertain or behavioral-pivot ~5–15% slice (falling back to `[llm]` when omitted). |
| **IMAP Context Retrieval** | Read-only header and full-body search across `INBOX`, `Archive`, and `Sent` (never marking messages as read, and strictly skipping `Trash` and `Junk`). |
| **Outbound Web Verification** | Opt-in search API plus sandboxed official-site HTTPS lookup (verifying a newly introduced IBAN on a supplier's official website), strictly forbidding ever following raw email URLs, tracking links, or touching internal/private IP addresses. |
| **Universal Safety Seatbelt** | **Deterministic safety boundaries around AI judgment:** Hard cryptographic, threat-feed, active-attachment, prompt-injection, high-confidence lookalike, and changed-IBAN warnings — plus three high-risk combinations (webmail reply redirect + sensitive request, off-channel move + sensitive request, unauthenticated payment demand) — can never be lowered. When none of those fire, the Investigator can quietly clear soft warnings and initial model-only suspicions after verifying context with its read-only tools at 85% confidence or higher, and can always escalate risk at 75% confidence or higher. |
| **Context-Aware Smart IBAN** | Passive IBANs in newsletters, legal signatures, or automatic-debit receipts are ignored. Accounts track four explicit states (`unknown`, `observed`, `verified`, `revoked`): logical first-time invoices clear quietly as `observed` under strict authentication + corroboration (with optional `dmarc=pass` official-site HTTPS verification), while manual portal anchoring accepts `dmarc=none` with aligned DKIM (`013`). Any later *different* IBAN or `revoked` sender triggers an immediate non-overridable warning. |
| **Mailbox Role Profiles** | Optional `[mailbox_profile]` settings (`strict_personal`, `balanced`, `business_ap`, `inbound_support`, plus a short plain-language `role_description`) give both AI stages accurate mailbox expectations without ever relaxing hard security invariants. |
| **Execution Pipeline** | Fast intake protects clear high-risk threats immediately, holds ambiguous pushes quietly until background investigation finishes, and applies mailbox updates exclusively through each mailbox's single-writer worker with conditional-store checks. |
| **Storage & Privacy Model** | Compact behavioral, identity, style, and thread metadata live in PostgreSQL while raw email bodies are read on demand from IMAP and never persisted to the database. |
| **A2A Privacy & Trust Boundary** | Disabled by default and configured per mailbox: entity-only zero-PII mode by default, or explicit opt-in local excerpts for self-hosted personal agents. A2A answers remain strictly advisory and cannot override safety safeguards. |

---

## 2. How Each Capability Protects Your Mailbox

- **Full Conversation & `Sent` Awareness:** Reads real multi-turn conversation threads across `INBOX`, `Archive`, and `Sent` on demand in read-only mode, rather than judging an email from inbound headers alone.
- **Personal Identity & Supplier Social Graph:** Learns contacts and supplier domains from live traffic and a 180-day read-only backfill to spot display-name impersonation, cousin-domain lookalikes, recipient drops, and mid-thread reply-address shifts.
- **Per-Sender Style & Mailbox Role Context:** Learns each sender's typical register, signature markers, link and attachment habits, and send-hour patterns alongside each mailbox's learned traffic profile and optional operator-configured role preset.
- **Post-Compromise & Subtle Shift Detection:** Spots dormant-thread revivals, partial recipient drops paired with sensitive requests, first-time sensitive asks on established two-way senders, combined subtle behavioral drift (investigated quietly before alerting), email-bombing floods (elevating buried security, MFA, and bank alerts), and linkless callback phishing.
- **Evidence-Backed Autonomous Investigation:** Routes ambiguous emails to the reasoning Investigator with nine read-only tools covering mailbox history, PostgreSQL baselines, cached domain-age and DNS posture checks, opt-in web verification, and opt-in A2A agents.
- **Deep Offline Attachment Sandbox & OCR:** Inspects PDF active content, PDF text/QR/URI annotations, image QR codes, offline Tesseract OCR (`eng`/`nld`/`deu`) on images and scanned PDFs, SVG active scripts/links, calendar invites, and Office remote templates/hyperlinks inside an isolated offline container without saving raw OCR text or attachment bytes.
- **Outbound `Sent` Watch & Community Detection Packs:** Monitors `Sent` in read-only mode to alert urgently when you reply to a flagged phishing thread or show an unusual outbound burst, backed by declarative abused-cloud, tactic, and regional intent packs.

---

## 3. Pivot-Detection Principles & Red-Team Controls

Dokimasia follows **Kerckhoffs's Principle**: publishing all detection rules and prompts reveals nothing about your private mailbox history, `Sent` messages, saved IBAN baselines, or contact graphs — and every social-engineering attack still hits the **action bottleneck (the pivot)** when shifting from benign conversation to a link, login, file, data request, off-channel move, or payment instruction.

Key adversarial bypass strategies and how Dokimasia blocks them:

1. **Off-Channel Pivot (Email grooming to WhatsApp or phone):** Requesting an off-channel phone or chat switch with an unrecognized number routes to deep investigation, and combining an off-channel request with a payment, credential, or personal-data request stays locked for human review.
2. **"No-Topic-Pivot" Hijack (Compromised real vendor on an expected invoice):** Caught through locked IBAN baselines (including first-time observed baselines), recipient-drop checks, sender signature or phone shifts, and infrastructure or timing drift.
3. **Indirect Prompt Injection (inside HTML, PDFs, OCR text, quoted replies, or websites):** Defeated by hard prompt-injection detection, per-run randomized untrusted data delimiters, strictly read-only parameterized tools, and programmatic enforcement that AI output can **never** weaken hard warnings, compound risk combinations, or changed-IBAN alerts.
4. **Baseline Poisoning ("Boiling the Frog"):** Relationship maturity tiers ensure one-way or brand-new threads never earn established two-way trust, baselines update only after clean authenticated deliveries (or explicit human confirmation), and an existing IBAN baseline can never be overwritten automatically by a different account number.
5. **Cloud-Document Indirection (SharePoint, Google Docs, Canva, DocuSign):** Flagged when introduced with an action request by an unknown sender or an established sender who has never used that cloud service with you before.

---

## 4. System Flow

For the detailed per-stage Mermaid flowcharts (including `pilot`/`profile_scope` vs. `hold_phase1`, Stage 2 evidence contract waterfall, and portal anchor eligibility), see [`docs/decision-flow.md`](decision-flow.md).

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

    subgraph ToolBelt["Read-Only Bounded Tool Belt (9 Tools, Scoped per Mailbox)"]
        T1["Mailbox Context: Thread, Sent, Sender, Colleague, and Full-Body Search"]
        T2["Baselines & Memory: Contact Graph, Style Profiles, Payment Anchors, Tactics"]
        T3["Passive Domain Intel: Cached RDAP (registered_no_age vs not_found) + DNS MX/SPF/DMARC/BIMI/CNAME + CT Logs + Optional VT"]
        T4["Web Verification (Opt-In): Search API + Sandboxed Official-Site Fetch (Never Email URLs)"]
        T5["A2A Client (Opt-In, Per Mailbox): External Personal/Specialist Agents"]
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

### Core Guardrails

1. **Single IMAP Writer per Mailbox:** Only a mailbox's own dedicated worker modifies flags or moves mail, using conditional checks and aborting if you read or unflag a message mid-upgrade. Confirmed suspicious mail remains flagged orange in your inbox, while unread Dokimasia-owned mail upgraded to phishing moves to `AI Quarantine` when independent evidence supports the move. Background investigation and 180-day backfill sessions stay strictly read-only, never mark messages as read, never overwrite human flags, skip `Trash` and `Junk`, and never auto-move mail to `Junk`.
2. **Never Follow Email URLs:** Opt-in web lookup only queries configured search APIs or fetches canonical public HTTPS pages on the authenticated sender's own domain — never raw email URLs, tracking links, or private IP ranges.
3. **Universal Safety Seatbelt Over Verdict Lowering:**
   - **Untouchable hard safeguards:** Stage-1 phishing verdicts, failed brand authentication, own-address spoofing, high-confidence lookalikes and punycode spoofing, conflicting link-text mismatches, OpenPhish or VirusTotal hits, confirmed spam history, newly registered domains, active attachment content, prompt-injection directives, incomplete inspections, and **changed IBANs** against any verified or recorded baseline can never be lowered.
   - **Three compound risk vetoes:** A webmail reply redirect paired with a sensitive request, an off-channel move paired with a sensitive request, or an unauthenticated payment demand always remains held for human review.
   - **Grounded AI clearing (85% confidence or higher):** When none of the above safeguards fire and the Investigator verifies context with its read-only tools, it can quietly clear soft warnings, initial model-only suspicions, and logical first-time IBANs (recording a locked first baseline with one-click verify/revoke controls in the portal).
4. **Strict Per-Mailbox Isolation:** Profiles, mailbox searches, Investigator jobs, mailbox role settings, and A2A agent configurations are strictly scoped to one mailbox and never leak between users.

---

## 5. Configuration Reference (`instance.toml` / Per-Mailbox TOML)

```toml
# --- Per-mailbox config (config/mailboxes/<label>.toml) ---
[mailbox_profile]
policy_preset = "balanced" # "strict_personal" | "balanced" | "business_ap" | "inbound_support"
role_description = "Personal household inbox; routine utility bills, school, and club mail are normal."

[investigator_llm]
# Stronger reasoning model for background investigations (unset fields inherit from [llm])
base_url = "https://api.example.com/v1"
model = "reasoning-model-id"
key_env = "DOKIMASIA_INVESTIGATOR_LLM_KEY"
timeout = 180
max_tokens = 0            # 0 = omit cap (recommended so hidden thinking tokens never truncate JSON)
reasoning_effort = "high" # "" | "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
temperature = "omit"      # 0.0..2.0 or "omit"
max_steps = 8             # configurable up to 10
wall_clock_s = 300.0      # job lease and stale timers automatically scale above wall_clock_s

# --- Instance config (config/instance.toml) ---
[features]
conversation_profiles = true
imap_context_enrichment = true
imap_full_body_search = true
investigator_harness = true
auto_profile_backfill = true
sent_watch = true
attachment_extractor = false      # opt-in: pair with --profile attachments and DOKIMASIA_ATTACHMENT_EXTRACTION=1
deep_attachment_sandbox = true
web_verification = false          # opt-in: requires [web_search] config
a2a_agents = false                # opt-in per mailbox

[web_search]
provider = "searxng"              # "" | "searxng" | "brave" | "tavily"
base_url = "http://searxng:8080"
api_key_env = "DOKIMASIA_WEB_SEARCH_KEY"
allow_canonical_domain_fetch = true
daily_budget_per_mailbox = 25
timeout_s = 4.0

[detection_packs]
saas_packs = ["saas_abuse_global"]
tactic_packs = ["tactics_community"]

[mailboxes.primary.a2a.specialist]
endpoint = "https://agent.internal/a2a"
token_env = "DOKIMASIA_A2A_TOKEN"
privacy_tier = "trusted_local_excerpt"   # default: "entity_only"
timeout_s = 10.0
daily_budget = 20
```
