# Dokimasia Agent Harness Design & Security Architecture

**Scope:** Pivot-detection principles against social engineering, Business Email Compromise (BEC), and Vendor Email Compromise (VEC), alongside the implemented conversation-aware email security agent architecture.

For a side-by-side comparison with commercial ICES platforms, see [`docs/commercial-comparison.md`](commercial-comparison.md). For trust boundaries and non-goals, see [`docs/threat-model.md`](threat-model.md).

---

## 1. Core Architectural Decisions

| Area | Design Choice |
|---|---|
| **Built-In Investigator** | **In-process background Investigator** integrated directly with each mailbox worker, extended with an open **A2A (Agent-to-Agent) JSON-RPC 2.0 client** so the Investigator can consult external or personal specialist agents for context. |
| **Two-Tier AI Model Split** | Fast, low-cost `[llm]` evaluates every arriving message in `< 2s`, while a stronger reasoning `[investigator_llm]` investigates only the uncertain or behavioral-pivot ~5–15% slice (falling back to `[llm]` when omitted). |
| **IMAP Context Retrieval** | Read-only header and full-body `TEXT` search across `INBOX`, `Archive`, and `Sent` (always read-only `EXAMINE` / `BODY.PEEK[]`, strictly skipping `Trash`/`Junk`). |
| **Outbound Web Verification** | Opt-in search API plus sandboxed canonical-page HTTPS lookup (e.g., verifying a newly introduced IBAN on a supplier's official website), strictly forbidding ever following raw email URLs, tracking links, or touching internal/private IP addresses. |
| **Verdict Authority & Prompt-Injection Defense** | **Deterministic verification guards:** The Investigator can freely escalate risk (`>= 0.75` confidence) and can clear soft warnings or legitimately *new* (unanchored) IBAN warnings **only when deterministic checks verify provenance** (e.g., exact normalized IBAN found over HTTPS on the authenticated sender's website, an earlier matching request in `Sent`, or an established organization baseline). Hard cryptographic, threat-feed, active-attachment, and changed-IBAN warnings remain strictly non-lowerable. |
| **Execution Pipeline** | Fast intake (<2s) provides immediate protection on clear high-risk hits, holds ambiguous initial pushes until deep investigation finishes, and executes mailbox updates exclusively through the mailbox's single-writer worker with conditional-store checks. |
| **Storage & Privacy Model** | Compact behavioral, identity, style, and thread metadata live in PostgreSQL while raw email bodies are read on demand from IMAP and never persisted to the database. |
| **Doubt / Pivot Gate** | Escalates uncertain traffic (~5–15%): initial review flags, low-confidence safe predictions (`< 0.85`), and behavioral, request, impersonation, style, cloud-link, or payment shifts — even when fast triage alone considers the email safe. |
| **Auto-Clear UX & Learning** | Logs quietly cleared soft flags in **Investigations**. On website-verified new IBANs, clears the inbox flag and shows a non-blocking receipt with a 1-click *"Pin as trusted IBAN"* button in **Investigations**. Changed IBANs are never cleared automatically. |
| **A2A Privacy & Trust Boundary** | Disabled by default and configured per mailbox: `entity_only` default (zero PII) or opt-in `trusted_local_excerpt` for self-hosted personal agents. A2A answers remain strictly advisory and cannot override deterministic floors. |

---

## 2. How Each Capability Protects Your Mailbox

- **Full Conversation & `Sent` Awareness:** Reads real multi-turn conversation threads across `INBOX`, `Archive`, and `Sent` on demand (read-only), rather than seeing only inbound headers.
- **Personal Identity & Supplier Social Graph:** Learns contacts and supplier domains from live traffic and a 180-day read-only IMAP backfill to catch display-name impersonation of people you know, cousin-domain lookalikes targeting your own suppliers, `Cc` drops, and mid-thread `Reply-To` shifts.
- **Per-Sender Stylometry & Mailbox Role Baselines:** Learns each sender's typical register/formality, signature phone/org markers, link/attachment habits, and send-hour patterns alongside each mailbox's role (`high_cold_support`, `transactional_billing`, `personal_general`, `low_volume`) and arrival volume norms.
- **Post-Compromise (VEC) & Subtle Shift Detection:** Spots dormant-thread revivals, partial `Cc` drops paired with sensitive requests, first-time sensitive asks on established two-way senders, combined subtle behavioral drift (investigated quietly before alerting), email-bombing floods (elevation for buried security/MFA/bank alerts), and linkless callback phishing (TOAD).
- **Evidence-Backed Autonomous Investigation:** Routes ambiguous emails to the reasoning Investigator with 9 read-only tools covering IMAP history, PostgreSQL baselines, cached RDAP/DNS/Certificate Transparency/CNAME domain posture, opt-in web verification, and opt-in A2A agents.
- **Deep Offline Attachment Sandbox & OCR:** Inspects PDF active content structures, PDF text/QR/URI annotations, image QR codes, offline Tesseract OCR (`eng`/`nld`/`deu`) on images and scanned PDFs, `.svg` active scripts/links, `.ics` invites, and Office XML remote templates/hyperlinks inside an offline isolated container without saving raw OCR text or attachment bytes.
- **Outbound `Sent` Watch & Community Detection Packs:** Monitors `Sent` in read-only mode to alert urgently when you reply to a flagged phishing thread or show an unusual outbound burst, backed by declarative SaaS-abuse, tactic, and regional intent packs.

---

## 3. Pivot-Detection Principles & Red-Team Controls

Dokimasia follows **Kerckhoffs's Principle**: publishing 100% of the detection rules and prompts reveals nothing about your private IMAP history, `Sent` messages, verified IBAN anchors, or contact baselines — and every social-engineering attack still hits the **action bottleneck (the pivot)** when shifting from benign rapport to a link, login, file, data request, off-channel move, or payment instruction.

Key adversarial bypass strategies and how Dokimasia blocks them:

1. **Off-Channel Pivot (Email grooming → WhatsApp/Phone):** Requesting an off-channel phone/chat switch with an unrecognized handle or number routes directly to deep investigation.
2. **"No-Topic-Pivot" Hijack (Real compromised vendor on an expected invoice):** Caught through verified IBAN anchors, `Cc`-drop checks, per-sender signature/phone shifts, and sender infrastructure or timing drift.
3. **Indirect Prompt Injection (inside HTML, PDFs, OCR text, quoted replies, or websites):** Defeated by deterministic hidden-text/injection detection (hard floor), per-job randomized untrusted data delimiters, strictly read-only parameterized tools, and programmatic enforcement that AI output can **never** weaken hard warnings or changed-IBAN alerts.
4. **Baseline Poisoning ("Boiling the Frog"):** Relationship maturity tiers ensure one-way or brand-new threads never earn established two-way trust, and baselines update only after clean, authenticated, non-flagged deliveries (or after explicit human confirmation of legitimacy).
5. **Cloud-Document Indirection (SharePoint/Google Docs/Canva/DocuSign):** Flagged when introduced with an action request by an unknown sender or an established sender who has never used that cloud platform with you before.

---

## 4. System Flow

```mermaid
flowchart TD
    IMAP["IMAP Server (INBOX / Archive / Sent)"] -->|"Read-only BODY.PEEK (Single Mailbox Writer)"| P1["Fast Intake: Rules + Contact Graph + Offline Attachment/OCR Sandbox"]
    P1 --> FastLLM["Fast AI Triage: [llm] + Compact Baselines + Tactic Memory"]
    FastLLM --> Gate{"Doubt / Pivot Gate (~5-15% of mail)"}

    Gate -->|"High-Conf Safe, No Pivot, No Floor"| FastSafe["Done Safe (<1-2s)"]
    Gate -->|"High-Risk Hit (suspicious flag / phishing move)"| Immediate["Immediate Flag/Move (INBOX Protected) + Queue Async Enrichment"]
    Gate -->|"Uncertain (review OR low-conf safe <0.85 OR Pivot)"| Hold["Hold Alert + Queue Background Investigation"]

    Immediate --> Worker["Background Investigator ([investigator_llm])"]
    Hold --> Worker

    subgraph ToolBelt["Read-Only Bounded Tool Belt (9 Tools, Scoped per Mailbox)"]
        T1["Mailbox Context: EXAMINE + BODY.PEEK (Thread, Sent, Sender, Org, Body Search)"]
        T2["Baselines & Memory: Contact Graph, Style Profiles, Payment Anchors, Tactics"]
        T3["Passive Domain Intel: Cached RDAP + DNS MX/SPF/DMARC/CNAME + CT Logs + Optional VT"]
        T4["Web Verification (Opt-In): Search API + Sandboxed Official-Site Fetch (Never Email URLs)"]
        T5["A2A Client (Opt-In, Per Mailbox): External Personal/Specialist Agents"]
    end

    Worker <--> ToolBelt
    Worker --> Contract["Deterministic Lowering & Provenance Safeguards"]

    Contract -->|"Upgrade (e.g. -> phishing, Conf >= 0.75)"| OutboxUp["Queue Outbox: Owned-Flag Upgrade/Move + Alert"]
    Contract -->|"Proven Soft Clear (e.g. Sent Solicitation Proof)"| OutboxSoft["Quiet Clear in INBOX + Portal Investigations Log"]
    Contract -->|"Verified New Unanchored IBAN (Official HTTPS Match)"| OutboxIban["Clear INBOX Flag + Non-Blocking 1-Click IBAN Pin Receipt"]
    Contract -->|"Hard Floor, Changed IBAN, Confirmed Suspicious, or Unresolved Doubt"| OutboxHuman["Keep INBOX Warning + Portal Decision Card"]

    OutboxUp --> DaemonExec["Single-Writer Mailbox Worker (Conditional Execution)"]
    OutboxSoft --> DaemonExec
    OutboxIban --> DaemonExec
    OutboxHuman --> DaemonExec
```

### Core Guardrails

1. **Single IMAP Writer per Mailbox:** Only a mailbox's own dedicated worker modifies IMAP flags or moves mail, using conditional CONDSTORE checks (`UNCHANGEDSINCE`, including clean `profile_unflag` removal of stale colour/keyword bits on Dokimasia-owned upgrades and aborting if human `\Seen` or unflag occurs mid-upgrade). Confirmed `suspicious` remains flagged orange in `INBOX` (`keep_human`), while unread Dokimasia-owned mail upgraded to `phishing` moves to `AI Quarantine`. Background investigation and 180-day backfill sessions open strictly read-only `EXAMINE` + `BODY.PEEK[]` connections, never set `\Seen`, never overwrite human `\Flagged`, skip `Trash`/`Junk`, and never auto-move mail to `Junk`.
2. **Never Follow Email URLs:** Opt-in web lookup only queries configured search APIs or fetches **canonical public HTTPS pages** on the authenticated sender's own domain (no raw email URLs, no tracking query strings, strict SSRF protection blocking private/loopback/link-local/metadata IPs, IP-pinned TCP+TLS, tight size/timeout/redirect caps).
3. **Deterministic Authority Over Verdict Lowering:**
   - **Untouchable hard floors:** Elevated multi-signal threats, DMARC failure on brand or known domains, domain or image OCR lookalikes, punycode spoofing, misleading link text, OpenPhish/VirusTotal hits, confirmed spam history, newly registered domains, active attachment content, hidden-HTML/prompt-injection directives, and **changed IBANs** against a verified payment anchor can never be lowered.
   - **Provenance-gated clears (uncertain `review` warnings only, confidence `>= 0.85`):** Soft or behavioral cues can be cleared only when deterministic checks confirm corroborating evidence (such as a matching `Sent` solicitation, established DMARC-aligned organization history, or high-confidence benign reconciliation with zero active risk signals). A legitimately *new* (unanchored) IBAN can be cleared only when the exact normalized IBAN is found in an HTTPS page on the authenticated sender's own DMARC-aligned domain with zero invoice warnings or unreadable payment attachments (documented in [`docs/threat-model.md`](threat-model.md)).
4. **Strict Per-Mailbox Isolation:** Profiles, IMAP searches, Investigator jobs, and A2A agent configurations are strictly scoped to one mailbox and never leak between users.

---

## 5. Configuration Reference (`instance.toml` / Per-Mailbox TOML)

```toml
# --- Per-mailbox config (config/mailboxes/<label>.toml) ---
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
