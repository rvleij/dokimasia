# Dokimasia Architecture

Dokimasia is a self-hosted, conversation-aware email security system sitting alongside any standard IMAP mailbox. It pairs **structured factual context gathering** (authentication, conversation history, domain age, link and attachment analysis, and payment baselines) with a **single unified two-stage AI pipeline**: a fast initial triage model and a deeper, tool-using background Investigator — backed by **PostgreSQL + pgvector** with zero raw email bodies stored in the database.

---

## Product Vision & Design Principles

Dokimasia is built as an **AI-driven, conversation-aware security reviewer — never a rigid, SpamAssassin-style rules engine**:

- **Deterministic layers are sensors, memory, and safety seatbelts.** Deterministic checks gather reliable facts about each message: authentication results, domain registration and mail posture, link and attachment inspection, mailbox profiles, behavioral baselines, payment anchors, and historical correspondence from PostgreSQL and read-only IMAP.
- **Trigger investigation when context matters, then let AI judge the threat.** Whenever the message, lookups, profile, baselines, or historical data indicate that contextual judgment is needed, Dokimasia triggers the unified Investigator and hands it all gathered evidence so the AI — where it is strongest — evaluates the conversation and determines the actual level of threat.
- **Keep non-lowerable boundaries small and intentional.** A narrow, explicitly documented set of high-certainty threats and dangerous combinations cannot be lowered by AI. All other contextual and behavioral signals remain lowerable by the Investigator when supported by grounded evidence.
- **Solve generally across all domains and mailbox types — never with single-case patches.** When fixing a bug or false positive, do not escape into hardcoded exceptions, sender or domain-specific allowlists, provider-specific hacks, or new blanket hard floors that only work for one case or domain. Build smarter sensors, richer context, clearer evidence grounding, and stronger AI reasoning that work equally well across personal, family, business, billing, and support mailboxes.
- **Verify every feature and fix against this vision.** Before adding a rule or changing triage behavior, ask: *Does this improve the facts, context, or general reasoning available to the AI — or is it a single-case rule taking contextual judgment away from the AI?*

---

## 1. Core Architectural Guardrails

Every part of the system enforces five hard boundaries:

1. **Single writer per mailbox:** Each configured mailbox runs in its own isolated monitoring process with its own IMAP connection. The web portal, background scheduler, background Investigator, and historical backfill never open write IMAP connections; requested mailbox changes are queued in PostgreSQL and executed only by that mailbox's dedicated process after confirming the message has not been modified by the user.
2. **IMAP-only, non-destructive operations:** Dokimasia contains no outbound mail capability. All reads (inbox monitoring, thread and Sent lookups, 180-day backfill, and outbound `Sent` Watch) discover standard folders automatically and read messages strictly without marking them as read. Flags or stars set by a human are never overwritten; automated unflagging and Investigator in-place upgrades require proof that Dokimasia owns the prior flag (via IMAP keywords on servers that support custom keywords, or via PostgreSQL ledger proof on servers such as Gmail). Moves to `AI Quarantine` (or a configured review folder) verify that the destination copy matches the original message identity before removing the inbox copy. Automatic decisions never route mail to `Junk`.
3. **Universal safety seatbelt with balanced AI judgment:** Deterministic checks gather rich context for the AI rather than acting as a rigid spam filter. Hard, high-certainty threats — including failed brand authentication, verified threat-feed hits, active-content attachments, prompt-injection directives, punycode or high-confidence lookalike spoofing, deceptive link conflicts, and changed bank account numbers — set a non-overridable safety floor that AI output can never weaken. Three compound risk combinations (such as a webmail reply redirect combined with a sensitive request, an off-channel move combined with a sensitive request, or an unauthenticated payment demand) also remain locked for human review. Softer behavioral cues, isolated lookalike signals, and initial model-only suspicions are handed to the deeper background Investigator, which can quietly clear genuine mail after verifying context with its read-only tools.
4. **Least-privilege database separation:** Mail processors and scheduled jobs use the writer database role; the web portal connects strictly under a restricted read-and-decision role using security-barrier views and scoped database procedures with per-mailbox access control and no fallback to writer credentials.
5. **No untrusted link fetching or `Trash`/`Junk` scanning:** Dokimasia never clicks or follows URLs inside untrusted emails. External enrichment is limited to passive domain lookups (cached registration age, DNS posture, Certificate Transparency logs, and optional VirusTotal) or opt-in queries to search APIs and canonical HTTPS pages on authenticated sender domains only, blocking all private, loopback, link-local, and metadata IP addresses. Historical IMAP reads strictly skip localized `Trash` and `Junk` folders.

---

## 2. Runtime Topology

Compose resolves fixed service variables from [deploy/env](../deploy/env) and custom configuration references from locally prepared name lists. The database, migration job, and portal receive separate credentials. The scheduler retains the access its scheduled mailbox and model jobs need. The supervisor removes other mailboxes' named keys before starting a child worker. The supervisor and shared configuration volume remain trust boundaries.

Defined in the root [`compose.yaml`](../compose.yaml) (with local-build override [`compose.build.yaml`](../compose.build.yaml) and optional profiles `--profile attachments`, `--profile operator`):

```mermaid
flowchart TB
  IMAP["IMAP Server (Mailcow / Dovecot / Fastmail / Gmail)"]
  LLM["OpenAI-Compatible LLM API ([llm] + optional [investigator_llm])"]
  Embed["Optional Embedding API (pgvector)"]
  WebA2A["Opt-In: Search API / Official-Site HTTPS & Per-Mailbox A2A Agents"]
  Notify["Notification Backend (ntfy / webhook / telegram / matrix / none)"]
  User["User Browser (Tailscale / Reverse Proxy / LAN)"]

  subgraph Stack["Docker Compose: dokimasia"]
    PG[("postgres\npgvector/pg17 database")]
    Migrate["migrate (one-shot)\nroles + automatic SQL migrations"]
    Runner["dokimasia\n1 worker process per mailbox\n(Fast Triage + Background Investigator + Sent Watch)"]
    Ops["ops\nsocketless scheduler: alerts, digests,\nbaselines, 180d profile backfill, feeds, calibration"]
    Portal["portal\nConfigured host IP and port\nleast-privilege read/decision role"]
    Extractor["Optional (--profile attachments):\nattachment-extractor\noffline sandbox + OCR"]
    Operator["Optional (--profile operator):\nwatchdog + status"]
  end

  IMAP <--> Runner
  IMAP -. "read-only backfill" .-> Ops
  Migrate --> PG
  Runner <--> PG
  Runner -. opt-in .-> Extractor
  Runner --> LLM
  Runner -. optional .-> Embed
  Runner -. opt-in .-> WebA2A
  User --> Portal
  Portal <--> PG
  Ops <--> PG
  Ops --> Notify
  Operator -. read-only .-> PG
```

### Container Services

| Service | Role | Database Role | Security Posture |
|---|---|---|---|
| `postgres` | PostgreSQL 17 with pgvector | Owner | Named data volume, internal bridge network by default |
| `migrate` *(one-shot)* | Database role setup and ordered SQL migrations | Owner | Read-only filesystem, all capabilities dropped, no privilege escalation |
| `dokimasia` | Multi-mailbox monitor, fast triage, background Investigator, and Sent Watch | Writer | Read-only filesystem, all capabilities dropped, IMAP-only credentials |
| `ops` | Scheduled digests, alerts, baselines, 180-day backfill, feeds, calibration | Writer | Read-only filesystem, all capabilities dropped, **no Docker socket** |
| `portal` | Web portal and decision interface | Least-privilege portal role | Loopback `127.0.0.1:8793` by default, read-only filesystem, no IMAP access |
| `attachment-extractor` *(profile: `attachments`)* | Offline PDF/QR/OCR/SVG/ICS/Office inspection | None | Zero network access, inner sandbox, offline Tesseract OCR (`eng`/`nld`/`deu`), custom system-call filter, strict memory and process caps |
| `watchdog` / `status` *(profile: `operator`)* | Fleet health and integrity checks | Read-only probes | Opt-in attested image with read-only Docker socket |

---

## 3. Mail Processing Pipeline

For complete Mermaid decision flowcharts covering Stage 1 floors, attachment coverage buckets, unified `hold_phase1` and durable outbox routing, Stage 2 evidence contracts, the IBAN trust lifecycle, and portal manual-anchor eligibility, see [`docs/decision-flow.md`](decision-flow.md).

### Intake limits and inspection coverage

The mailbox reader requests up to 64 MiB plus one sentinel byte in a single read-only fetch; an extra byte means the message is too large to classify safely. Message parsing allows up to 512 MIME parts and 32 nesting levels, checking a 10-second CPU budget periodically between chunks.

Body analysis shares a 16-million-character budget across decoded text alternatives and encapsulated messages. Context searches share a separate 64 MiB budget and up to 64 fetch attempts per review. HTML parsing limits nesting to 256 levels. Link extraction examines at most 8,192 candidates per pass and stops once it has enough links for the configured limit.

- **Intake refused:** Oversized or limit-exceeding messages go directly to the manual-review error path. The worker records an error for that message and moves on to the next one. Catch-up retains its notification settings and yields between messages after 15 seconds of work.
- **Partial result:** When a decision exists alongside a bounded attachment or model check, the portal displays clear coverage notices next to the measured evidence.
- **Worker health:** The health monitor tracks affected messages and isolated errors since worker startup. Disabled attachment extraction alone does not count as an incomplete inspection.

### Stage 1: Fast Initial Triage & Context Gathering

On first start, Dokimasia anchors immediately at the newest inbox message so arriving mail is protected in under two seconds, then quietly works newest-first over the initial catch-up window (default **30 days**, capped at 500 messages) with push notifications suppressed while populating Portal Decision Cards. If older inbox mail remains, operators can choose in the portal whether to inspect an additional range or skip it.

For each arriving message, Stage 1 gathers structured context in a single pass:

1. **Authenticated self-mail skip:** Internal system or monitoring addresses configured to skip review are bypassed **only** when your receiving mail server recorded authenticated submission — never based on the visible sender header alone.
2. **Layered Security Signals (Signal Behavior Matrix):**
   Dokimasia separates signals into four clear tiers so deterministic checks protect high-consequence boundaries without turning into a rigid spam filter:

   | Signal tier | Examples | Floor / immediate alert | Triggers Investigator | Auto-clearable by Investigator | Can independently move to quarantine | Defers baseline learning |
   |---|---|---|---|---|---|---|
   | **Hard safety invariants** | Failed brand authentication, own-address spoofing, confirmed threat-feed hits (OpenPhish, VirusTotal), active-content attachments (PDF scripts, SVG scripts, Office remote templates), prompt-injection or deceptive bidirectional text overrides, punycode spoofing, high-confidence lookalike domains, conflicting link-text mismatches, changed bank account numbers | Non-overridable warning or immediate protection | Yes (confirm / audit only) | **Never** | Yes (when corroborating phishing) | Yes |
   | **Soft warnings** | Authenticated personal display-name or domain collisions, isolated cousin domains, opaque first-party marketing click wrappers, foreign brand `dkim=fail` content injection (`foreign_brand_dkim_fail`, never suppressed by `List-Id`), URL authority userinfo (`url_userinfo`), direct IP-literal link hosts (`url_ip_host`), per-token mixed-script or zero-width display names (`mixed_script_display`, with homoglyph/zero-width folding before brand matching), first-time payment IBANs, unverified sensitive asks, Stage-1 model-only suspicions | Review (or held quietly pending investigation) | **Required** | Yes, with affirmative tool grounding and zero safety/compound blockers | Only genuine impersonation/deceptive signals (including `url_userinfo`) — **not** isolated cousin domains or opaque first-party click wrappers | Yes (until cleared or human-approved) |
   | **Observations triggering investigation** | Subtle sender writing-style or infrastructure shifts, thread participant or topic pivots, buried flood alerts, ambiguous first-time invoices | Safe (stays quiet while pending) | **Required** | Clears quietly if confirmed safe; falls back to human review on error or timeout | No (inbox warning only unless paired with independent threat proof) | Yes (until investigation completes cleanly) |
   | **Intentional Stage-1 advisory observations** | Ordinary non-malicious hidden HTML formatting, ordinary external links inside PDFs from established two-way contacts, non-lookalike links extracted from images via OCR, routine cloud-document links from established contacts, non-brand foreign `dkim=fail` domains (`foreign_dkim_fail_domains`), BIMI DNS posture (`default._bimi.<domain>`, TXT only — never fetches URLs), transient DKIM selector shape, `<img alt>` anchor capture + factual `link_summary`, RDAP `registered_no_age` vs `not_found`, and dual-use EU consumer/ISP local-part role context (`service_role` / `personal_pattern` / `other`) | Safe (context shared with AI only) | Optional (not required on its own) | Not needed (stays quiet unless another signal fires) | No | No |

   - **Full parity without Rspamd:** Mailboxes on Gmail, Fastmail, or generic IMAP servers without Rspamd headers receive the same deterministic verification and two-way correspondence protections as self-hosted Mailcow/Rspamd servers.
3. **Behavioral, Identity, Style, Flood & Mailbox Role Context:**
   - Tracks per-mailbox contact relationships (including 180-day `Sent` reciprocity), 90-day decaying sender style and organization norms, conversation thread history, email-bombing flood activity, and auto-learned mailbox traffic patterns.
   - Supports an optional per-mailbox `[mailbox_profile]` with a short plain-language `role_description` and one of four policy presets:
     - `balanced` *(default)* — general personal or mixed inbox.
     - `strict_personal` — personal mailbox that requires genuine prior outbound correspondence (not merely inbound messages over time) or independent confirmation before automatically observing a first-time business IBAN.
     - `business_ap` — billing or accounts-payable mailbox that routinely receives authenticated first-time supplier invoices.
     - `inbound_support` — customer support or helpdesk mailbox that routinely receives cold external inquiries and referrals (suppressing referral-only noise on clean, high-confidence safe mail while keeping all credential, payment, personal-data, and hard security checks fully active).
   - **Anti-poisoning & closed-loop learning:** Sender style, infrastructure, contact identity, and thread baselines remain read-only while any mandatory investigation is pending and update only after a message finishes cleanly as safe (or after you approve it in the portal).
4. **Optional Offline Attachment Sandbox & Offline OCR:**
   - Separates harmless viewer settings and structured e-invoice XML (ZUGFeRD/Factur-X) from active scripts or launch actions, extracts PDF text, QR codes, and link annotations, decodes image QR codes, runs offline Tesseract OCR (`eng`/`nld`/`deu`) on images and scanned PDFs, and checks SVG, calendar, and Office attachments inside a networkless container without persisting raw OCR text.
5. **Fast AI Triage & Immediate Protection:**
   - Runs one structured, schema-validated AI call on `[llm]` (localized into English, Dutch, or German) with all gathered context and mailbox profile metadata.
   - Clear high-risk threats receive immediate flag or quarantine protection in the inbox, while uncertain messages are held quietly for background investigation.

### Stage 2: Doubt Gate & Unified Background Investigator

Dokimasia uses a **single unified investigation pipeline** (legacy inline second-opinion calls and legacy external Tier-3 hooks have been retired; existing configuration files containing those older switches continue to load cleanly with a deprecation notice).

Messages matching the **Doubt Gate** (~5–15% of traffic: soft warnings, low-confidence safe ratings, initial model-only suspicions, subtle behavioral drift, first-time sensitive requests, thread pivots, buried flood alerts, or first-time payment IBANs) are queued for the background Investigator:

- Starts with a compact initial dossier that includes both the operator-defined mailbox role profile and privacy-safe 90-day measured mailbox norms (traffic archetype, cold-sender share, two-way ratio, and top request types — never raw mail or contact addresses).
- Runs in a bounded background worker (default up to 8 steps / 300 seconds) using `[investigator_llm]` (inheriting from `[llm]` when omitted, with automatic truncation recovery and JSON repair retries).
- **9 read-only tools:**
  - **Mailbox context (4 tools):** thread history, sender history, colleague/organization history, and bounded full-body search across `INBOX`, `Archive`, and `Sent` (wrapped in randomized untrusted delimiters, excluding drafts and skipping `Trash`/`Junk`).
  - **Baseline & payment memory (1 tool):** contact relationship history, sender and organization baselines, mailbox traffic norms, saved IBAN anchors, and semantic tactic memory.
  - **Passive domain posture (1 tool):** cached domain registration age (splitting HTTP `200` `registered_no_age` GDPR-redacted responses from HTTP `404` `not_found`, where `not_found` blocks CT-only aged-domain clearance; migration `014`), DNS mail records, CNAME chains, fail-open advisory BIMI TXT lookup (`default._bimi.<domain>`, never fetching `l=`/`a=` URLs), and Certificate Transparency history across sender, link, QR, cloud, and OCR-extracted domains (excluding shared consumer/ISP and multi-tenant platforms such as `onmicrosoft.com`, `onmicrosoft.de`, and `appspotmail.com`).
  - **Opt-in web verification (2 tools):** search queries and hardened HTTPS IBAN lookup directly against the authenticated sender's official website (never following email links).
  - **Opt-in A2A agents (1 tool):** standard JSON-RPC 2.0 queries to your self-hosted personal AI assistant or external specialist agent (strictly advisory — see [**A2A Personal & Specialist Agents**](a2a-agents.md)).
- **Universal Safety Seatbelt, Grounding & Delayed-Clear Protection:**
  - Every Investigator conclusion passes through a single deterministic safety evaluation before touching your mailbox — no proof path can bypass a mandatory safety invariant or compound risk veto.
  - **Non-overridable hard safeguards:** Hard security signals, Stage-1 phishing verdicts, newly registered domains, threat-intel hits, confirmed spam history, incomplete inspections, and **changed IBANs** can never be cleared automatically.
  - **Compound risk checks:** A webmail or unexpected external reply redirect paired with a sensitive request, an off-channel move paired with a sensitive request, or an unauthenticated payment demand always stays held for human review.
  - **Meaningful tool grounding:** Missing, failed, unavailable, or empty lookups never count as affirmative proof. Grounded clearing requires at least one relevant, affirmative evidence result alongside `safe` at 85% confidence or higher.
  - **Protecting newer warnings and human choices:** Before any delayed clearance removes an earlier inbox warning, Dokimasia re-verifies the exact mailbox, folder, message identity, Dokimasia flag ownership, and checks that no human decision or stronger warning has superseded it; cleared cases also reconcile open Decision Cards and suppress undelivered notifications while preserving audit history.

### Context-Aware Smart IBAN Handling & Account Lifecycle

Instead of interrupting users on every bank account number that appears in mail, Dokimasia separates **four explicit account states** (`unknown`, `observed`, `verified`, and `revoked`) and handles four practical situations:

1. **Passive or footer IBANs:** Account numbers sitting in newsletters, promotional footers, legal signatures, or automatic-debit confirmations (only when payment classification evidence is explicitly complete and no payment is requested) do not trigger warnings or holds.
2. **Changed IBANs:** If a sender or domain already has an **observed** or **verified** baseline account number and a *different* IBAN appears, Dokimasia always blocks auto-clearing and raises an immediate warning. An observed account can never overwrite a verified account, and a revoked account can never silently clear or re-promote itself.
3. **Logical first-time and repeat observed invoices:** When a genuine first-time invoice arrives — for example after an ongoing conversation with a contractor, or from an authenticated, established business domain — the Investigator verifies the sender, thread, and domain history. If all safety checks pass (complete payment inspection, passing DKIM and DMARC, non-young domain, zero risk signals, single valid unquoted account number, and positive conversation or business corroboration), Dokimasia clears the message quietly and records the account in the **observed** state. Repeat invoices matching that same observed account continue clearing quietly while staying **observed** — repeated appearances never auto-promote an observed account into independently **verified** status. Every observed account appears in **Investigations** with one-click *Verify* (promotes to `verified`) and *Revoke* (marks `revoked`) controls. Under `strict_personal`, cold or inbound-only business domains wait for genuine prior outbound correspondence or explicit confirmation before auto-observing.
4. **Aligned-DKIM manual portal anchoring (`013`):** Explicit portal manual verification (`review_valid_anchor`) is also allowed when `dmarc=none` and aligned DKIM passes (or on authenticated local submission / local MTA injection), while `dmarc=fail` and unaligned third-party DKIM stay rejected. Repeat invoices matching an already **verified** anchor accept aligned DKIM with `dmarc != fail`. Automatic first-time IBAN observation and website IBAN verification remain strictly gated on `dmarc=pass`.
5. **Unexpected, incomplete, or uncorroborated payment demands:** Cold payment demands, unauthenticated invoices, truncated body or unreadable attachment inspections, quoted/conflicting account numbers, young domains, impersonation cues, or illogical payment shifts stay flagged for human review and are never saved as a baseline.

### Investigator upgrades

When the Investigator reports a higher risk with at least 75% confidence, the decision retains the new level and warning. The requested mailbox action depends on the evidence:

| Original level | Investigator upgrade | Requested action |
|---|---|---|
| Safe | Review | Flag in inbox |
| Safe or review | Suspicious | Orange flag in inbox |
| Safe or review | Phishing without independent support | Red phishing flag in inbox |
| Safe or review | Phishing with independent support | Red phishing flag and quarantine |
| Suspicious | Phishing | Red phishing flag and quarantine |

Independent support includes a known threat, a changed verified payment account, a high-confidence deterministic impersonation or deceptive-link rule (including `url_userinfo`), or a request for credentials or personal data paired with a single unambiguous reply redirect from a non-shared domain to an unrelated public webmail provider. A brand comparison against configured domains can support a move; deliberately softened heuristics (such as isolated cousin-domain similarity or uncataloged first-party marketing click wrappers), a model's brand opinion, missing authentication, lookup quota failure, or a request label alone remain inbox-flagged red rather than independently authorizing a quarantine move.

The mailbox writer rechecks queued move requests before acting. Actual moves require move mode, an unread message, matching message identity, ownership of any prior flag, and verified copy-then-expunge safeguards.

### Outbound `Sent` Watch

On each cycle (when enabled), the mailbox worker scans your `Sent` folder in read-only mode (seeding the newest 7 days up to 200 messages on initial startup):

- Fires urgent **"Replied to suspected phishing"** alerts if you replied to a flagged thread — both immediately on reply and retroactively if later investigation upgrades that thread.
- Detects unusual outbound sending bursts compared to a 7-day baseline (with a 6-hour cooldown) that may indicate account compromise.
- Never promotes flagged phishing recipients or burst targets into trusted contact profiles.

On **Overview**, users with permission to answer decisions can dismiss individual Sent Watch alerts. Dismissing an alert hides it from that user's overview across filters and devices while **Statistics** retains the record and new alerts on the same thread can still appear.

---

## 4. Portal, Notifications & Localization

- **Web Portal:** Unified verdict-first interface across **Overview** (including urgent email-bombing flood banner and historical inbox catch-up controls), **Mail Stream** & **Decision Detail**, **Investigations** (deep investigation reasoning traces, quiet clears, `Sent` Watch alerts, and one-click IBAN verify/revoke controls), **Senders & Learning** (historical catch-up controls, auto-learned mailbox baselines, plus revocable trusted link hosts and sister domains), and **Statistics** (plus optional operator-gated **Status**). All portal views run under a least-privilege database role with strict per-mailbox access control, origin checks, and signed CSRF protection.
- **Authentication:** Fail-closed support for **Tailscale Serve**, **built-in password login** (with constant-time password hashing and rate limiting), **reverse-proxy single sign-on** (pinned proxy IPs and optional mutual TLS), single-user localhost mode, or portal disabled.
- **Notifications & Quiet Hours:** Pluggable delivery backends (`ntfy`, `webhook`, `telegram`, `matrix`, `none`) with deduplication, per-recipient routing and severity thresholds, configurable quiet hours with morning summaries ([`docs/decision-quiet-hours.md`](decision-quiet-hours.md)), strict per-mailbox privacy isolation, and aggregate-only filtering across digests and reports.
- **Trilingual Support:** Complete English (default), Dutch (`nl`), and German (`de`) translations across portal pages, decision notices, alerts, digests, scorecards, and AI prompts — paired with regional brand, tactic, and intent packs.
