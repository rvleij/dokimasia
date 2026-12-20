# Dokimasia Architecture

Dokimasia is a self-hosted, conversation-aware email security system sitting alongside any standard IMAP mailbox. It combines **deterministic security checks**, **per-mailbox conversation, identity, and style baselines**, **local threat intelligence**, a **fast initial AI triage**, and a **background multi-step Investigator** — backed by **PostgreSQL + pgvector** (with zero raw email bodies stored in the database).

---

## 1. Core Architectural Guardrails

Every part of the system enforces five hard boundaries:

1. **Single writer per mailbox:** Each configured mailbox runs in its own isolated monitoring process with its own IMAP connection. The web portal, background scheduler, background Investigator, and historical backfill never open write IMAP connections; requested mailbox changes are queued in PostgreSQL and executed only by that mailbox's dedicated process with conditional-store checks.
2. **IMAP-only, non-destructive operations:** Dokimasia contains no SMTP client. All reads (inbox monitoring, thread/Sent lookups, 180-day backfill, and outbound `Sent` Watch) use `SPECIAL-USE` folder discovery (`\Sent`, `\Archive`, `\All`, `\Junk`, `\Trash`) and read-only `EXAMINE` + `BODY.PEEK[]` (never sets `\Seen`). Human-set `\Flagged` markers are never overwritten; automated unflagging and Investigator/Tier-3 in-place upgrades (`\Flagged` recolouring and quarantine moves on unread threats) require Dokimasia ownership proof via IMAP keywords (`$Dokimasia*`/`MG*` action keywords) on custom-keyword servers or PostgreSQL ledger proof on servers without custom keywords (such as Gmail). Moves to `AI Quarantine` (or a configured `[folders].review` folder such as legacy `AI Reviewed`) verify the copied message's `Message-ID` before single-UID `UID EXPUNGE` (`UIDPLUS`) or guarded bare `EXPUNGE`. Automatic decisions never route to `Junk`.
3. **Strict severity floor & verified lowering rules (`final = max(model_verdict, rule_floor)`):** Deterministic rules, hidden-HTML/prompt-injection checks, and payment/IBAN checks set a floor that AI output alone cannot lower (and consumer shared domains like `gmail.com` never gain private own-domain trust). Hard cryptographic, threat-feed, active-attachment, and changed-IBAN warnings can never be downgraded; soft behavioral cues or legitimately *new* (unanchored) IBAN warnings can only be cleared when deterministic checks verify provenance (such as an earlier outbound request in `Sent`, an established authenticated organization history, or an exact IBAN match fetched over HTTPS from the authenticated sender's own website).
4. **Least-privilege database separation:** Mail processors and scheduled jobs use the writer PostgreSQL role; the web portal connects strictly under the restricted `dokimasia_cards` role (`DOKIMASIA_CARDS_PGPASSWORD` / `DOKIMASIA_CARDS_DSN`) via security-barrier views and scoped database procedures with per-mailbox access control and no fallback to writer credentials.
5. **No untrusted link fetching or `Trash`/`Junk` scanning:** Dokimasia never clicks or follows URLs inside untrusted emails. External enrichment is limited to passive domain lookups (cached RDAP, DNS, Certificate Transparency, and optional VirusTotal) or opt-in SSRF-hardened queries to search APIs and canonical HTTPS pages on authenticated sender domains only, blocking all private, loopback, link-local, and metadata IP ranges. Historical IMAP reads strictly skip localized `Trash` and `Junk` folders (`Trash`, `Junk`, `[Gmail]/Spam`, `[Gmail]/Trash`, `[Google Mail]/Papierkorb`, etc.).

---

## 2. Runtime Topology

Compose resolves fixed service variables from [deploy/env](../deploy/env) and custom TOML references from locally prepared name lists. The database, migration job and portal receive different credentials. The scheduler retains the access its scheduled mailbox and model operations need. The supervisor removes other mailboxes’ named keys before it starts a child. The supervisor and shared configuration volume remain trust boundaries. This filtering does not isolate a compromised process from shared files or other processes in the container.

Defined in the root [`compose.yaml`](../compose.yaml) (with local-build override [`compose.build.yaml`](../compose.build.yaml) and optional profiles `--profile attachments`, `--profile operator`):

```mermaid
flowchart TB
  IMAP["IMAP Server (Mailcow / Dovecot / Fastmail / Gmail)"]
  LLM["OpenAI-Compatible LLM API ([llm] + optional [investigator_llm])"]
  Embed["Optional Embedding API (pgvector)"]
  WebA2A["Opt-In: Search API / Canonical HTTPS & Per-Mailbox A2A Agents"]
  Notify["Notification Backend (ntfy / webhook / telegram / matrix / none)"]
  User["User Browser (Tailscale / Reverse Proxy / LAN)"]

  subgraph Stack["Docker Compose: dokimasia"]
    PG[("postgres\npgvector/pg17 database")]
    Migrate["migrate (one-shot)\nroles + automatic SQL migrations"]
    Runner["dokimasia\n1 worker process per mailbox\n(Fast Triage + Background Investigator + Sent Watch)"]
    Ops["ops\nsocketless scheduler: alerts, digests,\nbaselines, 180d profile backfill, feeds, calibration"]
    Portal["portal\nConfigured host IP and port\nleast-privilege read/decision role"]
    Extractor["Optional (--profile attachments):\nattachment-extractor\nnetwork_mode: none + bwrap + seccomp + OCR"]
    Operator["Optional (--profile operator):\nwatchdog + status"]
  end

  IMAP <--> Runner
  IMAP -. "read-only EXAMINE backfill" .-> Ops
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

| Service | Entrypoint | Database Role | Security Posture |
|---|---|---|---|
| `postgres` | `pgvector/pgvector:0.8.7-pg17-trixie` (digest-pinned) | Owner (`dokimasia`) | Named volume `dokimasia_pgdata`, bridge-only by default |
| `migrate` *(one-shot)* | `python -m dokimasia.migrate` | Owner (`PG*`) | `read_only`, `cap_drop: ALL`, `no-new-privileges`; creates restricted portal roles and applies ordered SQL migrations automatically |
| `dokimasia` | `python -m dokimasia.runner` | Writer (`PG*`) | `read_only`, `cap_drop: ALL`, `no-new-privileges`, IMAP-only credentials |
| `ops` | `python -m dokimasia.ops` | Writer (`PG*`) | `read_only`, `cap_drop: ALL`, `no-new-privileges`, **no Docker socket** |
| `portal` | `python -m dokimasia.card_server` | Least-privilege (`dokimasia_cards`) | Loopback `127.0.0.1:8793`, `read_only`, `cap_drop: ALL`, no IMAP access |
| `attachment-extractor` *(profile: `attachments`)* | `dokimasia.attachment_server` | None | `network_mode: none`, inner `bubblewrap`, offline Tesseract OCR (`eng`/`nld`/`deu`), non-root `10001`, custom seccomp, `pids_limit: 32`, `512m` RAM |
| `watchdog` / `status` *(profile: `operator`)* | `python -m dokimasia.watchdog`, `scripts/dokimasia_status.py` | Read-only probes | Opt-in attested image with read-only Docker socket |

---

## 3. Mail Processing Pipeline

### Intake limits and inspection coverage

The [mailbox reader](../dokimasia/imap_client.py) requests up to 64 MiB plus one sentinel byte with a single IMAP PEEK. An extra byte means the message is too large to classify. [Parsing](../dokimasia/features.py) allows up to 512 MIME nodes and 32 nesting levels. It checks a 10-second thread CPU allowance between 64 KiB feeds. This cooperative check does not interrupt an individual parser call or time the whole review.

Body analysis shares a 16,777,216-character allowance across decoded text alternatives and encapsulated messages. Context searches share a separate 64 MiB allowance and up to 64 fetch attempts per review. Small MIME parts are decoded once within each intake call. HTML readers limit nesting to 256 levels. Link extraction examines at most 8,192 candidates per pass and still stops once it has enough links for the configured `max_links`.

- **Intake refused.** In live and catch-up processing, an `InspectionLimit` goes directly to the existing manual-review error path. The worker records an error for that UID and advances to the next message. Catch-up retains its notification settings and yields between messages after 15 seconds of work.
- **Partial result.** Where a decision exists, the portal reads stored coverage codes alongside its measured evidence. The same record can carry a risk warning and an incomplete [attachment](attachment-extraction.md#extraction-limits) or [model](llm-providers.md#response-validation) check. Older records without these codes provide no coverage history.
- **Worker health.** `incomplete_inspections` counts affected messages and isolated errors since worker startup. Multiple coverage labels on one decision count once. Disabled extraction alone does not increment the counter.

### Initial Fast Triage & Live-First Catch-Up

On first start (`last_uid == 0`), Dokimasia anchors immediately at the newest `INBOX` message to prioritize new mail, then works newest-first over `[limits].initial_triage_days` (default **30 days**, capped at `initial_triage_max_mails = 500`, batch size `catchup_batch_size = 25`) with clamped timestamps (bypassing live flood detection) and push notifications suppressed (`suppress_push = true`) while still populating Portal Decision Cards. If older `INBOX` mail remains, operators choose in the Portal whether to inspect a further scope (`Next 500`, `90 days`, `1 year`, or `Entire remaining inbox`, observe-only by default) or skip it (`baseline_update.py` likewise anchors cursorless initial runs newest-first).

For each message arriving in `INBOX`:

1. **Authenticated self-mail skip (`[skip_review].addresses`):** Skips internal monitoring or system mail **only** when your receiving mail server recorded matching authentication (`smtp.auth=`) — never based on `From:` alone.
2. **Deterministic Rules, Scoped Trust & Community Packs:**
   - Evaluates `Authentication-Results` (strict match on `[imap].authserv_id`), optional `X-Spamd-Result`, regional brand packs, declarative abused-cloud-platform lists (47 domains), ReDoS-free community social-engineering tactic rules (12 rules, also evaluated on established contacts when paired with novel requests, cloud links, or external attachments), and 62 regional intent rules.
   - Detects lookalike/punycode domains, link-text mismatches (ordering HTML anchor extraction ahead of plain-text URLs and respecting DMARC-aligned per-mailbox revocable trusted link hosts and sister domains), URL shorteners, encapsulated `message/rfc822` & `message/global` bounce/DSN lures (bounded recursion/size/leaf limits), hidden HTML / zero-width text / delimiter-spoofed prompt-injection directives, linkless callback phishing (TOAD) cues across body and OCR text (storing zero raw phone numbers), risky attachments, lookalike or external links recovered from images via OCR, and local pull-only threat feeds (disposable domains and OpenPhish hosts).
   - Produces language-independent security signals paired with localized human-readable explanations.
3. **Behavioral, Identity, Style, Flood & Payment Baselines:**
   - Tracks per-mailbox contact graphs (including deterministic 180-day `Sent` recipient reciprocity), 90-day decaying sender writing style and formatting norms, organization-wide domain norms (for authenticated non-shared domains), 90-day conversation thread state, auto-learned mailbox roles/archetypes (`high_cold_support`, `transactional_billing`, `personal_general`, `low_volume` plus 15-minute and 1-hour arrival norms), active flood state, and 15 standardized communication intents populated via live mail and a zero-LLM resumable 180-day read-only backfill.
   - Catches personal display-name impersonation, personal supplier cousin-domain lookalikes, mid-thread full or partial `Cc` drops, dormant-thread revivals, channel shifts, `Reply-To` swaps, relationship maturity tiers (from cold first contact to mature two-way threads), 6-cue subtle behavioral drift clusters, 4-language/DKIM/relay/mail-client drift, unexpected IBAN changes, cross-mailbox metadata campaign bursts, and multi-signal adaptive email-bombing floods (emitting one consolidated urgent alert with a 6-hour cooldown, suppressing noisy cold pushes during floods, and immediately surfacing likely buried security, MFA, or bank alerts).
   - **Anti-poisoning & closed-loop learning:** Sender infrastructure, style, and thread baselines stay read-only during screening and only update after an email passes cleanly (`safe` with valid authentication and no hard or participant-shift warnings). Soft-flagged thread turns wait in a temporary snapshot and are committed only after an investigation clears them or you confirm the email as legitimate in the portal.
4. **Optional Deep Offline Attachment Sandbox & Offline OCR:**
   - Inspects PDF active-content structures cleanly (separating harmless viewer settings and ZUGFeRD/Factur-X e-invoice XML from active scripts, XFA, launch actions, or external entities), extracts PDF text, QR codes, and link annotations, decodes PNG/JPEG QR codes, runs **offline Tesseract OCR (`eng`/`nld`/`deu`)** on images and scanned PDFs (recovering transient IBANs, image lookalike domains, and external OCR hosts without persisting raw OCR text), and checks `.svg` active content, `.ics` external links, and Office Open XML (`docx`/`xlsx`/`pptx`) remote templates vs. hyperlinks inside an isolated `network_mode: none` + `bubblewrap` sandbox.
5. **Fast AI Classification & Mailbox Actions:**
   - Runs a single schema-validated LLM call on `[llm]` (localized into `en`, `nl`, or `de`, supporting reasoning-model parameters like `reasoning_effort`, `temperature = "omit"`, and uncapped `max_tokens = 0` with bounded untrusted OCR excerpts), plus an optional AI second opinion for uncertain cases.
   - Enforces `final = max(model_verdict, rule_floor)`. High-risk messages receive immediate flag or quarantine protection in `INBOX` using auto-detected server capabilities (Apple Mail `$MailFlagBit*` color flags + one `Dokimasia-<State>` ownership keyword + optional Thunderbird `$label*` tags, or standard `\Flagged` + `Dokimasia/<State>` Gmail labels + PostgreSQL ledger ownership proof on Gmail; opt-in `Dokimasia-Checked` on final clean verdicts, never ownership proof) and single-UID `UID EXPUNGE` (or guarded `EXPUNGE`).

### Doubt Gate & Background Investigator

Messages matching the **Doubt/Pivot Gate** (~5–15% of traffic: soft warnings, low-confidence safe scores, subtle behavioral drift clusters, unusual mailbox requests, first-time sensitive requests from mature senders, buried flood alerts, or impersonation/off-channel/cloud-link/IBAN shifts) are queued for asynchronous deep investigation (urgent payment-change and flood-buried alerts still trigger immediate initial warnings):

- Runs in a bounded background worker (`max_steps` default 8 / max 10, `wall_clock_s` default 300s) using `[investigator_llm]` (inheriting from `[llm]` when unset, with truncation recovery and JSON repair retries).
- **9 read-only tools:**
  - **Mailbox context (4 tools):** thread history, sender history, organization peer history, and bounded full-body `TEXT` search across `INBOX`, `Archive`, and `Sent` (wrapped in randomized untrusted delimiters; excludes drafts and self-sent copies, and skips `Trash`/`Junk`).
  - **Baseline & payment memory (1 tool):** contact relationship graph, sender and organization style baselines, mailbox archetype norms, verified IBAN anchors, and semantic tactic memory.
  - **Passive domain posture (1 tool):** cached RDAP domain age, DNS `MX`/`SPF`/`DMARC` + CNAME chains, and Certificate Transparency posture across sender, link, QR, cloud, and OCR-extracted domains.
  - **Opt-in web verification (2 tools):** search queries (`searxng`, `brave`, `tavily`) and SSRF/DNS-rebinding-hardened HTTPS IBAN lookup directly against the authenticated sender's official website (requiring passing aligned DMARC and complete attachment visibility).
  - **Opt-in A2A agents (1 tool):** standard JSON-RPC 2.0 `SendMessage` queries to your self-hosted personal AI assistant or specialist agent (`entity_only` zero-PII default or opt-in `trusted_local_excerpt`; strictly advisory — see [**A2A Personal & Specialist Agents**](a2a-agents.md)).
- **Deterministic outcome enforcement:** Automated safeguards enforce all non-lowerable hard and changed-IBAN rules (including requiring aged sibling-domain corroboration for lookalike clears), record the complete audit trace, and queue conditional-store mailbox updates for the mailbox worker. Confirmed `suspicious` remains orange in `INBOX` (`keep_human`). [Investigator upgrades](#investigator-upgrades) retain the higher risk level even when the message remains in the inbox. The writer recolours only Dokimasia-owned flags and syncs open non-profile `decision.source_folder` after a verified move. When an uncertain email is safely cleared, its deferred thread baseline turn is committed automatically.

### Investigator upgrades

When the investigator reports a higher risk with at least 75% confidence, the decision retains the new level and warning. The requested mailbox action depends on the evidence.

| Original level | Investigator upgrade | Requested action |
|---|---|---|
| Safe | Review | Flag in inbox |
| Safe or review | Suspicious | Orange flag in inbox |
| Safe or review | Phishing without independent support | Red phishing flag in inbox |
| Safe or review | Phishing with independent support | Red phishing flag and quarantine |
| Suspicious | Phishing | Red phishing flag and quarantine |

Independent support includes a known threat, a changed verified payment account, a deterministic impersonation or deceptive-link rule, or a request for credentials or personal data with a single unambiguous reply redirect from a non-shared domain to an unrelated public webmail provider. A brand comparison against configured domains can support a move. A model's brand judgment, missing authentication, quota failure or request classification alone cannot. A manual recheck needs evidence from the original delivery to corroborate a new move from safe or review.

The writer rechecks queued move requests, including those from previous versions. A queued flag cannot become a move at dispatch. Actual moves require move mode, an unread message, matching message identity, ownership of any prior flag and the existing verified copy and expunge safeguards. The Analysis timeline records the basis for the request separately from its effect. Stage 1 immediate quarantine, hard floors, urgent alerts, Sent Watch and the lowering rules are unchanged.

### Outbound `Sent` Watch

On each cycle (when `[features].sent_watch = true`), the mailbox worker scans your `Sent` folder in read-only mode (`EXAMINE` + header-only `BODY.PEEK`, seeding the newest **7 days** up to 200 messages on initial startup):

- Fires urgent **"Replied to suspected phishing"** alerts if you replied to a flagged thread — both immediately on reply and retroactively if later investigation upgrades that thread.
- Detects **unusual outbound sending bursts** compared to a 7-day baseline (6-hour cooldown) that may indicate account compromise.
- Never promotes flagged phishing recipients or burst targets into trusted contact profiles.

On **Overview**, users with permission to answer decisions can dismiss individual Sent Watch alerts. Dismissing an alert hides it from that user's overview across mailbox filters and devices. Other users still see it, **Statistics** retains the alert, and new alerts on the same thread can still appear.

---

## 4. Portal, Notifications & Localization

- **Web Portal:** Unified verdict-first interface across **Overview** (including urgent email-bombing flood banner and operator prompts/progress for older historical `INBOX` catch-up), **Mail Stream** & **Decision Detail** (with quick-check tiles for OCR hosts/lookalikes, callback phishing cues, behavioral drift clusters, dormant revivals, and partial `Cc` drops), **Investigations** (deep investigation reasoning traces, quiet clears, `Sent` Watch alerts, and 1-click IBAN anchor approval), **Senders & Learning** (historical `INBOX` AI catch-up controls backed by `006-inbox-catchup.sql`'s `SECURITY BARRIER` view `dokimasia.portal_inbox_catchup` and `SECURITY DEFINER` RPC `dokimasia.portal_catchup_command`, auto-learned mailbox baseline archetypes, plus revocable trusted link hosts and sister domains), and **Statistics** (plus optional operator-gated **Status**). All portal views run under `dokimasia_cards` with strict per-mailbox access control, `Referrer-Policy: same-origin`, canonical Origin checks, and signed CSRF tokens.
- **Authentication:** Fail-closed support for **Tailscale Serve** (`tailscale`), **built-in password login** (`basic_session` with `scrypt` + HMAC cookies), **reverse-proxy authentication** (`forward_auth` with pinned proxy IPs / mTLS + header), `local_single_user`, and `disabled`.
- **Notifications & Quiet Hours:** Pluggable delivery backends (`ntfy`, `webhook`, `telegram`, `matrix`, `none`) with deduplication keys, per-recipient routing and severity thresholds, configurable quiet hours with overnight morning summaries and shared `flag_investigation` calendar timezone ([`docs/decision-quiet-hours.md`](decision-quiet-hours.md)), strict per-mailbox privacy isolation, and aggregate-only PII filtering across digests, operational warnings, and reports.
- **Trilingual Support:** Centralized English (default), Dutch (`nl`), and German (`de`) translations across portal pages, decision notices, `Sent` Watch and flood alerts, digests, scorecards, and AI prompts — paired with regional brand, tactic, and intent packs.
