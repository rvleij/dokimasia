# Dokimasia Agent Harness Architecture & Implementation Summary

**Status:** Implemented in `v1.0.0` (all four phases shipped in the unified [`deploy/sql/001-baseline.sql`](../deploy/sql/001-baseline.sql) baseline)  
**Scope:** Commercial ICES gap analysis (Darktrace/Email, Cisco/Armorblox, Abnormal AI, Sublime Security), open-source pivot-detection threat analysis, and the implemented conversation-aware email security agent harness architecture.

---

## 1. Locked-In Architectural Decisions

| # | Decision Area | Implemented Choice |
|---|---|---|
| **1** | **Investigator Runtime vs. External Tier-3** | **Built-in in-repo Agent Harness** (retiring bespoke external queue/cron/file-offset coupling as the primary path), extended with an open **A2A (Agent-to-Agent) JSON-RPC 2.0 client** so the Investigator can query external specialist agents for extra context. |
| **2** | **Model Tiering** | **Two-tier LLM support:** fast/cheap `[llm]` for 100% Phase-1 triage, plus stronger reasoning `[investigator_llm]` invoked only on the ~5–15% Doubt/Pivot slice (falls back to `[llm]` when unconfigured). |
| **3** | **IMAP Context Retrieval** | **Full-body IMAP `TEXT` search** alongside indexed header queries (`Message-ID`, `FROM`, `TO`, `SUBJECT`) across `INBOX`, `Archive`, and `Sent` (strictly `EXAMINE`/`BODY.PEEK[]`, never `Trash`/`Junk`). |
| **4** | **Outbound Web Verification** | **Opt-in Web Search API + sandboxed canonical-page fetch** (e.g., verifying a legitimately new IBAN on `supplier.example`'s official HTTPS site), strictly forbidding ever clicking/following raw email URLs/tracking tokens or touching private/LAN IPs. |
| **5** | **Verdict Authority & Prompt-Injection Defense** | **Harness-verified evidence contracts:** Investigator can freely **upgrade** risk (`safe -> review/suspicious/phishing` at `>= 0.75` confidence), and can **lower** soft/behavioral or legitimately *new* (unanchored) IBAN flags **only when Python harness code deterministically verifies provenance** (e.g., exact normalized IBAN on authenticated sender's official HTTPS domain, `Sent`-thread solicitation, or DMARC-aligned org baseline). Hard cryptographic/IOC/active-content floors and `payment.changed` floors remain strictly non-lowerable. |
| **6** | **Execution Pipeline** | **Fast Phase-1 intake (<2s) + Async Investigator worker:** immediate protection for high-risk Phase-1 hits, delayed alerting on uncertain mail until the Investigator finishes, and single-writer `CONDSTORE` outbox execution. |
| **7** | **Storage & Privacy Model** | **Compact behavioral/identity/thread profiles in PostgreSQL + ephemeral IMAP body fetches on demand.** Raw email bodies never live in PostgreSQL. |
| **8** | **Doubt / Pivot Gate** | **Balanced Pivot + Uncertainty Gate (~5–15% of mail):** wakes up Investigator on any Phase-1 flag, low-confidence `safe (< 0.85)`, or any behavioral/ask/impersonation/style/cloud-link/IBAN pivot even when Phase 1 says `safe`. |
| **9** | **Auto-Clear UX & Learning** | **Quiet auto-clear on soft flags** (logged in portal **Investigated** view). On **website-verified new (unanchored) IBANs**, auto-clear in `INBOX` + show a non-blocking portal/daily-digest receipt with a 1-click *"Pin as permanent IBAN anchor"* option. A *changed* IBAN (`payment.changed`) is never auto-cleared. |
| **10** | **A2A Privacy & Trust Boundary** | **Per-mailbox opt-in + tiered sharing:** `entity_only` default for external/third-party agents (no raw text/IBANs), opt-in `trusted_local_excerpt` for self-hosted personal agents. A2A outputs are advisory and cannot bypass deterministic lowering contracts. |

---

## 2. Pre-Harness Baseline vs. Commercial ICES (Historical Gap Analysis)

> **Current comparison:** All four phases below are implemented in `v1.0.0`. For the up-to-date side-by-side feature matrix, structural differentiators, and remaining commercial trade-offs, see [`docs/commercial-comparison.md`](commercial-comparison.md).

Dokimasia's earlier foundation already delivered edge-stamped auth, brand packs, lookalikes, link-text mismatch, dual-part MIME checks, pull-only OpenPhish/disposable feeds, VirusTotal, sandboxed PDF/QR extraction, verified `payment_anchors`, coarse `relation_v2`, 4-language/DKIM drift ([`dokimasia/tone.py`](../dokimasia/tone.py)), `pgvector` tactic memory ([`dokimasia/tactic_memory.py`](../dokimasia/tactic_memory.py)), and `CONDSTORE` clawback ([`dokimasia/clawback.py`](../dokimasia/clawback.py)).

The concrete gaps against **Darktrace/Email**, **Cisco (Armorblox)**, **Abnormal AI**, and **Sublime Security** — and how this architecture closed each one:

| Commercial Capability | Prior Dokimasia Gap | How the Implemented Architecture Closed It |
|---|---|---|
| **Full Conversation & `Sent` Awareness** | `ScopedLedger.thread_history()` ([`dokimasia/scoped_ledger.py`](../dokimasia/scoped_ledger.py)) only inspected Dokimasia's own *inbound* ledger and emitted a 1-line stub. Never read `Sent` bodies or prior email text. | `thread_state` table + ephemeral read-only IMAP thread/`Sent`/full-body retrieval ([`dokimasia/imap_context.py`](../dokimasia/imap_context.py)) inside the Async Investigator. |
| **Personal Identity & Vendor Social Graph** | `signals.lookalike()` ([`dokimasia/signals.py`](../dokimasia/signals.py)) only checked static brand packs. No personal contact display-name impersonation, no lookalike detection on *your own* suppliers, no `Cc`-drop tracking. | Auto-derived `contact_identity_graph` from live traffic + 180-day `Sent`/`INBOX`/`Archive` backfill feeding personal display-name collision, cousin-domain lookalikes, and `Cc`-drop rules in Phase 1. |
| **Per-Person Stylometry & Pattern of Life** | [`dokimasia/tone.py`](../dokimasia/tone.py) only detected 4 languages and keyed `sender_infra` by domain. | Per-sender `sender_style_profile` ([`dokimasia/conversation.py`](../dokimasia/conversation.py): register/formality, signature phone/org hash, typical link/attachment channels, send-hour histogram, 5 maturity tiers) + ephemeral IMAP style comparison in Phase 2. |
| **Agentic Research & Evidence-Backed Decisions** | `build_second_opinion_prompt()` ([`dokimasia/classify.py`](../dokimasia/classify.py)) had no tools; [`dokimasia/flag_investigation.py`](../dokimasia/flag_investigation.py) could not raise `decision.level` and never ran on uncertain `safe` mail. | Built-in Async Agent Harness ([`dokimasia/investigator.py`](../dokimasia/investigator.py)) on `[investigator_llm]` with 9 bounded read-only tools (IMAP full-body search, PG context, passive domain intel, opt-in web verification, opt-in A2A) and Python-verified bidirectional authority. |
| **Abused SaaS Platforms & Weaponized Attachments** | Only static `FORM_HOSTS` in [`dokimasia/escalation.py`](../dokimasia/escalation.py); no hidden-HTML/prompt-injection detector; sandbox only extracted PDF text + QR. | Declarative 47-domain abused SaaS novelty pack ([`dokimasia/packs/saas_abuse_global.json`](../dokimasia/packs/saas_abuse_global.json)), deterministic hidden-HTML / zero-width / prompt-injection detector, and extended sandbox inspection (`.svg`, `.ics`, PDF URI annotations, Office Open XML `.rels`). |
| **Post-Delivery & Outbound ATO Watch** | `Sent` only used for `out_n` counts; no detection if user already replied to a later-flagged thread. | Read-only `Sent` Watch ([`dokimasia/sent_watch.py`](../dokimasia/sent_watch.py)) firing urgent *"You replied to a suspected phishing thread"* alerts (forward + retroactive) and outbound ATO burst alerts. |

---

## 3. Open-Source Pivot-Detection Thesis & Red-Team Controls

This architecture follows **Kerckhoffs's Principle**: publishing 100% of the code and prompts leaks nothing about a victim's private IMAP history, `Sent` messages, verified IBAN anchors, or contact baselines — and every attack still hits the **Action Bottleneck (the Pivot)** when transitioning from rapport/normal interaction to a link, login, file, data, off-channel, or payment push.

The five adversarial bypasses an attacker reading the open-source repository will attempt — and the built-in controls:

1. **Off-Channel Pivot (Email grooming -> WhatsApp/Phone):** `off_channel` + unhistorized phone/handle triggers the Pivot Gate as a first-class pivot.
2. **"No-Topic-Pivot" Hijack (Compromised real vendor on expected invoice):** Caught by deterministic `payment_anchors`, `Cc`-drop detection, per-sender signature/phone fingerprint shift, and infra/time drift.
3. **Indirect Prompt Injection (in email HTML, PDF, prior thread turn, or attacker website):** Defeated by (a) deterministic hidden-text/injection detection (hard floor), (b) per-run randomized untrusted delimiters (`<UNTRUSTED_TOOL_DATA_<nonce>>`), (c) parameter-bound read-only tools, and (d) **Python-verified evidence contracts** (LLM output alone can *never* lower a hard or `payment.changed` floor).
4. **Baseline Poisoning ("Boiling the Frog"):** Relationship maturity tiers (`cold`, `inbound_only`, `fresh_two_way`, `mature_two_way`, `dormant`) ensure inbound-only or short-lived threads never grant trusted-sender status.
5. **Cloud-Doc Indirection (SharePoint/Google Docs/Canva/DocuSign):** Flagged as a channel pivot when a cold sender or a known sender who has never used that SaaS platform introduces it with an action ask.

---

## 4. System Architecture

```mermaid
flowchart TD
    IMAP["IMAP Server (INBOX / Archive / Sent)"] -->|"BODY.PEEK (Single Writer Daemon)"| P1["Phase 1: Deterministic Signals + Personal Graph + Sandbox PDF/QR/SVG/ICS/Office"]
    P1 --> FastLLM["Phase 1 Triage: Fast [llm] + Compact Baselines + Tactic RAG"]
    FastLLM --> Gate{"Doubt / Pivot Gate (~5-15% of mail)"}

    Gate -->|"High-Conf Safe, No Pivot, No Floor"| FastSafe["Done Safe (<1-2s)"]
    Gate -->|"High-Risk Hit (suspicious/phishing/hard)"| Immediate["Immediate Flag/Move (INBOX Protected) + Queue Async Enrichment"]
    Gate -->|"Uncertain (review OR low-conf safe <0.85 OR Pivot)"| Hold["Hold Alert + Queue Async Job (PG investigator_job)"]

    Immediate --> Worker["Async Investigator Worker ([investigator_llm])"]
    Hold --> Worker

    subgraph ToolBelt["Read-Only Bounded Tool Belt (9 Tools, Per-Mailbox Isolated)"]
        T1["imap_context: EXAMINE + BODY.PEEK (Thread, Sent, Sender, Org, Full-Body TEXT)"]
        T2["pg_context: contact_identity_graph, sender_style_profile, thread_state, payment_anchors, tactic_memory"]
        T3["passive_net: Cached RDAP + DNS MX/SPF/DMARC + CT Logs + Optional VT"]
        T4["web_verify (Opt-In): Search API + Sandboxed Canonical Domain Fetch (Never Email URLs)"]
        T5["a2a_client (Opt-In, Per-Mailbox): Tiered External Agents (entity_only / trusted_local_excerpt)"]
    end

    Worker <--> ToolBelt
    Worker --> Contract["Deterministic Evidence Contract Verifier (Python)"]

    Contract -->|"Upgrade (Always Allowed >= 0.75)"| OutboxUp["Enqueue CONDSTORE Outbox: Flag/Move + Decision Card w/ Trace"]
    Contract -->|"Soft Clear (e.g. Sent Solicitation Proof)"| OutboxSoft["Quiet Clear in INBOX + Portal Investigated Log"]
    Contract -->|"Verified New Unanchored IBAN (Exact Match on Auth Domain HTTPS)"| OutboxIban["Clear INBOX Flag + Non-Blocking Portal/Digest 1-Click Anchor Receipt"]
    Contract -->|"Hard Floor, Changed IBAN, or Unverified Doubt"| OutboxHuman["Keep Floor + Human Decision Card w/ Full Evidence Trace"]

    OutboxUp --> DaemonExec["Mailbox Single-Writer Daemon (CONDSTORE Outbox Drainer)"]
    OutboxSoft --> DaemonExec
    OutboxIban --> DaemonExec
    OutboxHuman --> DaemonExec
```

### Core Invariants

1. **Single IMAP Writer per Mailbox:** Only the mailbox daemon (`dokimasia.main`) mutates IMAP flags/folders via `CONDSTORE`-guarded outbox actions. The Async Investigator opens strictly **read-only** IMAP sessions (`EXAMINE` + `BODY.PEEK[]`), never sets `\Seen`, never overwrites human flags, never touches `Trash`/`Junk`, and never auto-routes to `Junk`.
2. **Never Follow Email URLs:** Outbound web verification (`web_verify`) may only call configured Search APIs and fetch **canonical public pages** (no raw email URLs, no query-string tracking tokens, strict SSRF block on RFC1918/loopback/link-local/metadata/CGNAT IPs, IP-pinned TCP+TLS SNI, strict size/timeout/redirect limits).
3. **Deterministic Evidence Contracts for Lowering (`verify_evidence_contract()`):**
   - **Untouchable hard floors:** Elevated Phase-1 levels (`>= 2`), `dmarc=fail` on brand/known domain, lookalike domain, punycode, link-text mismatch, OpenPhish/VT malicious hit, learned spam, young RDAP domain, active attachment content, detected hidden-HTML/prompt-injection, and **`payment.changed` (changed IBAN vs. verified payment anchor)** stay strictly non-lowerable.
   - **Provenance-gated lowering (Phase-1 `review` only, `>= 0.85` confidence):** Soft/behavioral flags require harness-verified proof (`sent_solicitation_proof`, `org_baseline_corroboration`, or high-confidence benign reconciliation with zero active risk signals). A legitimately *new* (unanchored) IBAN can only be cleared when Python code confirms the **exact normalized IBAN** appears in a fetched HTTPS document served by the **authenticated sender's own verified/DMARC-aligned registrable domain** with zero bill warnings or unreadable payment attachments (recording a full audit row + non-blocking 1-click portal/digest receipt). *(Documented in [`docs/threat-model.md`](threat-model.md).)*
4. **Per-Mailbox Privacy Isolation:** All PG profiles (`contact_identity_graph`, `sender_style_profile`, `thread_state`), IMAP searches, Investigator jobs, and A2A bindings are strictly scoped to one `mailbox`.

### Implemented Configuration Extensions (`instance.toml` / mailbox TOML)

```toml
# --- Per-mailbox config (config/mailboxes/<label>.toml) ---
[investigator_llm]
# Stronger reasoning model invoked on Phase-2 lanes (unset fields inherit from [llm])
base_url = "https://api.example.com/v1"
model = "reasoning-model-id"
key_env = "DOKIMASIA_INVESTIGATOR_LLM_KEY"
timeout = 180
max_tokens = 0            # 0 = omit cap (unlimited for reasoning tokens)
reasoning_effort = "high" # "" | "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
temperature = "omit"      # 0.0..2.0 or "omit"
max_steps = 8             # up to HARD_MAX_STEPS = 10
wall_clock_s = 300.0      # worker lease & stale-hold timers automatically floor above wall_clock_s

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

---

## 5. Implemented Phases (Unified in `v1.0.0`)

All four phases are implemented in `v1.0.0`, backed by the unified [`deploy/sql/001-baseline.sql`](../deploy/sql/001-baseline.sql) schema and verified via `python3 scripts/test_disposable_pg.py`:

### Phase 1 — Compact Identity/Thread Profiles, Pivot Signals & Read-Only IMAP Context Retriever
- **Schema (`001-baseline.sql`):** `dokimasia.contact_identity_graph`, `dokimasia.sender_style_profile`, and `dokimasia.thread_state` (strictly per-mailbox, zero raw email bodies).
- **Personal Impersonation & Pivot Signals:**
  - Wired `contact_identity_graph` into [`dokimasia/signals.py`](../dokimasia/signals.py) for personal display-name impersonation, personal vendor cousin-domain lookalikes, and `Cc`-drop / mid-thread `Reply-To` shift detection.
  - Added per-sender style/signature/time fingerprints and 5 relationship maturity tiers (`cold`, `inbound_only`, `fresh_two_way`, `mature_two_way`, `dormant`) in [`dokimasia/conversation.py`](../dokimasia/conversation.py) alongside 4-language (`en`/`nl`/`de`/`fr`) & DKIM/relay drift in [`dokimasia/tone.py`](../dokimasia/tone.py).
  - Added deterministic hidden-HTML / zero-width Unicode / prompt-injection detection and abused SaaS hosting novelty rules in [`dokimasia/features.py`](../dokimasia/features.py) / [`dokimasia/signals.py`](../dokimasia/signals.py).
- **Read-Only IMAP Context Module (`dokimasia/imap_context.py`):** Bounded `EXAMINE`/`BODY.PEEK[]` retriever for full thread (`INBOX` + `Archive` + `Sent`), sender history, org-domain peers, and full-body `TEXT` search (refusing `Trash`/`Junk`, stripping quotes & invisible text, wrapping in randomized untrusted delimiters, fail-closed `INBOX` restore).

### Phase 2 — Async Investigator Harness, Two-Tier LLM, Passive Intel & 180-Day Backfill
- **Schema (`001-baseline.sql`):** Durable `dokimasia.investigator_job` queue, `dokimasia.investigator_trace` audit table, `dokimasia.investigator_outbox`, `dokimasia.verified_iban_receipt`, and `dokimasia.profile_backfill_state`.
- **Doubt / Pivot Gate (`dokimasia/main.py`):** Routes high-risk Phase-1 hits to immediate protection + async enrichment, and uncertain/pivot mail to held-alert async investigation.
- **Investigator Worker (`dokimasia/investigator.py`, `dokimasia/investigator_worker.py`, `dokimasia/passive_intel.py`):** Bounded multi-step tool loop on `[investigator_llm]` with IMAP context tools, PG baseline/tactic tools, cached passive domain intel (RDAP + DNS `MX`/`SPF`/`DMARC` + CT logs), **Python Evidence Contract Verifier**, and single-writer `CONDSTORE` outbox execution.
- **180-Day Historical Backfill (`dokimasia/backfill.py`, `scripts/backfill_conversation_profiles.py`):** Resumable read-only IMAP backfill scheduled in `dokimasia/ops.py` (`profile-backfill`).

### Phase 3 — Opt-In Web Verification, Sandboxed Canonical Fetch, A2A Client & Portal Investigated View
- **Schema (`001-baseline.sql`):** `web_verify_cache`, `web_verify_quota`, `a2a_quota`, `SECURITY BARRIER` portal views, and `SECURITY DEFINER` IBAN receipt resolver.
- **Web Verification (`dokimasia/web_verify.py`):** Opt-in Search API (`searxng`, `brave`, `tavily`) + SSRF/DNS-rebinding-hardened (`_PinnedHTTPSConnection`) canonical HTTPS domain fetcher (strictly refusing email URLs/tokens, requiring aligned `dmarc == "pass"` and zero unread payment attachments / bill warnings).
- **A2A Client Interface (`dokimasia/a2a_client.py`):** Standard A2A JSON-RPC 2.0 client bound per mailbox with `entity_only` (default) / `trusted_local_excerpt` privacy tiers, atomic PG quotas, and advisory-only authority.
- **Portal & Digest (`dokimasia/card_server.py`, `dokimasia/portal_pages.py`, `scripts/dokimasia-digest.py`):** Added the **Investigated** view (query route `/?weergave=onderzocht`), CSRF + Origin + per-receipt ACL-gated 1-click IBAN anchor pinning (`POST /iban-receipts/<id>`), and aggregate-only daily digest verification counter.

### Phase 4 — Deep Offline Sandbox, Outbound `Sent` Watch & Community Detection Packs
- **Extended Sandbox + Offline OCR (`dokimasia/attachment_worker.py`, `attachment_server.py`, `attachment_channel.py`, `attachment_text.py`):** Static inspection for granular structural PDF active content, PDF text/QR/URI annotations, PNG/JPEG QR, **offline Tesseract OCR (`eng`/`nld`/`deu`)** on PNG/JPEG attachments and scanned PDFs (`ocr_lookalike_domain` hard floor, `ocr_link_host` soft floor, transient OCR IBAN extraction, zero raw OCR text persisted in PG), `.svg` scripts/event-handlers/`<foreignObject>`/links, `.ics` external links, and Office Open XML remote templates (`active_content` hard floor) vs. external hyperlinks (`external_resource`) inside `network_mode: none` + `bubblewrap` (`MAX_XML_NODES = 10_000`).
- **Outbound `Sent` Watch (`001-baseline.sql`, `dokimasia/sent_watch.py`):** Read-only `EXAMINE` + header-only `BODY.PEEK` watcher firing urgent `replied_to_phishing` alerts (on both forward replies and retroactive investigator/clawback upgrades) and `outbound_ato_burst` alerts against a 7-day baseline (6h cooldown), without poisoning `contact_identity_graph`.
- **Community Detection Packs & Replay Benchmark (`dokimasia/detection_packs.py`, `dokimasia/packs/`, `scripts/validate_detection_packs.py`, `scripts/replay_gap_suite.py --benchmark`):** Pure-stdlib declarative JSON/TOML packs (47 SaaS domains, 12 ReDoS-free community tactic rules including TOAD & VEC document lures, 62 regional taxonomy rules), schema/safety validator CLI, and 28-case offline benchmark (20 attacks + 8 benign controls).

### `v2026.12.1` — Behavioral Profiling v2 & Adaptive Flood Protection (`004-behavioral-profiles-v2.sql`)
- **P0 Anti-Poisoning & Closed-Loop Learning:** Pre-verdict `sender_infra` runs read-only (`dry_run=True`); `sender_infra`, `sender_style_profile`, `domain_style_profile` (`DMARC=pass`, non-shared domains), and `thread_state` (`dmarc != "fail"` and no `participant_shift`) commit post-verdict only on `level == 0`, `not hard`, `verdict == "safe"`, and passing auth. Non-hard `level == 1` thread turns defer via `thread_turn_snapshot` until Investigator clear or human `review_valid` approval inside the daemon writer (`dokimasia/card_intents.py`).
- **Auto-Learned Mailbox Archetypes & Domain Style (`dokimasia/tone.py`, `dokimasia/conversation.py`, `dokimasia/backfill.py`):** Zero-config `mailbox_profile` v2 (`high_cold_support`, `transactional_billing`, `personal_general`, `low_volume`, ask/intent/attachment distributions, 15m/1h arrival p95 baselines), DMARC-gated non-shared `domain_style_profile` fallback, and 90-day half-life exponential decay on style weights.
- **Post-Compromise VEC Depth & Doubt Gate:** `thread_dormant_revival`, `thread_partial_cc_drop`, `thread_channel_shift`, mature-contact `community_tactic_match` unlock, first-time sensitive asks on `mature_two_way` senders, `mailbox_ask_surprise`, and 6-cue `composite_behavioral_drift` routed Investigator-first (`hold_alert=True`).
- **Multi-Signal Adaptive Email-Bombing Flood & Callback/TOAD Detection (`dokimasia/campaign_metadata.py`, `dokimasia/features.py`):** Sliding 15m distinct non-reply, non-mature registrable-domain flood detection (`mailbox_flood_state`, `portal_flood_status`) using archetype-adaptive thresholds (`12` for `low_volume`/`personal_general`, `25` for high-volume archetypes, `5.0 * p95`) corroborated by cold/subscription signals (`>= max(8, 50%)` domains), plus an extreme uncorroborated safety net (`max(40, 8.0 * p95)`). Emits 1 consolidated urgent alert (6h cooldown), suppresses cold-sender level-1 pushes, elevates non-held `flood_buried_alert_candidate` (`hold_alert=False`), and detects linkless `callback_phishing_candidate` across body + OCR text with zero raw phone storage.
