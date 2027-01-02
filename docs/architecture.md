# Dokimasia Architecture

Dokimasia is a self-hosted, conversation-aware email security system for standard IMAP mailboxes. It pairs deterministic context gathering (authentication, conversation history, domain age, links, attachments, and payment baselines) with a single two-stage AI pipeline—fast intake triage plus a deeper background Investigator—backed by **PostgreSQL 17 + pgvector** without storing raw email bodies.

---

## Product Vision & Design Principles

Dokimasia is an **AI-driven, conversation-aware reviewer—never a SpamAssassin-style rules engine**:

- **Deterministic layers are sensors, memory, and safety seatbelts.** Deterministic checks gather verified facts: authentication results, domain posture, links, attachments, mailbox profiles, baselines, payment anchors, and history from PostgreSQL and read-only IMAP.
- **Trigger investigation when context matters.** Whenever signals, lookups, or history show contextual judgment is needed, Dokimasia routes the message to the unified Investigator with all gathered evidence.
- **Keep non-lowerable boundaries small.** Only narrow, high-certainty threats and compound risk combinations stay locked; contextual and behavioral cues remain lowerable by a grounded Investigator.
- **Solve generally—never with single-case patches.** Never fix bugs or false positives with sender/domain allowlists, provider hacks, or blanket hard floors. Improve sensors, context, grounding, or AI reasoning across all domains and mailbox types.

---

## 1. Core Guardrails

1. **Single writer per mailbox:** Each mailbox has one isolated worker subprocess with its own IMAP connection. The web portal, scheduler, Investigator, and backfill never open write IMAP connections; requested changes queue in PostgreSQL and run only after verifying the message was not modified by the user.
2. **IMAP-only, non-destructive operations:** Dokimasia has no SMTP client and never sends mail. Reads use `EXAMINE` + `BODY.PEEK[]` without setting `\Seen`. Human-set `\Flagged` markers are never overwritten; automated flag changes require Dokimasia ownership proof (IMAP keywords or PostgreSQL ledger proof on Gmail). Moves to `AI Quarantine` verify destination `Message-ID` before single-UID `UID EXPUNGE` (or guarded fallback), and automatic rules never route mail to `Junk`.
3. **Safety seatbelt over AI judgment:** Hard threats (failed brand auth, threat-feed hits, active attachment payloads, prompt injection, punycode/high-confidence lookalikes, conflicting link text, changed IBANs) and three compound risk combinations stay locked for human review. Softer cues go to the background Investigator, which can quietly clear genuine mail using read-only tools.
4. **Least-privilege database & runtime isolation:** Runtime containers never hold database owner passwords or Docker socket access (`admin` alone holds `/var/run/docker.sock` with zero app secrets). `ops` holds zero IMAP credentials, and `portal` connects strictly via the restricted `dokimasia_cards` role.
5. **No untrusted link following or `Trash`/`Junk` content scanning:** Dokimasia never clicks links inside emails. External checks use passive DNS/RDAP/CT/VT lookups or opt-in search/canonical HTTPS queries on authenticated sender domains only. Automated content scanning skips `Trash` and `Junk`.

---

## 2. Runtime Topology (`v2026.12.20` / Compose Schema 2)

Defined in [`compose.yaml`](../compose.yaml) (with local-build [`compose.build.yaml`](../compose.build.yaml), optional `--profile attachments`, `--profile operator`, and [`deploy/compose.auto-update.yaml`](../deploy/compose.auto-update.yaml)). All 8 runtime services enforce [`deploy/seccomp-app.json`](../deploy/seccomp-app.json) on `linux/amd64` and `linux/arm64` (`attachment-extractor` uses [`deploy/seccomp-extractor.json`](../deploy/seccomp-extractor.json)). See [`docs/hardening-isolation.md`](hardening-isolation.md) for the full isolation matrix.

```mermaid
flowchart TB
  IMAP["IMAP Server (Mailcow / Fastmail / Gmail / IMAP)"]
  LLM["LLM API: OpenAI-Compatible or Anthropic Messages\n([llm] + [investigator_llm])"]
  WebA2A["Passive DNS/RDAP/CT + Opt-In Web/A2A/VT"]
  Notify["Alerts (ntfy / webhook / telegram / matrix)"]
  User["User Browser (Tailscale / Reverse Proxy / LAN)"]

  subgraph Stack["Docker Compose: dokimasia (internal planes + egress_net)"]
    PG[("postgres\npgvector/pg17")]
    Migrate["migrate (one-shot)\nowner roles + SQL 001..037"]
    Runner["dokimasia\n1 worker per mailbox\n(Triage + Investigator + Paced VT + Sent Watch + Baselines/Backfill)"]
    Ops["ops\nsocketless, zero-IMAP scheduler\n(digests, alerts, feeds, calibration)"]
    Egress["egress-proxy\nper-role allowlists + GET broker + :5353 DNS"]
    Portal["portal\ndokimasia_cards role (views + RPCs)"]
    Extractor["Optional (--profile attachments):\nattachment-extractor (networkless + OCR)"]
    Operator["Optional (--profile operator):\nadmin (docker.sock, zero secrets) + watchdog + status"]
  end

  Migrate --> PG
  Runner <--> PG
  Ops <--> PG
  Portal <--> PG
  Runner -. opt-in .-> Extractor
  Runner --> Egress
  Ops --> Egress
  Egress --> IMAP
  Egress --> LLM
  Egress --> WebA2A
  Egress --> Notify
  User --> Portal
  Operator -. read-only / snapshots .-> PG
```

| Service | Role | Database Login | Key Security Boundary |
|---|---|---|---|
| `postgres` | PostgreSQL 17 + pgvector | Owner | Internal `db_worker_net` & `db_portal_net` only |
| `migrate` *(one-shot)* | Role sync & migrations (`001`–`036`) | Owner | Runs `--no-deps`, zero IMAP/LLM/portal secrets |
| `egress-proxy` | Per-role proxy, `GET`-only public broker, `:5353` DNS | None | Only container on `worker_egress`; blocks private/metadata pivoting |
| `dokimasia` *(or `dokimasia-<label>`)* | Per-mailbox triage, Investigator, paced VT follow-up, `Sent` Watch, baselines & 180d backfill | `dokimasia_worker` *(or `dokimasia_mb_<slug>` with PG17 RLS)* | Read-only FS, `egress_net`, own mailbox IMAP + LLM keys only |
| `ops` | Alerts, digests, tactic/intel/calibration jobs | `dokimasia_ops` | **Zero IMAP passwords**, **zero Docker socket**, `egress_net` |
| `portal` | Web UI & decision routes | `dokimasia_cards` (views + RPCs only) | Loopback `127.0.0.1:8793` by default, zero IMAP access |
| `attachment-extractor` *(`attachments`)* | Offline PDF/QR/OCR/SVG/ICS/Office sandbox | None | `network_mode: none`, `bubblewrap`, probe/fairness isolation |
| `watchdog` / `status` *(`operator`)* | Health alerts & read-only status UI | `dokimasia_monitor` / None | **Zero Docker socket**; reads `admin` snapshots |
| `admin` *(`operator` or `compose.auto-update`)* | Isolated Compose/update controller | None | Holds `/var/run/docker.sock`, **zero application secrets** |

---

## 3. Mail Processing Pipeline

For complete flowcharts covering Stage 1 floors, attachment buckets, `hold_phase1`, outbox routing, Stage 2 evidence contracts, IBAN states, and portal anchoring, see [`docs/decision-flow.md`](decision-flow.md).

### Intake limits and inspection coverage

The mailbox reader fetches up to 64 MiB (+1 sentinel byte) in a single read-only fetch; larger messages route directly to manual-review error handling. MIME parsing allows up to 512 parts and 32 nesting levels (10s CPU budget), decoded text shares a 16M-character cap, deterministic body scanning inspects up to `131,072` characters per delivery (with per-delivery parse caching inside `features.message_decoding()`), context searches share a 64 MiB / 64-fetch budget, HTML nesting caps at 256, and link extraction examines at most 8,192 candidates per pass.

- **Intake refused:** Limit-exceeding messages record a manual-review error with the mailbox UID so subsequent mail keeps moving.
- **Partial result:** Bounded attachment or model checks display explicit coverage notices alongside evidence. When a body exceeds `[llm].max_body_chars` (default `24,000`), Stage 1 flags `body_truncated_phase1` (`inspection_incomplete`) and routes to Stage 2 rather than silently clearing.
- **Worker health:** Tracks isolated errors since startup; disabled attachment extraction does not count as incomplete inspection.

### Stage 1: Fast Triage & Context Gathering

On startup, Dokimasia anchors at the inbox tip so new mail is screened in under ~2 seconds, then quietly triages up to 30 days / 500 newest messages with push alerts suppressed (older mail offers on-demand catch-up in the portal).

1. **Authenticated self-mail skip:** `[skip_review].addresses` bypasses review only when your receiving server stamped `smtp.auth=`.
2. **Four signal tiers:**
   - **Hard safety invariants (non-lowerable):** Failed brand auth, own-address spoofing, high-confidence threat-feed hits — exact OpenPhish malicious URL SHA-256 matches (`public_intel_url_exact`, `035-public-intel-v2-url-hashes.sql`, computed locally across HTML/plain links before shared-host/IP exclusions while QR/OCR/attachment links supply host-level evidence) and cache-first VirusTotal domain checks across up to 12 ranked hosts (up to 3 immediate live domain GETs plus rate-paced async follow-up up to 10 live requests/delivery and durable late-hit escalation via `033-vt-deferred-queue.sql`) — active attachment payloads, prompt injection/bidi overrides (body, HTML, OCR, or PDF), punycode/visual/lure/unauthenticated lookalikes, conflicting link text (excluding benign punctuation/`www.`/bare-root direct self-link formatting variants on non-sensitive paths), changed/revoked IBANs.
   - **Soft warnings (require Stage 2 to clear):** Display-name/domain `brand_mismatch` backed by the unified **Brand Packs v2** `BrandRegistry` (separating exclusive `domains`, `shared_service_domains`, `shortener_domains`, built-in ICANN `.brand` TLDs such as `.amazon`/`.amex`, raw-case short-acronym precision, and order-independent risk tiers), non-visual `DMARC=pass` distance-1/2, non-lure `<brand>-<word>`, or strict `standard`-tier cross-TLD cousin domains (`lookalike_domain_soft`, re-hardened if risky asks or body claims appear), single-feed bare OpenPhish host / multi-tenant host / disposable-sender hits (freshness-gated to 72h / 14d from last successful sync with >30d inactive pruning, requiring host- or sender-specific grounding to clear and never auto-observing first-time IBANs), `DMARC=pass` bulk single-tracker or same-SLD TLD `opaque_click_wrapper` (with bounded HTML5-decoded link-occurrence parity and fail-closed explicit clean VirusTotal check on the tracker host itself when VT is enabled), unauthenticated `lead_link_content_split`, `foreign_brand_dkim_fail`, `url_userinfo`, `url_ip_host`, `mixed_script_display`, first-time payment IBANs, unverified sensitive asks, Stage-1 model-only suspicions. Bulk-header suppression applies only on verified `DMARC=pass` (or validated local submission / local MTA injection).
   - **Observations triggering quiet investigation (`hold_phase1`):** Subtle style/infra shifts, thread participant/topic pivots, `cross_domain_reply_to`, `cold_attachment_open_limited`, `body_truncated_phase1`, buried flood alerts, ambiguous first-time invoices (passive `autopay_or_prepaid` notifications without invoice data, IBANs, or payment asks no longer poison active payment context).
   - **Advisory context:** Cache-first + bounded (`<=2s`) selective live RDAP/DNS sender domain posture (short-circuiting shared/multi-tenant/abused-SaaS/shortener platforms via unified `features.classify_shared_host()` with zero quota spend; never spending CT quota in Round 1), ordinary hidden formatting, non-lookalike OCR/PDF links from established contacts, `registered_no_age` / `unsupported_tld` vs `not_found`, advisory BIMI TXT posture, local-part role context.
3. **Behavioral baselines & `[mailbox_profile]`:** Tracks per-mailbox contact maturity (180-day `Sent` reciprocity), 90-day decaying sender/org norms, thread state, email-bombing floods, and optional presets (`strict_personal`, `balanced`, `business_ap`, `inbound_support`). Baselines stay read-only until a message finishes cleanly (including pending Stage-2 and deferred VirusTotal checks) or is human-approved.
4. **Optional offline attachment/OCR sandbox:** Inspects PDFs, QR codes, images via offline Tesseract OCR (`eng`/`nld`/`deu`/`fra`), SVGs, `.ics`, and Office XML without storing raw PDF/OCR text or bytes. Visible native PDF text excerpts are shared transiently with `[llm]`/`[investigator_llm]` by default (`[llm].share_pdf_text = true`, opt-out supported; Office raw text is never shared).
5. **Fast AI triage (`[llm]`):** Runs one schema-validated call (localized in `en`, `nl`, `de`, or `fr`, default `24,000`-character body budget) via OpenAI-compatible Chat Completions or the native Anthropic Messages API (`POST /v1/messages`, `api_format = "auto" | "openai" | "anthropic"`, ephemeral system-prompt caching, `temperature = "omit"` support; standard `x-api-key` Console API keys only) extracting structured category, org fit, asks, payment kind, and bill evidence before verdict and confidence. Clear threats receive immediate protection; uncertain or truncated cases hold quietly for Stage 2.

### Stage 2: Unified Background Investigator

Dokimasia runs **one unified background Investigator** (`[investigator_llm]`, inheriting `[llm]` when omitted; supports mixed-provider setups, e.g., OpenAI/Ollama Stage 1 + Anthropic Claude Stage 2). About 5–15% of traffic matches the Doubt Gate and receives a **blinded independent handoff** (`dokimasia/round_handoff.py`): the Stage-2 model sees deterministic Round-1 facts, pre-model sensor observations (neutralizing payment-specific clipped-link labels as `links_clipped` / `link_text_clipped`), and up to `48,000` characters of body text — **never** Stage 1's AI verdict, confidence, reasons, or model-derived labels — while Python retains all authoritative Stage-1 floors, asks, and vetoes for deterministic adjudication. The Investigator runs in a bounded loop (default 8 steps / 300s, with an automatic Step-N evidence reminder before exhausting steps) with **11 read-only tools**:

- **Mailbox context & body segments (5):** thread history, sender history (with exact resolved `Sent` role, `OR TO/CC` solicitation search, and UTF-8/NFKD fallback), colleague/org history (strictly advisory and per-domain separated), bounded full-body search across `Sent`, `INBOX`, `Archive`, and up to 5 opted-in custom context folders (merged from `[folders].context_extra` and Portal approvals; opaque folder roles in prompts; `Trash`/`Junk`/`Drafts` always excluded; Gmail `\All` label-exclusion filtering), and `read_email_body_segment` for reading verified body ranges past the initial prompt slice.
- **Baselines, payments & tactic memory (2):** pre-delivery cutoff PostgreSQL baselines (`prior_mail_summary`, `ledger_bills`, live `payment_anchors` with verified IBAN rotation support, collisions, feedback, reputation, trusted hosts/sister domains) using opaque IBAN handles (`iban_1`) and `search_tactic_memory` (remote embeddings run only before private reads; offline local matching thereafter).
- **Passive domain posture (1):** cached RDAP (`registered_no_age` / `unsupported_tld` / `shared_platform_host` vs `not_found`, short 20-minute retry TTL on transient 5xx outages), DNS/CNAME/BIMI TXT (never fetches `l=`/`a=`), CT logs (`crt.sh` with `deduplicate=Y`, fail-closed `unavailable` on truncated `>256 KB` / malformed responses across cold and cached reads, and 20-minute retry TTL on transient 5xx while preserving cached DNS posture), optional VirusTotal, covering sender, body, and verified attachment-only public domains. Outages, shared/abused-SaaS platforms, and truncated CT responses never raise false young-domain flags or grant aged-domain clearance proofs.
- **Opt-in web verification (2):** PII-stripped search queries (`query_web_entity`) and IP-pinned official-site HTTPS IBAN verification (`verify_sender_website_iban`, `dmarc=pass` only, 7-path canonical order `/contact`, `/betalen`, `/factuur`, `/impressum`, `/`, `/over-ons`, `/about`; never follows email links; refuses shared/abused-SaaS platforms; non-contradictory HTTP 404 is treated as absence of website corroboration rather than fraud while Python's deterministic IBAN safety contract governs clearance).
- **Opt-in A2A agents (1):** advisory JSON-RPC 2.0 queries per mailbox ([`docs/a2a-agents.md`](a2a-agents.md)).

**Universal Safety Seatbelt, Digest-Verified Refetch & Delayed Clear:**
- Hard invariants, Stage-1 phishing verdicts, `pivot_detected=true`, `unresolved_sensitive_ask` (Stage 2 reporting a material sensitive ask missed by Stage 1 while returning `safe`), young domains (including distinct Round-1 cached `rdap_young` / `ct_young` flags), high-confidence threat-intel hits (`public_intel_url_exact`, corroborated hosts, unclassified/missing-evidence public-intel hits, and late deferred VirusTotal hits), confirmed spam, incomplete inspections (resolved only when `body_truncated_phase1` achieves full contiguous `[0, total_chars)` coverage, or `payment_link_text_clipped` / `payment_links_clipped` is transiently reconstructed up to `500` links via `LINK_SCAN_LIMIT`), changed/revoked IBANs, and compound risk vetoes (webmail reply redirect + sensitive ask, off-channel move + sensitive ask — except authenticated user-initiated `Sent`-thread callback replies without credential/payment asks — unauthenticated payment demand, brand mismatch + risky ask/freemail/payment — except Contract 4 passive `autopay_or_prepaid` billing continuity for a single canonical protected brand with trusted edge `dmarc=pass` + aligned `dkim=pass` + `spf=pass`, all 7 asks explicitly false in both stages, zero IBANs/callbacks/lookalikes/redirects/action-links, complete attachment coverage, mature clean mailbox history with an independently accepted prior passive billing anchor for that exact sender and brand, non-`strict_personal` preset, Stage-1 `sender_brand_fit` in `matches`/`intermediary`, and blinded Stage-2 confirmation `>= 0.90` with `brand_relationship_justified=true` and validated `evidence_refs`) can **never** be lowered. Soft identity/route clears require correspondence-backed tool grounding (`_CORRESPONDENCE_GROUNDING_TOOLS`), not bare DNS lookups. Soft public-intel hits (`disposable_email`, single-feed bare `openphish_host`, `openphish_multi_tenant_host`) clear only with affirmative sender- or host-specific corroboration (Sent/two-way history for disposable senders; exact flagged host in `link_history` for link hits) and never auto-observe first-time IBANs. Mandatory `opaque_click_wrapper` corroboration is verified before every early-return clearance path.
- Under `[mailbox_profile].newsletter_payment_reassessment` (`"enabled"` default | `"shadow"` | `"disabled"`), promotional newsletters misclassified by Stage 1 as payment requests can undergo narrow Round-2 reassessment when deterministic checks verify clean sender/brand links and zero IBANs, invoices, attachments (`has_any_attachment`, including `message/rfc822` while ignoring inline CID logos), or payment-portal demands; cleared disputed asks (`disputed_asks_cleared`) are filtered from deferred thread turns and baselines while preserving immutable Stage-1 audit rows.
- Quiet clearing requires `safe` at `>= 0.85` confidence plus affirmative non-empty read-only tool grounding (reading body segments or empty history alone never qualifies). Upgrades (`>= 0.75` confidence) apply owned inbox flags or unread `AI Quarantine` moves when independently supported (capping uncorroborated model-only `DMARC=pass` Stage-1 `suspicious` at red inbox flag, and allowing explicit `dsn_encapsulated_phishing` quarantine lift only when live read-only `Sent` reconciliation confirms `searched_no_match`). Before any delayed clear removes an earlier warning, Dokimasia re-verifies mailbox, UID/identity, deferred VirusTotal status, and flag ownership so newer human decisions or stronger warnings are never overwritten.
- Stage-2 refetch verifies SHA-256 against the intake delivery digest across `INBOX`, Quarantine, `Archive`, and up to 5 allowed custom context folders (never `Trash`/`Junk`/`Drafts`). If a message vanishes before Stage 2 finishes, Dokimasia skips impossible `INBOX` IMAP flag mutations while retaining required Portal review unless verified terminal removal proof applies to an ordinary soft `level=1` review.
- **Queueing, concurrency & backpressure:** Each mailbox runs `1` read-only Investigator thread by default (configurable up to `4` via `[investigator_llm].concurrency`; all IMAP mutations remain single-writer through `investigator_outbox`), prioritizing human-requested and live held/required investigations ahead of non-held and historical catch-up jobs. The fail-closed `stale_hold_timeout` backstop triggers only when the mailbox worker is genuinely stalled (no active valid lease and no recent job progress; never shooting an active lease mid-flight or expiring healthy backlogs, with a longer stall window for historical catch-up), and historical catch-up slices yield automatically under short IDLE whenever pending Stage-2 jobs reach the per-mailbox watermark (`max(8, concurrency * 4)`) without blocking live mail.

### Smart IBAN Lifecycle

Four states: `unknown`, `observed`, `verified`, `revoked`:
- **Passive/footer IBANs** (no payment request, complete inspection) stay quiet. Repeated copies of one IBAN on the same invoice stay clean; multiple distinct IBANs are marked `multi_iban_ambiguous` (`uncertain=true`) and never auto-observed.
- **First-time logical invoices** clear quietly as `observed` under strict `dkim=pass` + `dmarc=pass` (or local submission), non-young domain, zero risk signals, and positive corroboration (`strict_personal` requires prior outbound correspondence or website proof). Repeat matches stay `observed` (never self-promote) and show one-click *Verify* / *Revoke* controls in the portal.
- **Manual portal anchoring** (`review_valid_anchor`) accepts `dmarc=pass` or aligned `dkim=pass` with `dmarc != fail`.
- **Changed or `revoked` IBANs** always stay locked for human review.

### Consent-Gated Context Folders & Reversible Learning (`034-context-folders.sql`)

Read-only folder polling discovers active non-system IMAP folders across Dovecot (`.`/`/`), Fastmail, and Gmail (with `\All` deduplication), isolated from core `Archive`/`Junk` generations. Users explicitly approve folders in **Portal → Learning → Context folders** (via least-privilege `portal_context_folders` view + `portal_set_context_folder_status` RPC) as **Context only** or **Context + Learning** (intake-bound fast-move verification waiving the 15s dwell floor for post-delivery moves while rejecting direct Sieve bypasses, concurrent copies, digest mismatches, bursts, and pending/adverse mail). Synthetic copies use `baseline.mid_hash` via `insert_mailbox_msg_copy_if_absent` with exact ownership tracking; centralized IMAP-free reversal in `profile_observation` revokes owned `'archive'` and `'other'` copies on later spam reports, `Junk` moves, Stage-2 upgrades, or delayed VirusTotal hits without deleting independently harvested rows or human labels.

### Outbound `Sent` Watch

Scans `Sent` read-only (seeding 7 days / 200 messages on startup) to fire urgent alerts if you reply to a flagged thread (live or retroactively) or show an outbound sending burst, without polluting contact profiles.

---

## 4. Portal, Recovery & Notifications

- **Web Portal (`dokimasia_cards`):** Verdict-first UI across **Overview** (with flood banner, catch-up controls, and signed recovery review for paused mailboxes), **Mail Stream** (aligning Stage-2 auto-cleared verdicts with `review → safe`, `No alert sent (cleared)`, and `Why this was cleared`), **Investigations** (reasoning traces, quiet clears, `Sent` Watch, IBAN verify/revoke), **Senders & Learning** (including the **Context folders** consent panel and read-only approved brand-domain visibility), **Statistics** (including feed freshness states), and optional **Status**. Migration `036` adds 12 targeted indexes and 4 narrow least-privilege views (`portal_mail_stream_light`, `portal_investigator_outcomes`, `portal_mail_ocr_events`, `portal_mail_signals_light`) with per-mailbox `LATERAL` Top-N pagination, and Mail Stream / Senders & Learning / Investigated default to `20` items with progressive **Show more** (`50` / `100`) controls (`toon` query param) and off-screen `content-visibility: auto`.
- **Auth modes:** `tailscale`, `basic_session`, `forward_auth`, `local_single_user`, or `disabled` (fail-closed, Origin + signed CSRF).
- **Notifications & Localization:** `ntfy`, `webhook`, `telegram`, `matrix`, or `none` with per-mailbox privacy routing (`dokimasia/lane_source.py`), quiet hours ([`docs/decision-quiet-hours.md`](decision-quiet-hours.md)), aggregate-only PII filtering, and full `en`/`nl`/`de`/`fr` localization.
