# Changelog

All notable changes to **[Dokimasia](https://dokimasia.dev)** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Starting with `v2026.12.1`, Dokimasia uses Calendar Versioning (`vYYYY.M.N`, unpadded month for SemVer/PEP 440/OCI tag compatibility) following the `v1.0.x` series.

---

## [2027.1.1] — Full French Support, Clearer Hold Explanations & Recurring Autopay Brand Continuity

[Release notes](docs/releases/v2027.1.1.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.26.1` (Docker Compose >= 2.24.0; includes idempotent SQL migration `037-french-tactics.sql`). Includes 2 pull requests (linked in the release notes). First release of 2027 — thank you to `@Enach` for contributing French language and regional phishing support!

### Portal Blocker Explanations, Brand Completeness & Recurring Autopay Continuity

- **Decision Portal Stage-2 blocker surfacing (`dokimasia/decision_pages.py`, `dokimasia/i18n/{en,nl,de,fr}.py`):** Resolved `blocked_reason` across `LOWERING_BLOCKERS`, `DIAGNOSTICS_EXTRA_BLOCKERS`, and `CONTRACT_REASONS` whenever `contract_outcome == "keep_human"` and `contract_reason == "no_deterministic_lowering_contract"`, preserving the catalog split and surfacing concrete blocker copy (including invoice/payment context on `brand_mismatch_risk`) across the decision hero callout, investigator drawer, detail panel, and Investigated runs list.
- **Verified corporate brand domain completeness (`dokimasia/brands/global.json`):** Added `aws.com` to the `Amazon` brand's exclusive `domains` list while keeping `amazonaws.com` in `shared_service_domains`.
- **Stage-2 Contract 4 recurring passive autopay brand-continuity clearance (`dokimasia/investigator.py`, `dokimasia/investigator_worker.py`, `dokimasia/features.py`, `dokimasia/signals.py`, `dokimasia/main.py`):** Enabled direct-activated `contract:autopay_brand_continuity_clear` (`soft_clear` / `grounded_ai_clear`) exclusively inside Contract 4 (strictly excluded under `strict_personal`) for recurring `autopay_or_prepaid` bills with deterministic `brand_mismatch`, passing DMARC + explicitly aligned DKIM + non-failing SPF, aged non-shared sender domains, mature mailbox-scoped history anchored to a non-evicting independently accepted passive bill for the exact sender and canonical brand, all seven `asks_for` flags explicitly present and `false` in both stages, pre-suppression callback/refund/dispute lure preservation, complete attachment coverage, and verified passive statement links. Documented the narrow boundary update in `docs/architecture.md` and added 12 paired `brand_autopay_continuity` eval sequences plus 24 unit/PG17 tests.

### Full French (`fr`) Localization & Regional Phishing Support

- **End-to-end French localization (`dokimasia/i18n/fr.py`, `dokimasia/i18n/localize.py`, `dokimasia/classify.py`, `dokimasia/investigator.py`, `dokimasia/imap_context.py`, `dokimasia/imap_client.py`, `dokimasia/sent_watch.py`, `scripts/dokimasia-digest.py`):** Added full French (`fr`) UI, alert, digest, decision-notice, and Stage-1/Stage-2 prompt support, `dokimasia-init` French preset (`packs = ["global", "fr"]`), French IMAP Sent/Junk/Trash/Draft folder discovery, and French consumer ISP domains in `dokimasia/tone.py`.
- **French regional detection packs, OCR & Migration `037` (`dokimasia/brands/fr.json`, `dokimasia/packs/taxonomy_fr.json`, `dokimasia/packs/tactics_community.json`, `deploy/tactics/fr.json`, `deploy/sql/037-french-tactics.sql`, `deploy/Dockerfile.extractor`):** Added the 26-brand French brand pack (`fr`), 12 French taxonomy rules (`taxonomy_fr`, included in default `taxonomy_packs`), 6 French phishing tactic rules and 6 curated public tactic-memory entries (extending `public_tactic_memory_lang_check` to `('nl', 'en', 'de', 'fr')`), French callback/action-URL sensors aligned with recurring autopay brand continuity, and `tesseract-ocr-fra` in `dokimasia-extractor`.

---

## [2026.12.26.1] — Autopay Ask Alignment, Same-Domain Payment Anchor Continuity & Review-Verify Resilience

[Release notes](docs/releases/v2026.12.26.1.md) · [Upgrade guide](docs/updating.md)

Standard in-place patch upgrade from `v2026.12.26` (Docker Compose >= 2.24.0; no new SQL migrations beyond `036-portal-overview-performance.sql`). Includes 3 pull requests (linked in the release notes).

### Detection & Payment Continuity

- **Stage 1 / Stage 2 `asks_for.payment` rubric alignment on autopay invoices:** Aligned Stage 2's prompt rubric in `dokimasia/investigator.py` with Stage 1 (`dokimasia/classify.py`) so automatic direct-debit (autopay) notices, prepaid invoices, administrative statements, and cost summaries set `asks_for.payment = false`. Narrowed `unresolved_sensitive_ask` to avoid false payment conflicts only when Stage 1 already identified a structured, non-truncated `autopay_or_prepaid` bill with invoice data or extracted accounts and zero anchor changes or pivots, while preserving all downstream payment/IBAN/compound veto gates and keeping `credentials`, `personal_data`, and `off_channel` unconditionally enforced.
- **Authenticated same-domain sibling payment anchor continuity & Portal context:** Added mailbox-scoped `Store.domain_payment_anchors(...)` (`dokimasia/scoped_ledger.py`), `bills.sibling_anchor_auth_satisfied(...)`, and `sibling_anchors` support in `bills.payment_deviation(...)` for non-shared authenticated business domains (`DMARC=pass`, aligned `DKIM=pass` with non-failing DMARC, or local submission). Exact-sender anchors retain full precedence, domain-wide revocations always dominate fail-closed (including live revocations in Stage 2), `observed` sibling anchors never transfer across addresses, and freemail/shared/multi-tenant domains are excluded. Stage-2 ToolBelt exposes sibling anchors (`domain_payment_anchors`) with opaque handles and redacted role labels, and Portal decision cards surface `sibling_verified_from` via the existing least-privilege `portal_payment_anchors` view with localized English, Dutch, and German confirmation copy.

### Worker Reliability & Log Hygiene

- **Resilient worker `review-verify` across missing folders & cooldown TTL (`dokimasia/worker_jobs.py`):** Tolerated missing or unselectable IMAP folder `SELECT` errors (such as legacy removed `AI Reviewed` folders) in `_verify_review_location_ro()` while continuing across deduplicated `AI Quarantine`, primary, `Junk`, `Trash`, and `INBOX` folders, recording `folder_missing=True` when all quarantine folders are absent, and still raising on zero selectable folders or genuine IMAP transport/auth/`SEARCH` failures. Added a 6-hour cooldown TTL (`REVIEW_VERIFY_MISSING_TTL_S`) for `moved_message_missing_in_review` entries and redacted stage reason codes in worker error logs.
- **Non-blocking attachment coverage log hygiene (`dokimasia/main.py`):** Logged `WARNING: attachment payment coverage incomplete:` only for blocking gaps (`attachment_channel.has_blocking_coverage_gap(...)`), demoting benign non-blocking attachment buckets (such as `application/xml` e-invoices alongside PDFs) to `DEBUG` without altering stored `attachment_coverage` evidence.

### Documentation

- **Release template & v2026.12.26 documentation refresh:** Captured the plain-language, fictional `.example` release-note style in `docs/releases/TEMPLATE.md` and refreshed architecture, decision-flow, security, and commercial comparison documentation for `v2026.12.26`.

---

## [2026.12.26] — Sharper Investigation Grounding, Native Anthropic Claude Support, Smarter Stage-2 Queues & Faster Portal Overviews

[Release notes](docs/releases/v2026.12.26.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.25` (Docker Compose >= 2.24.0; includes idempotent SQL migration `036-portal-overview-performance.sql`). Includes 6 pull requests (linked in the release notes). Final release of 2026 — thank you to everyone for your feedback, support, and contributions, and Happy New Year!

### Detection Hardening, Link Recovery & Round-2 Newsletter Reassessment

- **Cross-domain reply-route hardening & correspondence-only grounding:** Added `cross_domain_reply_to` detection, required correspondence-backed tool grounding (`_CORRESPONDENCE_GROUNDING_TOOLS`) rather than bare DNS lookups for clearing identity/route warnings, enforced blinded Round-2 handoffs (`round_handoff.py`), added Step-N evidence nudges, allowed Stage-2 clearance of `off_channel_sensitive_ask` callbacks on verified user-initiated `Sent` threads without credential/payment asks, and added a 4-mode grounding sensitivity audit (`scripts/replay_false_positives.py --sensitivity`).
- **Link-heavy message recovery & attachment precision:** Reconstructed verified transient link and intake `link_history` evidence in Stage 2 for link-heavy emails with up to `500` links (`features.LINK_SCAN_LIMIT = 500`, `investigation_evidence.py`) beyond the 25-link snapshot cap, added `has_any_attachment(msg)` (including `message/rfc822` encapsulated attachments) and `eff_has_attachments` so inline CID logos do not skew attachment cues, and aligned `host_matches_sender_or_brand()`, `max_links`, and `card_intents` parity.
- **Narrow Round-2 newsletter payment reassessment & deferred-learning hygiene:** Added `[mailbox_profile].newsletter_payment_reassessment` (`enabled` | `shadow` | `disabled`, default `enabled`) with strict deterministic gating (`asks_for_complete`, `_non_bill_payment_links_clean`, zero IBAN/invoice/attachment/payment-portal demands) for promotional newsletters misclassified as payment requests, and filtered Stage-2-cleared disputed asks (`disputed_asks_cleared`) when committing deferred thread turns and sender baselines (`_commit_deferred_thread_turn`, `_commit_deferred_learning`) while keeping Stage-1 audit records immutable.

### Native Anthropic Messages API Support

- **Pure-stdlib `/v1/messages` transport (`dokimasia/llm_transport.py`):** Added native Anthropic Messages API support across Stage 1 (`[llm]`), Stage 2 (`[investigator_llm]`), `call_structured`, `second_opinion`, and `ops` relation labeling with zero new third-party dependencies, `api_format = "auto" | "openai" | "anthropic"`, automatic prompt caching (`cache_control: {"type": "ephemeral"}`), `temperature = "omit"` support, thinking-block skipping, `max_tokens` retry handling, fail-closed refusal handling, and cache-token usage accounting (standard Console API keys only; OAuth/subscription auth excluded).
- **Secret isolation & docs:** Kept `ANTHROPIC_API_KEY` isolated to worker containers (`dokimasia/service_env.py`), added redaction in `dokimasia/auto_update.py`, registered `dokimasia/llm_transport.py` in `dokimasia/integrity.py`, and documented Anthropic and mixed-provider setups in `docs/llm-providers.md`, `.env.example`, `docs/getting-started.md`, and `config/mailbox.example.toml`.

### Stage-2 Queue Lifecycle & Portal Overview Performance

- **Liveness-aware holds, priority queue & optional concurrency:** Updated `expire_stale_held_jobs` to respect active worker leases and live/catch-up progress while still failing closed with fallback alerts when stalled, prioritized human-requested and live mail ahead of historical catch-up in `claim_next_job`, added catch-up backpressure (`pending_job_count >= max(8, concurrency * 4)`), and added optional per-mailbox read-only Stage-2 worker concurrency (`[investigator_llm].concurrency = 1..4`, default `1`) while preserving single-writer IMAP mutations.
- **Migration `036` Portal indexes, narrow views & progressive pagination (`036-portal-overview-performance.sql`):** Added 12 composite/partial PostgreSQL indexes, recreated `flag_dashboard` with an index-friendly pre-filter, added 4 narrow least-privilege views (`portal_mail_stream_light`, `portal_investigator_outcomes`, `portal_mail_ocr_events`, `portal_mail_signals_light`) with per-mailbox `LATERAL` Top-N pagination and fail-open fallbacks, lowered initial list size to `20` on Mail Stream / Senders & Learning / Investigated, and added localized **Show more** (`20` / `50` / `100`) controls and off-screen `content-visibility: auto`.

---

## [2026.12.25] — Brand Packs v2, Exact Phishing URL Matching & Field Detection Precision

[Release notes](docs/releases/v2026.12.25.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.24` / `v2026.12.24.1` (Docker Compose >= 2.24.0; includes idempotent SQL migration `035-public-intel-v2-url-hashes.sql`). Includes 6 pull requests (linked in the release notes). **Behavioral note:** per-mailbox `[brands]` settings now inherit additively on top of `instance.toml` by default (`replace_instance_packs = true` restores legacy replacement behavior).

### Exact URL Threat Intelligence & Feed Freshness

- **Versioned exact phishing URL SHA-256 matching (`035-public-intel-v2-url-hashes.sql`):** Added `dokimasia.public_threat_url_hash` (`dokimasia_ops` RW, `dokimasia_worker` / `dokimasia_mailbox_worker_base` / `dokimasia_backup` `SELECT`, zero privileges for `dokimasia_cards` and `dokimasia_monitor`) and `public_intel.canonicalize_url_v1()` hashing OpenPhish URLs locally **before** shared-host and IP exclusions (preserving path case, query strings, non-default ports, and `#/` SPA routes while stripping userinfo and per-victim `#fragment` lures, rejecting IPv6 zone IDs and non-HTTP schemes). Exact URL hits (`public_intel_url_exact`) remain non-lowerable Level-3 phishing quarantine across HTML/plain links (including shared platforms like `docs.google.com`, `pages.dev`, `bit.ly`, and IP literals) with zero false matches on benign sibling URLs and zero raw URLs or SHA-256 digests stored in evidence, handoff, Portal, or logs. QR, OCR, and attachment links continue to supply host-level evidence.
- **Bare-host demotion & grounded soft public-intel clearance:** Demoted single-feed bare OpenPhish host matches (`openphish_host`) to Level-1 `review` so a single compromised page on an SMB domain does not auto-quarantine unrelated legitimate mail. Unified threat-intel adjudication (`classify_public_intel()`) ensures exact URL hits, corroborated hosts, and legacy/unparseable/missing-evidence hits stay unconditionally blocked while soft hits (`disposable_email`, `openphish_host`, `openphish_multi_tenant_host`) clear in Stage 2 only with affirmative sender- or host-specific proof (`Sent`/two-way history for disposable senders; exact flagged host in `link_history` for link hits) and never auto-observe first-time IBANs.
- **Successful-snapshot feed TTL, pruning & feature-flag gating:** Feed freshness is now anchored strictly to the last successful sync (72h TTL for OpenPhish, 14d for disposable email, distinguishing `fresh`, `failing_usable`, `expired`, `never_synced`, and `disabled`) with automatic >30d inactive row pruning inside `replace_feed()`, consistent `[features].public_intel_feeds = false` gating across sync/lookup/Portal, and non-fatal feed health visibility in `ops` and Portal Statistics.
- **Unified shared/multi-tenant host classifier:** Consolidated `features.classify_shared_host()` / `is_shared_or_multi_tenant_host()` across multi-tenant suffixes (including `blob.core.windows.net`), abused-SaaS domains, open & brand shorteners, shared roots, and freemail/shared mailbox domains, wired into RDAP, passive intel, aged-domain proofs, and canonical website IBAN verification so shared platforms short-circuit with zero quota spend while dedicated SMB and exclusive brand domains remain unaffected.

### Brand Packs v2, Capability Separation & Risk-Tiered Lookalikes

- **Brand Packs v2 schema & `BrandRegistry` (`global`/`nl`/`de`, 97 brands):** Migrated built-in brand packs to `pack_version: 2`, `pack_type: "brands"`, consolidating `brand_domains.VERIFIED` as a thin compatibility projection over `BrandRegistry`. Separated exclusive sender `domains` from `shared_service_domains`, `shortener_domains`, built-in ICANN `.brand` TLDs (`.amazon`, `.amex`, `.google`, `.microsoft`, `.apple`), and risk `tier` (`critical`, `high`, `standard`), with parity validation ensuring custom packs can never weaken built-in exclusive protection or assert arbitrary `.tld` suffixes.
- **Order-independent tier-aware lookalikes & acronym precision:** Overlapping lookalike matches now resolve by strongest applicable tier independently of pack order; strict same-SLD different-TLD matches on `standard`-tier brands soften to `lookalike_domain_soft` under verified `DMARC=pass` with zero lure/body-claim cues and re-harden in `escalation.py` if sensitive asks emerge. Short brand acronyms (e.g. `ING`, `NS`, `KPN`, `AOK`) use raw-case precision to distinguish genuine acronyms from honorifics (`Ing.`) and prose while catching obfuscation.
- **Additive mailbox `[brands]` inheritance & PG17 RLS approvals:** Per-mailbox inline `[brands]` additions (`names`, `[brands.domains]`) now inherit additively on top of `instance.toml`'s `[brands]` (`packs` and `custom_file`) by default (with isolated worker mount parity in `service_env.py` and opt-out via `replace_instance_packs = true`). Fixed `brand_candidates.py` pending keys for PG17 `RESTRICTIVE` RLS mailbox isolation, scoped carrier taxonomy caching to the active registry, and added a read-only Approved Brand Domains section in **Portal → Senders & Learning** backed by mailbox-scoped `dokimasia.meta` approvals.

### Field Detection Precision & Operations Reliability

- **Field-driven false-positive fixes:** Normalized benign trailing punctuation, optional `www.`, tracking query, and non-sensitive bare-root direct self-link formatting variants in `extract_link_occurrences()` without weakening click-tracker, subdomain, multi-tenant, or open-redirect hard checks; stopped passive `autopay_or_prepaid` notifications (with no invoice data, IBANs, or payment asks) from poisoning `is_payment_context()` and Stage-2 vetoes; recognized verified ICANN `.brand` TLDs across `brand_mismatch` and link checks; and clarified Stage-2 prompt guidance so non-contradictory `verify_sender_website_iban` HTTP 404 responses do not trigger self-downgrades before Python's deterministic IBAN safety contract runs.
- **Deployment & attested cutover fixes:** Resolved the `admin` cutover deadlock during self-recreation, eliminated post-deploy `ops` health flaps, and aligned least-privilege proof queries (`scripts/dokimasia-release-train.py`) including `dokimasia.public_threat_url_hash`.

---

## [2026.12.24.1] — Auto-Update Backup Role Probe, Schema Phase Check & Failure Backoff

[Release notes](docs/releases/v2026.12.24.1.md) · [Upgrade guide](docs/updating.md)

Patch release fixing pre-migration auto-update role probing, schema phase ledger consistency checks, and retry-loop backoff on backup failures (Docker Compose >= 2.24.0; no new SQL migrations beyond `v2026.12.24`). Includes 3 pull requests (linked in the release notes), featuring Dokimasia's first official external community contribution from [@wndi1130-dot](https://github.com/wndi1130-dot).

### Auto-Update & Deployment Reliability

- **Fix `dokimasia_backup` pre-migration login probe (`::text` vs `'t'`):** Updated `_check_backup_role_login()` to emit explicit `'t'` / `'f'` / `'missing'` via `CASE WHEN rolcanlogin THEN 't' ELSE 'f' END` instead of `rolcanlogin::text` (which PostgreSQL formats as `'true'`/`'false'`), unblocking pre-migration auto-update preflight on healthy `dokimasia_backup` roles.
- **Fix `review_v4_phase()` schema ledger consistency check:** Updated `scripts/dokimasia-deploy.py` to emit explicit `'t'`/`'f'` via `CASE WHEN to_regclass('dokimasia.schema_migration') IS NOT NULL THEN 't' ELSE 'f' END` and fail closed on unexpected values so the `MAX(version)` consistency check is no longer silently skipped.
- **Exponential backoff for repeated unblocked backup failures:** Repeated unblocked `BackupError` (`status = "failed"`) outcomes on the same candidate SHA now persist exponential backoff (`15m` scaling up to `6h`, cleared via `--clear-blocked`, a new candidate SHA, a successful update, or a permanent SHA block) across check, spawn, and outcome cycles so pre-migration failures cannot tight-loop spawning `auto-updater-*` containers or collide with `watch.lock`.

---

## [2026.12.24] — Paced VirusTotal Follow-Up, Consent-Gated Context Folders & Digest-Verified Refetch

[Release notes](docs/releases/v2026.12.24.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.20` through `v2026.12.23` (Docker Compose >= 2.24.0; includes idempotent SQL migrations `033-vt-deferred-queue.sql` and `034-context-folders.sql`). Includes 8 pull requests (linked in the release notes).

### VirusTotal Coverage & Durable Late-Hit Protection

- **Cache-first priority host ranking (up to 12 candidates) & fail-closed click-tracker coverage:** Round 1 now sweeps the local VirusTotal cache across up to 12 canonicalized public hosts from body links, QR/OCR/attachments, and eligible brand candidates before spending live API quota, then ranks remaining cold hosts deterministically (`anchor mismatch → URL shortener → QR/OCR/attachment → unfamiliar host → familiar first-party/brand → click tracker`). Unchecked or deferred click-tracker hosts stay fail-closed while unrelated `live_budget` deferrals no longer cause false newsletter link-coverage failures.
- **Async rate-paced 10-host follow-up & durable late-hit escalation (`033-vt-deferred-queue.sql`):** Cold hosts beyond Round 1's 3 immediate live slots queue atomically inside the intake transaction for paced background domain-only lookups (`<= 1 req / 16s`, reserving at least 1 of 4 rolling-minute slots for fresh intake, hard cap of 10 total live requests per delivery) across multi-mailbox deployments. Credible late malicious hits record a durable delivery-keyed escalation drained by the single-writer mailbox daemon independently of Stage 2, veto/reverse prior learning credit, block stale Stage-2 clears (`warning_superseded`), and defer positive learning and `Dokimasia-Checked` markers while VirusTotal checks remain pending.

### Custom IMAP Context Folders, Discovery & Reversible Learning

- **Configured custom history folders & Stage-2 hardening:** Added `[folders].context_extra`, `[folders].context_exclude`, and `[folders].auto_discover_context_folders` with non-overridable hard exclusions for `Junk`/`Spam`, `Trash`/`Deleted`, `Drafts`, `Quarantine`, and `\Noselect`/`\NonExistent`. Fixed empty-list fallback (`preferred=()` now runs zero searches), restricted `direction="sent"` and solicitation proofs strictly to the exact resolved `Sent` folder (blocking lookalikes like `Projects/Sent`), added Gmail `\All` label-exclusion filtering, enforced timezone-invariant `INTERNALDATE` pre-delivery guards, and masked custom folder names behind opaque roles (`custom_1..custom_5`) in Stage-2 prompts and diagnostics.
- **Hybrid folder discovery & Portal `/leren` Context folders panel (`034-context-folders.sql`):** Read-only `LIST` + `STATUS` discovery across Dovecot (`.`/`/`), Fastmail, and Gmail (with `\All` deduplication) surfaces active folders in a localized (EN/NL/DE) **Context folders** panel on `/leren` backed by a least-privilege view (`portal_context_folders`) and `SECURITY DEFINER` RPC (`portal_set_context_folder_status`) with zero base-table DML for `dokimasia_cards` and PG17 `RESTRICTIVE` RLS for workers. Users can approve folders as **Context only**, **Context + Learning**, **Exclude** (vetoing duplicate TOML extras), or **Reset**, with automatic approval suspension on folder disappearance or `UIDVALIDITY` reset.
- **Intake-bound fast-move verification & centralized reversal:** Folders explicitly approved for **Context + Learning** waive the 15-second archive dwell floor for confirmed post-delivery moves from `INBOX` (solving 5-minute poll intervals vs rapid manual/client filing) while verifying `dokimasia.mail` intake records, `delivery_sha256` digests, `INBOX` disappearance, burst limits, and `_mail_archive_eligible`, and excluding direct server-side Sieve bypasses and concurrent copies. Synthetic copies align on `baseline.mid_hash` via `insert_mailbox_msg_copy_if_absent` (`folder_class='other'`) with exact ownership tracking; centralized IMAP-free reversal in `profile_observation` revokes owned `'archive'` and `'other'` copies across `review_spam`, `junk_transition`, manual `spam_to_junk`, Stage-2 upgrades, and delayed VirusTotal hits without deleting independently harvested rows or human labels.

### Stage-2 Missing-Mail Reliability, CI & Maintenance

- **Digest-verified read-only refetch & strict fail-closed `message_unavailable` handling:** Stage 2 now refetches moved messages across `INBOX`, Quarantine, `Archive`, and up to 5 allowed custom context folders with mandatory SHA-256 verification against the intake delivery digest. When a mail vanishes before Stage 2 finishes, Dokimasia cleanly skips impossible `INBOX` IMAP flag mutations while preserving required Portal review cards, suppressing `fallback_alert` strictly for ordinary soft `level=1` (`phase1_review`-only) deliveries with verified terminal removal proof.
- **Faster test/eval loops, lean `dev` CI & runtime dependency refresh:** Added P1–P3 test speedups, `--no-pg` mode, anonymized field-archetype synthetic evaluation & precision/recall gating, lean `dev` PR CI with tag digest promotion and path-aware CodeQL, and bumped the `/deploy` Python base image from `3.14.10-slim-trixie` to `3.14.11-slim-trixie`.

---

## [2026.12.23] — Blinded Two-Round Investigation, Full-Body Coverage & Grounded Context

[Release notes](docs/releases/v2026.12.23.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.20` through `v2026.12.22` (Docker Compose >= 2.24.0; no new SQL migrations or Compose schema changes). Includes 6 pull requests (linked in the release notes).

### Two-Round Architecture & Prompt Calibration

- **Blinded independent Round-1 to Round-2 handoff:** Added `dokimasia/round_handoff.py` separating delivery binding, an allowlisted `IndependentModelView` (deterministic facts, pre-model observations, and permitted message content — completely excluding Round-1 AI verdict, confidence, reasons, and model-derived labels), Python-only adjudication inputs, and transient private evidence. Stage 2 now judges messages independently without anchoring bias while Python enforces all authoritative Round-1 floors, asks, and vetoes.
- **Aligned multilingual prompts & grounded evidence boundaries:** Aligned English, Dutch, and German Stage-1 prompts to extract category, org fit, asks, payment kind, and bill evidence before verdict and confidence with explicit confidence-band calibration guidance. Stage-2 prompts now request independent `asks_for`, `pivot_detected`, and `iban_context_logical` findings; unresolved material sensitive asks missed in Stage 1 block silent clearance (`unresolved_sensitive_ask`), empty baselines no longer count as positive grounding, and one bounded evidence-reminder turn is offered when a first-turn `safe` answer lacks tool grounding.

### Full-Body Coverage & Inspection Safety

- **Expanded configurable body budgets (`24,000` / `48,000` chars) & `read_email_body_segment`:** Raised defaults to `24,000` characters for `[llm].max_body_chars` and `48,000` characters for `[investigator_llm].max_body_chars` (preserving any explicitly configured `[llm].max_body_chars` when `[investigator_llm].max_body_chars` is omitted) against a `131,072`-character deterministic scan ceiling. Messages exceeding the Stage-1 limit are explicitly flagged `body_truncated_phase1` (`inspection_incomplete`) and routed to Stage 2, where the new read-only `read_email_body_segment` tool fetches remaining body ranges; clearance requires full contiguous `[0, total_chars)` coverage and never resolves deterministic truncation.
- **Fail-closed review lifecycle & authenticated bulk-header suppression:** Preserved `body_truncated_phase1` through hold-alert expiry and fallback paths, and restricted bulk-header suppression (`List-Unsubscribe` / `Precedence: bulk`) to messages with verified `DMARC=pass` (or validated local submission / local MTA injection).

### Grounded Context, Contextual Signals & Website IBAN Proof

- **Enriched pre-delivery PostgreSQL & IMAP context:** Expanded Stage-2 `get_baselines_and_payments` with trusted pre-delivery receipt cutoffs (`prior_mail_summary`, `ledger_bills` with opaque IBAN handles, live `payment_anchors` supporting verified vendor IBAN rotation while keeping revocations authoritative, display-name collisions, review feedback, reputation, and trusted link/sister domains) strictly behind authorized read-only tools under the anti-exfiltration taint latch. Upgraded `Sent` solicitation lookup to `OR TO/CC` with automatic fallback, exact recipient checks, and UTF-8/NFKD search fallback (`inconclusive=true` on folded misses).
- **Round-1 contextual sensors & bounded sender posture:** Added contextual `cross_domain_reply_to` and `cold_attachment_open_limited` investigation triggers, propagated verified attachment-only public link hosts to Stage-2 passive intel, and added cache-first + bounded (`<=2s`) selective live RDAP/DNS sender domain posture on cold custom domains (strictly main-thread DB cache/quota, never spending CT quota in Round 1, preserving distinct `rdap_young` vs `ct_young` enforcement).
- **Complete 7-path canonical website IBAN proof ordering:** Reordered official-site canonical IBAN fetches to `/contact`, `/betalen`, `/factuur`, `/impressum`, `/`, `/over-ons`, `/about` with `MAX_CANONICAL_FETCHES = 7` and `MAX_SEARCH_CANDIDATES = 3` under the existing 25/day budget so zero working proof paths are displaced.

### Performance & Reliability

- **Scoped per-delivery parse caching:** Cached `dsn_report_info`, 2-level `body_analysis`, `extract_links`, and `extract_ordered_content_links` inside `features.message_decoding()` with defensive copies and exact soft-limit replay, cutting synthetic intake parse/analysis latency by `42.6%` at p50 (`94.89 ms → 54.42 ms`) and `54.1%` at p95 (`141.83 ms → 65.05 ms`) at a `69.9%` cache hit rate with bit-for-bit identical outputs.
- **Dead inline AI cleanup & offline evaluations:** Removed provably unreachable retired inline second-opinion AI branches in `main.py` while preserving inline `flag_investigation` RDAP young-domain escalation and fallback evidence, and added offline-only evaluation suites for pending owner-approval proposals (`A2`, `A4`, `A6`, `A7`) with safe defaults retained in live runtime.

## [2026.12.22] — Newsletter Link Safety, Custom Pack Mounts & Auto-Cleared Portal UX

[Release notes](docs/releases/v2026.12.22.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.20` / `v2026.12.21` / `v2026.12.21.1` (Docker Compose >= 2.24.0; no new SQL migrations or Compose schema changes). Includes 5 pull requests (linked in the release notes).

### Detection, Link Safety & Passive Intel

- **Duplicate-link scanning for newsletters without weakening link checks:** A separate HTML5-decoded link occurrence scanner now inspects every `<a>`, `<area>`, and `<base>` link (including unquoted `href`, entity-encoded schemes, protocol-relative URLs, and image/area `alt` text) while keeping `extract_links()` indexing stable. Benign repeated links (such as an image and headline sharing the same click-tracking URL) no longer force soft bulk-newsletter wrappers into hard mismatches, while direct provider/approved-host suppression stays strict and any conflicting second URL label, differing subdomain, open-redirect query parameter, or occurrence truncation remains a hard warning.
- **Mandatory opaque click-wrapper clearance ordering & clearer blockers:** The Stage-2 evidence contract now enforces opaque click-wrapper checks before every early-return clearance route (including website/context IBAN proofs, sent-folder proofs, org baselines, and domain age), records explicit diagnostic blocker reasons across schemas and EN/NL/DE translations, and guides the Investigator to check passive domain intel for both the sender domain and click-tracking host. Sensitive link terms and `dmarc == "pass"` requirements remain unchanged, and an observation-only RFC 8058 one-click unsubscribe verifier is available for diagnostics with zero live enforcement impact.
- **Fail-closed Certificate Transparency truncation & retry reliability:** Truncated newest-first `crt.sh` responses (>256 KB) and malformed short JSON reads now return `unavailable` (`truncated`) on both cold lookups and warm PostgreSQL cache reads, eliminating false `ct_young` flags on mature domains without granting unearned maturity credit. Lookups now query `deduplicate=Y` under a single `5.0s` wall-clock deadline with at most one bounded retry on transient `502`/`503`/`504` responses.

### Configuration & Isolation

- **Restored custom brand and detection pack mounts:** Operators configuring `[brands].custom_file` or `[detection_packs].custom_{saas,tactic,taxonomy}_file` no longer hit startup `FileNotFoundError` after the `v2026.12.20` mount tightening. `config/custom/` is mounted read-only on `dokimasia` and `admin` only, isolated per-mailbox workers mount only their own effective pack files (with exact `[detection_packs]` inheritance parity), non-`admin`/non-worker services never receive pack mounts, and path/schema validation rejects host-absolute paths, Compose/YAML delimiters, traversal, symlinks, hidden files, `mailboxes/`, reserved config files, and missing files with actionable guidance.

### Portal UX & Replay Tooling

- **Auto-cleared Stage-2 verdict alignment in the portal:** Messages automatically cleared by Stage 2 (`soft_clear`, `iban_verified_clear`, `iban_observed_clear`) now display their final safe verdict, floor transition (`review → safe`), past-tense `No alert sent (cleared)` chip, and `Why this was cleared` heading across the mail stream, detail view, filters, and 7-day counts (EN/NL/DE), while keeping `keep_human` warnings unchanged and preserving initial triggers inside the collapsed audit drawer.
- **Offline privacy-safe replay manifest comparator:** Added `scripts/compare_replay_manifests.py` to compare two local JSON or CSV replay manifests per case (`(suite, case_id)`), failing nonzero on swapped move/flag outcomes, lost warnings, missing/duplicate case IDs, changed or dropped fingerprints, relabeled classes, deferred clearances, or unverified moves without touching raw mail, addresses, or domains.

## [2026.12.21.1] — Attested Auto-Update Reliability

[Release notes](docs/releases/v2026.12.21.1.md) · [Upgrade guide](docs/updating.md) · [Attested Operator Flow](docs/deployment-integrity-operations.md#schema-2-socketless--imap-free-operator_integrity-v202612201)

Standard in-place patch release for `v2026.12.21` (no new SQL migrations or Compose schema changes). Includes 1 pull request (linked in the release notes).

### Fixed

- **Post-update integrity checks off socketless `ops`:** Attested auto-updates no longer run `dokimasia.integrity check` inside socketless `dokimasia-ops` (which previously caused false `unproven` failures, blocked valid release SHAs, and overwrote `/state/integrity.json`). Checks now wait for a fresh `/admin-pub/admin-integrity.json` matching the target image and execute through socket-holding `dokimasia-admin`, falling back to the socket-holding detached updater only when `admin` lacks the source checkout mount.
- **Attested sidecar upgrades (`egress-proxy`, `migrate`, `admin`):** `scripts/dokimasia-deploy.py deploy` and `verify` now upgrade and drift-check `egress-proxy`, `migrate`, and `admin` alongside application services (`egress-proxy` first, `admin` last, `migrate` tag-only), record `infra_units` in `deployed.json`, roll back cleanly on failure, and enforce zero DB/mail/LLM/portal secrets and zero published ports on `admin` (including list-form environment declarations).
- **Pre-migration backup preflight & exponential backoff:** Before pulling images for a migration update on Compose Schema 2+ hosts (`schema_migration >= 25`), `auto_update` now verifies `DOKIMASIA_BACKUP_PGPASSWORD` is present on `migrate` and that PostgreSQL role `dokimasia_backup` exists with `rolcanlogin = true`, documenting split `secrets/` layouts in `docs/updating.md`. Missing credentials or a `NOLOGIN` role report `misconfigured` with persistent exponential backoff (`30m` up to `6h`) instead of respawning updater containers in a tight loop.
- **Configurable backup timeout, telemetry & clean recovery status:** Pre-migration backups now default to `1200s` (configurable via `[auto_update].backup_timeout_seconds` / `DOKIMASIA_AUTO_UPDATE_BACKUP_TIMEOUT_SECONDS`, range `300..7200`, and `backup_job.py --timeout`) with a `+30s` outer grace buffer and non-secret elapsed/size status reporting. Returning to `up_to_date` clears stale transient error strings from `last_result`.

## [2026.12.21] — Smarter Detection, Fewer False Alarms & Reliable Quarantine Actions

[Release notes](docs/releases/v2026.12.21.md) · [Upgrade guide](docs/updating.md)

Standard in-place upgrade from `v2026.12.20` / `v2026.12.20.1` (Docker Compose >= 2.24.0; includes migration `032` for durable quarantine flag/label marking with PostgreSQL 17 mailbox isolation). Includes 5 pull requests (linked in the release notes).

### Detection & Accuracy

- **Transient native PDF text for AI review:** Regular text from PDF attachments is now passed transiently to the AI reviewer during analysis (`[llm].share_pdf_text = true` by default) without being stored in PostgreSQL or logs, closing the blind spot on text-only scam PDFs while stripping hidden prompt-injection attempts as a hard warning.
- **Scams inside bounce messages & newsletter-stuffed lures:** Delivery failure notifications carrying a phishing message or scam PDF inside the returned mail are now checked against your Sent folder and assessed on the attached content; link summaries preserve link order and separate quoted replies/footers; unauthenticated opening-link splits raise a review cue; both AI stages share consistent 4-level threat definitions; and authenticated model-only suspicion requires independent confirmation before moving to quarantine.
- **Fewer false alarms on everyday mail:** Authenticated mail from shared consumer email providers (such as Posteo) no longer triggers repeated domain-typosquat collisions while keeping all impersonation, link, attachment, and AI checks active; short 2-letter domains no longer collide with normal domains; non-lure authenticated lookalikes and single-tracker bulk newsletter partner links (plus same-brand cross-TLD links) route to soft review with corroborated Stage-2 clearance (re-hardening automatically on credential/payment/off-channel asks); payment emails with >300-character tracking links reconstruct full links transiently in memory without staying stuck as incomplete inspection; and multi-IBAN invoices show a clear explanation while keeping automatic account learning off.

### Reliability & Security

- **Reliable quarantine actions & durable labels (`032`):** Phishing emails with broken `Message-ID` or `From` headers can no longer evade quarantine or flags (using UIDVALIDITY + UID + message hash safely outside sender history), and every quarantined message reliably receives a red flag and `Dokimasia-Phishing` label via an RLS-isolated durable retry queue.
- **Outage-safe lookups, DMARC recovery & pivot protection:** Temporary RDAP and Certificate Transparency outages are separated from real "not found" results and retried after 20 minutes while keeping fresh observed DNS records; valid `DMARC=pass` headers survive display-only `From` defects; multi-part public suffixes (such as `.com.ar`, `.com.np`, and `myfritz.net`) are parsed accurately; and any Stage-2 conversation-pivot flag holds the message for human review across all clearance paths.

## [2026.12.20.1] — Socketless & IMAP-Free Operator Integrity

[Release notes](docs/releases/v2026.12.20.1.md) · [Attested Operator Flow](docs/deployment-integrity-operations.md#schema-2-socketless--imap-free-operator_integrity-v202612201) · [Hardening & Isolation Guide](docs/hardening-isolation.md)

Standard in-place patch release for `v2026.12.20` (no new SQL migrations or Compose schema changes). Enables `operator_integrity = true` deployments to remove `/var/run/docker.sock` and IMAP credentials from `ops` without turning `ops` unhealthy or triggering false `RED` alarms.

### Fixed

- **Socketless component integrity & deploy-watch (`admin` → `/admin-pub` → `ops`):** When `[features].operator_integrity = true`, the secret-free `admin` controller now publishes bounded, redacted `/admin-pub/admin-integrity.json` and `/admin-pub/admin-deploy-watch.json` snapshots (throttled, refreshed on `deployed.json` changes, deferred while `watch.lock` is held, and fail-closed on errors). Socketless `ops` (`health` and `deploy-watch`), `status`, and `portal` consume these snapshots without needing `/var/run/docker.sock`.
- **IMAP-free moved-message verification:** Moved-message review-folder verification now runs inside each mailbox worker using read-only IMAP `EXAMINE` (never setting `\Seen` or altering flags) and stores redacted outcomes in the worker's RLS-scoped `dokimasia.meta` key (`review_verify:<mailbox>`), allowing `ops` `deploy-watch` to catch missing moved messages without holding IMAP passwords or mailbox config files.
- **`egress-proxy` integrity attestation:** `dokimasia.integrity.check()` now recognizes and attests `dokimasia-egress-proxy` alongside `dokimasia-admin` instead of reporting it as an unregistered container on Schema 2 hosts.

## [2026.12.20] — Container, Network, Database & Mailbox Isolation

[Release notes](docs/releases/v2026.12.20.md) · [Hardening & Isolation Guide](docs/hardening-isolation.md) · [Upgrade guide](docs/updating.md#upgrading-to-v20261220-security-isolation-compose-schema-2-egress-proxy--mailbox-rls)

**Requires Docker Compose >= 2.24.0** and either a fresh install or an existing host already on `v2026.12.19.1` / `v2026.12.19.2`. Standard Compose hosts transition once via `python3 scripts/dokimasia-upgrade-host.py --apply`. Includes 17 pull requests (linked in the release notes).

### Security & Isolation

- **Controlled outbound networking & local DNS:** Runtime containers now run on an internal network behind a built-in `egress-proxy` with per-service allowlists (covering IMAP, implicit and custom LLM/embedding/web-search providers including configured LAN Ollama, VirusTotal lookups, threat feeds, notifications, A2A agents, and OCI registries while blocking unexpected LAN or internet pivoting), per-connection DNS re-resolution with alternate address failover, a dedicated `GET`-only HTTPS broker for website IBAN checks and RDAP lookups with validated public IP pinning (including through upstream proxies), dual-case proxy env settings, and a bounded UDP/TCP local DNS forwarder that respects your host resolvers without DoH.
- **Zero runtime database owner credentials & isolated backups (`025`):** Removed database owner passwords from all runtime containers, enforced startup login verification (`migrate --verify-logins`), and moved automatic and pre-upgrade database dumps to a separate checksummed backup job using a dedicated read-only backup role into a private `0700` volume (quarantining legacy dumps in a separate private volume by default) with disposable restore verification (`scripts/dokimasia-restore-verify.py`).
- **IMAP-free `ops` & PostgreSQL 17 mailbox isolation (`028`, `029`, `030`, `031`):** Moved hourly baseline and 15-minute profile-backfill jobs into mailbox workers so `ops` holds zero IMAP credentials or mailbox configs; enforced PostgreSQL 17 Row-Level Security across mailbox-scoped tables, recipient history (including `Bcc`), shared campaign references, relation corpora, and live budgets; and added `python3 -m dokimasia.compose_isolation generate --write-env` + `migrate --revoke-mailbox` for opt-in per-mailbox containers (verifying isolated logins and stopping the shared worker at cutover). See the [upgrade guide](docs/updating.md#optional-post-upgrade-hardening) for historical recipient backfill on shared messages.
- **Isolated Docker administration:** Removed `/var/run/docker.sock` from `ops`, `watchdog`, `status`, `portal`, and workers; consolidated optional operator monitoring and auto-update controls into one secret-free `admin` controller.
- **Multi-arch Linux seccomp & attachment fairness:** Enabled a default-deny application seccomp profile (`deploy/seccomp-app.json`) on `linux/amd64` and `linux/arm64` (escape hatch `DOKIMASIA_APP_SECCOMP=unconfined`) and separated attachment extractor health probes from PDF/OCR work slots with per-mailbox fairness.
- **Complete, auditable mailbox recovery (`024`):** Resuming a paused mailbox now displays every uncertain action and requires an expiring signed review verified atomically under the mailbox lock, with immutable original receipts and an operator CLI fallback for large sets.

### Fixed

- **Domain-age (RDAP), provider & timeline handling:** Bundled the RFC 9224 IANA RDAP directory and added bounded public HTTPS RDAP redirects and typed registrar referrals so unsupported TLDs (such as `.de`, `.at`, `.ch`) no longer raise false `not_found` warnings, improved reviewed provider collision handling, added 4-part version parsing, preserved queued outbox telemetry across all three locales, and preserved sub-millisecond ordering between human decisions and worker events.
- **Restricted-worker relation & review-feedback queries (`026`, `027`, `029`, `031`):** Restored `rel_effective` history reads, scoped empty-harvest cleanup without broad `DELETE` grants, enrolled relationship collection and opt-in live relation matching with a shared live provider budget across shared and per-mailbox workers, and narrow non-proof `profile_manual_portal` reads for review feedback rules.
- **Upgrade reliability:** Added `--no-deps` to migration commands so differing host/container Compose versions never recreate PostgreSQL, guarded legacy attested cutovers with preflight credential staging and verified predecessor retention/rollback, kept secret migration/Compose dicts out of printable upgrade summaries, held private in-repo Compose files safely, rejected omitted or stale isolation overlays before migration, rewrote loopback migrate DSNs for containers, and added bounded retries on `watch.lock` handoffs.

## [2026.12.19.2] — Restore mailbox polling for restricted workers

[Release notes](docs/releases/v2026.12.19.2.md)

### Fixed

- Fixed `InsufficientPrivilege: permission denied for function lock_decision_mail`
  under `dokimasia_worker` after the least-privilege runtime role rollout.
  Migration 023 restores decision intake, Stage 2 and decision alerts. It also
  lets legacy feedback ingestion check for an existing review question.
  The migration is safe after a manual mail lock grant.

## [2026.12.19.1] — Clean installs and automatic upgrade bridge

[Release notes](docs/releases/v2026.12.19.1.md) · [Standard Compose recovery](docs/updating.md#standard-compose-recovery) · [Attested upgrades](docs/release-playbook.md#install-the-bridge)

**Install before v2026.12.20.** Standard Compose on v2026.12.18 or
v2026.12.19 and attested v2026.12.19 can apply this hotfix unattended
while it is current. Attested v2026.12.18 on the releases channel needs
v2026.12.19 first or a verified manual upgrade. The hotfix adds no settings
or SQL migrations. Upgrades from v2026.12.18 still apply migration 022.

### Fixed

- Scheduled baseline now uses configured mailbox credentials, initializes
  empty folders and recovers missing cursors. Ops preserves one alert cutoff
  on writable storage across restarts.
- Fixed stock PostgreSQL initialization and local image readability under
  restrictive permissions. Migrations wait for PostgreSQL TCP readiness.
  Fresh-install CI checks both umasks, actual
  scheduled jobs, authenticated pages and recreation.

### Added

- Runtime and attested images advertise Compose schema 1. Standard Compose
  and notification-only installations hold newer schemas before pulling,
  with one localized operator notice per revision. Attested apply delegates
  to a verified candidate helper on managed hosts. External layouts, missing
  helpers or safely restored local edits require operator action.
- Documented Docker Compose >= 2.24.0 and first-run verification.

## [2026.12.19] — RFC 8601 Quoted Authentication-Results Parser, Runtime DB Role RLS Fix & Hotfix Tag Support

[Release notes and upgrade steps](docs/releases/v2026.12.19.md)

### Fixed
- **RFC 8601 quoted `Authentication-Results` properties ([#178](https://github.com/rvleij/dokimasia/issues/178), [#186](https://github.com/rvleij/dokimasia/pull/186)):**
  - Replaced regex-over-quote-stripped-string `Authentication-Results` parsing with a strictly iterative, linear-time (`O(n)`, `O(1)` stack depth) RFC 8601 clause and property parser (`ArClause`, `parse_ar_clauses`, `has_unscoped_dmarc_fail`) in `dokimasia/features.py`.
  - Properly parses valid RFC 8601 quoted values emitted by MTAs such as Strato (`header.from="example.com"`, `header.d="example.com"`, `header.i="@example.com"`, `header.b="ABC/eF+h=="`, `smtp.auth="ops@example.com"`), plus optional `method/version` (`dmarc/1=pass`) and single `local@domain` `header.from`, eliminating false `dmarc=none` downgrades and newsletter click-tracking hard hits.
  - Preserves and tightens fail-closed security invariants: blocks clause/property smuggling across comments, escaped/adjacent/stray quotes, unanchored `=` without CFWS, bare `)`, C0/DEL/C1/surrogate/Unicode format chars, duplicate properties, and mid-clause truncated quotes/comments.
  - Routed `flag_investigation._signed_list`, `backfill.should_skip_inbound` unscoped fallback, and `tone.extract_infra` AR fallback through the shared structured parser.
- **Runtime DB role RLS policies & `expire_decisions()` execute grant (`022-runtime-db-roles-decision-rls.sql`, [#187](https://github.com/rvleij/dokimasia/pull/187)):**
  - Added missing row-level security policies on `dokimasia.decision` for the least-privilege runtime DB roles introduced in `018-runtime-db-roles.sql` (`dokimasia_worker`, `dokimasia_ops`, `dokimasia_monitor`) and granted `EXECUTE` on `dokimasia.expire_decisions()` to `dokimasia_ops` (used by `decision_notices`).

### Improved
- **4-part CalVer hotfix release tag support (`vYYYY.M.N.P`):**
  - Updated `dokimasia/auto_update.py` (`_STABLE_RELEASE_TAG_RE`) and `.github/workflows/release.yml` (GHCR multi-arch tag generation and Docker Hub mirroring) so future point hotfix releases (e.g. `v2026.12.19.1`) publish full OCI tags and pass attested `channel = "releases"` auto-updater verification seamlessly.

---

## [2026.12.18] — Long-Tail Multi-Turn Detection, Trust Provenance, Explicit IBAN Evidence & Outbound Minimization

[Release notes and upgrade steps](docs/releases/v2026.12.18.md)

### Added & Improved
- **Conversation origin tracking, Turn-1 root pinning & multi-thread maturity (`019-conversation-origin-and-provenance.sql`, [#179](https://github.com/rvleij/dokimasia/pull/179)):**
  - Extended `dokimasia.contact_identity_graph` with immutable `relationship_origin` (`user_initiated` | `cold_inbound` | `unknown`) and `distinct_threads_n` (user-participated distinct threads), and `dokimasia.thread_state` with bounded `origin_pretext_flags TEXT[]` (never storing raw body text).
  - Pinned thread roots across long tails (`_pin_root_refs` keeping `[refs[0], *refs[-11:]]` / `[refs[0], *refs[-5:]]` and `_finalize_chronological(..., pin_root=True, root_mid=...)` tagging `[THREAD_ORIGIN / TURN 1]`), preventing Turn-1 cold pretexts from being evicted on 6+ turn threads.
  - Split `_compute_sent_solicitation_proof()` into `user_initiated_thread` (strictly requiring a verified `Sent` message at `refs[0]` with no prior external `In-Reply-To`) vs `user_replied_in_thread`; Contract 1 and freemail IBAN corroboration now require `user_initiated_thread` (never a polite reply inside a cold-inbound thread).
  - Kept single cold-inbound threads at `fresh_two_way` until `distinct_threads_n >= 2` across `>= 14` days, `relationship_origin == 'user_initiated'`, or explicit `human_trusted`, preserving low false positives on routine chatter while keeping sensitive asks and abused-SaaS links eligible for quiet Stage-2 review.
- **Multi-turn pivot sensors, pretext verification & Option-A Stage-2 tactic memory ([#180](https://github.com/rvleij/dokimasia/pull/180)):**
  - Added optional strict-boolean `claimed_prior_encounter` on Stage-1 `Verdict` (NL/EN/DE prompts; observation-only on benign greetings, recorded to `thread_state.origin_pretext_flags`) and broadened NL/EN/DE `third_party_referral` / `paid_service` prompt instructions to capture soft/conditional offers (*"I know a CV/career specialist, happy to introduce you"*).
  - Added three quiet (`hold_alert=True`) soft doubt gates in `evaluate_doubt_gate()` aligned across `review_trace.SOFT_GATES`, `pipeline_metrics.ENUMS["gates"]`, and `i18n/{en,nl,de}.py`: `thread_pivot:thread_channel_shift`, `pretext_thread_pivot`, and `cold_contact_cross_thread_pivot`.
  - Added read-only, advisory-only `search_tactic_memory` tool to Stage-2 `ToolBelt` following Option-A taint discipline (semantic search allowed before private reads with automatic taint latching if personal mailbox tactics are returned, falling back to strictly offline local PostgreSQL + community tactic pack matching after private reads) plus multi-turn structural arc tags in `scripts/tactic_learn_tick.py`.
- **Folder-move trust provenance & delayed adverse credit reversal (`020-folder-move-provenance.sql`, [#181](https://github.com/rvleij/dokimasia/pull/181)):**
  - Added `provenance` (`human_likely` | `automated_suspect` | `pending_investigation` | `reversed_adverse`), `trust_credited BOOLEAN`, and unique partial index `profile_behavior_event_once_credit_idx` on `profile_behavior_event` so duplicate/re-moved `Message-ID`s earn at most one durable trust credit per mailbox.
  - Classified `< 15s` dwell OR `>= 5` distinct-sender single-poll bursts as `automated_suspect` (observation-only, zero durable `contact.in_n` credit), gated moves during active investigations (`pending_investigation`) and unconfirmed non-safe/payment-warning verdicts, and restricted `tactic_learn_tick.py` FP promotion to `trust_credited AND provenance = 'human_likely'`.
  - Added `reverse_adverse_archive_credit()` (and pure-SQL reversal in `profile_actions.py` keeping `cards` isolated from `imap_client`) so delayed Stage-2 upgrades, portal `review_spam`, or subsequent `junk_transition` immediately revoke poisoned `contact.in_n` credit without touching verified `payment_anchors`. Clarified bounded Junk/Archive `Message-ID`/`From` header correlation in `docs/threat-model.md`.
- **Explicit `iban_observed_clear` vs `iban_verified_clear`, opaque IBAN handles & outbound minimization (`021-iban-observed-outcome.sql`, [#182](https://github.com/rvleij/dokimasia/pull/182)):**
  - Separated contextual observed-IBAN clearance (`iban_observed_clear`, `iban_trust_level="observed"`) from independently verified website-proof clearance (`iban_verified_clear`, `iban_trust_level="verified"`) end-to-end across contracts, worker audit logs, metrics, Portal UI pills (EN/NL/DE), and diagnostics exports while preserving historical row readability.
  - Replaced raw `payment.unverified_ibans` in Investigator LLM prompts and `get_baselines_and_payments` with opaque local handles (`payment.unverified_iban_refs: ["iban_1"]`) resolved locally inside `ToolBelt._tool_verify_sender_website_iban()` so raw IBANs are never sent to cloud LLM providers.
  - Added per-mailbox outbound minimization controls (`share_role_description`, `share_measured_norms` on `MailboxProfileCfg`) honored across Stage 1, Stage 2, and worker job payloads, documented the complete per-destination field matrix in `docs/privacy-and-outbound-data.md`, and added canary leakage tests (`tests/test_outbound_payload_minimization.py`).
- **Paired multi-turn synthetic replay suite & before/after benchmark ([#183](https://github.com/rvleij/dokimasia/pull/183)):**
  - Added `run_paired_multiturn_benchmark()` and `--paired-sequences` CLI mode in `scripts/replay_gap_suite.py` (plus `tests/test_long_tail_sequences.py` unit & PostgreSQL persistence tests) covering 5 paired multi-turn sequences (event-pretext groomer, compromised real supplier with/without history, legitimate unusual request, folder-move provenance/reversal, and weak/conflicting evidence boundaries) with exact `v2026.12.17` vs `v2026.12.18` counts, denominators, and explicit coverage gaps.

---

## [2026.12.17] — Security Isolation & Hardening (Runtime DB Roles, Segmented Networks, Split State Volumes, Portal Secret/CSP & Anti-Exfiltration Taint Gate)

[Release notes and upgrade steps](docs/releases/v2026.12.17.md)

### Security & Hardening
- **Monotonic Investigator anti-exfiltration taint gate:** Added a per-investigation taint barrier in `dokimasia/investigator.py` (`ToolBelt`) so once private mailbox or baseline context (`get_thread_history`, `get_sender_history`, `get_org_peer_history`, `search_mailbox_body`, `get_baselines_and_payments`) is read, free-form external outbound tools (`query_web_entity`, `ask_external_agent`) are fail-closed blocked for the rest of that investigation, closing the "lethal trifecta" prompt-injection exfiltration path ([#172](https://github.com/rvleij/dokimasia/pull/172)).
- **Write-recovery ACL, immutable receipt audit trail & Portal secret/CSP hardening:**
  - Migration `017-write-recovery-acknowledgements.sql` adds append-only `dokimasia.profile_action_recovery_ack`, security-barrier view `dokimasia.portal_uncertain_actions`, and 6-argument `dokimasia.set_mailbox_write_pause(..., p_expected_action_ids bigint[])`, refusing blind uncertain-receipt acknowledgements and preserving `profile_action_receipt` immutability.
  - Added `Permission.MANAGE_WRITES` (granted to mailbox owners and operators, optionally configurable via `[portal.principals.<name>].manage_writes`) for resuming writes and acknowledging uncertain receipts while keeping fail-safe pausing on `Permission.ANSWER_DECISIONS`.
  - Separated Portal session & CSRF HMAC signing (`DOKIMASIA_PORTAL_SESSION_SECRET`, portal-only, never shared with workers) from email action-card signing (`DOKIMASIA_CARD_SECRET`), with `_PREV` dual-key zero-downtime rotation on both secrets.
  - Enforced strict CSP `style-src 'self'` (zero `'unsafe-inline'`, static `/portal.css` and `/card.css`, zero inline `style=` attributes across `dokimasia/`) and strict `Origin` verification (`allow_missing=False`) on `/iban-receipts/<id>` and `/payment-anchors/manage` ([#173](https://github.com/rvleij/dokimasia/pull/173)).
- **Least-privilege non-owner runtime PostgreSQL roles (`dokimasia_worker`, `dokimasia_ops`, `dokimasia_monitor`):**
  - Migration `018-runtime-db-roles.sql` revokes `CREATE` on schemas `dokimasia` and `public`, enforces strict `SELECT`-only on `dokimasia_monitor`, revokes DDL and governance/migration/approval table writes (`schema_migration`, `profile_action_policy`, `profile_action_recovery_ack`, `profile_action_grant*`, `profile_evidence_stop`, `profile_manual_gate`, `card_action`) from `dokimasia_worker` and `dokimasia_ops`, grants column-scoped `UPDATE (applied_at, result, skip_reason, attempts)` on `card_action` to `dokimasia_worker`, and adds narrow `SECURITY DEFINER` `dokimasia.worker_pause_mailbox_writes(p_mailbox, p_reason)` (`card_only` only, hardcoded system actor, clamped 120-char reason) used by `_run_manual()`, `drain()`, and `UIDVALIDITY` resets.
  - `dokimasia.migrate` provisions the runtime roles automatically (`LOGIN` when `DOKIMASIA_{WORKER,OPS,MONITOR}_PGPASSWORD` is set, preserving `existing_login`, else `NOLOGIN`), `Store` / `BaselineWriter` / `LabelWriter` skip startup DDL cleanly on migrated schemas when non-owner, `service_env.resolve_role_dsn_from_env()` fails closed if a role password lacks host coordinates, and `runner` / `ops` strip `PGUSER`/`PGPASSWORD` from child environments while `service_env.validate_rendered()` blocks cross-role DB password leakage ([#174](https://github.com/rvleij/dokimasia/pull/174)).
- **Segmented Compose networks, single-writer sibling `/state` volumes & extractor socket tightening:**
  - Segmented `compose.yaml` into `db_worker_net` (`internal: true`), `db_portal_net` (`internal: true`), `status_net` (`internal: true`), `portal_ingress` (dedicated bridge preserving remote reverse-proxy/Traefik reachability while keeping zero shared network between `portal` and `dokimasia`/`ops`/`watchdog`/`migrate`), and `worker_egress`.
  - Split `dokimasia_state` into single-writer sibling volumes `dokimasia_worker_state` (`/state`), `dokimasia_ops_state` (`/state-ops`), and `dokimasia_watchdog_state` (`/state-watchdog`), populated once by `migrate` with `nocopy: true` on all consumers; moved `auto_update` pre-migration `pg_dump` backups into `/state-ops/backups/` so mail workers cannot read backups.
  - Hardened `postgres` (`cap_drop: [ALL]` + minimal `cap_add`, `pids_limit: 128`, `mem_limit: 1g`, `memswap_limit: 1g`, `ulimits.core: 0`), added `memswap_limit` parity across services, tightened `attachment-channel` tmpfs to `size=1m,uid=10001,gid=10001,mode=0770` (with rolling-upgrade compatibility in `dokimasia/integrity.py`), and tightened `attachment_server.py` UNIX socket permissions to `0o660` with strict non-root `SO_PEERCRED` allowlisting (`{10001}` inside the container) ([#175](https://github.com/rvleij/dokimasia/pull/175)).

### Fixed
- **Stage-2 cleared alert push suppression reconciliation:** Fixed `investigator_worker.py` so when Stage 2 clears a `hold_phase1` alert and withdraws the open Decision Card, undelivered push-alert rows are reliably suppressed without dropping legitimate un-cleared warnings ([#170](https://github.com/rvleij/dokimasia/issues/170), [#171](https://github.com/rvleij/dokimasia/pull/171)).

---

## [2026.12.16] — Unified Mode Architecture, capability-adaptive IMAP outbox, default-on folder-move learning & Portal Pause/Resume controls

[Release notes and upgrade steps](docs/releases/v2026.12.16.md)

### Changed
- **Unified Mode Architecture (retiring the legacy Pilot Mode vs. Standard Mode split):** Every PostgreSQL-backed mailbox now runs on one single, capability-adaptive durable outbox (`profile_action_outbox`) without requiring hidden `profile_scope` enrollment or `enable_profile_guard` flags. Mailbox TOML `[actions].mode` (`dark` | `card_only` | `flag_only` | `move`) is the single steady-state source of truth, overlaid only by PostgreSQL `profile_action_policy.mode = 'card_only'` when paused or tripped by the circuit breaker. Zero detection rules, AI verdicts, safety floors, or mailbox actions are removed.
- **Clean upgrade cutover & idempotent SQL migration `016-unified-action-outbox.sql`:** Retargets outbox, policy, manual-gate, and folder-move behavior tables from `profile_scope` to `dokimasia.mailbox(addr)`, supports explicit `'active'` policy resume rows, decouples `profile_decision_source` from P0 `observation_id` (adding `'stage2'` reason), enables policy-authorized unread `AI Quarantine` moves in `move` mode without a 14-day grant (`\Seen` messages still fall back to flagging in `INBOX`), generalizes manual spam/restore folder constraints, adds `dokimasia.mailbox_action_status` view and `SECURITY DEFINER` `dokimasia.set_mailbox_write_pause(...)` RPC for the restricted portal role, and deactivates legacy `profile_scope.active` flags on upgrade (preserving all historical P0 tables intact) so former Pilot mailboxes cut over cleanly to TOML `move` and live `review_feedback`.
- **Universal `hold_phase1`, live `review_feedback`, and Stage-2 outbox routing:** Soft Phase-1 reviews queued for the Stage-2 Investigator now hold flags and push alerts on all mailboxes, Portal answers apply live `review_feedback` everywhere, and Stage-2 upgrades / `keep_human` / `fallback_alert` actions route through `profile_actions.enqueue_stage2_action(...)` with end-of-cycle drain order `profile_actions.drain()` → `investigator_worker.drain_outbox()` → `profile_actions.drain()`.
- **Capability-adaptive IMAP execution (Tier A & Tier B):** Automatically adapts the durable outbox to server capabilities — using strict `CONDSTORE` (`UNCHANGEDSINCE`), `UIDPLUS` (`COPYUID` / `UID EXPUNGE`), custom `Dokimasia-*` keywords, and SHA-256 readback on Tier A servers (Dovecot, Cyrus, etc.), and falling back safely to `current_flags` human-flag guards, Gmail `X-GM-EXT-1` labels, `profile_action_receipt` ownership proofs (checked by `card_intents._ledger_proves_dokimasia_flagged()`), `Message-ID`-verified `copy_to`, and guarded `safe_expunge` on Tier B providers (Gmail, Fastmail, generic IMAP).

### Added
- **Universal manual *"This is spam"* + *Undo* across all mailboxes:** Enabled by default for every non-dark mailbox targeting its dynamically resolved `[folders].spam` (`\Junk`, `Junk`, `Spam`, `[Gmail]/Spam`) with optional per-mailbox opt-out `[actions].allow_manual_spam_move = false`.
- **Default-on folder-move monitoring & baseline relation learning (`profile_behavior`):** Runs automatically on every non-dark mailbox (opt-out via `[actions].monitor_folder_moves = false`), correlating confirmed human moves into `Junk`/`Spam` and `Archive` via read-only `BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]` against `dokimasia.mail`. Manual `Junk` moves immediately increment per-mailbox `contact.in_junk`; manual `Archive` moves increment `contact.in_n` only when authentication passed (`dmarc=pass` or aligned DKIM) and no hard warning, payment-change, or veto signal was present. Both streams feed `scripts/tactic_learn_tick.py` and `scripts/weekly_calibration_report.py`.
- **Portal Pause/Resume, Effective-Mode Badges & Uncertain-Receipt UI (`POST /mailbox/<label>/write-policy`):** Surfaces per-mailbox effective mode badges (`Quarantine Move` / `Flagging` / `Card Only` / `Observe Only` / `Paused — Card Only`), active pauses, and uncertain IMAP receipt counts across the Portal **Overview**, **Mailbox Baselines/Learning**, and operator **Status Dashboard** views (EN/NL/DE), allowing authenticated mailbox owners (`ANSWER_DECISIONS`) and operators to pause automatic IMAP writes, acknowledge uncertain receipts, and resume directly in the Portal (or via `python3 -m dokimasia.profile_actions status|pause|resume --mailbox <mailbox>`), protected by CSRF, strict Origin, and mailbox ACL checks.
- **Graceful INBOX `UIDVALIDITY` circuit breaker:** Automatically supersedes stale old-`UIDVALIDITY` pending outbox rows, pauses automatic IMAP writes (`card_only`, `reason='uidvalidity_changed'`), preserves mail history, and keeps read-only intake alive instead of crash-looping.

### Fixed
- **Silent-card push notice exclusion:** Filtered silent cards (`alert_id IS NULL`) out of `decision_notices.py` (`_prepare`, `_send_batch`, `flush`, `_flush_night`) so card-only / non-alert records never leak into push notification batches.
- **Operator profile report CLI & deprecated config handling:** Fixed `scripts/dokimasia-profile-report.py` `--recipient` CLI choices to include all configured mailboxes, and emit a deduplicated deprecation warning if legacy `enable_profile_guard` remains in `instance.toml`.

---

## [2026.12.15] — Pilot/Stage-2 outbox race fix, burst concurrency hardening & newsletter link-scan decoupling

[Release notes and upgrade steps](docs/releases/v2026.12.15.md)

### Fixed
- **Pilot `profile_action_outbox` vs. Stage-2 `investigator_outbox` race:** Drains `profile_actions.drain()` before `investigator_worker.drain_outbox()` in both continuous and single-cycle runs, supersedes stale pending pilot actions (`stage2_cleared` / `decision_resolved`, requiring `used_at IS NOT NULL` on `card_action` `unflag_restore`) without writing stale IMAP flags, reconciles pending outbox items when Stage 2 clears a message, and fixes `actions._clear_warning_flags()` so messages carrying only non-flagged server flags (`\Recent`, `\Seen`) return `no_warning_flags` instead of `not_dokimasia_owned` while strictly preserving genuine human `\Flagged` marks ([#165](https://github.com/rvleij/dokimasia/pull/165)).
- **Analysis telemetry resilience during multi-mail bursts:** Switched `analysis_message` lookups to read-first `SELECT`, raised writer timeouts (`1000ms` statement / `250ms` lock), isolated transient `QueryCanceled`/`LockNotAvailable` errors so a single busy flush no longer mutes a worker thread for 30 seconds, added best-effort terminal `final=True` updates so runs do not remain stuck in `outcome='running'`, and replaced immediate 30-second hard-error blackouts with progressive backoff (`5s` → `15s` → `30s`) ([#165](https://github.com/rvleij/dokimasia/pull/165)).
- **Database contention hardening & migration `015`:** Added idempotent migration `015-concurrency-and-query-indexes.sql` with five targeted indexes (including `(lower(mailbox), uidvalidity, uid, outbox_id DESC)` on `investigator_outbox`), pruned stale `vt_requests` older than 2 hours in `vt_reserve()`, and tuned statement/lock budgets across VirusTotal, Tactic Memory, Relation Live (preserving the `1.5s` hard wall-clock budget), Profile Observation, and Profile Behavior ([#165](https://github.com/rvleij/dokimasia/pull/165)).
- **Newsletter `links_truncated` false-incomplete guards:** Decoupled deterministic Stage-1 link-sensor scanning (`LINK_SCAN_LIMIT = 500`) from the `[limits].max_links = 25` LLM prompt display and Stage-2 snapshot cap across all deterministic link sensors (`rule_signals`, `public_intel.check_local`, `escalation.assess_contact`, style/callback profiling, `summarize_link_roles`, and `investigation.investigate`), while keeping payment-related messages fail-closed at `max_links` (`payment_links_clipped`) and keeping `_provider_collision_allowed()` strict whenever prompt links are truncated ([#165](https://github.com/rvleij/dokimasia/pull/165)).
- **Investigator multi-object `call_tool` recovery:** Strips leading `<think>...</think>` reasoning blocks before parsing adjacent JSON or fenced `call_tool` outputs, while continuing to reject prose between fences, trailing garbage, and any mixing with `action="final"` ([#165](https://github.com/rvleij/dokimasia/pull/165)).

### Improved
- **Organization-peer subdomain IMAP search:** Expanded `imap_context.fetch_org_peer_history()` to query `OR <field> "@<dom>" <field> ".<dom>"` via `_uid_search_checked()` (single `UID SEARCH` on cold domains, with deadline-guarded fallback only on `OR` failure) while preserving `_addr_matches_domain()` post-filtering and shared-mailbox domain exclusion ([#165](https://github.com/rvleij/dokimasia/pull/165)).

---

## [2026.12.14] — Aligned-DKIM IBAN anchoring, AI-first detection sensors & PyMuPDF 2.3

[Release notes and upgrade steps](docs/releases/v2026.12.14.md)

### Added
- **Eight AI-first detection sensors (zero new non-lowerable floors):** Strengthened deterministic sensors, context, and narrow seatbelts feeding Stage 1 (`classify.py`) and Stage 2 (`investigator.py`) without adding any `hard=True` rule floors ([#161](https://github.com/rvleij/dokimasia/pull/161)):
  - **Foreign `dkim=fail` content-injection sensor:** Captures failing DKIM `header.d` clauses from trusted edge authentication stamps; raises lowerable `foreign_brand_dkim_fail` for brand domains (not suppressed by `List-Id`) and surfaces non-brand foreign failures observation-only to Stage 1 and Stage 2.
  - **BIMI & transient DKIM selector context:** Fail-open `default._bimi.<domain>` TXT lookup (`has_bimi`, `bimi_has_vmc`, never fetching `l=`/`a=` URLs) and transient DKIM selector shape classification (`dated`, `provider_standard`, `semantic`, `opaque`), strictly advisory for the Investigator.
  - **URL authority & IP-host obfuscation sensors:** Lowerable `url_userinfo` (`netloc` userinfo only; also in `upgrade_action()`'s `deceptive_link` set) and `url_ip_host` (body links, QR codes, and attachment link hosts) with trilingual labels (`en`, `nl`, `de`).
  - **Homoglyph normalization & mixed-script display:** Folds Cyrillic/Greek homoglyphs and zero-width characters before brand matching, and adds lowerable `mixed_script_display` for per-token script mixing or zero-width characters.
  - **`<img alt>` anchor capture & link-role breakdown:** Extracts bounded `<img alt>` text inside anchor tags and passes a factual `link_summary` (via `summarize_link_roles()`, distinguishing sender/brand, footer/unsubscribe, external, and user-hosted/SaaS links) to Stage 1 and Stage 2.
  - **RDAP `registered_no_age` differentiation:** Splits HTTP `200` responses without a registration event (common on GDPR-redacted registries, 7-day TTL) from HTTP `404` `not_found` (24-hour TTL; blocks CT-only aged-domain clearance). Includes idempotent database migration `014-rdap-no-age-and-bimi.sql`.
  - **Dual-use consumer/ISP domain context:** Adds major EU dual-use mailbox domains (`t-online.de`, `online.de`, `freenet.de`, `arcor.de`, `bluewin.ch`, `orange.fr`, `laposte.net`) to `FREEMAIL` / `CONSUMER_DOMAINS` (plus `gmx.de` and `web.de` to `CONSUMER_DOMAINS`), enforces shared-mailbox isolation across trust-aggregation, org-peer, baseline, aged-domain, cold-RDAP, and `web_verify` checks, and surfaces transient advisory local-part role context (`service_role`, `personal_pattern`, `other`).
- **Full mail-processing decision flowchart:** Added [`docs/decision-flow.md`](docs/decision-flow.md) with cross-links across architecture and operator documentation ([#160](https://github.com/rvleij/dokimasia/pull/160)).

### Changed
- **Aligned-DKIM manual IBAN anchoring:** Explicit portal manual IBAN anchoring is now permitted for senders with `dmarc=none` when aligned DKIM passes (or authenticated local submission / local MTA injection), while still rejecting `dmarc=fail` and unaligned DKIM. Automatic IBAN observation and website verification remain strictly gated on `dmarc=pass`. Includes idempotent database migration `013-aligned-dkim-manual-anchor.sql` ([#160](https://github.com/rvleij/dokimasia/pull/160)).
- **Multi-tenant mail infrastructure exclusion:** Added `onmicrosoft.com`, `onmicrosoft.de`, and `appspotmail.com` to `SHARED_SENDER_DOMAINS` (plus `onmicrosoft.com` and `onmicrosoft.de` to `MULTI_TENANT_SUFFIXES`, and `firebasestorage.googleapis.com` to `SHARED_ROOT_HOSTS`, with `is_multi_tenant_host()` defined in `dokimasia/features.py` and re-exported from `public_intel.py`), preventing attacker tenants from inheriting parent-domain RDAP/CT age or passing website IBAN verification ([#161](https://github.com/rvleij/dokimasia/pull/161)).
- **Extractor dependency update:** Updated `pymupdf-lite` from `2.2` to `2.3` (hash-pinned across 12 wheels, bundled MuPDF `1.28.7`) ([#159](https://github.com/rvleij/dokimasia/pull/159)).

### Fixed
- **Benign unsupported attachment gaps & Stage 2 gate hygiene:** Distinguished harmless unsupported attachments (e.g., `.p7s` signatures and benign unsupported text/`.asc` attachments) from blocking unreadable-payment-attachment gaps, skipped advertising `verify_sender_website_iban` when `dmarc != pass`, and suppressed redundant Stage 2 re-escalation on already-anchored routine payments at `level == 0` ([#160](https://github.com/rvleij/dokimasia/pull/160)).

---

## [2026.12.13] — AI-first architectural rebalance, Smart IBAN lifecycle & mailbox role profiles

[Release notes and upgrade steps](docs/releases/v2026.12.13.md)

### Changed
- **Architectural refocus — deterministic sensors with AI judgment:** Rebalanced Dokimasia away from rigid, SpamAssassin-style hard rules and back to its core design: deterministic checks gather structured facts, lookups, mailbox norms, and history, while the unified background Investigator weighs that full context to judge actual threat level. Only a narrow, explicitly documented set of high-certainty threats and compound risk combinations stays non-lowerable.
- **Unified investigation pipeline:** Retired legacy inline second-opinion LLM calls and legacy external Tier-3 hooks (existing configuration switches continue to load cleanly with a deprecation notice) in favor of one unified two-stage AI pipeline.
- **Softer handling of top false-positive signals:** Authenticated personal display-name and domain-similarity alerts, isolated cousin domains, and uncataloged first-party marketing click wrappers are now soft review cues cleared automatically when corroborated by read-only tools (including Certificate Transparency age fallback) — and isolated cousin-domain or click-wrapper cues no longer independently trigger quarantine moves.
- **Meaningful evidence grounding & deferred learning:** Grounded clearing now requires affirmative tool evidence (empty, failed, or missing lookups never clear a warning), pending investigations hold trust-bearing baseline learning until concluded, and delayed clearances protect newer warnings and human decisions while reconciling open Decision Cards and undelivered notices.
- **Non-Rspamd parity:** Mailboxes on Gmail, Fastmail, and generic IMAP servers without Rspamd headers now receive full two-way correspondence lowering parity.

### Added
- **Context-aware Smart IBAN & explicit account lifecycle:** Passive footer, newsletter, and automatic-debit IBANs are ignored when payment classification is complete. Logical first-time and repeat invoices clear quietly in an explicit **observed** state (clearly separated from independently **verified** and **revoked** accounts, never self-promoting) with one-click *Verify* and *Revoke* controls in **Investigations**. Changed IBANs and any sender with a revoked account remain strictly locked for human review. Includes database migration `012-observed-iban-lifecycle.sql`.
- **Per-mailbox role profiles & measured norms:** Optional `[mailbox_profile]` configuration (`strict_personal`, `balanced`, `business_ap`, `inbound_support`, plus plain-language `role_description`) and privacy-safe 90-day measured mailbox norms give both AI stages accurate inbox expectations without ever weakening hard security invariants.
- **Locked-in product vision & Signal Behavior Matrix:** Documented the four-tier Signal Behavior Matrix, payment account lifecycle, and anti-hardcoding development principles across architecture documentation, contributor rules, and agent instructions.

### Fixed
- **Wave 3 detection quality & safety hardening:** Added structural bounce (RFC 3464) outer-integrity checks, HTML anchor parser fixes, passive-intel quota budgets, dedicated 64 KiB payment body scanning including encapsulated forwarded messages (`message/rfc822` / `message/global`), transactional lease fencing for payment baseline writes, and backward-compatible cross-version false-positive replay probes.

---

## [2026.12.12] — Clearer warnings and fewer unnecessary moves

[Release notes and upgrade steps](docs/releases/v2026.12.12.md)

### Changed
- **A red phishing flag can stay in the inbox.** When the investigator raises a safe or review message to phishing, Dokimasia now needs independent evidence to request quarantine. An upgrade to suspicious leaves an orange flag. Suspicious-to-phishing upgrades still request quarantine. Treat every red flag seriously.
- Immediate and queued investigations use the same evidence. A manual recheck can reuse that evidence only for a matching delivery. The mailbox writer rechecks queued moves before acting.
- The investigator now prompts a website check for a single eligible unverified IBAN when verification is enabled. Reviewers can confirm an independently verified account found in an attachment in one click.

### Added
- **Message Analysis Timeline** shows which checks ran, what changed the risk level, why a safe second opinion could not clear a flag and what happened in the mailbox. Review explanations are available in English, Dutch and German.
- **Case Diagnostics** lets operators find a case, inspect model and attachment processing times and copy a report without message content. Repeated authentication server mismatches are easier to spot.
- [Thunderbird tag instructions](docs/imap-providers.md), a repeatable [Linux contributor setup](AGENTS.md) and [offline regression tests](docs/false-positive-replay.md) for ordinary mail and conversations that turn risky.

### Fixed
- An otherwise blank invoice template with the default EUR currency no longer makes routine mail look like a bill.
- [Reviewed tracking routes and domain comparisons](docs/fp-domain-sources.md) reduce false alarms for authenticated newsletters, Deka and Posteo. Conflicting evidence still triggers checks. Authentication results now come from a single trusted receiving stamp.
- Sent Watch respects a legitimate review when checking replies. Alerts and the portal show received and sent contact counts separately.

---

## [2026.12.11] — Checked Marker After Inline Lowering

### Fixed
- **`Dokimasia-Checked` Missing After Inline Flag-Investigation Lowering (`dokimasia.main`, PR #120 / PR #121):**
  - With `[actions].mark_checked = true` on profile-guarded mailboxes, some mail got neither a flag nor the `Dokimasia-Checked` marker. This happened when the model verdict was `safe`, a soft rule signal raised the floor to `review` (for example a CSS-hidden HTML preheader or language drift), and the inline flag investigation / AI second-opinion then lowered it back to level 0 (`outcome = verlaagd`). Such mail now receives `Dokimasia-Checked`.
  - The lowered path stays conservative. It requires all of:
    - inline lowering
    - `flag_only` at exactly level 0, with no alert
    - model verdict `safe`
    - no hard signal or `hard_hits`
    - no payment-account change
  - All existing guards still apply:
    - the `mark_checked` opt-in
    - not `dark`
    - IMAP writes allowed
    - no pending Stage 2 job
    - no notice
    - the profile IMAP stop-switches
  - Never sets `\Flagged` or `\Seen`, and `Dokimasia-Checked` is still never flag-ownership proof. Lowered mail whose *model* verdict was `review` deliberately still receives no marker.
  - Non-profile-guarded mailboxes keep their existing blue-flag handling for lowered mail.

### Upgrade
- No SQL migration, Compose restructuring, configuration change, or credential rotation is required.

---

## [2026.12.10] — Unified IMAP Keywords, Gmail Labels, Opt-In Checked Marker & Mature Contact Fix

### Added
- **Unified `Dokimasia-*` IMAP Keywords, Gmail Labels & Opt-In `Dokimasia-Checked` Marker (`dokimasia.actions`, `dokimasia.imap_client`, `dokimasia.config`, `dokimasia.main`, `dokimasia.investigator_worker`, `dokimasia.clawback`, `dokimasia.card_intents`, `dokimasia.profile_actions`, `dokimasia.init_cli`, `dokimasia.i18n`, PR #114 / PR #115 / PR #116, closes #106, #112):**
  - Standardizes every mailbox onto a single mutually exclusive state taxonomy: `Dokimasia-Review` / `Dokimasia-Suspicious` / `Dokimasia-Phishing` (always with `\Flagged` unless Gmail labels-only) plus the opt-in `Dokimasia-Checked` marker (never sets `\Flagged` or `\Seen`, and never counts as flag ownership).
  - Mirrors state as Gmail labels (`X-GM-EXT-1`, modified UTF-7, default `Dokimasia/<State>`) with configurable `gmail_label_prefix`, per-state overrides (empty string falls back to prefix default; system labels and `[Gmail]`/`[Google Mail]` namespaces rejected), and optional labels-only warnings (`gmail_star_warnings = false`). Records `flagged = False` and `labelled*` ledger/outbox states in labels-only mode so human stars stay untouched.
  - Adds `[actions].apple_mail_colours = true` (set `false` to omit `$MailFlagBit*` on clients like FairEmail) and `[actions].mark_checked = false` (applies only on final clean verdicts — Stage 1 with no pending Stage 2 job, Stage 2 `soft_clear` / `iban_verified_clear` / `no_change` with `verdict = 'safe'`, and portal "Legitimate" restore; removed on any upgrade; skipped in `dark` mode, observe-only catch-up, `skip_review` mail, and `card_only` profile mailboxes).
  - Adds trilingual `alert.action.labelled` wording (`en`/`nl`/`de`) for Gmail labels-only warnings (including `flag_inbox` in `move` mode).
  - Adds opt-in cleanup CLI `scripts/cleanup_imap_keywords.py` (dry-run by default, FLAGS-only, refuses Trash/Junk, skips `--apply` on non-keyword servers, keeps `MG*<id>` when it is the sole ownership proof, and upgrades mixed lower-severity new + higher-severity legacy warning keywords on `--migrate-legacy`).

### Changed
- **Retired Per-Intent `MG*<id>` and Legacy `$Dokimasia*` Writes (`dokimasia.actions`, `dokimasia.investigator_worker`, `dokimasia.clawback`, `dokimasia.profile_actions`, PR #114 / PR #116):**
  - Stops writing `MGAction<id>`, `MGInv<id>`, `MGClawback<id>`, and `$Dokimasia*` keywords while keeping them recognized read-only for ownership verification and cleanup.
  - Uses add-before-remove ordering when upgrading state keywords and Gmail labels, propagates the actual `\Flagged` `STORE` result into ownership ledgers, gates `Dokimasia-Checked` after clear on `cleared` / `no_flags`, and validates non-`INBOX` restore preconditions before clearing or marking Checked.

### Fixed
- **Mature Two-Way Contact Display-Name Impersonation False Positives (`dokimasia.conversation`, `dokimasia.features`, `dokimasia.signals`, `dokimasia.investigator`, PR #113 / PR #116):**
  - Skips `personal_display_impersonation` for `mature_two_way` contacts with verified single-`From:` aligned `dmarc=pass` (anchored trusted `authserv`, comment/quote stripped, zero `in_junk`, not human-blocked), while preserving display-name-switch detection, all lookalike/pivot/payment/style/infra/hard rules, rule floors, and `smtp.auth=` self-mail gating.

### Upgrade
- No SQL migration, Compose restructuring, or credential rotation is required. Set `mark_checked = true` per mailbox if you want `Dokimasia-Checked` / `Dokimasia/Checked` markers. Run `python3 scripts/cleanup_imap_keywords.py --config config/mailboxes/<name>.toml` (dry-run) to inspect retired `MG*` / `$Dokimasia*` keywords before optionally applying cleanup.

---

## [2026.12.9] — OCR Timeout Alignment, Phase-1 Containment & Service Credential Isolation

### Changed
- **Intake Bounds, Extraction Budgets & Localized Coverage (`dokimasia.features`, `dokimasia.imap_client`, `dokimasia.imap_context`, `dokimasia.attachment_text`, `dokimasia.attachment_channel`, `dokimasia.attachment_worker`, `dokimasia.catchup`, `dokimasia.main`, `dokimasia.portal_pages`, `dokimasia.i18n`, PR #103 / PR #108):**
  - Bounds IMAP message fetch (`64 MiB` single PEEK), MIME structure (`512` nodes / `32` depth / `10s` CPU), decoded body (`16 MiB`), PDF pixmap render DPI, IMAP history `ContextBudget`, and catch-up slice yielding (`15s`), while gracefully clamping HTML nesting (`256`) and URL candidates (`8192`) so rules and LLM review still run.
  - Shares a per-message `35s` deadline across attachment/OCR calls (`25s` channel, `18s` sandbox, `12s` per page, `15s` per PDF), validates extractor outputs strictly at the worker and socket boundary (including multi-page scanned PDF OCR timeouts), and surfaces genuine inspection gaps separately from risk in English, Dutch, and German without blocking behavioral learning or auto-clearing on benign attachment states or text-free images.
- **Model Response Validation & Prompt Sanitization (`dokimasia.classify`, `dokimasia.investigator`, `dokimasia.investigator_worker`, `dokimasia.main`, PR #103 / PR #108):**
  - Validates cloud and local chat responses (`2 MiB` read cap, `256 KiB` answer cap, no duplicate JSON keys or non-finite numbers, forged `evidence_refs` filtering) while supporting `<think>` blocks, single unambiguous JSON extraction, benign scalar/null handling, one retry on malformed model answer text, and deferred Investigator escalation when Phase-1 model output fails (with auto-clearing blocked on incomplete evidence).
  - Strips invisible `Cf` characters and whitespace padding before truncating untrusted prompt fields.
- **Per-Service Compose & Worker Credential Isolation (`compose.yaml`, `deploy/env/*`, `dokimasia.service_env`, `dokimasia.runner`, `dokimasia.init_cli`, `dokimasia.auto_update`, PR #103 / PR #108):**
  - Scopes Docker Compose environment variables per service (`deploy/env/*` + `python3 -m dokimasia.service_env`) and filters per-mailbox worker secrets in `Runner.child_env()` (preserving the `DEEPINFRA_API_KEY` tactic-memory fallback when no dedicated relation key is set).
  - Adds optional LAN/VPN host IP selection in `dokimasia.init_cli` for authenticated access while keeping loopback and SSO hosting defaults unchanged.

### Fixed
- **OCR Timeout Alignment, Smooth Downscaling & Server Locking (`dokimasia.attachment_worker`, `dokimasia.attachment_server`, `dokimasia.attachment_text`, `dokimasia.attachment_channel`, PR #102 / PR #108, closes #82):**
  - Aligns per-page (`12s`), per-PDF (`15s`), sandbox (`18s`), channel (`25s`), and per-message (`35s`) OCR/extraction timeouts, smoothly downscales oversized images before OCR, separates healthcheck probe locking from extraction locking, and surfaces OCR timeouts cleanly across Phase-1 and Investigator re-extraction.

### Upgrade
- Use Docker Compose 2.24 or newer. [Prepare service variable names and validate the stack](docs/updating.md#service-environment-migration) before recreating services. A one-time host checkout update (`compose.yaml` + `deploy/env/*`) is required for the new service boundaries. No SQL migration or credential rotation is required.

---

## [2026.12.8] — Investigator Quarantine & Inline HTML OCR, Subject/Brand-Fit & German Pack, HTML Body & URL DoS Hardening

### Added
- **`Subject:` Metadata in Prompts, AI Brand-Fit Review Signal & German Brand Pack (`dokimasia.features`, `dokimasia.classify`, `dokimasia.signals`, `dokimasia.escalation`, `dokimasia.i18n`, `dokimasia.portal_pages`, `dokimasia.init_cli`, `dokimasia.integrity`, `dokimasia/brands/de.json`, `config/instance.example.toml`, PR #95 / PR #96, closes #81):**
  - Includes raw `Subject` in `features.sender_facts` (restoring `tactic_rules` subject matching) and emits sanitized `Onderwerp:` in Phase-1 and second-opinion classifier prompts using fixed-point Unicode `Cf` and delimiter stripping (`_strip_prompt_delimiters`, `_sanitize_metadata_field`).
  - Adds non-cached, strictly schema-validated Phase-1 `sender_brand_fit` (`matches|intermediary|mismatch|unknown`), raising cold, unverified, unestablished, non-trusted, non-own-auth mismatches to a soft `review` floor (`ai_brand_domain_mismatch`, never lowering hard or payment floors and never auto-routing to `Junk`) with shared `_clean_claimed_org` sanitization across `assess_contact` and `should_escalate`.
  - Ships collision-free German brand pack `dokimasia/brands/de.json` (**48** brands / **147** domains), registered in `dokimasia.integrity.BRAND_PACKS` and auto-selected (`["global", "de"]`) when `language == "de"` in `dokimasia.init_cli`.
- **Inline HTML Base64 Image Extraction & Transient Investigator OCR (`dokimasia.attachment_text`, `dokimasia.investigator`, `dokimasia.investigator_worker`, `dokimasia.main`, `dokimasia.card_intents`, PR #95 / PR #96, closes #82):**
  - Extracts inline base64 `data:image/(png|jpeg|jpg|svg+xml);base64,...` images from HTML `<img src/href>` and CSS `url(...)` inside non-attachment `text/html` parts via linear stdlib `HTMLParser` and length-preserving ASCII case folding (`_ASCII_LOWER`), SHA-256 deduplicated and bounded under `DOKIMASIA_ATTACHMENT_EXTRACTION == "1"`.
  - Stores only boolean `ocr_used: true` in `dokimasia.investigator_job.payload` (never persisting raw OCR text), re-runs OCR transiently in memory inside `investigator_worker` when flagged, frames sanitized `[OCR_EXCERPT]` strictly inside `<UNTRUSTED_EMAIL_{nonce}>...</UNTRUSTED_EMAIL_{nonce}>`, and hardens Phase-1 OCR prompt framing via newline-preserving `_sanitize_multiline_untrusted`.

### Fixed
- **Investigator Read-Only Quarantine Fetch, Missing-UID Handling & Spam Folder Guards (`dokimasia.investigator_worker`, `dokimasia.card_intents`, `dokimasia.main`, PR #95 / PR #96, closes #80):**
  - Keeps auto-investigation enabled for `level >= 2` to capture full dossiers/campaigns, while updating `investigator_worker._fetch_raw_peek_readonly` and `_search_folder_by_mid_readonly` to inspect quarantine folders strictly read-only (`EXAMINE` `readonly=True` + normalized `Message-ID` verification + `BODY.PEEK[]`), restore `INBOX` (`readonly=True`), finish missing-UID or unselectable-folder jobs cleanly as `completed` / `message_unavailable` (preserving fallback alerts for held notifications), and propagate real network errors.
  - Rejects `Trash`/`Junk`/`Spam` and explicit or `auto`-resolved `[folders].spam` (including `/` and `.` hierarchy children) in both `investigator_worker` and `card_intents._deep_investigate` (restoring `INBOX` `readonly=True` inside `finally:`).
- **`multipart/alternative` HTML-Hiding Bypass & Companion HTML Extraction Hardening (`dokimasia.features`, `dokimasia.imap_context`, PR #93 / PR #96):**
  - Updates `_merge_body_alternatives()` so short/1-char or decoy `text/plain` parts never hide `text/html` body content while prioritizing HTML cleanly when alternatives diverge; aligns `imap_context.sanitize_excerpt()`, `_decode_text_part()`, `_TextHTML`/`_HiddenHTMLParser` CSS visibility inheritance and HTML5 implicit closing, and linear O(N) `_normalise_body_text()`.
- **URL Parsing DoS Resilience, Healthcheck Error Tracking & Poison-Pill UID Isolation (`dokimasia.features`, `dokimasia.signals`, `dokimasia.escalation`, `dokimasia.main`, `dokimasia.catchup`, `dokimasia.healthcheck`, `dokimasia.runner`, `dokimasia.attachment_worker`, `dokimasia.card_server`, `dokimasia.public_intel`, `dokimasia.rdap`, `dokimasia.web_verify`, PR #94 / PR #96):**
  - Adds `clean_extracted_url`, `extract_plain_urls`, `safe_urlparse`, `safe_urlsplit`, and `safe_url_hostname` so malformed URL tokens cannot crash worker/extractor loops.
  - Preserves exponential retry backoff across post-connect failures, records exception-class-only error telemetry in `runner.py`/`healthcheck.py`, and isolates deterministic poison-pill UIDs after 3 consecutive failures (`status="error"`, cursor advanced, privacy-safe manual alert).
- **Auto-Update Crash Persistence, `docker ps` Timeout & `watch.lock` Handling (`dokimasia.auto_update`, PR #89 / PR #91):**
  - Persists `status = "error"` (`block_sha = false`) and enqueues an operator failure alert on unexpected exceptions in `--run-detached`, guards `docker ps` against `TimeoutExpired`/`OSError`, and turns non-`BlockingIOError` `watch.lock` `OSError` into `MisconfiguredError`.

### Changed
- **Documentation Alignment (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `GEMINI.md`, `docs/*.md`, `.agents/skills/code-review/SKILL.md`, PR #88):**
  - Aligns operator, architecture, release, CI, and deployment documentation with `v2026.12.7` workflows.

---

## [2026.12.7] — Inbox Catch-Up, Owned-Flag Upgrades, Bounce & Timezone Fixes, Portal & CI Hardening

### Added
- **Live-First Initial Triage, 30-Day AI Inbox Catch-Up, Operator Portal Controls & Cold-Start Alignment (`deploy/sql/006-inbox-catchup.sql`, `dokimasia.catchup`, `dokimasia.main`, `dokimasia.imap_client`, `dokimasia.portal_read`, `dokimasia.card_server`, `dokimasia.decision_pages`, `dokimasia.portal_pages`, `dokimasia.backfill`, `dokimasia.conversation`, `dokimasia.sent_watch`, `dokimasia.i18n`, `dokimasia.integrity`, PR #83, closes #76):**
  - Prioritizes new live mail before catch-up slices (`has_live_backlog`), automatically seeds 30-day catch-up for newly enrolled mailboxes (`last_uid == 0`), clamps catch-up arrival timestamps for anomaly/campaign windows while bypassing mailbox flood detection during catch-up so backlogs never trigger false flood alerts, and routes catch-up alerts with `suppress_push = true` (zero push notification spam while retaining full Portal Decision Cards).
  - Adds idempotent SQL migration `006-inbox-catchup.sql` with least-privilege `SECURITY BARRIER` view `dokimasia.portal_inbox_catchup` and `SECURITY DEFINER` control RPC `dokimasia.portal_catchup_command`, plus operator-gated Portal Overview & Senders/Learning controls (`next_500` / `days_90` / `days_365` / `all_remaining`, batch size `10/25/50/100`, observe-only default toggle, `Pause` / `Resume` / `Cancel` / `Dismiss` / `Probe`).
  - Expands cold-start alignment with 180-day outbound `Sent` recipient backfill into `contact_identity_graph`, 7-day / 200-message initial `Sent` Watch seeding, and newest-first cursorless `baseline_update.py` scans.

### Fixed
- **Investigator & Tier-3 Clawback Upgrades on Dokimasia-Owned Flags (`dokimasia.actions`, `dokimasia.imap_client`, `dokimasia.investigator_worker`, `dokimasia.clawback`, `dokimasia.card_intents`, `dokimasia.policy`, PR #84, closes #79):**
  - Adds `actions.can_modify_existing_flag()` so Investigator (`drain_outbox`) and Tier-3 clawback (`clawback.drain`) can upgrade and quarantine-move unread Phase-1 `suspicious` messages whose `\Flagged` is provably Dokimasia-owned (`$Dokimasia*`, `MGAction*`, `MGInv*`, or `MGClawback*` IMAP keywords on custom-keyword servers, or `card_intents._ledger_proves_dokimasia_flagged()` on non-keyword servers such as Gmail), while strictly preserving human-applied flags and keeping confirmed `suspicious` (`keep_human`) orange in `INBOX`.
  - Adds `Mailbox.profile_unflag()` (`UNCHANGEDSINCE <modseq> -FLAGS.SILENT`) and `actions.stale_dokimasia_flags()` to strip stale colour bits, keywords, and opt-in Thunderbird labels cleanly on upgrade (aborting as `condstore_modified` if `\Flagged` disappears or `\Seen` arrives mid-upgrade), enables Dokimasia-owned upgrades in `actions.set_flag_colour()` / `guarded_quarantine_move()`, and fixes `clawback`'s `_peek_state`, 4-argument `UID STORE`, and `safe_expunge(uid) is False` handling.
  - Synchronizes open non-profile mail `dokimasia.decision.source_folder` (`AND profile_source_key IS NULL`, preserving `decision_profile_source_check`) on Phase-2 quarantine moves and adds safe quarantine fallback (`review_folder`, `AI Quarantine`, `AI Reviewed`) in `card_intents._junk()`.
- **Encapsulated Bounce/RFC822 Phishing, Plain-Text Link Extraction & Flag Timezone Alignment (`dokimasia.features`, `dokimasia.signals`, `dokimasia.classify`, `dokimasia.main`, `dokimasia.card_intents`, `dokimasia.flag_investigation`, `dokimasia.migrate`, `dokimasia.rdap`, PR #78, closes #70, #65):**
  - Inspects nested `message/rfc822` & `message/global` bounce payloads under strict recursion/byte/leaf bounds, orders HTML anchor extraction ahead of plain-text links with delimiter-spoofing stripping, and enables `include_plain=True` in classification, signals, and card intents.
  - Unifies `flag_investigation.reserve()` calendar-day calculation on `dokimasia.decision_notice_hours.timezone` (matching daily/monthly SQL reports) and seeds default UTC quiet-hours timezone from `instance.toml` during `dokimasia.migrate`.
- **NFSv4 Exclusive `flock` Compatibility (`dokimasia.auto_update`, `scripts/dokimasia-deploy.py`, `scripts/dokimasia-expected-state.py`, `scripts/dokimasia-release.py`, PR #77):**
  - Opens `watch.lock` read-write (`'r+'`) at all `LOCK_EX` sites so exclusive locks succeed on direct NFSv4 mounts (`local_lock=none`) while preserving fail-closed behavior when `watch.lock` is absent.
- **Portal `Referrer-Policy: same-origin` & Canonical Origin Matching (`dokimasia.card_server`, `docs/hosting-reverse-proxy.md`, PR #74, fixes #67):**
  - Switches `SECURITY_HEADERS` to `Referrer-Policy: same-origin` (preventing browser `Origin: null` `403` errors on portal `<form method="post">` routes), adds `_normalize_origin()`, and aligns `/iban-receipts/<id>` webview origin fallback.
- **VirusTotal Outage/Quota Alerting, Privacy-Safe Matrix Warnings & Watchdog Ramp-Up (`dokimasia.virustotal`, `dokimasia.scoped_ledger`, `dokimasia.ops`, `dokimasia.decision_notices`, `dokimasia.i18n`, `dokimasia.watchdog`, `scripts/dokimasia-healthcheck-cron.py`, PR #64):**
  - Quiets transient VirusTotal `minute_limit` pacing and short 429/outage blips with circuit-breaking while escalating sustained outages (`>= 15m` / `>= 5` failures or `>= 10m` 429s), enriches trilingual Matrix technical warnings without leaking untrusted mail content, and adds a 120s watchdog startup ramp-up plus `watch.lock` health deferral.
- **Attested `edge` Auto-Update Settle-Gate & `:edge` Tag Alignment (`dokimasia.auto_update`, `.github/workflows/release.yml`, PR #63):**
  - Matches rebuilt `:sha-<40hex>` manifests by commit `sha` + `manifest_sha` rather than identical `arch_digest` and advances `:edge` alongside `:latest` when tagging `v*.*.*` releases.

### Changed
- **Protected `dev` Staging Branch Workflow & CI Review Gates (`.github/workflows/ci.yml`, `docs/development-flow.md`, `CONTRIBUTING.md`, `GEMINI.md`, `.agents/skills/code-review/SKILL.md`, PR #66):**
  - Splits CI between `dev` (lint and isolated PostgreSQL suites without container builds) and `main` (adding multi-arch `docker-build`, `verify-bootstrap.sh`, and Trivy), pins Trivy CLI `v0.77.0` with scoped `CVE-2026-97050` waiver, and establishes regular-merge `dev -> main` promotion plus read-only `code-review` gates.
- **Disposable PostgreSQL + pgvector Suite Enablement, CI Speedups, Ruff Correctness Lints & LLM Docs (`scripts/test_disposable_pg.py`, `scripts/baseline_harvest.py`, `scripts/export_public_release.py`, `dokimasia/integrity.py`, `.github/workflows/ci.yml`, `pyproject.toml`, `requirements/ci.txt`, `docs/llm-providers.md`, `docs/getting-started.md`, `config/mailbox.example.toml`, PR #69, PR #71, PR #72):**
  - Provisions isolated per-worker `pgvector` test databases in `test_disposable_pg.py` (greatly reducing skipped PG tests across the suite), adds `RELATION_V2_SCHEMA` fallback DDL in `scripts/baseline_harvest.py` for empty test schemas and per-file AST caching in `integrity.build_manifest()`, adds docs-only CI fast-paths, Ruff linting, Trivy scan deduplication, and hash-pinned non-blocking coverage reporting, and documents two-tier LLM family diversity & hybrid reasoning guidance.

---

## [2026.12.6] — Attested Auto-Update Cutover & Registry Verification Hardening

### Fixed
- **Attested Auto-Update Post-Merge Deploy CLI & Rollback Integrity (`dokimasia.auto_update`, `tests/test_auto_update.py`, PR #61):**
  - Invokes the candidate checkout's `scripts/dokimasia-deploy.py` (instead of the previous container's `/app/scripts/dokimasia-deploy.py`) for post-merge `deploy`, `migrate`, and `verify`, preventing `working-tree manifest differs from HEAD` failures whenever future releases add, remove, or rename files in `dokimasia.integrity.COMPONENTS`.
  - Requires full pre-cutover `dokimasia-deploy.py verify` (exit `0`) alongside `deployed.json` commit match and clean `git reset --hard` before reporting `rolled_back` on attested deploy failures, preserving `main` and reporting `failed` when a `post-017` mid-cutover failure leaves units or Compose declarations diverged.
  - Verifies SHA-256 content digests on fetched multi-arch child manifests and redirected OCI image config blobs, evaluates candidate `EXTRACTOR_FILES` via isolated `python -E` inside the candidate archive, passes inferred Compose `PGUSER`/`PGDATABASE` into pre-migration `pg_dump` backups, adds `O_NOFOLLOW` to `_auto_update_lock`, and closes `HTTPError` responses cleanly.

---

## [2026.12.5] — Opt-In Auto-Update, Complete Trilingual UX & Docs Sweep, VirusTotal UX Polish

### Added
- **Opt-In Auto-Update for Releases & Edge Channels (`dokimasia.auto_update`, `scripts/dokimasia-auto-update.py`, `dokimasia.instance`, `dokimasia.ops`, `dokimasia.cluster_status`, `dokimasia.portal_pages`, `dokimasia.decision_pages`, `dokimasia.card_server`, `dokimasia.integrity`, `dokimasia.i18n`, `deploy/Dockerfile`, `deploy/compose.auto-update.yaml`, `docs/updating.md`, `docs/threat-model.md`, PR #59):**
  - Adds `[auto_update]` configuration supporting periodic checks on stable CalVer releases (`channel = "releases"` → `:latest` / `vYYYY.M.N`) or `main` builds (`channel = "edge"` → `:edge`), in either `mode = "notify_only"` (zero Docker socket access) or `mode = "apply"` (spawning an ephemeral, hardened `auto-updater-*` container from the active `ops` image via opt-in `deploy/compose.auto-update.yaml` with only allowlisted non-secret environment variables and read-only external env files).
  - Supports both attested operator deployments (`deployed.json` with `GIT_CONFIG_*` `safe.directory` propagation, repository/Compose/diff-path writability preflight, `dokimasia-release-train.py pull`/`pull-extractor`, `git merge --ff-only`, `dokimasia-deploy.py deploy|migrate|verify`, and `DOKIMASIA_HEALTH_SOURCE_ROOT`-aware `dokimasia.integrity check`) and standard Compose stacks (live container config inference, uniform image tag restoration, and post-rollback health verification).
  - Implements proxy-free HTTPS OCI v2 registry queries with public-IP SSRF validation and cross-host redirect auth stripping, settle-window + `attachment-extractor` revision consistency gating, lock-protected merge-on-write state transitions (`auto-update.state.lock`), blocked-SHA circuit breaking (`blocked_shas`), automatic `0600` `PGDMP`-verified pre-migration `pg_dump` backups, fail-closed post-migration rollback refusal, post-cutover outbox notifications, and operator-only `/cluster` telemetry plus Portal Status & Overview callouts with EN/NL/DE i18n parity.

### Changed
- **Complete Trilingual UX Localization (`en`/`nl`/`de`) & Human-Readable Documentation Sweep (`dokimasia.i18n`, `dokimasia.portal_pages`, `dokimasia.decision_pages`, `dokimasia.card_server`, `dokimasia.cards`, `dokimasia.classify`, `dokimasia.review_feedback`, `dokimasia.watchdog`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/*.md`, PR #57):**
  - Closes remaining cross-language leaks and replaces internal module/implementation jargon across portal pages, decision dialogs, card confirmation/receipt views, email/alert blocks, signal explanations, watchdogs, daily digests, calibration reports, and AI context prompts, enforcing full 3-way key and placeholder parity across `dokimasia/i18n/{en,nl,de}.py`.
  - Rewrites `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `docs/*.md` around clear user/operator workflows while preserving CLI flags, TOML keys, `.env` variables, A2A JSON-RPC wire schemas, IMAP flags, and core security invariants.
- **CI Buildx OS-Patch Cache Rotation & `docker:29.10.2-cli` Refresh (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `deploy/Dockerfile`, `.trivyignore.yaml`, PR #59):**
  - Rotates CI/release Buildx GHA cache scopes daily (`cache_day` UTC) and bypasses `cache-from` on `v*` release tags so OS package upgrades never remain pinned on stale layers, bumps attested `docker-tools` to `docker:29.10.2-cli` (Go `1.27.5`), and scopes time-bounded Trivy waivers (`expired_at: 2027-01-15`) strictly to the bundled `docker-compose` CLI plugin binary.

### Fixed
- **VirusTotal Below-Threshold Neutral Info UX (`dokimasia.decision_pages`, `dokimasia.i18n`, `tests/test_wave3_ux.py`, PR #58):**
  - Applies `signals.credible_vt_count` when rendering the VirusTotal **Link check** row so below-threshold scanner noise displays a neutral `Below threshold` info badge listing flagged (`count/total`) and clean hosts separately, while retaining risk badges for credible hits (`>= 5` and `>= 10%` malicious).

---

## [2026.12.4] — Gmail & IMAP Hardening, Unified Investigations Hub & Mobile PWA, Home Assistant Blueprint

### Added
- **Gmail (App Password) Support, RFC 6154 `SPECIAL-USE` Discovery & `UIDPLUS` Expunge (`dokimasia.imap_client`, `dokimasia.imap_context`, `dokimasia.actions`, `dokimasia.card_intents`, `dokimasia.config`, `dokimasia.init_cli`, `dokimasia.main`, `dokimasia.sent_watch`, `dokimasia.backfill`, `dokimasia.investigator`, `dokimasia.investigator_worker`, PR #53):**
  - Adds RFC 6154 `SPECIAL-USE` folder discovery (`\Sent`, `\Archive`, `\All`, `\Junk`, `\Trash`), wire quoting, and RFC 4315 single-UID `UID EXPUNGE` (`UIDPLUS` with post-expunge verification and fallback to guarded bare `EXPUNGE`) in `dokimasia/imap_client.py`.
  - Adds optional `[folders].sent` / `[folders].archive` overrides in `dokimasia/config.py`, updates `dokimasia/init_cli.py` with a `--provider gmail` preset (`spam = "auto"`, `idle_seconds = 1200`), and centralizes localized `Trash`/`Spam`/`Junk` folder safety predicates in `dokimasia/actions.py` (re-exported by `dokimasia/imap_context.py`).
  - Wires dynamic folder resolution, `[Gmail]/All Mail` deduplication, self-sent filtering, and draft/flagged exclusion across `main.py`, `investigator.py`, `investigator_worker.py`, `sent_watch.py`, and `backfill.py`.
  - Adds ledger-backed safe unflagging (`_unflag_restore`) in `dokimasia/card_intents.py` for IMAP servers lacking `PERMANENTFLAGS \*` (such as Gmail IMAP), validating ownership against PostgreSQL (`mail.decision_evidence`, `investigator_outbox`, `tier3_clawback_outbox`) inside a `SAVEPOINT` and refusing `card_action` `hold` rows and `preserved_existing_flag` human stars.
  - Updates `README.md`, `docs/imap-providers.md`, `docs/getting-started.md`, `config/mailbox.example.toml`, `docs/architecture.md`, `SECURITY.md`, and `docs/threat-model.md` (including explicit disclosure of Gmail App Password scoping and that Outlook.com / Hotmail / Microsoft 365 OAuth2 is not currently supported unless requested).
- **Unified Investigations Hub, Mobile Ergonomics & Add-to-Home-Screen Metadata (`dokimasia.portal_assets`, `dokimasia.portal_pages`, `dokimasia.portal_read`, `dokimasia.decision_pages`, `dokimasia.card_server`, `dokimasia.i18n`, `dokimasia.integrity`, PR #51):**
  - Consolidates **Investigated** and **Investigations** into a single **Investigations** top-level tab with a segmented 3-tab sub-view switcher (`Deep AI` `/?weergave=onderzocht`, `IBAN Receipts [N]` `/?weergave=onderzocht&tab=iban`, and `Flag Checks` `/?onderzoek=1`) with live pending IBAN receipt badges, inline disclosure drawers, and full EN/NL/DE i18n parity.
  - Adds `dokimasia/portal_assets.py` (registered in `dokimasia/integrity.py`) serving embedded, zero-filesystem-I/O static PWA assets (`/manifest.webmanifest`, `/icon.svg`, `/icon-192.png`, `/icon-512.png`, `/apple-touch-icon.png`) strictly on exact query-free `GET` requests with `Cache-Control: public, max-age=86400`, while keeping `Cache-Control: no-store` on all dynamic/authenticated/error responses (zero Service Worker).
  - Adds `viewport-fit=cover`, dual light/dark `theme-color` tags, Apple Web App meta tags, mobile safe-area and 44 px coarse-pointer targets, `content-visibility: auto` list optimizations, and minimal CSP extension (`img-src 'self'; manifest-src 'self'`).
- **Official Home Assistant (2024.10+) Alert Blueprint (`docs/home-assistant/dokimasia-alert-blueprint.yaml`, `docs/home-assistant.md`, `docs/getting-started.md`, `README.md`, PR #52):**
  - Adds an official multi-device Companion App Automation Blueprint and setup guide for `WebhookNotifier` (`payload_format = "dokimasia"`), supporting standalone `backend = "webhook"` and side-by-side **Matrix + Home Assistant** (`backends = ["matrix", "webhook"]`) setups with Android/iOS priority mapping, retry deduplication, and 1-tap `/decisions/<id>` deep links.

### Fixed
- **P0 `own_domain` Shared-Domain Trust Guard (`dokimasia.features`, `dokimasia.baseline`, `dokimasia.main`, `dokimasia.instance`, `dokimasia.taxonomy`, `dokimasia.backfill`, PR #53):**
  - Adds `SHARED_MAILBOX_DOMAINS` and `is_shared_mailbox_domain()` in `dokimasia/features.py` (re-exported by `dokimasia/baseline.py`) and enforces the guard in `exact_own_domain()`, `main.own_domain()`, `instance.MailboxEntry.__post_init__()`, `taxonomy._active_own_domains()`, and `backfill.py` so DMARC-passing strangers on consumer/multi-tenant domains (e.g. `gmail.com`, `googlemail.com`, `fastmail.com`) never inherit `own_domain` trust while Google Workspace custom domains retain private `own_domain` trust.
- **`deploy-watch` Matrix Multi-Notifier Transition Receipt Verification (`scripts/dokimasia-deploy-watch.py`, `tests/test_deploy_watch_batch_receipt.py`, PR #54):**
  - Updates `batch_event_for()` to dispatch on `batch_room.startswith('multi:')` so historical single-backend Matrix rows in `decision_notice_batch` continue to verify cleanly after enabling `MultiNotifier` (e.g. `backends = ["matrix", "webhook"]`), with fail-closed validation on malformed rows.

### Changed
- **Portal Screenshots Refresh (`README.md`, `docs/images/*.png`, PR #55):**
  - Refreshes the `README.md` **Portal at a Glance** 3×2 gallery with redacted `v2026.12.3` views (with ancillary PNG metadata chunks stripped).

---

## [2026.12.3] — Portal v2 Observability & UX Overhaul, Layer 2 Maturity Tightening & Dependency Refresh

### Added
- **Portal Behavioral Profiling v2 Observability, UX/IA Polish & Migration `005` (`deploy/sql/005-portal-v2-observability.sql`, `dokimasia.portal_read`, `dokimasia.portal_pages`, `dokimasia.decision_pages`, `dokimasia.i18n`, `dokimasia.integrity`, PR #49, closes #35, #36, #37, #38):**
  - Adds idempotent SQL migration `005-portal-v2-observability.sql` creating the least-privilege `SECURITY BARRIER` view `dokimasia.portal_domain_style_profiles` (`SELECT` granted to `dokimasia_cards`; raw `domain_style_profile` and `mailbox_flood_state` remain inaccessible) and updating `dokimasia.portal_mail_stream` and `dokimasia.decision_mail_explanation` to project non-PII v2 evidence fields (`ocr_used`, `ocr_link_hosts`, `ocr_lookalike_domains`, `callback_phishing`, `composite_drift`, `flood_buried_alert`, `mailbox_flood`, `flood_suppressed_push`). Registered in `dokimasia/integrity.py`.
  - **Mailbox Norms v2 cards (`#35`):** Structured mini-KPI grid displaying `cold_rate`, `two_way_ratio`, `user_initiation_rate`, 15m/1h arrival p95 baselines with effective flood threshold context, language/intent chips, and a collapsible detail drawer for `freemail_cold_rate`, `ask_rate_by_type`, `attach_type_dist`, and `top_link_domains` (with clean pre-004 fallback).
  - **Flood history & Mail Detail telemetry (`#36`):** Keeps urgent banners strictly active-only while adding a compact recent flood history panel on **Statistics** and summary strip on **Senders & Learning**, plus non-PII `mailbox_flood` metadata and `flood_suppressed_push` badges in **Mail Detail**'s Technical drawer and **Mail Stream**.
  - **Organization `domain_style_profile` (`#37`):** Adds a dedicated collapsible table in **Senders & Learning** and fallback organization baseline context in **Mail Detail**'s Sender drawer (with `registrable_domain` subdomain normalization) when per-sender `style_profile` is missing or sparse (`< 3` samples).
  - **Offline OCR scan telemetry (`#38`):** Adds ACL-scoped 30-day offline OCR scanned/clean/signal-hit aggregate counts inside **Statistics**' Telemetry panel using safe JSONB predicates (zero raw OCR text).
  - **Portal UX & Information Architecture (100% self-contained inline CSS, zero external CDN/font requests):** In-page `.jump-nav` pills and logical section groups on **Senders & Learning** and **Statistics**, grouped KPI strips, collapsible `details.panel-drawer` wrappers for secondary reference tables, compact inline `details.row-details` for **Investigated** reasoning bullets, subtle `.nav-divider` separating daily triage vs. knowledge/ops tabs, Overview `Pending` tile emphasis, dark-mode CSS-variable fix for the 14-day Trend SVG, and full trilingual (`en`, `nl`, `de`) parity.

### Changed
- **Layer 2 `mature_two_way` promotion threshold tightening (`dokimasia.conversation`, `dokimasia.sent_watch`, `dokimasia.investigator`, `dokimasia.main`, PR #48, closes #42):**
  - Tightens `compute_maturity_tier()` to require `out_n >= 2` (`MATURE_TWO_WAY_MIN_OUT`) and `(in_n + out_n) >= 4` (`MATURE_TWO_WAY_MIN_TOTAL`) alongside `>= 14 days` (`MATURE_TWO_WAY_DAYS`) while keeping the existing 5 tiers (no SQL migration needed; `scripts/baseline_update.py` reconciles existing rows).
  - Aligns `sent_watch.py`'s incremental `contact_identity_graph` upsert SQL `CASE` with the same parameterized age and volume thresholds.
  - Updates `evaluate_doubt_gate()` so `human_trusted=True` + `fresh_two_way` contacts skip `ask_non_mature` and `abused_saas_novelty` while still falling through to `sender_first_time_sensitive_ask` when `style_sample_n >= 5`, preserving BEC/ATO monotonicity and all payment/pivot/drift/hard-rule checks.
- **Documentation & dependencies (PR #45, PR #46, PR #47):**
  - Added LLM models & provider guide and getting-started tips (PR #47).
  - Refreshed `docker:29.10.1-cli` digest (`f65e9c5` → `960ff78`) in `deploy/Dockerfile` for the `attested` operator image (PR #45) and bumped `github/codeql-action/upload-sarif` from `4.39.5` to `4.39.6` in `.github/workflows/ci.yml` (PR #46).

---

## [2026.12.2] — Sparse Mature-Contact Doubt Gate, Investigator Boomerang & Newsletter Fixes, Fast Parallel CI

### Added
- **Silent Investigator check for novel sensitive asks on sparse `mature_two_way` contacts (`dokimasia.investigator`, `dokimasia.main`, PR #43):**
  - Closes the low-sample behavioral gap where a contact promoted to `mature_two_way` after a brief exchange (`style_sample_n < 5`) previously bypassed both `ask_non_mature` and `sender_first_time_sensitive_ask` when sending a novel sensitive ask (`payment`, `credentials`, `personal_data`, `off_channel`, `paid_service`, `third_party_referral`) in a fresh thread.
  - Emits `ask_sparse_mature:<novel_asks>` in `evaluate_doubt_gate()` (`hold_alert=True`, silent Phase-2 Investigator check, zero Phase-1 deterministic floor change) when the ask has not been seen on the sender or their non-shared corporate domain (`< 0.5`), exempting bulk mail, `routine_paid_service`, and explicitly `human_trusted` contacts (`baseline.human_trusted` or configured `[trusted_senders].addresses`) across both initial and `lowered_inline` doubt-gate evaluations.
  - Hardens numeric coercion for malformed prior ask counts and `style_sample_n` values while preserving existing `sender_first_time_sensitive_ask` BEC/VEC protection for established (`style_sample_n >= 5`) contacts.

### Fixed
- **Stale-floor Investigator boomerang, routine first-party newsletter `paid_service`, and decision UX clarity (`dokimasia.main`, `dokimasia.escalation`, `dokimasia.investigator`, `dokimasia.decision_pages`, `dokimasia.portal_pages`, `dokimasia.i18n`, PR #39):**
  - Re-evaluates `evaluate_doubt_gate()` with synced `floor='safe'` when inline `flag_investigation` lowers a soft Phase-1 review (`outcome == 'verlaagd'`), preventing redundant Investigator enqueueing on stale `phase1_review` triggers.
  - Adds strict fail-closed `routine_newsletter_paid_service()` exemption for authenticated (`DKIM=pass` + `DMARC=pass`), established, non-freemail/non-shared first-party newsletters with zero hard/junk/external-link/attachment signals, and excludes `routine_paid_service` from `ask_non_mature`.
  - Clarifies soft vs. hard Phase-1 floors in the Investigator system prompt so benign mail with a soft `review` floor can be judged `safe` independently while `verify_evidence_contract` enforces mandatory deterministic floors.
  - Surfaces lowered rule floors (`rule floor: review → safe`), extra ask pills (`paid_service`, `third_party_referral`, `off_channel`) with EN/NL/DE parity, and up to 6 Investigator reasoning bullets in the decision UI.

### Changed
- **Faster isolated PostgreSQL test suite & CI dependency caching (`scripts/test_disposable_pg.py`, `tests/test_decisions_pg.py`, `.github/workflows/ci.yml`, PR #41):**
  - Replaces per-class schema teardown/rebuilds with a catalog-wide `schema_fingerprint()` check (covering tables, views, columns, defaults, constraints, RLS, policies, triggers, functions/bodies, migrations, and roles) and fast `TRUNCATE` + seed data reset.
  - Migrates one template database once per run in `scripts/test_disposable_pg.py`, clones per-worker databases via `CREATE DATABASE ... TEMPLATE`, and executes test modules across a dynamic work-stealing parallel worker pool (keeping role-mutating bootstrap tests serial), cutting CI disposable-PG suite runtime to ~2 minutes while preserving full isolation.
  - Adds SHA-pinned `actions/cache` wheelhouse caching for `lint-and-unit` and `disposable-pg-suite` and SHA-pinned Docker Buildx GHA layer caching for `docker-build` (`amd64` + `arm64`).
- **Documentation & repository metadata (PR #34, PR #40):**
  - Refined `README.md` for clarity and conciseness and updated `.github/FUNDING.yml` GitHub Sponsors username.

---

## [2026.12.1] — Behavioral Profiling v2, Offline Tesseract OCR, Multi-Signal Adaptive Flood Protection & CalVer Versioning

### Changed (Versioning & Default Image Channel)
- **Switched to Calendar Versioning (`vYYYY.M.N`):** Releases now follow `v2026.12.1`, publishing multi-arch GHCR and Docker Hub tags `:2026.12.1`, `:2026.12`, `:2026`, `:latest`, and immutable `:sha-*`.
- **Default `compose.yaml` image tag changed from `:1` to `:latest`:** Because `:1` is no longer updated after `v1.0.7`, `compose.yaml` now defaults `${DOKIMASIA_IMAGE_TAG:-latest}` so standard installs automatically track the latest stable CalVer release. Operators who explicitly pinned `DOKIMASIA_IMAGE=docker.io/rvleij/dokimasia:1` (or `DOKIMASIA_IMAGE_TAG=1`) in `.env` should switch to `:latest` (or `:2026.12.1`) before pulling.

### Added
- **Behavioral Profiling v2 (`deploy/sql/004-behavioral-profiles-v2.sql`, PR #30):**
  - **Auto-learned mailbox archetypes (`mailbox_profile` v2):** Learns each mailbox's role (`high_cold_support`, `transactional_billing`, `personal_general`, `low_volume`), ask/intent/attachment distributions, and 90-day 15m/1h arrival p95 baselines automatically from live traffic and 180-day read-only IMAP backfill (`dokimasia.tone`, `dokimasia.backfill`). Surfaces `mailbox_ask_surprise` and lowers false positives on expected cold support/billing traffic.
  - **DMARC-gated non-shared `domain_style_profile` & 90-day half-life decay (`dokimasia.conversation`):** Provides organization-level style fallback for new employees at known non-shared/non-freemail domains (`DMARC=pass`) while applying 90-day half-life exponential decay to sender/domain style weights so behavioral baselines stay fresh without resetting.
  - **Post-compromise VEC & thread-hijacking depth (`dokimasia.conversation`, `dokimasia.signals`, `dokimasia.main`):** Added `thread_dormant_revival` (revivals after >= 30 days idle or >= 3x prior turn gap with a 14-day floor, paired with an external link, attachment, or sensitive ask), `thread_partial_cc_drop` (partial removal of prior `Cc` participants alongside an ask), `thread_channel_shift`, `mature_vec_unlock` (allowing community tactic rules to fire on `mature_two_way` contacts when a novel ask, novel abused SaaS link, external attachment link, or external OCR host co-occurs), `sender_first_time_sensitive_ask`, and 6-cue `composite_behavioral_drift` routed Investigator-first (`hold_alert=True`).
  - **Offline Tesseract OCR (`eng`/`nld`/`deu`) inside the `network_mode: none` `bwrap` sandbox (`deploy/Dockerfile.extractor`, `dokimasia.attachment_worker`, `dokimasia.attachment_text`, `dokimasia.signals`, PR #30):** Extracts text, URLs/hosts, and IBANs from PNG/JPEG attachments and scanned PDFs with strict pixel/page/timeout caps; emits hard `ocr_lookalike_domain` and soft `ocr_link_host` signals, exposes OCR hosts to Investigator passive intel, and passes delimiter-sanitized transient OCR excerpts to the LLM without ever persisting raw OCR text in PostgreSQL.
  - **Linkless callback phishing (TOAD) detection (`dokimasia.features`, `dokimasia.signals`, `dokimasia/packs/tactics_community.json`, PR #30):** Detects phone-number + billing/support/cancel-charge cues across email bodies and OCR text (`callback_phishing_candidate`) with zero raw phone numbers stored in PostgreSQL.
  - **Portal observability & weekly calibration (`dokimasia.portal_pages`, `dokimasia.portal_read`, `scripts/weekly_calibration_report.py`, PR #30):** Added read-only `SECURITY BARRIER` views `portal_flood_status` and `portal_mailbox_profiles`, v2 quick-check chips on Decision Detail, an Overview urgent flood banner, mailbox archetype cards on Senders & Learning, and an aggregate-only weekly precision/false-positive calibration scorecard.
  - **Expanded 28-case offline replay benchmark (`scripts/replay_gap_suite.py`, PR #30):** Expanded from 20 to 28 deterministic regression cases (20 attacks + 8 benign controls) covering VEC, dormant revivals, partial `Cc`-drops, buried flood alerts, linkless TOAD, and OCR lookalikes.
- **Multi-signal adaptive email-bombing flood detection (`dokimasia.campaign_metadata`, `dokimasia.main`, `dokimasia.i18n`, PR #30, PR #31):**
  - Detects subscription-bombing bursts over a rolling 15-minute window (`FLOOD_SCAN_LIMIT = 500`, `mailbox_flood_state`) using **distinct non-reply, non-mature registrable sender domains**, excluding `mature_two_way` contacts and reply turns (`:r1` / `In-Reply-To` / `Re:`/`Aw:`/`Antw:`/`Sv:`) so legitimate work or life-event email bursts do not false-trigger.
  - Uses two trigger tiers: **Tier 1 (`corroborated_adaptive`)** at `max(12 | 25, 5.0 * p95)` (`12` for `low_volume`/`personal_general`, `25` for `high_cold_support`/`transactional_billing`) corroborated by cold/subscription signals (`>= max(8, 50%)` signup/newsletter/mailing-list domains), plus **Tier 2 (`extreme_multi_domain`)** safety net at `max(40, 8.0 * p95)` distinct non-reply, non-mature domains.
  - Emits 1 consolidated urgent alert per 6-hour cooldown, suppresses noisy cold-sender `level == 1` push notifications during active floods, and elevates buried security/MFA/financial alerts (`flood_buried_alert_candidate`, `hold_alert=False`) so genuine alerts are never silently `soft_clear`ed.

### Fixed
- **P0 behavioral profile anti-poisoning & closed-loop `review_valid` learning (`dokimasia.main`, `dokimasia.tone`, `dokimasia.conversation`, `dokimasia.card_intents`, PR #30):**
  - Pre-verdict `sender_infra` and style lookups run strictly read-only (`dry_run=True`); `sender_infra`, `sender_style_profile`, `domain_style_profile` (`DMARC=pass`, non-shared), and `thread_state` (`dmarc != "fail"` and no `participant_shift`) commit post-verdict only on `level == 0`, `not hard`, `verdict == "safe"`, and passing auth.
  - Non-hard `level == 1` thread turns defer via `thread_turn_snapshot` until Investigator clear or human `review_valid` approval inside the mailbox daemon writer (`dokimasia.card_intents`), preserving least-privilege isolation for `dokimasia_cards`.
- **Documentation & commercial comparison alignment (PR #29, PR #32):**
  - Updated `README.md`, `docs/architecture.md`, `docs/campaign-metadata.md`, `docs/commercial-comparison.md`, `docs/threat-model.md`, `docs/target-architecture-agent-harness.md`, `docs/flag-answers.md`, `docs/development-flow.md`, and `docs/public-release-checklist.md` to reflect Behavioral Profiling v2, offline OCR, and multi-signal adaptive flood protection.

---

## [1.0.7] — Lookalike & ING Brand Pack Fixes, Archive Trace Stability & Hardened Investigator JSON Parsing

### Fixed
- **Freemail and shared-domain false positives in `personal_domain_lookalike` (`dokimasia.signals`, `dokimasia.baseline`, PR #26):**
  - Excluded freemail (`facts["freemail"]`) and multi-tenant shared sender domains (`sender_shared`) from the `personal_domain_lookalike` vendor cousin-domain check while preserving hard `personal_display_impersonation`, curated brand `lookalike_domain`, and non-freemail/non-shared vendor lookalike detection.
  - Added `mail.microsoft` to `SHARED_SENDER_DOMAINS` so Microsoft's multi-tenant mail domain is excluded from `personal_vendor_domains` and domain-level trust aggregation.
- **Missing `ing.com` in the `ING` brand and NL taxonomy packs (`dokimasia/brands/nl.json`, `dokimasia.brand_domains`, `dokimasia/packs/taxonomy_nl.json`, PR #26):**
  - Added `ing.com` alongside `ing.nl` in the `nl` brand pack, `VERIFIED['ING']`, NL financial `kind_domain_hints`, and legacy flat-config expansion in `domain_sets()`, eliminating false `lookalike_domain` hits on authenticated `ing.com` mail while keeping ING lookalikes and DMARC-failing `ing.com` spoofs hard `suspicious`.
- **Archive trace `TypeError` when optional `review` role is absent (`dokimasia.profile_behavior`, PR #27):**
  - Defaulted missing folder roles in `trace()` to `frozenset()` instead of `()`, eliminating `TypeError: unsupported operand type(s) for &: 'tuple' and 'set'` on Archive transitions when `'review'` is omitted from `maps`.
  - Added guarded non-PII diagnostic location logging (`_safe_exc_location`) for `behavior_v1 unavailable` warnings in `start()`.

### Changed
- **Hardened Investigator step JSON parsing and malformed-JSON retry loop (`dokimasia.investigator`, PR #27):**
  - Extended `_extract_first_multi_call_tool()` to recover the first `call_tool` from consecutive fenced JSON blocks and raw/fenced JSON arrays `[call_tool, ...]` while strictly rejecting `final`, mixed `call_tool` + `final`, duplicate `final`, interleaved prose, or trailing non-JSON text (preserving fail-closed semantics).
  - Allowed up to 2 malformed-JSON format retries within step and deadline budgets, maintaining strict `user`/`assistant` role alternation with a fixed redacted placeholder, adding explicit JSON escaping guidance, and nudging `temperature` from `0.0` to `0.2` on retry turns only (preserving `temperature = "omit"` for reasoning models).

---

## [1.0.6] — Granular PDF Active-Content Inspection, Multi-Domain Trust Flows, Passive CNAME Context & Portal i18n

### Added
- **Scoped multi-domain trust flows (`deploy/sql/003-multi-domain-trust-and-cname.sql`, `dokimasia.decisions`, `dokimasia.signals`, `dokimasia.portal_pages`, `scripts/manage_trusted_domains.py`, PR #23):**
  - Added mailbox-scoped, auditable, revocable `dokimasia.trusted_link_hosts` with contextual decision choice `review_valid_link_host` (`DMARC=pass`, single unresolved `(sender_domain, href_host)` after unwrapping, strictly excluding freemail, shared-tenant hosts, shorteners, punycode, lookalikes, VT/OpenPhish hits, and high-confidence hard signals).
  - Added mailbox-scoped, symmetric, revocable `dokimasia.trusted_sister_domains` with contextual decision choice `review_valid_sister_domain`, exempting `personal_domain_lookalike`, `personal_display_impersonation`, and `link_text_mismatch` between approved symmetric domain pairs under `DMARC=pass`, plus added Nederlandse Loterij sister domains to `dokimasia/brands/nl.json` and `dokimasia/brand_domains.py`.
  - Added active `trusted_link_hosts` and `trusted_sister_domains` tables with CSRF-protected **Revoke** actions on the portal Learning tab, least-privilege `SECURITY DEFINER` RPCs, and operator CLI `scripts/manage_trusted_domains.py`.
- **Informational passive DNS CNAME context (`dokimasia.passive_intel`, `dokimasia.passive_cname_cache`, PR #23):**
  - Added pure-stdlib RFC 1035 CNAME chain resolution (`lookup_cname_chain`) with per-hop public-host validation, cycle protection, fail-open timeouts, and dedicated PostgreSQL caching, surfaced strictly as read-only evidence on decision cards and Investigator dossiers without ever lowering a rule floor.

### Changed
- **Granular structural PDF active-content inspection (`dokimasia.attachment_worker`, PR #24):**
  - Replaced raw substring checks with a string/comment-aware PDF name tokenizer decoding `#XX` hex escapes and failing closed on malformed syntax (`pdf_malformed_object`), eliminating false positives from standard embedded subset font names (`/AAAAAA+Font` matching `/AA`) and URL/string literals.
  - Added fail-closed structural `/OpenAction` validation allowing benign viewer-only explicit destination arrays (`/FitH`, `/Fit`, `/XYZ`, etc.) and flat internal `/S /GoTo` actions while rejecting active actions, `/OpenAction null`, `/Next` chains, and raw/`ObjStm` duplicate `/OpenAction` keys.
  - Added fail-closed embedded XML validation allowing bounded, well-formed, non-active `.xml` e-invoices (e.g. ZUGFeRD / Factur-X) while rejecting risky payloads, `/RF`, `/Collection`, `/FileAttachment`, `/DOS`/`/Mac`/`/Unix`, mismatched `/F` vs `/UF`, extra `/AF` aliases, raw duplicate `/EF`/`/F`/`/UF`/`/Subtype` keys, `<?xml-stylesheet?>` PIs, XInclude/XSLT/XHTML/SVG namespaces, and `javascript:`/`vbscript:`/`data:` attributes.
  - Emits granular `active_reasons` (`pdf_javascript`, `pdf_additional_action`, `pdf_launch`, `pdf_rich_media`, `pdf_xfa`, `pdf_submit_form`, `pdf_remote_goto`, `pdf_open_action_active`, `pdf_embedded_file_risky`, `pdf_malformed_object`) while also unconditionally catching `/ImportData`, `/Rendition`, and `/RichMediaExecute`.
- **Accurate learning-ineligibility receipt reasons & Investigator prompt clarity (`dokimasia.decisions`, `dokimasia.investigator`, PR #23):**
  - Valid profiles blocked from learning by a hard signal or protected contact now record `reason = 'hard_veto'` or `'protected_contact'` instead of misleading `'profile_missing'`.
  - Renamed Investigator Phase-1 prompt payload field `allowed_domains` to `queryable_domains` to clarify it is a tool-query boundary, never a trust allowlist.
- **Tier-3 documentation cleanup (`docs/tier3-cards.md`, `docs/tier3-cards-acceptance.md`, PR #18):**
  - Removed stale references to the legacy Tier-3 queue and receipt bridge retired in `v1.0.4`.

### Fixed
- **Remaining untranslated Dutch portal error pages, startup logs, and ops tick statuses (`dokimasia.card_server`, `scripts/baseline_relation_tick.py`, `scripts/tactic_learn_tick.py`, PR #22, Fixes #20, #21):**
  - Localized portal login and IBAN receipt error pages via `i18n.t(...)` and translated portal startup logs and ops tick JSON statuses to English.

---

## [1.0.5] — Verdict-First Decision, Receipt & Mail-Detail UX Redesign and Relation Context Fix

### Changed
- **Unified verdict-first portal layout across open decisions, answered receipts, and Mail Stream details (`dokimasia.decision_pages`, `dokimasia.portal_pages`, `dokimasia.i18n`):**
  - Replaced fragmented Phase 1 / legacy Phase 2 / separate AI Investigator panels with a single severity-accented **Verdict & Assessment** hero card at the top (combining AI Investigator verdict, confidence, rule floor, plain-English summary, key reasons, and compact pills for active email asks).
  - Compacted the page header (removing duplicated Subject lines, folding `Automatic handling` into an inline status badge, and adding a `Jump to your choice ↓` anchor for mobile).
  - Converted **What Dokimasia measured** into a deduplicated 2-column responsive quick-checks grid (`checks-grid`), moving internal gate plumbing out of the primary scan area and placing the compact **Run deep AI investigation** bar between quick checks and **Your choice** when no investigator run exists yet.
  - Promoted **Your choice** above collapsible native `<details>` audit drawers (**AI Investigator reasoning & evidence**, **Relationship baseline (90-day IMAP scan)**, and **Technical & classifier details**) so users can decide in ~1.5 mobile screens while preserving 100% of audit and debugging telemetry with zero new JavaScript.
  - Added full trilingual (`en`, `nl`, `de`) strings for all new portal sections and drawers.
- **Two-track release & update documentation (`docs/development-flow.md`, `docs/updating.md`):**
  - Documented the two-track model: SemVer tags (`vX.Y.Z`) advance `:latest`/`:1` for packed releases, while merges to `main` publish `:edge` and immutable attested/runtime `:sha-<40hex>` images for frequent production fixes between releases.

### Fixed
- **Double-escaped `<time>` HTML in Relationship context (`dokimasia.decision_pages._relation_context`):** Fixed `escape()` double-escaping `<time datetime="...">` tags returned by `stamp()`, hoisted shared `as of` and 90-day window timestamps to a single header line, hid disabled metrics, and collapsed zero-history first-contact baselines into a single plain-English empty-state notice.

---

## [1.0.4] — Universal Relation v2 Taxonomy, Declarative Regional Rule Packs & Legacy Tier-3 Retirement

### Added
- **Universal language-neutral 15-intent locked taxonomy (`dokimasia.taxonomy`, `dokimasia.i18n`, `deploy/sql/002-universal-taxonomy-intents.sql`, PR #17):**
  - Replaced personal/Dutch-only `INTENTS` keys (including `"vve"` and `"vliegclub"`) with 15 canonical English snake/slash keys (`invoice`, `payment_request`, `order/delivery`, `appointment`, `result/statement`, `insurance/policy`, `government/tax`, `education`, `work/recruiting`, `notification`, `newsletter/marketing`, `personal`, `housing/property`, `club/association`, `healthcare`), keeping every `shape()` signature `<= 40` chars.
  - Added deterministic `LEGACY_INTENT_MAP` and `normalize_intent()` for backward-compatible handling of historical Dutch rows, fixtures, and prior shapes (`dokimasia.flag_investigation`), plus localized `INTENTS` display labels in `en`, `nl`, and `de` across classification prompts and portal views.
  - Added idempotent SQL migration `deploy/sql/002-universal-taxonomy-intents.sql` migrating stored legacy intents and shape prefixes across `msg`, `shape_seen` (PK-collision-safe merge), `relation_msg_v2`, and `relation_corpus_item_v2`, and bumped `relation_embeddings.RECIPE` from `bge-m3:relation-form-v2.1` to `bge-m3:relation-form-v2.2` (keeping `BAAI/bge-m3`, `DIMS = 1024`).
- **Declarative regional & custom taxonomy rule packs (`dokimasia/packs/taxonomy_{global,nl,de}.json`, `dokimasia.detection_packs`, PR #17):**
  - Moved regional subject keyword rules and `contact_kind` domain hints out of core Python into declarative JSON packs (`taxonomy_global`, `taxonomy_nl`, `taxonomy_de`), stripping personal hospital/club domains from core code and built-in packs.
  - Added `[detection_packs]` `taxonomy_packs` (default `["taxonomy_global", "taxonomy_nl", "taxonomy_de"]`) and optional `custom_taxonomy_file` with strict fail-closed validation (locked intents only, no inline secrets, ReDoS-free substring/word-boundary lists only).
- **Configurable Relation v2 rate limits (`dokimasia.relation_embeddings`, PR #17):**
  - Raised the default `'label'` lane budget from `(2, 12)` to `(4, 48)` (`4/hr`, `48/day`) and added fail-closed env-var overrides `DOKIMASIA_RELATION_{LABEL,EMBED,LIVE}_LIMIT_{HOUR,DAY}` (strict ASCII integers in `1..500`, `per_hour <= per_day`).
- **Broadened zero-PII multilingual `ALLOW` vocabulary (`dokimasia.relation_facts`, `dokimasia.relation_worker`, PR #17):**
  - Expanded `ALLOW` from 26 words to a curated EN/NL/DE zero-PII set covering all 15 canonical intents while preserving pre-tokenization `[@./\]` stripping, the 120-byte embedding bound, and the 1800-byte label prompt bound (with byte-aware batch splitting in `relation_worker.process_model()`).
- **Read-only human-in-the-loop unlabeled telemetry (`dokimasia.relation_worker`, `scripts/weekly_calibration_report.py`, PR #17):**
  - Added aggregate PostgreSQL telemetry (`labeling_telemetry()`) reporting `label_state` breakdowns (`rule:*` vs `model:*` vs `unlabeled`/`pending`/`onbruikbaar`), top anonymized `(attach, listed, reply, terms)` unlabeled feature clusters (with defense-in-depth `ALLOW` filtering), and `relation_call_v2` label quota utilization. No runtime mutation of `taxonomy.INTENTS`.

### Fixed
- **Gated legacy Tier-3 auto-research and alert suppression behind `tier3_external_hook` (PR #14):** Fixed an incomplete feature gate where disabling `[features].tier3_external_hook` still allowed `auto_reason()` / `try_auto_research()` to enqueue orphaned `dokimasia.escalations` rows and suppress Trigger v2 alerts / Async Investigator `hold_phase1`.

### Changed
- **Retired obsolete legacy Tier-3 queue, cron runner, and daemon escalation writes (PR #15):** Removed `scripts/dokimasia-tier3-queue.py`, `scripts/dokimasia-tier3-receipts.py`, `dokimasia/research_ready.py`, `dokimasia/tier3_delivery.py`, and dead daemon writes to `dokimasia.escalations` now that Round-2 and on-demand deep investigations run in-process via `dokimasia.investigator_worker`. Deprecated config keys (`features.tier3_external_hook`, `[escalation.external_hook]`) remain accepted for clean upgrades, and historical PostgreSQL tables/views remain readable in the portal.

---

## [1.0.3] — Frontier Reasoning-Model Support, Uncapped Truncation Recovery & Docker Hub Mirror

### Added
- **Full reasoning-model configuration (`dokimasia.config`, `dokimasia.classify`):**
  - Added validated `reasoning_effort` (`""`, `"none"`, `"minimal"`, `"low"`, `"medium"`, `"high"`, `"xhigh"`, `"max"`), optional `temperature` (finite float in `0.0..2.0` or `"omit"` to omit the parameter from request payloads), and `max_tokens = 0` ("unlimited" — omit `max_tokens` from request payloads) to `[llm]` and `[investigator_llm]`.
  - Added shared `classify.build_chat_payload()` used uniformly by Phase-1 `call()`, `call_structured()`, Phase-2 `second_opinion()`, and Phase-2 `investigator._default_transport()`.
- **Configurable relation labeler (`dokimasia.relation_embeddings`, `dokimasia.relation_worker`):**
  - Added `DOKIMASIA_RELATION_LABEL_MODEL`, `DOKIMASIA_RELATION_LABEL_REASONING_EFFORT`, `DOKIMASIA_RELATION_LABEL_MAX_TOKENS` (default `0` = omit cap), `DOKIMASIA_RELATION_LABEL_TIMEOUT` (default `120`s), and `DOKIMASIA_RELATION_LABEL_TEMPERATURE` (default `0`, supports `"omit"`), while preserving the strict `1800`-byte `ALLOW`-only privacy boundary.
- **Multi-arch Docker Hub release mirror (PR #12):** `.github/workflows/release.yml` now mirrors identical multi-arch (`linux/amd64`, `linux/arm64`) manifests and tags from GHCR to Docker Hub (`docker.io/rvleij/dokimasia*`).
- **A2A personal-agent documentation & redacted portal screenshots (PR #9):** Documented the A2A specialist agent interface and added redacted portal UI screenshots.

### Fixed
- **Eliminated silent `[investigator_llm]` inheritance bug (`dokimasia.config.effective_investigator_llm`):** Unset `timeout`, `max_tokens`, `reasoning_effort`, and `temperature` in `[investigator_llm]` now inherit from `[llm]` instead of overriding with hardcoded `45`s / `2500` tokens, while explicit `max_tokens = 0` and `temperature = "omit"` override `[llm]` cleanly.
- **Removed artificial output-token ceilings & timeout clamps (`dokimasia.classify`, `dokimasia.main`):** Removed `TRUNCATION_CEILING = 8000` in `call()` / `call_structured()` (retrying with `max_tokens` omitted on `finish_reason == "length"`), removed the `2000`/`4000`-token and `30`s timeout clamps in `second_opinion()`, removed the `4000`-char body clamp in `dokimasia/main.py`, and routed `second_opinion()` through `effective_investigator_llm(cfg)`.
- **Investigator truncation recovery, token telemetry & expanded budgets (`dokimasia.investigator`):** Raised `HARD_MAX_STEPS` (`5 -> 10`), `InvestigatorLlmCfg.max_steps` default (`5 -> 8`), `DEFAULT_WALL_CLOCK_S` (`45.0 -> 300.0`), `DEFAULT_MAX_TOOL_CHARS` (`8000 -> 16000`), and body prompt clamp (`6000 -> 16000`). Truncated turns (`finish_reason == "length"`) now preserve `tokens_in`/`tokens_out`/`model`, retry once in-place with `max_tokens` omitted when a finite cap was set, and report distinct `error = "truncated"` instead of mislabeling as `"malformed_json"`.
- **Worker lease & stale-hold timer alignment (`dokimasia.investigator_worker`, `dokimasia.relation_worker`):** Raised `DEFAULT_LEASE_SECONDS` (`120 -> 600`) and `STALE_HELD_SECONDS` (`180 -> 900`) and dynamically floor both above configured `wall_clock_s` (`lease >= ceil(wall_clock_s) + 120`, `stale >= lease + 180`). Dynamically aligned `relation_worker.take()`'s `'label'` lane lease to `max(90, label_timeout + 60)`s so longer reasoning batches cannot lose lease ownership mid-flight.
- **Relation labeler 12% live truncation failure (`dokimasia.relation_embeddings`):** Removed the hardcoded `768` token request cap and `<= 768` completion-token assertion (raising the sanity ceiling to `65536` while keeping strict `finish_reason == "stop"` and schema validation).
- **Compose volume copy-up race & release-train verify syntax (PRs #8, #10):** Eliminated concurrent `dokimasia_state` volume copy-up `EEXIST` races with `nocopy: true` after single-owner `migrate` initialization (PR #10), and fixed multi-line inline Python syntax in host `/app` release-train verification (PR #8).

---

## [1.0.2] — Personal Impersonation Calibration & Round 2 AI Clearance

### Fixed
- **Length-aware lookalike edit-distance bounds (`dokimasia.signals.lookalike`):** Prevents short 4–5 character labels from colliding at Levenshtein distance 2 across broad personal vendor pools (e.g. unrelated 4-char domains with 50% character difference) and ignores 3-char generic vendor tokens in personal vendor checks while preserving curated brand protection (including prefix/suffix extensions).
- **Mutual-lookalike deadlock & cross-TLD sibling calibration (`dokimasia.signals`, `dokimasia.conversation`):** `lookup_identity_context()` now computes per-domain history (`sender_domain_stats`: `in_n`, `out_n`, `in_junk`, `established_days`, `has_mature_two_way`, including subdomain `in_junk`). Already-established DMARC-aligned non-shared domains (`>= 3` messages over `>= 14` days, `0` junk, or `mature_two_way`) no longer trigger false `personal_domain_lookalike` alerts against sibling TLDs, while first-time exact-SLD cross-TLD siblings floor to soft Level 1 (`review`) for Round 2 verification. Hyphen-insertion typosquats, typosquats, DMARC failures, and curated brand lookalikes remain strictly hard Level 2 (`suspicious`).
- **Established automated notification platforms (`personal_display_impersonation`):** DMARC-aligned, non-freemail, non-shared `inbound_only` notification senders with established clean history (`>= 3` messages over `>= 14` days, `0` junk — e.g. `notifications@github.com`) now floor to soft Level 1 (`review`) so Round 2 AI can inspect and clear benign actor-named notifications while still upgrading genuine abuse.
- **Deterministic Round 2 clearance contracts (`dokimasia.investigator`, `dokimasia.investigator_worker`):** Preserved `signal_codes`, `registrable_domain`, and `freemail` in serialized investigator job payloads; enforced strict impersonation/lookalike guards before `iban_verified_clear` (blocking self-IBAN bypasses) and `>= 14`-day domain alignment in Contract 2 (`org_baseline_corroboration`); added Contract 2b (`passive_domain_aged_corroboration`) requiring verified `>= 365`-day RDAP age, clean CT/VT, and valid DMARC/DNS posture before clearing soft `personal_domain_lookalike`. Hard Level 2+ and payment floors remain strictly non-lowerable.
- **Investigator multi-tool JSON step recovery (`dokimasia.investigator._parse_step_json`):** Cleanly recovers the first `call_tool` when a model emits consecutive `call_tool` JSON objects on adjacent lines (still failing closed on mixed/duplicate `final` objects) and adds a single bounded format-repair retry, eliminating spurious `malformed_json` fail-closed errors.

### Added
- **Multi-TLD verified brand entries:** Added `Amazon` (`amazon.com`, `amazon.nl`, `amazon.de`, `amazon.co.uk`, `amazon.fr`, `amazon.eu`) to `dokimasia/brands/global.json` & `VERIFIED` and `DEGIRO` (`degiro.nl`, `degiro.com`, `degiro.de`, `degiro.eu`) to `dokimasia/brands/nl.json` & `VERIFIED`.

---

## [1.0.1] — Quickstart Bootstrap & Security Hardening

### Fixed
- **First-run `config/` readability across host UIDs:** `dokimasia.init_cli` now emits mode `0755` for `config/` & `config/mailboxes/` and `0644` for secret-free TOML files (`instance.toml`, `primary.toml`), keeping `.env` strictly `0600` so UID `10001` runtime containers can read bind-mounted `/config` regardless of host UID or restrictive `umask`. Aligned manual setup (`docs/getting-started.md` Option B) and added troubleshooting entries.
- **Compose-safe `scrypt` password hashes:** `dokimasia.decision_access.hash_password()` now emits colon-delimited `scrypt:16384:8:1:<salt>:<dk>` (zero `$` characters), preventing Docker Compose `env_file` variable interpolation from silently stripping `a`–`f`-prefixed hex segments in `.env` / `DOKIMASIA_PORTAL_ENV_FILE`. `verify_password()` remains fully backward-compatible with legacy `scrypt$...` hashes; `scripts/oss_privacy_audit.py` detects both encodings.
- **Scripted `--non-interactive` portal password reveal:** `dokimasia.init_cli --non-interactive` now includes the one-time auto-generated `"portal_password"` in its JSON stdout summary when `--portal-password` is omitted (never written to files or logs).

### Added
- **Automated quickstart bootstrap verification:** Added `scripts/verify-bootstrap.sh` (testing Option A, 20 consecutive hash generations through Compose + `DOKIMASIA_PORTAL_ENV_FILE` + `docker run --env-file`, Option B, file modes, and live portal login with dummy credentials and automatic teardown) and wired it into CI (`docker-build` on `amd64` + `arm64`).

### Security & Docs (since `v1.0.0`)
- CodeQL security hardening across `taxonomy.py`, `brand_domains.py`, `card_server.py`, `ops.py`, `watchdog.py`, and `dokimasia_status.py` (PR #2).
- Clarified prebuilt GHCR pull-first workflows, `runtime` vs. `attested` images, `init_cli` container fallback, and removed direct email addresses in favor of GitHub Issues / `SECURITY.md` (PRs #1, #3, #4), plus documented expected `ops` unhealthy status during dummy-IMAP smoke tests.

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
