# Dokimasia Architecture

Dokimasia is a self-hosted, conversation-aware email security agent harness sitting beside any standard IMAP mailbox. It combines **deterministic security checks**, **per-mailbox conversation/identity/style profiles**, **local threat intelligence**, a **fast Phase-1 LLM triage**, and an **async multi-step Investigator worker** — backed by **PostgreSQL + pgvector** (with zero raw email bodies stored in the database).

---

## 1. Core Architectural Guardrails

Every component enforces five hard boundaries:

1. **Single writer per mailbox:** Each configured mailbox runs in its own isolated daemon subprocess (`dokimasia.runner` → `dokimasia.main`) with its own IMAP connection. The web portal (`dokimasia.card_server`), scheduler (`dokimasia.ops`), background Investigator worker (`dokimasia.investigator_worker`), and historical backfill (`dokimasia.backfill`) never open write IMAP connections; mutations are enqueued into durable PostgreSQL outboxes (`card_action`, `investigator_outbox`, `profile_action_outbox`) and executed by that mailbox's daemon with `CONDSTORE` guards.
2. **IMAP-only, non-destructive mutations:** Dokimasia contains no SMTP client. All reads (inbox polling, thread/Sent context lookups, 180-day backfill, and `Sent` Watch) use read-only `EXAMINE` + `BODY.PEEK[]` (never sets `\Seen`), human-set `\Flagged` markers are never overwritten, and moves to `AI Quarantine` (or a configured `[folders].review` folder such as legacy `AI Reviewed`) verify the destination `Message-ID` before guarded `EXPUNGE`. Automatic decisions never route to `Junk`.
3. **Monotonic severity floor & deterministic evidence contracts (`final = max(model_verdict, rule_floor)`):** Deterministic rules, hidden-HTML/prompt-injection checks, and payment/IBAN checks (`dokimasia/signals.py`, `dokimasia/bills.py`) set a floor that LLM output alone cannot lower. Hard cryptographic/IOC/active-content floors and `payment.changed` floors are strictly non-lowerable; soft/behavioral or legitimately *new* (unanchored) IBAN flags can only be cleared when Python code (`investigator.verify_evidence_contract`) deterministically verifies provenance (e.g., `Sent` solicitation, DMARC-aligned org baseline, or exact normalized IBAN fetched over HTTPS from the authenticated sender's DMARC-aligned domain).
4. **Least-privilege database separation:** Daemons and `ops` use the writer PostgreSQL role; the web portal connects strictly under the restricted `dokimasia_cards` role (`DOKIMASIA_CARDS_PGPASSWORD` / `DOKIMASIA_CARDS_DSN`) via `SECURITY BARRIER` views and `SECURITY DEFINER` RPCs with per-mailbox ACL checks and no fallback to writer credentials.
5. **No untrusted link fetching or `Trash`/`Junk` scanning:** Dokimasia never clicks or follows URLs from untrusted emails. External enrichment is either passive domain-only (`passive_intel.py`: cached RDAP/DNS/CT + optional VT) or opt-in SSRF/DNS-rebinding-hardened (`web_verify.py`: Search APIs + canonical HTTPS pages on authenticated sender domains only, blocking all RFC1918/loopback/link-local/metadata IPs). Historical IMAP reads strictly refuse `Trash` and `Junk`.

---

## 2. Runtime Topology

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
    PG[("postgres\npgvector/pgvector:pg17\n(001–003 SQL migrations)")]
    Migrate["migrate (one-shot)\ndokimasia.migrate\nroles + SQL migrations"]
    Runner["dokimasia (dokimasia.runner)\n1 isolated subprocess per mailbox\n(Phase-1 Intake + Async Investigator + Sent Watch)"]
    Ops["ops (dokimasia.ops)\nsocketless scheduler: notices, digest,\nbaselines, 180d profile backfill, feeds, calibration"]
    Portal["portal (dokimasia.card_server)\n127.0.0.1:8793\nrole: dokimasia_cards"]
    Extractor["Optional (--profile attachments):\nattachment-extractor\nnetwork_mode: none + bwrap + seccomp"]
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
| `migrate` *(one-shot)* | `python -m dokimasia.migrate` | Owner (`PG*`) | `read_only`, `cap_drop: ALL`, `no-new-privileges`; bootstraps `dokimasia_cards` / `dokimasia_research_ready` roles and applies `deploy/sql/001-baseline.sql` through `003-multi-domain-trust-and-cname.sql` (+ future `004+` migrations) |
| `dokimasia` | `python -m dokimasia.runner` | Writer (`PG*`) | `read_only`, `cap_drop: ALL`, `no-new-privileges`, IMAP-only credentials |
| `ops` | `python -m dokimasia.ops` | Writer (`PG*`) | `read_only`, `cap_drop: ALL`, `no-new-privileges`, **no Docker socket** |
| `portal` | `python -m dokimasia.card_server` | Least-privilege (`dokimasia_cards`) | Loopback `127.0.0.1:8793`, `read_only`, `cap_drop: ALL`, no IMAP access |
| `attachment-extractor` *(profile: `attachments`)* | `dokimasia.attachment_server` | None | `network_mode: none`, inner `bubblewrap`, non-root `10001`, custom seccomp, `pids_limit: 32`, `512m` RAM |
| `watchdog` / `status` *(profile: `operator`)* | `dokimasia.watchdog`, `scripts/dokimasia_status.py` | Read-only probes | Opt-in attested image with Docker socket `:ro` |

---

## 3. Mail Processing Pipeline

### Phase 1 — Fast Intake (< 2s)
For each new UID arriving in `INBOX`:

1. **Authenticated self-mail skip (`[skip_review].addresses`):** Skips internal monitoring/system mail **only** when the local edge stamped `smtp.auth=` matching the sender — never `From:` alone.
2. **Deterministic Signals, Multi-Domain Trust & Declarative Packs (`dokimasia/signals.py`, `dokimasia/detection_packs.py`, `dokimasia/taxonomy.py`):**
   - Evaluates `Authentication-Results` (strict exact match on `[imap].authserv_id`), optional `X-Spamd-Result`, split brand domain packs (`dokimasia/brands/`), declarative SaaS-abuse, ReDoS-free community tactic, and regional taxonomy packs (`dokimasia/packs/`), length-aware lookalike/punycode domains, link-text mismatches (honoring DMARC-aligned mailbox-scoped revocable `trusted_link_hosts` and symmetric `trusted_sister_domains` from `003-multi-domain-trust-and-cname.sql`), shortened links, hidden-HTML / zero-width / prompt-injection directives, risky attachments, and local pull-only threat feeds (disposable domains, OpenPhish hosts in `dokimasia/public_intel.py`).
   - Emits canonical language-independent `signal_codes` alongside localized human-readable evidence.
3. **Conversation, Identity, Style, Campaign & Payment Profiles (`dokimasia/conversation.py`, `dokimasia/baseline.py`, `dokimasia/tone.py`, `dokimasia/bills.py`, `dokimasia/campaign_metadata.py`):**
   - Uses per-mailbox `contact_identity_graph`, `sender_style_profile`, `thread_state`, `mailbox_profile`, and the universal 15-intent Relation v2 taxonomy (`002-universal-taxonomy-intents.sql`, auto-populated via live traffic and resumable 180-day `Sent`/`INBOX`/`Archive` backfill in `dokimasia/backfill.py`) to detect personal display-name impersonation, personal vendor cousin-domain lookalikes, `Cc`-drop / mid-thread `Reply-To` shifts, relationship maturity tiers (`cold`, `inbound_only`, `fresh_two_way`, `mature_two_way`, `dormant`), 4-language/DKIM/relay/style drift, unexpected payee/IBAN changes, and privacy-preserving metadata campaign/arrival anomalies.
4. **Optional Deep Offline Attachment Sandbox (`dokimasia/attachment_channel.py`, `dokimasia/attachment_worker.py`):**
   - Performs granular structural PDF active-content inspection (string/comment-aware `#XX` name tokenizer, fail-closed `/OpenAction` viewer-destination allowlist vs. active triggers, fail-closed ZUGFeRD/Factur-X XML e-invoice allowlist vs. risky embedded payloads), and extracts PDF text, QR code URLs, PDF URI annotations, PNG/JPEG QR codes, `.svg` scripts/event-handlers/`<foreignObject>`/links, `.ics` external links, and Office Open XML (`docx`/`xlsx`/`pptx`) text + remote templates (`active_content` hard floor) vs. external hyperlinks (`external_resource`) inside the `network_mode: none` + `bubblewrap` sandbox (strictly bounded by `MAX_XML_NODES = 10_000`).
5. **Fast LLM Triage & Policy (`dokimasia/classify.py`, `dokimasia/policy.py`, `dokimasia/actions.py`):**
   - Single JSON-schema-validated LLM call on `[llm]` (localized via `dokimasia/i18n/`, supporting frontier reasoning-model options `reasoning_effort`, `temperature = "omit"`, and uncapped `max_tokens = 0`), plus optional Phase-2 AI second opinion.
   - Computes `final = max(model_verdict, rule_floor)`. High-risk hits receive immediate flag/move protection in `INBOX` using auto-detected `PERMANENTFLAGS` (Apple Mail `$MailFlagBit*` color flags + `$Dokimasia*` ownership keywords + optional Thunderbird `$label1/$label2/$label4` tags, falling back cleanly to `\Flagged` on Gmail).

### Phase 2 — Doubt/Pivot Gate & Async Investigator (`dokimasia/investigator.py`, `dokimasia/investigator_worker.py`)
Messages matching the **Doubt/Pivot Gate** (~5–15% of traffic: soft flags, low-confidence `safe < 0.85`, or behavioral/impersonation/cloud-link/off-channel/IBAN pivots) enqueue a durable job in `dokimasia.investigator_job`:

- Runs in a bounded background worker loop (`max_steps` default 8 / hard cap 10, `wall_clock_s` default 300s) using `[investigator_llm]` (inheriting from `[llm]` when unset, with truncation recovery and hardened malformed-JSON retry).
- **9-tool read-only tool belt:**
  - `imap_context.py` (4 tools): `get_thread_history`, `get_sender_history`, `get_org_peer_history`, and `search_mailbox_body` (bounded `EXAMINE`/`BODY.PEEK[]` across `INBOX`, `Archive`, and `Sent`, wrapped in randomized per-run untrusted delimiters; refuses `Trash`/`Junk`).
  - PostgreSQL context (1 tool): `get_baselines_and_payments` (contact graph, style profile, payment anchors, and tactic memory).
  - `passive_intel.py` (1 tool): `get_passive_domain_intel` (cached RDAP + DNS `MX`/`SPF`/`DMARC` + CT-log age posture, complemented by passive RFC 1035 DNS CNAME chain lookup cached in `dokimasia.passive_cname_cache`).
  - `web_verify.py` *(opt-in, 2 tools)*: `query_web_entity` (`searxng`, `brave`, `tavily`) and `verify_sender_website_iban` (SSRF/DNS-rebinding-hardened `_PinnedHTTPSConnection` canonical HTTPS IBAN provenance check requiring aligned `dmarc == "pass"` and zero unread payment attachments or bill warnings).
  - `a2a_client.py` *(opt-in per mailbox, 1 tool)*: `ask_external_agent` (JSON-RPC 2.0 `SendMessage` calls to a mailbox owner's **personal agent** or external specialist agent for real-world case context, with `entity_only` zero-PII default or opt-in `trusted_local_excerpt`; strictly advisory-only — see [**A2A Personal & Specialist Agents**](a2a-agents.md)).
- **Deterministic Evidence Contract & Single-Writer Outbox:** `verify_evidence_contract()` enforces non-lowerable hard and `payment.changed` floors plus provenance checks (including Contract 2b `>= 365`-day aged-domain corroboration for soft sibling lookalikes), logs every trace in `dokimasia.investigator_trace`, and enqueues `CONDSTORE`-guarded actions in `dokimasia.investigator_outbox` drained by the mailbox daemon (`dokimasia.main`).

### Outbound `Sent` Watch (`dokimasia/sent_watch.py`)
On each poll cycle (when `features.sent_watch = true`), the mailbox daemon performs a read-only `EXAMINE` + header-only `BODY.PEEK` check on `Sent`:
- Fires urgent **`replied_to_phishing`** alerts if the user replied to a flagged thread — both immediately on forward replies and retroactively when the Investigator or clawback later upgrades a thread.
- Detects **`outbound_ato_burst`** anomalies against a 7-day baseline (6-hour cooldown).
- Never promotes flagged phishing-reply recipients or ATO-burst targets into `contact_identity_graph`.

---

## 4. Portal, Notifications & Trilingual Localization

- **Portal Views (`dokimasia/card_server.py`, `dokimasia/decision_pages.py`, `dokimasia/portal_pages.py`):** Unified verdict-first layout across **Overview**, **Mail Stream**, **Investigated** (query route `/?weergave=onderzocht` — Investigator traces, quiet clears, `Sent` Watch alerts, and CSRF + per-receipt ACL-protected 1-click IBAN anchor pinning via `POST /iban-receipts/<id>`), **Senders & Learning** (including CSRF-protected revocation of `trusted_link_hosts` and `trusted_sister_domains`), and **Statistics** (plus operator-gated **Status**).
- **Authentication (`dokimasia/decision_access.py`):** Fail-closed `IdentityProvider` abstraction supporting `tailscale`, `basic_session` (`scrypt` + HMAC cookies), `forward_auth` (pinned proxy IP/mTLS + header), `local_single_user`, and `disabled`.
- **Notifications & Quiet Hours (`dokimasia/notify/`, `dokimasia/decision_notices.py`):** Pluggable stdlib-only backends (`ntfy`, `webhook`, `telegram`, `matrix`, `none`) enforcing idempotent transaction keys, per-recipient routing and severity thresholds, configurable quiet hours with overnight summary batching ([`docs/decision-quiet-hours.md`](decision-quiet-hours.md)), `ROUTES` / `operator_only` privacy isolation, and strict aggregate-only PII filters in `dokimasia/ops.py`.
- **Trilingual Localization (`dokimasia/i18n/`):** Central `en` (default), `nl`, and `de` catalogs driving portal pages, decision notices, `Sent` Watch alerts, daily digests, weekly calibration scorecards, and LLM prompts, paired with split regional brand packs (`dokimasia/brands/`), detection & taxonomy packs (`dokimasia/packs/`), and tactic packs (`deploy/tactics/`).
