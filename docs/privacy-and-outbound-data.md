# Dokimasia Privacy & Outbound Data Matrix

This page lists every outbound destination Dokimasia can contact (all routed through `egress-proxy` when running in Docker Compose), what data is sent, what is excluded, and how to minimize or eliminate external transfers per mailbox.

See also: [Threat Model](threat-model.md) and [Hardening & Isolation](hardening-isolation.md).

---

## 1. Per-Destination Outbound Field Matrix

| Destination | Enabled By | Outbound Fields Sent | Excluded / Guarded |
|---|---|---|---|
| **Stage-1 Classifier (`[llm]`)** | Required *(supports OpenAI-compatible, native Anthropic Messages `/v1/messages`, or local Ollama / vLLM)* | `From`, `Reply-To`, `Return-Path`, `Subject`, auth/Rspamd summary, rule hits, bounded body (`max_body_chars`), bounded links & attachment filenames, bounded transient OCR excerpt & visible native PDF text excerpt (up to 2,000 chars when `DOKIMASIA_ATTACHMENT_EXTRACTION=1`; opt out of PDF text via `[llm].share_pdf_text = false` or `DOKIMASIA_SHARE_PDF_TEXT=0`), compact relationship counters, optional `role_description` (unless `share_role_description = false`). On Anthropic endpoints, static system prompts use ephemeral prompt caching and `temperature` is auto-omitted unless explicitly set (standard `x-api-key` Console API keys only; OAuth/subscription auth excluded). | Never sends other mailboxes' data, credentials, raw attachment binaries, Office (`docx`/`xlsx`/`pptx`) raw document text, or persisted phone numbers. Extracted PDF/OCR excerpts are strictly transient in memory and never persisted to PostgreSQL, logs, alerts, or diagnostics. `ANTHROPIC_API_KEY` stays isolated to worker containers (never exposed to `portal`, `watchdog`, or `notify`). |
| **Stage-2 Investigator (`[investigator_llm]`)** | Default on *(inherits `[llm]`; supports mixed-provider setups)* | Blinded independent handoff (`round_handoff`: `from_addr`, domains, `reply_to`, `subject`, auth, deterministic signal codes, `relationship_origin`, `distinct_threads_n`, `origin_pretext_flags`, payment counts + opaque `unverified_iban_refs: ["iban_1"]`), nonce-wrapped content, transiently re-extracted visible PDF/OCR text excerpts (when enabled and not opted out), optional `role_description` & 90-day `measured_norms` (if enabled), and bounded read-only tool outputs using opaque custom folder roles (`custom_1`..`custom_5`). | **Raw IBANs and personal custom IMAP folder names stay on-host** (`iban_1` / `custom_1` handles only). Office raw text is never sent. Cross-mailbox data is never queried. Monotonic taint latch blocks `query_web_entity` and `ask_external_agent` after any private mailbox/baseline/personal-tactic read. |
| **Official-Site IBAN Check (`web_verify`)** | Opt-in (`allow_canonical_domain_fetch = true`, `dmarc=pass` only) | Query-less HTTPS `GET` via `egress-proxy` `GET`-only broker to the sender domain's public pages (`/`, `/contact`, `/about`, `/impressum`, `/factuur`, etc.). | **Raw IBAN is never sent in URLs, queries, or headers** — Dokimasia extracts published IBANs locally and compares on-host. Never follows email links; pins public IPs per hop. |
| **Opt-in Web Search (`[web_search]`)** | Disabled by default | PII-stripped organization/domain query string (`query_web_entity`). | Strips invisible chars, emails, URLs, IBANs, and phones. Blocked (`blocked_post_private_read`) after any private read. |
| **Opt-in A2A Agents (`[a2a]`)** | Disabled by default | `entity_only` JSON by default (`domain`, `claimed_org`, `category`, `asks_for`, `signal_codes`, question). | Default mode omits sender, subject, excerpts, and IBANs; excerpt sharing requires explicit `privacy_tier = "trusted_local_excerpt"`. Blocked after any private read. |
| **Tactic Embeddings & Batch Intent Labeling (`tactic_memory`, `ops`)** | Optional (`features.tactic_memory` + embedding key; optional `DOKIMASIA_RELATION_LABEL_*` with `DOKIMASIA_RELATION_LABEL_API_FORMAT`) | PII-stripped tactic summary (`sanitize_tactic_text`, max 400 chars: emails -> `[adres]`, URLs -> `[link]`, IBANs -> `[iban]`, phones -> `[telefoon]`); optional batch intent labeling supports OpenAI-compatible and Anthropic Messages endpoints for unmatched headers only (4/hr, 48/day cap). | In Stage 2, remote embedding lookup runs only before private reads; afterwards Stage 2 uses offline PostgreSQL + community packs only. |
| **Passive Domain Intel (`RDAP`, `CT`, `DNS`, `BIMI`, `VT`)** | Built-in (`RDAP`/`CT`/`DNS`), opt-in (`VT`) | Registrable domain name only (via `egress-proxy` broker / `:5353` local DNS), including rate-paced deferred VirusTotal follow-ups (`GET /api/v3/domains/<host>`). | Never sends full URLs, paths, query strings, subjects, bodies, sender local-parts, recipients, or IBANs. BIMI queries `default._bimi.<domain>` `TXT` only (never fetches `l=`/`a=` URLs). |
| **Alerts, Digests & Scorecards** | Operator-configured (`[notifications]`, `ops`) | Aggregate / privacy-filtered cards and counts (`dokimasia/lane_source.py`). | Blocks email addresses, IBANs, amounts, raw bodies, and foreign URLs. |

---

## 2. Per-Mailbox Outbound Minimization

Suppress mailbox-level context in cloud LLM prompts per mailbox inside `config/mailboxes/<name>.toml` while keeping local presets (`strict_personal`, `balanced`, `business_ap`, `inbound_support`) active:

```toml
[mailbox_profile]
policy_preset = "strict_personal"
role_description = "Private household mailbox"
share_role_description = false   # Omit role_description from Stage-1 and Stage-2 prompts
share_measured_norms = false     # Omit 90-day measured_norms from Stage-2 prompts & baselines tool
```

For **zero third-party data transfer**, point `[llm]` and `[investigator_llm]` at local Ollama or vLLM, keep `[web_search]` and `[a2a]` disabled, and omit remote embedding keys.

---

## 3. IBAN Clearance Evidence Naming

Dokimasia separates verified from contextual IBAN clearances across traces, outbox actions, portal pills, and diagnostics:

- **`iban_verified_clear`** (`iban_trust_level = "verified"`): Exact IBAN matched an IBAN published on the DMARC-authenticated sender domain's official HTTPS website (`iban_website_proof_verified`).
- **`iban_observed_clear`** (`iban_trust_level = "observed"`): Contextual first-time or continuity clearance (`iban_context_logical_clear`) creating an immutable `observed` baseline pending one-click portal *Verify* or *Revoke*.
