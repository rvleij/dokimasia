# Dokimasia Privacy & Outbound Data Matrix

This document inventories every outbound network destination Dokimasia can contact, the exact fields transmitted to each destination, what is **never** sent, and how operators can minimize or eliminate third-party data transfer per mailbox.

See also: [Threat Model](threat-model.md) and [Architecture](architecture.md).

---

## 1. Per-Destination Outbound Field Matrix

| Destination | Enabled By | Exact Outbound Fields | Explicitly Excluded / Guarded |
|---|---|---|---|
| **Stage-1 Classifier (`[llm]`)** | Required (supports local Ollama / vLLM for zero cloud egress) | Sender/recipient headers (`From`, `Reply-To`, `Return-Path`, `Subject`), SPF/DKIM/DMARC & Rspamd summary, deterministic rule hits, bounded body text (up to `max_body_chars`), bounded link list & attachment filenames, bounded OCR excerpt (when attachments profile enabled), compact sender/thread relationship counters, optional `[mailbox_profile].role_description` (unless `share_role_description = false`). | Never sends other mailboxes' data, credentials, raw attachment binaries, or raw phone-number persistence. |
| **Stage-2 Investigator (`[investigator_llm]`)** | Default on (inherits `[llm]`; supports local Ollama / vLLM) | Compact Phase-1 dossier (`from_addr`, `from_domain`, `registrable_domain`, `reply_to`, `return_path_domain`, `subject`, auth summary, Stage-1 verdict/floor/signal codes, `doubt_reasons`, `relationship_origin`, `distinct_threads_n`, `origin_pretext_flags`, `payment` counts + opaque `unverified_iban_refs: ["iban_1"]`), nonce-wrapped body/links/attachments/OCR excerpt, optional `[mailbox_profile].role_description` (omitted when `share_role_description = false`) & 90-day `measured_norms` (omitted when `share_measured_norms = false`), and bounded read-only tool replies (`get_thread_history`, `get_sender_history`, `get_org_peer_history`, `search_mailbox_body`, `get_baselines_and_payments`, `get_passive_domain_intel`, `search_tactic_memory`). | **Raw IBANs are never placed in `payment` metadata or tool arguments/responses** (opaque handles `iban_1` are resolved strictly locally in Python). Cross-mailbox data is never queried or returned. Monotonic taint latch blocks free-form external tools (`query_web_entity`, `ask_external_agent`) after any private mailbox/baseline/personal-tactic read. |
| **Official-Website IBAN Verification (`web_verify`)** | Opt-in (`[web_search].allow_canonical_domain_fetch = true`, DMARC `pass` only) | Query-less HTTPS `GET` to the authenticated sender domain's public pages (`/`, `/contact`, `/over-ons`, `/about`, `/impressum`, `/legal`, `/betalen`, `/factuur`, etc.). | **Raw IBAN is NEVER sent in the URL, query string, or HTTP headers** — Dokimasia fetches the public page, extracts all published IBANs locally, and compares them locally against the email's IBAN. Never follows links from the email body; blocks private/loopback/metadata IPs and pins TCP/TLS against DNS rebinding. |
| **Opt-in Web Search (`[web_search]`)** | Disabled by default | PII-stripped organization/domain reputation query string (`query_web_entity`). | Strips invisible characters, email addresses, URLs, IBANs, and phone numbers. Deterministically blocked (`blocked_post_private_read`) once any private mailbox/baseline/personal-tactic tool has run. |
| **Opt-in External A2A Agents (`[a2a]`)** | Disabled by default | Entity-only JSON payload by default (`domain`, `claimed_org`, `category`, `asks_for`, `signal_codes`, concise question). | Default mode omits sender addresses, subjects, excerpts, and IBANs; excerpt sharing requires explicit opt-in (`share_excerpt = true`). Deterministically blocked after any private mailbox/baseline/personal-tactic read. |
| **Tactic Memory Embeddings (`tactic_memory`)** | Optional (`features.tactic_memory` + embedding key) | PII-stripped behavioral tactic summary (`sanitize_tactic_text`, max 400 chars: email addresses -> `[adres]`, URLs -> `[link]`, IBANs -> `[iban]`, phones -> `[telefoon]`). | In Stage 2 (`search_tactic_memory`), remote embedding lookup runs **only before** private mailbox reads; once private context has been read, Stage 2 automatically switches to strictly offline local PostgreSQL + declarative community tactic pack matching (zero HTTP egress). |
| **Passive Domain Intel (`RDAP`, `CT`, `DNS`, `BIMI`, `VT`)** | Built-in (RDAP/CT/DNS), opt-in (`VT` key) | Registrable domain name only (from `queryable_domains` extracted from the message). | Never sends email subjects, bodies, sender local-parts, recipient addresses, or IBANs. BIMI queries `default._bimi.<domain>` `TXT` only and never fetches `l=`/`a=` URLs. |
| **Push Alerts, Digests & Calibration Reports** | Operator-configured (`[notifications]`, `ops`) | Strictly aggregate / privacy-filtered notification cards and summary counts (`dokimasia/lane_source.py`). | Blocks raw email addresses, IBANs, currency values, raw body snippets, and foreign URLs. |

---

## 2. Per-Mailbox Outbound Minimization Controls

Operators using cloud LLM providers can suppress mailbox-level context fields per mailbox in `config/mailboxes/<name>.toml` while keeping local policy presets (`strict_personal`, `balanced`, `business_ap`, `inbound_support`) active:

```toml
[mailbox_profile]
policy_preset = "strict_personal"
role_description = "Private household mailbox"
share_role_description = false   # Omit role_description from Stage-1 and Stage-2 LLM prompts
share_measured_norms = false     # Omit 90-day measured_norms from Stage-2 prompts & get_baselines_and_payments
```

For deployments requiring **zero third-party data transfer**, point `[llm]` and `[investigator_llm]` at a self-hosted local OpenAI-compatible server (e.g. Ollama or vLLM), leave `[web_search]` and `[a2a]` disabled (default), and omit remote embedding keys (Stage-2 `search_tactic_memory` continues working offline against local PostgreSQL and built-in community tactic packs).

---

## 3. IBAN Clearance Evidence Naming

Dokimasia strictly separates independently verified IBAN clearances from contextual observed clearances across audit traces (`investigator_trace.contract_outcome`), outbox actions (`investigator_outbox.outcome`), decision evidence (`iban_trust_level`), portal UI pills, and diagnostics exports:

- **`iban_verified_clear`** (`iban_trust_level = "verified"`): Reserved exclusively for independent deterministic verification (e.g., `iban_website_proof_verified` — the exact extracted IBAN matched an IBAN published on the DMARC-authenticated sender domain's official HTTPS website).
- **`iban_observed_clear`** (`iban_trust_level = "observed"`): Contextual first-time or observed-continuity clearance (`iban_context_logical_clear`) establishing an immutable `observed` baseline anchor pending one-click human promotion to `verified` (or revocation) in the portal.
