# Dokimasia Threat Model

This document summarizes the threats Dokimasia mitigates, its trust boundaries, and residual risks when self-hosting.

---

## 1. Assets Protected

- **User attention & financial safety:** Phishing, credential theft, Business Email Compromise (BEC), invoice/IBAN swaps, and multi-turn social engineering.
- **Mailbox integrity & privacy:** Preserving `\Seen` unread state, human-set flags, and preventing silent deletion or unauthorized replies.
- **Secrets & credentials:** IMAP app passwords, PostgreSQL role credentials, LLM keys, signing secrets, and portal login hashes.
- **Multi-user boundaries:** Keeping mailboxes, baselines, alerts, and portal views isolated per user.

---

## 2. Threats & Mitigations

| Threat | How Dokimasia Mitigates It |
|---|---|
| **Excessive work / resource exhaustion** | [Intake limits](architecture.md#intake-limits-and-inspection-coverage) bound message size (64 MiB), MIME depth/parts, decoded text, and link extraction, with separate sandbox budgets for documents and OCR. Incomplete inspections surface explicit coverage notices. |
| **Malformed LLM replies** | Responses are size-bounded and strictly schema-validated; deterministic safety rules govern mailbox actions and lowering requirements independently of model output. |
| **Prompt injection in untrusted mail** | Stage 1 has zero tools, strict JSON schema checks, and non-overridable safety floors. Stage 2 wraps bodies, links, attachments, search snippets, and tool replies in randomized per-run delimiters. The Investigator can escalate at `>= 0.75` confidence, can never weaken hard invariants or compound vetoes, and can clear soft warnings only with `>= 0.85` confidence and affirmative tool grounding. |
| **IBAN hijacking & baseline poisoning** | Passive footer/newsletter IBANs stay quiet. First-time invoices clear automatically as `observed` only under passing DKIM + DMARC (or local submission), non-young domain age, zero risk signals, and positive corroboration (`strict_personal` requires prior outbound correspondence). Manual portal anchoring (`013`) accepts aligned DKIM with `dmarc != fail`. Any different IBAN or `revoked` sender stays locked for human review. |
| **Spoofed auth headers or shared domains** | Only `Authentication-Results` stamped by your configured `authserv_id` are trusted. `[skip_review].addresses` requires `smtp.auth=`. Unified `features.classify_shared_host()` excludes shared consumer/ISP mail providers (`gmail.com`, `t-online.de`, etc.), multi-tenant suffixes (`pages.dev`, `blob.core.windows.net`, `onmicrosoft.com`), abused-SaaS hosts, and URL shorteners from private own-domain trust, RDAP/CT aged-domain proofs, and canonical website IBAN verification. |
| **Malicious attachments & OCR lures** | With `--profile attachments`, PDF, QR, offline Tesseract OCR (`eng`/`nld`/`deu`/`fra`), SVG, ICS, and Office XML inspection runs in a `network_mode: none`, non-root, read-only container with `bubblewrap` and `seccomp-extractor.json`. Active payloads, PDF/OCR prompt injections, and OCR lookalikes trigger hard warnings; transient visible native PDF text and OCR excerpts stay strictly in memory and are never stored in PostgreSQL (raw Office document text is never sent to AI models). |
| **Post-compromise vendor hijack & thread takeover** | Baselines watch for partial `Cc`/recipient drops, dormant-thread revivals, channel switches, first-time sensitive asks on mature contacts, and combined subtle drift cues (investigated quietly before alerting). |
| **Baseline poisoning by spoofed/suspicious mail** | Pre-verdict lookups stay read-only. Sender, org (DMARC-passing non-shared domains), and thread baselines update only after clean safe delivery or explicit human confirmation. |
| **Email-bombing floods & callback phishing** | Adaptive 15-minute flood detection tracks distinct non-reply, non-mature sender domains (requiring bulk/signup corroboration unless extreme; bypassed during catch-up), consolidates alerts on a 6-hour cooldown, and immediately elevates buried MFA/security/bank alerts. Callback lures are flagged across body + OCR without storing raw phone numbers. |
| **SSRF & tracking beacons in web lookup** | Opt-in web search strips emails, URLs, IBANs, and phones before querying and never visits email links. Official-site IBAN checks (`dmarc=pass` only) use query-less HTTPS on the sender's own domain, pin validated public IPs per hop, and block private/loopback/metadata IPs. Advisory BIMI checks query `default._bimi.<domain>` TXT only. |
| **Post-reply exposure & outbound ATO** | Read-only `Sent` Watch alerts immediately if you reply to a flagged thread (live or retroactively) and flags unusual outbound domain bursts without polluting contacts. |
| **Community pack regex/supply-chain abuse** | Declarative packs undergo strict schema, path (rejecting host-absolute paths, traversal, symlinks, hidden files, and reserved files), public-suffix, and safe substring checks; custom packs live under `config/custom/` mounted read-only on `dokimasia`/`admin` only (and scoped per mailbox under `compose.isolated.yaml`), custom brand packs cannot weaken built-in exclusive domains or assert arbitrary `.tld` suffixes, and custom tactic packs cap at `review` severity. |
| **External A2A data leaks** | Disabled by default per mailbox; defaults to `entity_only` (zero PII) unless `trusted_local_excerpt` is explicitly enabled. Responses are delimiter-wrapped and advisory only. |
| **Portal forgery & unauthorized actions** | Portal runs under restricted `dokimasia_cards` (views + RPCs only — including `036` narrow overview views with zero access to `public_threat_url_hash`, zero IMAP access). State-changing routes require `POST`, strict `Origin`, signed CSRF tokens, and per-mailbox access checks. |
| **Reverse-proxy header spoofing & brute force** | `tailscale` and `forward_auth` fail closed unless the peer IP matches `trusted_proxy_ips` (and optional mTLS cert). `local_single_user` enforces loopback + Host checks and rejects proxy headers. `basic_session` uses constant-time `scrypt` checks and per-IP rate limiting. |
| **Accidental deletion or flag loss** | `BODY.PEEK[]` never sets `\Seen`. Human `\Flagged` is never overwritten; automated changes require Dokimasia ownership proof (IMAP keywords or DB ledger proof on Gmail). Quarantine moves verify `Message-ID` before `UID EXPUNGE` (or guarded fallback), handle malformed headers via unbound IMAP identity/hash isolation, apply red flags and `Dokimasia-Phishing` labels via a durable RLS-protected retry queue (`032`), and never auto-move to `Junk`. Folder-move monitoring (`Junk`/`Archive`) peeks headers only and marks automated/bursty archive moves as observation-only without trust credit. |
| **PII leaks in alerts or config** | Push notices, quiet-hours summaries, digests, and calibration reports pass aggregate-only PII filters (`dokimasia/lane_source.py`). Config loaders reject inline secrets fail-closed. |
| **Container compromise, egress pivoting & cross-mailbox DB read** | Runtime containers run non-root (`10001`), read-only, `cap_drop: [ALL]`, `deploy/seccomp-app.json`, zero DB owner creds, zero Docker socket (except opt-in secret-free `admin`), and IMAP-free `ops`. LLM secrets including `ANTHROPIC_API_KEY` stay isolated to workers (never exposed to `portal`, `watchdog`, or `notify`). Outbound traffic goes through per-role `egress-proxy` + bounded `:5353` DNS (zero DoH). PG17 `RESTRICTIVE` RLS (`028`, `030`, `032`) + optional per-mailbox containers isolate Mailbox A from Mailbox B (including mailbox-scoped brand candidate approvals). Exact URL threat matching (`035`) stores only SHA-256 digests + hostnames (`dokimasia_ops` RW, worker/backup `SELECT`, zero privileges for `dokimasia_cards`/`dokimasia_monitor`) with automatic TTL expiry and >30d inactive pruning. See [Hardening & Isolation](hardening-isolation.md). |
| **Forged or partial mailbox recovery** | Resuming paused mailboxes requires `MANAGE_WRITES`, `Origin`, CSRF, and an expiring HMAC review bound to every unacknowledged action ID and state, rechecked under the mailbox lock (`profile_action_receipt_resolution`). |

---

## 3. Trust Boundaries

1. **Untrusted input:** All email headers (except your configured `authserv_id` `Authentication-Results`), bodies, HTML, attachments, OCR text, web snippets, and A2A replies.
2. **External LLM & optional enrichment APIs:** Supports OpenAI-compatible Chat Completions and native Anthropic Messages API (`POST /v1/messages` with standard `x-api-key` Console API keys only; OAuth/subscription auth excluded). Sends bounded metadata, links, body text (`max_body_chars`), and — when attachment extraction is enabled — bounded transient OCR snippets and visible native PDF text excerpts (opt out of PDF text via `[llm].share_pdf_text = false` or `DOKIMASIA_SHARE_PDF_TEXT=0`; raw Office text is never sent), replacing unverified IBANs with opaque handles (`iban_1`) and honoring `share_role_description` / `share_measured_norms`. See [Privacy & Outbound Data Matrix](privacy-and-outbound-data.md). Run local Ollama/vLLM with web search and A2A disabled for zero third-party transfer.
3. **Database & host:** PostgreSQL stores compact baselines, receipts, SHA-256 threat URL hashes (zero raw feed URLs), and investigation notes (**zero raw email bodies, raw phone numbers, extracted PDF text, or raw OCR text**). Protect host access, `.env` (`0600`), and `dokimasia_admin_backups` (`0700`).
4. **IMAP credentials:** Zero SMTP code exists. Use **IMAP-only** app passwords where supported (Mailcow, Fastmail); on Gmail App Passwords, `.env` permissions and Dokimasia's IMAP-only codebase enforce read/flag/quarantine-only behavior.
5. **Optional `admin` Docker controller (`--profile operator` / `deploy/compose.auto-update.yaml`):** Sole container mounting `/var/run/docker.sock` (host-root equivalent), holding zero app secrets. Default `compose.yaml` and `mode = "notify_only"` never mount the Docker socket.

---

## 4. Non-Goals

- Not a replacement for MTA-level SPF/DKIM/DMARC enforcement, antivirus, or Rspamd/provider spam filtering.
- Does not decrypt PGP or S/MIME mail.
- Does not defend against a compromised IMAP server or compromised host root account.
