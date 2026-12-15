# Dokimasia Threat Model

This document outlines the threats Dokimasia mitigates, the trust boundaries between components, and the residual risks operators should consider when self-hosting.

---

## 1. Assets Protected

- **User attention & financial safety:** Defending against phishing, credential theft, Business Email Compromise (BEC), invoice/IBAN manipulation, and multi-turn social engineering.
- **Mailbox integrity & privacy:** Preserving unread state (`\Seen`), protecting human-set flags, and preventing silent message deletion or unauthorized replies.
- **Credentials & secrets:** IMAP app passwords, PostgreSQL credentials, LLM API keys, signing secrets, and portal login hashes.
- **Multi-user privacy boundaries:** Ensuring one user's mailbox messages, baselines, and alerts never leak to another portal user or shared notification channel.

---

## 2. Threats & Mitigations

| Threat | How Dokimasia Mitigates It |
|---|---|
| **Prompt injection inside untrusted email** | Fast intake triage has zero tools and requires strictly schema-validated JSON output alongside deterministic severity floors (`final = max(model_verdict, rule_floor)`). During deeper background investigation, untrusted email bodies, links, attachments, IMAP search snippets, and external tool replies are isolated inside randomized per-run delimiters, while **deterministic safeguards** retain sole authority over downgrading alerts: AI analysis can escalate risk (`>= 0.75` confidence), can never clear hard security or changed-IBAN warnings, and can clear soft or unanchored new-IBAN warnings only when deterministic code verifies corroborating evidence (a prior matching request in `Sent`, an established organization baseline, or an exact IBAN match on the authenticated sender's official HTTPS site). |
| **Spoofed `Authentication-Results`, `From:` headers, or shared domains** | Only `Authentication-Results` headers stamped by your exact configured receiving host (`[imap].authserv_id`) are trusted. `[skip_review].addresses` requires authenticated edge submission (`smtp.auth=`), never `From:` alone. Shared consumer domains (`gmail.com`, `googlemail.com`, etc.) never acquire private own-domain trust, preventing strangers on the same consumer provider from bypassing first-contact, hidden-HTML, impersonation, or escalation checks. |
| **Malicious PDF / SVG / ICS / Office / image attachments & OCR lures** | With `--profile attachments` enabled, PDF parsing, QR code decoding, **offline Tesseract OCR (`eng`/`nld`/`deu`)** on PNG/JPEG images and scanned PDFs, SVG script/link scanning, ICS invite link checks, and Office Open XML remote-template/hyperlink inspection execute inside a dedicated offline container (`network_mode: none`, non-root, read-only, `bubblewrap`, custom seccomp, strict CPU/memory/PID/XML/OCR limits) with zero DB, host, or IMAP access. Active payloads (PDF scripts/actions, SVG scripts, Office remote templates or macros) and OCR lookalike domains trigger non-lowerable hard warnings; extracted OCR text snippets stay bounded and transient for immediate triage and are **never persisted in PostgreSQL**. |
| **Post-compromise Vendor Email Compromise (VEC) & thread hijacking** | Conversation and behavioral baselines monitor established threads for full or partial `Cc` drops, dormant-thread revivals, sudden channel switches, first-time sensitive requests on mature two-way senders, community lure matches on known contacts, and combined subtle drift cues (routed silently to deep investigation before alerting). Hard warnings and changed IBANs remain strictly non-lowerable. |
| **Baseline poisoning by spoofed or suspicious mail** | Pre-verdict lookups stay strictly read-only. Sender infrastructure, writing style, domain norms (requiring passing DMARC and non-shared domains), and conversation state commit only after an authenticated email passes cleanly as safe without participant shifts. Uncertain thread turns wait in a temporary snapshot until investigation clears them or you explicitly mark the email legitimate in the portal. |
| **Email-bombing floods & linkless callback phishing (TOAD)** | Adaptive flood detection tracks bursts of distinct non-reply, non-mature sender domains over a 15-minute sliding window relative to each mailbox's learned archetype and arrival baseline — requiring unsolicited bulk/subscription corroboration unless an extreme multi-domain surge occurs — so legitimate company or friend threads do not false-trigger. When a flood triggers, Dokimasia sends one consolidated high-priority alert (6-hour cooldown), suppresses noisy cold warnings, and immediately elevates likely buried bank, security, or MFA alerts (`hold_alert = false`). Callback phishing detection flags phone-number + urgent billing/support/cancellation lures across both text and OCR images without saving raw phone numbers in PostgreSQL. |
| **SSRF & tracking-beacon abuse during opt-in web lookup** | Opt-in `[web_search]` (disabled by default) strips invisible Unicode, emails, URLs, and IBANs from search terms and **never** visits links extracted from emails. Canonical website IBAN lookup uses `https://` on query-less paths of the sender's DMARC-aligned, RDAP-verified public domain, rejects non-routable IPs (loopback, RFC1918, link-local, CGNAT, private IPv6), pins TCP+TLS connections directly to the verified IP against DNS rebinding, limits redirects (`<= 2` same-domain), and records a non-blocking receipt for 1-click portal approval. |
| **Post-reply phishing exposure & outbound Account Takeover (ATO)** | When `[features].sent_watch` is enabled, read-only monitoring (`EXAMINE` + header-only `BODY.PEEK`) of `Sent` alerts immediately if you reply to a flagged thread (or retroactively if a thread is later upgraded) and detects unusual outbound recipient-domain bursts without polluting contact profiles. |
| **Supply-chain or regex DoS abuse in community packs** | Built-in and custom `[detection_packs]` are declarative JSON/TOML files validated against strict schemas, path-traversal checks, Public Suffix List domain rules, and ReDoS-free substring/token matching; custom tactic packs are capped at soft `review` severity. |
| **External A2A agent compromise or data leakage** | Opt-in per-mailbox A2A agents (disabled by default) enforce `entity_only` mode by default (sending only scrubbed non-PII entities — never sender addresses, subjects, excerpts, or IBANs); `trusted_local_excerpt` requires explicit opt-in. Responses are nonce-wrapped and strictly advisory. |
| **Compromised web portal or forged action links** | The portal connects exclusively under the restricted `dokimasia_cards` PostgreSQL role with no IMAP credentials and no writer `PGPASSWORD` (when isolated via `DOKIMASIA_PORTAL_ENV_FILE`). State-changing routes (including 1-click IBAN pinning) require `POST`, same-origin validation, signed CSRF tokens, and per-mailbox ACL enforcement; `GET` requests never change state. |
| **Reverse-proxy header spoofing** | `forward_auth` and `tailscale` authentication modes fail closed unless the direct TCP peer matches `trusted_proxy_ips` (and optional mTLS `proxy_cert_sha256`). `local_single_user` restricts binding to loopback (`127.0.0.1`), validates loopback `Host` headers against DNS rebinding, and rejects forwarded proxy headers. |
| **Brute-force portal password guessing (`basic_session`)** | Constant-time `scrypt` password checks (running equivalent dummy work for unknown usernames to prevent timing enumeration) paired with per-IP rate limiting (`429 Too Many Requests`). |
| **Accidental email deletion or flag loss** | `BODY.PEEK[]` keeps `\Seen` untouched; existing user `\Flagged` markers prevent automated overwrite; on servers without custom keywords (Gmail), automated unflagging requires PostgreSQL ledger ownership verification so your stars stay intact; quarantine moves verify destination `Message-ID` before single-UID `UID EXPUNGE` (`UIDPLUS`) or guarded bare `EXPUNGE`; localized `Trash` and `Junk` folders are skipped for automated scans and automatic moves never target `Junk`. Background investigation and backfill sessions stay strictly read-only. |
| **PII leaks over push alerts & digests** | Push notices, quiet-hours morning summaries, daily digests (including aggregate IBAN verification counts), and calibration reports pass strict aggregate-only filters that block email addresses, IBANs, currency values, and foreign URLs. |
| **Accidental secrets committed to config** | Configuration loaders reject inline secret keys (`password`, `token`, `api_key`, `secret`, `dsn`, etc.) fail-closed; only environment-variable (`*_env`) or secret-file (`*_file`) references are allowed. |

---

## 3. Trust Boundaries

1. **Untrusted input boundary:** All email headers (except your mail server's `Authentication-Results`), message bodies, HTML links, attachments, OCR text, web snippets, and external A2A responses.
2. **External LLM & optional enrichment APIs:** Dokimasia sends bounded metadata, links, body text (up to `max_body_chars`), and bounded OCR snippets when enabled to `[llm]` / `[investigator_llm]`. Deployments requiring zero third-party data transfer can run **local Ollama / vLLM** and leave `[web_search]` / `[a2a]` disabled (default) or pointed at self-hosted local services.
3. **Database & host boundary:** PostgreSQL stores compact behavioral, identity, thread, and mailbox baselines alongside receipts and summarized investigation notes (**zero raw email bodies, raw phone numbers, or raw OCR text**). Protect host access, `.env` (`0600`), and database backups accordingly.
4. **IMAP credential scope boundary:** Dokimasia contains zero SMTP sending code. Use **IMAP-only app passwords** wherever supported (Mailcow, Fastmail). On providers offering only account-scoped App Passwords (Gmail), `.env` host isolation (`0600`) protects the credential alongside Dokimasia's IMAP-only codebase.
5. **Optional `--profile operator`:** Mounting `/var/run/docker.sock:ro` grants host container read visibility and is strictly opt-in; the standard stack never mounts the Docker socket.

---

## 4. Non-Goals

- Dokimasia is **not** a replacement for MTA-level SPF/DKIM/DMARC enforcement, antivirus, or Rspamd/provider spam filtering — it acts as an intelligent safety layer behind them.
- Dokimasia does **not** decrypt PGP or S/MIME end-to-end encrypted mail.
- Dokimasia does **not** defend against a compromised IMAP server or compromised host root account.
