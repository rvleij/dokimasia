# Dokimasia Threat Model

This document describes the threats Dokimasia defends against, its trust boundaries, and the residual risks operators should understand when self-hosting it.

---

## 1. Assets Protected

- **User attention & financial safety:** Preventing phishing, credential harvesting, Business Email Compromise (BEC), IBAN/invoice fraud, and multi-step social-engineering funnels.
- **Mailbox integrity & privacy:** Preserving unread state (`\Seen`), user-set flags, and preventing silent email deletion or unintended forwarding/replies.
- **Credentials & secrets:** IMAP app passwords, PostgreSQL passwords, LLM API keys, HMAC signing secrets, and portal login credentials.
- **Multi-user privacy boundaries:** Preventing mailbox contents or alerts for one user from leaking to another principal or to unencrypted/shared push channels.

---

## 2. Adversaries & Attack Vectors

| Threat | How Dokimasia Mitigates It |
|---|---|
| **Prompt injection inside untrusted email** | Phase-1 classification (`dokimasia/classify.py`) has zero tools and outputs strictly schema-validated JSON with `policy.decide()` enforcing `final = max(model_verdict, rule_floor)`. When the Phase-2/3 Async Investigator (`dokimasia/investigator.py`) runs on uncertain/pivot mail, all untrusted email bodies, links, attachments, IMAP snippets, and tool outputs are wrapped in randomized per-job nonce delimiters (`<UNTRUSTED_TOOL_DATA_<nonce>>`), and **deterministic Python code** (`verify_evidence_contract`) is the sole authority over verdict lowering: LLM prose can freely escalate risk (`>= 0.75` confidence), can never lower hard/elevated/young-domain/threat-intel/learned-spam/`payment.changed` floors, and can lower soft or legitimately *new* (unanchored) IBAN flags only when Python deterministically verifies a provenance contract (verified `Sent`-thread solicitation, DMARC-aligned org baseline, or canonical HTTPS sender-domain IBAN match). |
| **Spoofed `Authentication-Results` or `From:` headers** | `features.auth_summary()` only trusts headers matching the exact configured `[imap].authserv_id`. `[skip_review].addresses` requires authenticated edge submission (`smtp.auth=`), never `From:` alone. |
| **Malicious PDF / SVG / ICS / Office / image attachments & QR quishing** | When `--profile attachments` is enabled, PDF text/URI-annotation extraction, QR decoding, SVG script/event-handler/link scanning, ICS calendar link extraction, and Office Open XML remote-template/hyperlink inspection run exclusively inside a dedicated `network_mode: none`, non-root, read-only `bwrap` container with custom seccomp, memory/CPU/PID/XML-node limits, and no access to DB or IMAP credentials. Weaponized active content (`<script>`, `on*`, `<foreignObject>`, PDF `/JavaScript`/`/OpenAction`, Office remote templates / `ms-msdt:` / VBA macros) raises a non-lowerable hard floor; Dokimasia never fetches raw URLs or tracking links found in emails or attachments. |
| **SSRF / tracking-beacon abuse during opt-in Web Verification** | Opt-in `[web_search]` (`dokimasia/web_verify.py`, disabled by default) strips invisible characters and PII/URLs/IBANs from search queries and **never** fetches links from emails. Canonical IBAN verification connects only via `https://` to query-less paths on the authenticated sender's public registrable domain (strictly aligned `dmarc=pass`, passing `rdap.public_registration`), validates that every DNS-resolved IP is globally routable (blocking loopback, RFC1918, link-local, CGNAT, and IPv4-mapped private IPv6), pins TCP+TLS SNI directly to the validated IP (preventing DNS rebinding), caps redirects at 2 same-domain hops (`256 KB` / `4s`), and records a non-blocking `verified_iban_receipt` in the portal for human audit and 1-click permanent anchoring. |
| **Post-reply phishing exposure & outbound Account Takeover (ATO)** | `dokimasia/sent_watch.py` polls each mailbox's `Sent` folder strictly `readonly=True` (`EXAMINE` + header-only `BODY.PEEK`, never setting `\Seen` and refusing `Trash`/`Junk`) to fire urgent, deduplicated per-mailbox alerts (respecting `ROUTES` privacy isolation) if the user replied to a flagged/clawed-back/upgraded phishing thread or if an anomalous outbound burst to novel recipient domains indicates account compromise. |
| **ReDoS or supply-chain abuse via community detection packs** | Built-in and custom `[detection_packs]` (`dokimasia/detection_packs.py`, `dokimasia/packs/*.json`) are pure-stdlib declarative JSON/TOML files validated against strict schemas, path-traversal guards, ICANN PSL domain checks, and ReDoS-free substring/token matchers (no arbitrary user regexes; custom tactic packs are capped at `severity="soft"`). |
| **External A2A agent compromise or PII exfiltration** | Opt-in per-mailbox A2A agents (`dokimasia/a2a_client.py`, disabled by default) enforce `privacy_tier = "entity_only"` by default (sending only non-PII domain/org/signal entities, never bodies, subjects, addresses, or IBANs); `trusted_local_excerpt` requires explicit per-mailbox opt-in. A2A responses are nonce-wrapped and strictly **advisory** — an external agent can never bypass `verify_evidence_contract` to lower a hard floor or unverified/changed IBAN. |
| **Compromised web portal or forged decision links** | `portal` runs under the least-privilege `dokimasia_cards` PostgreSQL role (provisioned by `dokimasia.migrate`) with no IMAP credentials and no access to writer `PG*` env vars (when isolated via `DOKIMASIA_PORTAL_ENV_FILE`). State-changing actions (including 1-click IBAN receipt resolution via `SECURITY DEFINER` SQL functions) require `POST` + same-origin check + CSRF token + mailbox ACL (`GET` never mutates state, neutralizing link-preview bots). |
| **Reverse-proxy header spoofing** | `ForwardAuthProvider` and `TailscaleProvider` fail closed unless the TCP socket peer IP matches configured `trusted_proxy_ips` (and optional mTLS client cert SHA-256 pin). `local_single_user` refuses non-loopback binds, checks loopback `Host` header (DNS rebinding defense), and rejects proxy forwarding headers. |
| **Brute-force portal login (`basic_session`)** | Constant-time `scrypt` verification (with dummy work on unknown usernames to prevent timing enumeration) plus per-IP rate limiting (`429 Too Many Requests`). |
| **Accidental email loss or corruption** | `BODY.PEEK[]` preserves `\Seen`; human-set `\Flagged` aborts flagging; `COPY` to `AI Quarantine` (or configured `[folders].review` folder such as legacy `AI Reviewed`) verifies destination `Message-ID`; guarded `EXPUNGE` aborts if any other UID is marked `\Deleted`; automatic decisions never touch `Junk`. Background Investigator and historical backfill sessions are strictly `EXAMINE` (`readonly=True`) + `BODY.PEEK[]`. |
| **PII leakage over push notifications** | Push notices, overnight quiet-hours summaries, daily digests (including aggregate IBAN verification counts), and weekly calibration summaries pass through strict aggregate-only filters (`decision_notices.py`, `ops.py`, `weekly_calibration_report.py`) rejecting email addresses, IBANs, currency marks, and foreign URLs. |
| **Secret leakage in configuration files** | `instance.py` and `config.py` reject inline secret keys (`password`, `token`, `api_key`, `secret`, `dsn`, etc.) fail-closed; only `*_env` / `*_file` references are accepted. |

---

## 3. Trust Boundaries

1. **Untrusted input zone:** All email headers (except edge-stamped `Authentication-Results`), email bodies, HTML anchors, attachments, web-search snippets, and external A2A responses.
2. **External LLM & optional enrichment APIs:** Dokimasia sends redacted/bounded message metadata and text (up to `max_body_chars`) to the configured OpenAI-compatible `[llm]` / `[investigator_llm]` endpoint. Operators requiring zero third-party data transfer can point both at a **local Ollama / vLLM** instance and leave `[web_search]` / `[a2a]` disabled (default) or pointed at self-hosted SearXNG / local personal agents.
3. **Database & host boundary:** PostgreSQL holds compact behavioral/identity/thread profiles, decision receipts, and sanitized investigator traces (zero raw email bodies in PG). Operators must protect the host, `.env` (`0600`), and `pg_dump` backups accordingly.
4. **Optional `--profile operator`:** Mounting `/var/run/docker.sock:ro` grants host-level visibility and is strictly opt-in; the default open-source stack (`postgres`, `dokimasia`, `ops`, `portal`) never mounts `docker.sock`.

---

## 4. Non-Goals

- Dokimasia is **not** a replacement for MTA-level SPF/DKIM/DMARC enforcement, antivirus, or Rspamd/spam filtering — it is an intelligent second layer on top of your mail provider.
- Dokimasia does **not** decrypt PGP/S/MIME end-to-end encrypted payloads.
- Dokimasia does **not** protect against a compromised IMAP server or compromised host root account.
