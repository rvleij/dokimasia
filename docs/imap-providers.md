# IMAP Provider Setup Guide

Dokimasia works with any standards-compliant IMAP server over TLS (`IMAPS`, port `993`). It **never requires SMTP credentials** and operates strictly through non-destructive IMAP commands (`BODY.PEEK[]`, `FLAGS`, Message-ID-verified `COPY`, and guarded `EXPUNGE`).

This guide explains the provider-specific settings for:
- **Mailcow / Dovecot** (self-hosted, with Rspamd)
- **Fastmail** (Dovecot/Cyrus-compatible, custom keywords supported)
- **Gmail / Google Workspace** (App Password, standard `\Flagged` + ledger-backed unflagging)
- **Generic IMAP** (Proton Bridge, iCloud, Migadu, Mailbox.org, Posteo, etc.)

*(Not supported: **Outlook.com / Hotmail / Microsoft 365** — Microsoft permanently retired Basic Auth / App Passwords for IMAP and requires OAuth2. Dokimasia will only consider adding Microsoft OAuth2 if users explicitly request it.)*

---

## Key Provider Differences

| Capability | Mailcow / Dovecot | Fastmail | Gmail (App Password) | Generic IMAP |
|---|---|---|---|---|
| Host / Port | `mail.yourdomain.tld:993` | `imap.fastmail.com:993` | `imap.gmail.com:993` | Provider IMAPS `:993` |
| `Authentication-Results` (`authserv_id`) | Your mail server hostname | Exact host token from your header (e.g. `mx1.messagingengine.com`) | `mx.google.com` | Exact first token before `;` in raw header |
| `X-Spamd-Result` (`features.rspamd_headers`) | `true` / `"auto"` | `false` | `false` | `false` (unless Rspamd runs at your edge) |
| Recommended `idle_seconds` | `1500` | `1200` | `1200` *(under Gmail's ~29 min timeout)* | `1200`–`1500` |
| Custom color flags (`$MailFlagBit*`) | Supported (`PERMANENTFLAGS \*`) | Supported (`PERMANENTFLAGS \*`) | Not supported — auto-falls back to `\Flagged` (Star) with PG ledger unflagging | Auto-detected from `PERMANENTFLAGS` |
| Folder discovery (`Sent`, `Archive`, `Spam`) | RFC 6154 `SPECIAL-USE` + standard names | RFC 6154 `SPECIAL-USE` + `Spam` | Automatic RFC 6154 `SPECIAL-USE` across locales (`[Gmail]` / `[Google Mail]`) | RFC 6154 `SPECIAL-USE` or explicit config |
| Spam / Junk folder (`[folders].spam`) | `Junk` | `Spam` | `"auto"` *(resolves `[Gmail]/Spam`, `[Google Mail]/Spam`, etc.)* | Check provider list or `"auto"` |
| Quarantine folder (`[folders].review`) | `AI Quarantine` *(or `AI Reviewed`)* | `AI Quarantine` | `AI Quarantine` (created as Gmail label) | `AI Quarantine` |

---

## How Dokimasia Handles Optional Features Automatically

### 1. Optional `X-Spamd-Result` Headers
Mailcow and self-hosted Rspamd edges attach an `X-Spamd-Result` header with scanner scores and symbols. Hosted providers like Fastmail and Gmail do not.

Set `rspamd_headers = false` in `[features]` inside `config/instance.toml`:

```toml
[features]
rspamd_headers = false
```

When disabled:
- Deterministic rules (`dokimasia/signals.py`) skip Rspamd score/symbol checks without raising a missing-scanner penalty.
- The LLM classifier prompt (`dokimasia/classify.py`) explicitly notes that Rspamd is not configured for this provider so the model evaluates headers, links, attachments, and body text neutrally.

### 2. Apple Mail Color Flags (`$MailFlagBit*`), `$Dokimasia*` Ownership Keywords & Standard `\Flagged`
On servers that advertise `\*` in `PERMANENTFLAGS` (Dovecot, Mailcow, Fastmail, Cyrus), Dokimasia sets `\Flagged`, Apple Mail's 3-bit color keyword mask (`$MailFlagBit0/1/2` for yellow/orange/red), and a standardized `$Dokimasia*` ownership keyword (`$DokimasiaReview`, `$DokimasiaSuspicious`, or `$DokimasiaPhishing`) that proves Dokimasia applied the flag before any later automated clear. Optional Thunderbird tags (`$label1/$label2/$label4`) can be enabled via `[actions].thunderbird_labels = true`.

On servers that **do not** advertise `\*` in `PERMANENTFLAGS` (such as **Gmail IMAP**), `dokimasia.imap_client.Mailbox.select()` automatically sets `supports_custom_keywords = False`, and `dokimasia.actions.set_flag_colour()` skips custom keywords and applies standard `\Flagged` (Starred in Gmail) cleanly without errors. When you later confirm a message safe (`unflag_restore`), Dokimasia checks its PostgreSQL decision/investigator/clawback ledgers to prove Dokimasia set that flag — human-starred messages are left starred.

In all modes:
- `\Seen` is **never** set (`EXAMINE` + `BODY.PEEK[]`).
- If a message is **already `\Flagged`** by a human, Dokimasia leaves its flags untouched.
- Quarantine moves copy first, verify the destination `Message-ID`, and use RFC 4315 single-UID `UID EXPUNGE` when the server advertises `UIDPLUS` (falling back to guarded bare `EXPUNGE` otherwise).
- In `[folders]`, `quarantine` is accepted as an alias for `review` (defaulting to `AI Quarantine`; existing setups configured with `AI Reviewed` remain supported), and `spam`, `sent`, and `archive` accept `""` or `"auto"` for RFC 6154 `SPECIAL-USE` discovery.

### 3. Finding Your `authserv_id`
Dokimasia only trusts `Authentication-Results` headers stamped by your own receiving mail edge (preventing spoofed `Authentication-Results` headers injected by an attacker). Matching is an **exact string match** (wildcards such as `*` are not supported).

To find the exact value for `[imap].authserv_id`, view the raw source ("Show original") of any normal inbound email and inspect the topmost `Authentication-Results:` header:

```text
Authentication-Results: mx.google.com;
       dkim=pass header.i=@example.org ...;
       spf=pass ...;
       dmarc=pass ...
```

The exact first token before the semicolon (`mx.google.com` above) is your `authserv_id`.

---

## Provider Configuration Examples

### Mailcow / Self-Hosted Dovecot + Rspamd

```toml
# config/mailboxes/primary.toml
[imap]
host = "mail.example.com"
port = 993
mailbox = "alice@example.com"
password_env = "DOKIMASIA_IMAP_PW_PRIMARY"
authserv_id = "mail.example.com"
idle = true
idle_seconds = 1500

[folders]
review = "AI Quarantine"
spam = "Junk"

[rspamd]
review_score = 8.0
```

Create a dedicated **IMAP-only App Password** in Mailcow (*User Settings -> App Passwords -> IMAP only*).

---

### Fastmail

1. In Fastmail: *Settings -> Privacy & Security -> Integrations -> App passwords -> New app password*.
2. Grant **IMAP only** access (no SMTP, CardDAV, or CalDAV).
3. Set `rspamd_headers = false` in `config/instance.toml`.
4. Configure `config/mailboxes/primary.toml`:

```toml
[imap]
host = "imap.fastmail.com"
port = 993
mailbox = "alice@fastmail.com"
password_env = "DOKIMASIA_IMAP_PW_PRIMARY"
# Use the exact first token before ';' in the topmost Authentication-Results header
# of a received Fastmail message (no wildcards).
authserv_id = "mx1.messagingengine.com"
idle = true
idle_seconds = 1200

[folders]
review = "AI Quarantine"
spam = "Spam"
```

---

### Gmail / Google Workspace (App Password)

Gmail is supported as a first-class provider alongside self-hosted IMAP servers.

1. Enable **2-Step Verification** on the Google Account.
2. Create a 16-character **App Password** (*Google Account -> Security -> App passwords*) for Dokimasia (no separate "Enable IMAP" setting is needed — Google retired that toggle in January 2025 and keeps IMAP active automatically).
3. Generate starter configuration with the built-in Gmail preset:
   ```bash
   python3 -m dokimasia.init_cli --provider gmail
   # or: dokimasia-init --provider gmail
   ```
   Or configure `config/instance.toml` (`rspamd_headers = false`) and `config/mailboxes/primary.toml` manually:

```toml
[imap]
host = "imap.gmail.com"
port = 993
mailbox = "alice@gmail.com"
password_env = "DOKIMASIA_IMAP_PW_PRIMARY"
authserv_id = "mx.google.com"
idle = true
idle_seconds = 1200

[folders]
review = "AI Quarantine"
# "auto" discovers localized folders via RFC 6154 \Junk (e.g. [Gmail]/Spam or [Google Mail]/Spam).
spam = "auto"
# Optional overrides (empty / "auto" discovers localized \Sent and \Archive / \All automatically):
# sent = ""
# archive = ""
```

**Gmail notes & security details:**
- **Localized folder discovery (RFC 6154 `SPECIAL-USE`):** Dokimasia automatically resolves localized Sent, All Mail/Archive, Spam, and Trash folders regardless of Gmail account language or region (for example `[Gmail]/Sent Mail`, Dutch `[Gmail]/Verzonden berichten` / `[Gmail]/Prullenbak`, or German/UK `[Google Mail]/Gesendet` / `[Google Mail]/Papierkorb`), while strictly refusing Trash and Spam folders for automated reads/moves and filtering out drafts, self-sent copies in `\All`, and duplicate Message-IDs.
- **`AI Quarantine` & `UIDPLUS` / Auto-Expunge:** `AI Quarantine` appears as a Gmail label. When `mode = "move"`, Dokimasia copies high-risk messages into `AI Quarantine`, verifies the destination `Message-ID`, and removes the `INBOX` label via single-UID `UID EXPUNGE` (`UIDPLUS`). Messages remain safely archived under `AI Quarantine` regardless of whether Gmail Auto-Expunge is enabled.
- **`\Flagged` (Star) & ledger-backed unflagging:** Gmail omits `\*` from `PERMANENTFLAGS`, so Dokimasia applies standard `\Flagged` (Star) and validates unflagging against its PostgreSQL ledger (`mail`, `investigator_outbox`, `tier3_clawback_outbox`) so user-starred emails are never cleared.
- **Consumer `@gmail.com` vs. Google Workspace custom domain (`own_domain`):** Dokimasia automatically disables private `own_domain` trust on consumer shared domains (`gmail.com`, `googlemail.com`), so a stranger using an `@gmail.com` address with passing DMARC never bypasses first-contact, hidden-HTML, impersonation, or escalation checks. Google Workspace accounts on your own private domain retain private `own_domain` trust.
- **App Password scope transparency:** Unlike Mailcow or Fastmail, Google App Passwords cannot be restricted to IMAP-only and grant full account scope (including SMTP). Zero outbound sending on Gmail is enforced by Dokimasia's codebase, which contains **zero SMTP client code**.

---

### Generic IMAP Provider (Migadu, Mailbox.org, Posteo, iCloud, Proton Bridge)

1. Enable IMAP and create an app-specific password if supported.
2. Set `rspamd_headers = false` in `config/instance.toml` unless your provider explicitly adds `X-Spamd-Result` headers.
3. Inspect one received email's raw headers to confirm `[imap].authserv_id`.
4. Start in `mode = "dark"` for 24 hours and verify in the portal's **Mail Stream** tab that `SPF/DKIM/DMARC` values are parsed cleanly before enabling `flag_only` or `move`.

---

### Not Supported: Outlook.com / Hotmail / Microsoft 365

Microsoft permanently removed Basic Authentication / App Passwords for IMAP on Outlook.com, Hotmail, and Microsoft 365 personal/business accounts, requiring OAuth2 (`XOAUTH2`) flows and Azure/Entra app registrations. Dokimasia currently focuses strictly on standard IMAP password/app-password servers and Gmail App Passwords; Outlook/Microsoft OAuth2 support is **not supported** and will only be considered if users explicitly request it.
