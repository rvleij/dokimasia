# IMAP Provider Setup Guide

Dokimasia works with any standards-compliant IMAP server over TLS (`IMAPS`, port `993`). It **never requires SMTP credentials** and operates strictly through non-destructive IMAP commands (`BODY.PEEK[]`, `FLAGS`, Message-ID-verified `COPY`, and guarded `EXPUNGE`).

This guide explains the provider-specific settings for:
- **Mailcow / Dovecot** (self-hosted, with Rspamd)
- **Fastmail** (Dovecot/Cyrus-compatible, custom keywords supported)
- **Gmail / Google Workspace** (App Password, standard `\Flagged` fallback)
- **Generic IMAP** (Proton Bridge, iCloud, Migadu, Mailbox.org, Posteo, etc.)

---

## Key Provider Differences

| Capability | Mailcow / Dovecot | Fastmail | Gmail (App Password) | Generic IMAP |
|---|---|---|---|---|
| Host / Port | `mail.yourdomain.tld:993` | `imap.fastmail.com:993` | `imap.gmail.com:993` | Provider IMAPS `:993` |
| `Authentication-Results` (`authserv_id`) | Your mail server hostname | Exact host token from your header (e.g. `mx1.messagingengine.com`) | `mx.google.com` | Exact first token before `;` in raw header |
| `X-Spamd-Result` (`features.rspamd_headers`) | `true` / `"auto"` | `false` | `false` | `false` (unless Rspamd runs at your edge) |
| Custom color flags (`$MailFlagBit*`) | Supported (`PERMANENTFLAGS \*`) | Supported (`PERMANENTFLAGS \*`) | Not supported — auto-falls back to `\Flagged` (Star) | Auto-detected from `PERMANENTFLAGS` |
| Spam / Junk folder (`[folders].spam`) | `Junk` | `Spam` | `[Gmail]/Spam` | Check provider folder list |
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
On servers that advertise `\*` in `PERMANENTFLAGS` (Dovecot, Mailcow, Fastmail, Cyrus), Dokimasia sets `\Flagged`, Apple Mail's 3-bit color keyword mask (`$MailFlagBit0/1/2` for yellow/orange/red), and a standardized `$Dokimasia*` ownership keyword (`$DokimasiaReview`, `$DokimasiaSuspicious`, or `$DokimasiaPhishing`) that proves Dokimasia applied the flag for safe automated clearing. Optional Thunderbird tags (`$label1/$label2/$label4`) can be enabled via `[actions].thunderbird_labels = true`.

On servers that **do not** advertise `\*` in `PERMANENTFLAGS` (such as **Gmail IMAP**), `dokimasia.imap_client.Mailbox.select()` automatically sets `supports_custom_keywords = False`, and `dokimasia.actions.set_flag_colour()` skips custom keywords and applies standard `\Flagged` (Starred in Gmail) cleanly without errors.

In both modes:
- `\Seen` is **never** set.
- If a message is **already `\Flagged`** by a human, Dokimasia leaves its flags untouched.
- In `[folders]`, `quarantine` is accepted as an alias for `review` (defaulting to `AI Quarantine`; existing setups configured with `AI Reviewed` remain supported).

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

1. Enable **2-Step Verification** on the Google Account.
2. Create an **App Password** (*Google Account -> Security -> App passwords*) for Dokimasia.
3. In Gmail web settings: *Settings -> Forwarding and POP/IMAP -> Enable IMAP*.
4. Set `rspamd_headers = false` in `config/instance.toml`.
5. Configure `config/mailboxes/primary.toml`:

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
spam = "[Gmail]/Spam"
```

**Gmail notes:**
- `AI Quarantine` appears as a Gmail label. When `mode = "move"`, Dokimasia copies high-risk messages into `AI Quarantine` (applying the label), verifies the Message-ID, and removes the `INBOX` label via guarded `EXPUNGE` — the message remains safely archived under the `AI Quarantine` label and is never permanently deleted.
- Gmail does not support custom `$MailFlagBit*` color keywords; Dokimasia automatically detects this from `PERMANENTFLAGS` and stars flagged messages with standard `\Flagged`.

---

### Generic IMAP Provider (Migadu, Mailbox.org, Posteo, iCloud, Proton Bridge)

1. Enable IMAP and create an app-specific password if supported.
2. Set `rspamd_headers = false` in `config/instance.toml` unless your provider explicitly adds `X-Spamd-Result` headers.
3. Inspect one received email's raw headers to confirm `[imap].authserv_id`.
4. Start in `mode = "dark"` for 24 hours and verify in the portal's **Mail Stream** tab that `SPF/DKIM/DMARC` values are parsed cleanly before enabling `flag_only` or `move`.
