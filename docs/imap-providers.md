# IMAP Provider Setup Guide

Dokimasia works with any standards-compliant IMAP server over TLS (`IMAPS`, port `993`). It **never requires SMTP credentials** and operates solely through non-destructive IMAP commands (`BODY.PEEK[]`, `FLAGS`, `Message-ID`-verified `COPY`, and guarded `EXPUNGE`).

This guide covers provider-specific settings for:
- **Mailcow / Dovecot** (self-hosted, with Rspamd)
- **Fastmail** (Dovecot/Cyrus-compatible, custom keywords supported)
- **Gmail / Google Workspace** (App Password, standard `\Flagged` + database-backed unflagging)
- **Generic IMAP** (Proton Bridge, iCloud, Migadu, Mailbox.org, Posteo, etc.)

*(Not supported: **Outlook.com / Hotmail / Microsoft 365** — Microsoft retired Basic Auth / App Passwords for IMAP and requires OAuth2. Microsoft OAuth2 will only be considered if users explicitly request it.)*

---

## Key Provider Differences

| Capability | Mailcow / Dovecot | Fastmail | Gmail (App Password) | Generic IMAP |
|---|---|---|---|---|
| Host / Port | `mail.yourdomain.tld:993` | `imap.fastmail.com:993` | `imap.gmail.com:993` | Provider IMAPS `:993` |
| `Authentication-Results` (`authserv_id`) | Your mail server hostname | Exact host token from your header (e.g. `mx1.messagingengine.com`) | `mx.google.com` | Exact first token before `;` in raw header |
| `X-Spamd-Result` (`features.rspamd_headers`) | `true` / `"auto"` | `false` | `false` | `false` (unless Rspamd runs at your edge) |
| Recommended `idle_seconds` | `1500` | `1200` | `1200` *(under Gmail's ~29 min timeout)* | `1200`–`1500` |
| Custom color flags (`$MailFlagBit*`) | Supported (`PERMANENTFLAGS \*`) | Supported (`PERMANENTFLAGS \*`) | Not supported — auto-falls back to `\Flagged` (Star) with ledger unflagging | Auto-detected from `PERMANENTFLAGS` |
| Folder discovery (`Sent`, `Archive`, `Spam`) | RFC 6154 `SPECIAL-USE` + standard names | RFC 6154 `SPECIAL-USE` + `Spam` | Automatic RFC 6154 `SPECIAL-USE` across locales (`[Gmail]` / `[Google Mail]`) | RFC 6154 `SPECIAL-USE` or explicit config |
| Spam / Junk folder (`[folders].spam`) | `Junk` | `Spam` | `"auto"` *(resolves `[Gmail]/Spam`, `[Google Mail]/Spam`, etc.)* | Check provider list or `"auto"` |
| Quarantine folder (`[folders].review`) | `AI Quarantine` *(or `AI Reviewed`)* | `AI Quarantine` | `AI Quarantine` (created as Gmail label) | `AI Quarantine` |

---

## How Dokimasia Handles Server Capabilities Automatically

### 1. Optional `X-Spamd-Result` Headers
Mailcow and self-hosted Rspamd setups attach an `X-Spamd-Result` header with scanner scores and symbols. Hosted services like Fastmail and Gmail do not.

Set `rspamd_headers = false` in `[features]` inside `config/instance.toml`:

```toml
[features]
rspamd_headers = false
```

When disabled:
- Rule checks skip Rspamd score/symbol rules cleanly without raising any missing-scanner warning.
- AI prompts inform the classifier that Rspamd telemetry is absent for this provider so it evaluates headers, links, attachments, and body text neutrally.

### 2. Apple Mail Color Flags (`$MailFlagBit*`), `$Dokimasia*` Ownership Keywords & Standard `\Flagged`
On servers advertising `\*` in `PERMANENTFLAGS` (Dovecot, Mailcow, Fastmail, Cyrus), Dokimasia sets `\Flagged`, Apple Mail's 3-bit color keyword mask (`$MailFlagBit0/1/2` for yellow, orange, or red), and a Dokimasia ownership keyword (`$DokimasiaReview`, `$DokimasiaSuspicious`, `$DokimasiaPhishing`, or `MGAction*`/`MGInv*`/`MGClawback*`) proving Dokimasia applied the flag before any future automatic removal or Investigator/Clawback upgrade. Optional Thunderbird tags (`$label1`/`$label2`/`$label4`) can be enabled via `[actions].thunderbird_labels = true`.

On servers without `\*` custom keyword support (such as **Gmail IMAP**), Dokimasia detects the server's `PERMANENTFLAGS` automatically, skips custom keywords, and sets standard `\Flagged` (Starred in Gmail) without errors. Both when you later confirm a message safe and when deep Investigator or Tier-3 clawback review upgrades an unread flagged message to `phishing`, Dokimasia checks its PostgreSQL decision and action ledgers (`can_modify_existing_flag`) to verify Dokimasia placed that flag — human-starred messages stay untouched.

In every mode:
- `\Seen` is **never** set (`EXAMINE` + `BODY.PEEK[]`).
- If a message is **already `\Flagged`** by a human (no Dokimasia ownership keyword on custom-keyword servers, or lacking ledger proof on Gmail), Dokimasia leaves its flags untouched.
- If a Dokimasia-owned `suspicious` message (orange) is confirmed `suspicious`, it stays flagged in `INBOX`. Only when Investigator or Tier-3 upgrades it to `phishing` does Dokimasia cleanly recolour the Dokimasia-owned flag to red (removing stale colour bits and keywords via CONDSTORE `UNCHANGEDSINCE -FLAGS.SILENT`) and move unread messages into `AI Quarantine`.
- Quarantine moves copy first, verify destination `Message-ID`, and delete the source copy using single-UID `UID EXPUNGE` when `UIDPLUS` is advertised (or guarded bare `EXPUNGE` otherwise).
- In `[folders]`, `quarantine` works as an alias for `review` (default `AI Quarantine`; existing `AI Reviewed` folders stay supported), and `spam`, `sent`, and `archive` accept `""` or `"auto"` for automatic RFC 6154 `SPECIAL-USE` discovery.

### 3. Finding Your `authserv_id`
Dokimasia only trusts `Authentication-Results` headers written by your own receiving mail server (defending against forged `Authentication-Results` headers sent by attackers). Matching uses an **exact string comparison** (wildcards such as `*` are ignored).

To find `[imap].authserv_id`, view the raw source ("Show original") of a normal incoming email and check the topmost `Authentication-Results:` line:

```text
Authentication-Results: mx.google.com;
       dkim=pass header.i=@example.org ...;
       spf=pass ...;
       dmarc=pass ...
```

The first token before the semicolon (`mx.google.com` above) is your `authserv_id`.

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

Gmail works cleanly as a first-class provider alongside self-hosted IMAP servers.

1. Enable **2-Step Verification** on the Google Account.
2. Create a 16-character **App Password** (*Google Account -> Security -> App passwords*) for Dokimasia (no separate "Enable IMAP" toggle is required — Gmail keeps IMAP active automatically).
3. Generate starter config using the Gmail preset:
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
- **Localized folder discovery (RFC 6154 `SPECIAL-USE`):** Dokimasia automatically finds localized Sent, All Mail/Archive, Spam, and Trash folders across Gmail account languages (e.g. `[Gmail]/Sent Mail`, Dutch `[Gmail]/Verzonden berichten` / `[Gmail]/Prullenbak`, or German `[Google Mail]/Gesendet` / `[Google Mail]/Papierkorb`), skipping Trash and Spam during context reads and excluding drafts, self-sent copies in `\All`, and duplicate `Message-ID`s.
- **`AI Quarantine` & `UIDPLUS` / Auto-Expunge:** `AI Quarantine` appears as a Gmail label. Under `mode = "move"`, Dokimasia copies high-risk messages into `AI Quarantine`, verifies the destination `Message-ID`, and removes the `INBOX` label via single-UID `UID EXPUNGE` (`UIDPLUS`). Quarantined mail stays archived safely under `AI Quarantine` regardless of Gmail Auto-Expunge settings.
- **`\Flagged` (Star) & ledger-backed ownership:** Because Gmail omits `\*` from `PERMANENTFLAGS`, Dokimasia applies standard `\Flagged` (Star) and verifies PostgreSQL ledger ownership before any automated unflagging or Investigator/Tier-3 quarantine move, leaving your own Gmail stars intact.
- **Consumer `@gmail.com` vs. Google Workspace custom domains:** Shared consumer domains (`gmail.com`, `googlemail.com`) never gain private own-domain trust, so strangers using `@gmail.com` never bypass first-contact, hidden-HTML, impersonation, or escalation checks. Google Workspace accounts on your own private domain retain private own-domain trust.
- **App Password scope transparency:** Unlike Mailcow or Fastmail, Google App Passwords apply account-wide rather than IMAP-only. Zero outbound sending on Gmail is guaranteed by Dokimasia's codebase, which contains **zero SMTP client code**.

---

### Generic IMAP Provider (Migadu, Mailbox.org, Posteo, iCloud, Proton Bridge)

1. Enable IMAP and create an app-specific password if available.
2. Set `rspamd_headers = false` in `config/instance.toml` unless your provider attaches `X-Spamd-Result` headers.
3. Check one received email's raw headers to confirm `[imap].authserv_id`.
4. Start in `mode = "dark"` for 24 hours and check **Mail Stream** in the portal to confirm `SPF/DKIM/DMARC` parse properly before switching to `flag_only` or `move`.

---

### Not Supported: Outlook.com / Hotmail / Microsoft 365

Microsoft retired Basic Authentication / App Passwords for consumer and business Microsoft accounts, requiring OAuth2 (`XOAUTH2`) and Azure/Entra app registrations. Dokimasia focuses on standard IMAP app-password servers and Gmail App Passwords; Microsoft OAuth2 is not supported unless explicitly requested by users.
