# IMAP Provider Setup Guide

Dokimasia works with any standards-compliant IMAP server over TLS (`IMAPS`, port `993`). It **never requires SMTP credentials** and operates solely through non-destructive IMAP commands (`BODY.PEEK[]`, `FLAGS`, `Message-ID`-verified `COPY`, and guarded `EXPUNGE`).

This guide covers provider-specific settings for:
- **Mailcow / Dovecot** (self-hosted, with Rspamd)
- **Fastmail** (Dovecot/Cyrus-compatible, custom keywords supported)
- **Gmail / Google Workspace** (App Password, `Dokimasia/<State>` labels via `X-GM-EXT-1`, optional labels-only or `\Flagged` + database-backed unflagging)
- **Generic IMAP** (Proton Bridge, iCloud, Migadu, Mailbox.org, Posteo, etc.)

*(Not supported: **Outlook.com / Hotmail / Microsoft 365** — Microsoft retired Basic Auth / App Passwords for IMAP and requires OAuth2. Microsoft OAuth2 will only be considered if users explicitly request it.)*

*(After adding or changing `[imap].host` / `port`, run `python3 -m dokimasia.service_env` and recreate `egress-proxy` + `dokimasia` so the egress proxy permits the new IMAP endpoint.)*

---

## Key Provider Differences

| Capability | Mailcow / Dovecot | Fastmail | Gmail (App Password) | Generic IMAP |
|---|---|---|---|---|
| Host / Port | `mail.yourdomain.tld:993` | `imap.fastmail.com:993` | `imap.gmail.com:993` | Provider IMAPS `:993` |
| `Authentication-Results` (`authserv_id`) | Your mail server hostname | Exact host token from your header (e.g. `mx1.messagingengine.com`) | `mx.google.com` | Exact first token before `;` in raw header |
| `X-Spamd-Result` (`features.rspamd_headers`) | `true` / `"auto"` | `false` | `false` | `false` (unless Rspamd runs at your edge) |
| Recommended `idle_seconds` | `1500` | `1200` | `1200` *(under Gmail's ~29 min timeout)* | `1200`–`1500` |
| Custom color flags (`$MailFlagBit*`) | Supported (`PERMANENTFLAGS \*`) | Supported (`PERMANENTFLAGS \*`) | Not supported — mirrors state to `Dokimasia/<State>` Gmail labels (`X-GM-EXT-1`) alongside `\Flagged` (or labels-only with `gmail_star_warnings = false`) and ledger unflagging | Auto-detected from `PERMANENTFLAGS` |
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

### 2. Dokimasia Mailbox Markers: `Dokimasia-*` Keywords, Gmail Labels, Apple Mail Colours & `\Flagged`
Dokimasia shows its verdict **inside the mailbox**, so family members who never open the Portal or Matrix can see it too. Each message carries **at most one** Dokimasia state:

| State | Meaning | IMAP keyword | Gmail label (default) | `\Flagged` / Star |
|---|---|---|---|---|
| Checked *(opt-in)* | Dokimasia reviewed it and found nothing (final verdict) | `Dokimasia-Checked` | `Dokimasia/Checked` | never |
| Review | Have a closer look | `Dokimasia-Review` | `Dokimasia/Review` | yes (yellow) |
| Suspicious | Be careful | `Dokimasia-Suspicious` | `Dokimasia/Suspicious` | yes (orange) |
| Phishing | Do not act on it (moved to `AI Quarantine` in `move` mode) | `Dokimasia-Phishing` | `Dokimasia/Phishing` | yes (red) |

The default experience is unchanged: **no marker = nothing found**, **flag = be careful**, **moved to `AI Quarantine` = really look out**. Switching state always removes the previous one (a warning removes `Dokimasia-Checked`; "This is legitimate" or an Investigator downgrade swaps the warning for `Dokimasia-Checked` when enabled).

**Custom-keyword servers** (`\*` in `PERMANENTFLAGS`: Dovecot, Mailcow, Fastmail, Cyrus): Dokimasia sets `\Flagged`, Apple Mail's colour bits (`$MailFlagBit0/1/2`, unless `apple_mail_colours = false`) and the `Dokimasia-<State>` keyword. The warning keyword is the proof that Dokimasia (not you) set the flag; it is required before any automatic unflag, Investigator/Clawback upgrade or quarantine move. `Dokimasia-Checked` is **never** ownership proof, so a star you add to a Checked mail stays yours. Optional Thunderbird tags (`$label1`/`$label2`/`$label4`) remain available via `[actions].thunderbird_labels = true`.

**Gmail IMAP** (no custom keywords): Dokimasia sets `\Flagged` (Star) and, when the server advertises `X-GM-EXT-1`, mirrors the state as a Gmail label (`gmail_labels = true`, prefix `gmail_label_prefix = "Dokimasia"`, or per-state overrides such as `gmail_label_checked = "Dokimasia/Gecontroleerd"`). Set `gmail_star_warnings = false` for labels-only warnings (no Star). Only labels in Dokimasia's own namespace are ever removed; your labels are never touched. Before clearing a Star, Dokimasia verifies ownership in its PostgreSQL decision and action ledgers — human-starred messages stay untouched, and Gmail labels are never treated as ownership proof for the Star.

#### Opt-in "Checked" marker (`mark_checked = true`)
- Applied only on a **final clean verdict**: never while a deep Investigator review or deferred VirusTotal link check is pending (the marker is stamped only once all follow-up checks confirm the mail is clean), never in `dark` mode, never during observe-only catch-up, and never for `skip_review` mail.
- Never sets `\Flagged` or `\Seen`; it is removed again if the Investigator or a delayed VirusTotal hit later upgrades the mail to a warning.
- Mailboxes configured in `card_only` mode — or paused in `card_only` by the safety circuit-breaker / Portal pause toggle — skip `Dokimasia-Checked` like every other automatic IMAP write.
- **Capability-adaptive durable outbox:** Every non-dark PostgreSQL mailbox uses the durable `profile_action_outbox` with crash-safe checkpoints and automatic circuit-breaker pausing on uncertain IMAP acknowledgements. Servers advertising `CONDSTORE` + `UIDPLUS` + `\*` (Dovecot, Mailcow, Fastmail, Cyrus) use **Tier A** conditional `UNCHANGEDSINCE` + `COPYUID` + `UID EXPUNGE`; Gmail (`X-GM-EXT-1`, `[Gmail]/Spam`) and generic IMAP servers use **Tier B** with SHA-256 digest readback, Gmail label mirroring, ledger-proven flag ownership, and guarded `safe_expunge`.

#### Client compatibility

| Client | Warnings | `Dokimasia-Checked` |
|---|---|---|
| **Thunderbird** | Flag star; `Dokimasia-*` visible as tags after adding them under *Settings → Tags* (or enable `thunderbird_labels` for coloured `$label*` tags) | Visible as a tag once added under *Tags* |
| **FairEmail** | Flag (coloured from Apple Mail bits) and `Dokimasia-*` shown as keyword labels | Shown as a keyword label |
| **Gmail** (web/app) | Star + `Dokimasia/<State>` label (or labels-only) | `Dokimasia/Checked` label |
| **Apple Mail** | Coloured flag (yellow/orange/red) | **Not visible**: Apple Mail hides custom IMAP keywords |

FairEmail displays the raw Apple Mail colour bits (`$MailFlagBit0/1/2`) as keywords and localises Thunderbird `$label1..5` tags (e.g. "Belangrijk" in Dutch). If that is noisy, set `apple_mail_colours = false` (flags then show uncoloured in Apple Mail) and keep `thunderbird_labels = false`.

#### Thunderbird setup (`user.js` / Tags)
Unlike FairEmail (which displays every IMAP keyword automatically), **Thunderbird** stores unknown IMAP keywords in its local `.msf` index but **hides them in the UI** until they are defined under `mailnews.tags.<lowercase-key>.*`.

Add the tags manually via *Settings → General → Tags* or place the following in `<Thunderbird profile>/user.js` while Thunderbird is closed (then restart Thunderbird and ensure the *Tags* column is visible). Note that Thunderbird matches tag preference keys in **lowercase** (`dokimasia-checked`, not `Dokimasia-Checked`):

```js
// Dokimasia IMAP state keywords (loaded by Thunderbird on startup)
user_pref("mailnews.tags.dokimasia-checked.tag", "Dokimasia Checked");
user_pref("mailnews.tags.dokimasia-checked.color", "#2E8B57");

user_pref("mailnews.tags.dokimasia-review.tag", "Dokimasia Review");
user_pref("mailnews.tags.dokimasia-review.color", "#3366FF");

user_pref("mailnews.tags.dokimasia-suspicious.tag", "Dokimasia Suspicious");
user_pref("mailnews.tags.dokimasia-suspicious.color", "#FF9900");

user_pref("mailnews.tags.dokimasia-phishing.tag", "Dokimasia Phishing");
user_pref("mailnews.tags.dokimasia-phishing.color", "#CC0000");

// Optional: legacy $Dokimasia* keywords from versions before #112
// user_pref("mailnews.tags.$dokimasiareview.tag", "$Dokimasia Review");
// user_pref("mailnews.tags.$dokimasiareview.color", "#3366FF");
// user_pref("mailnews.tags.$dokimasiasuspicious.tag", "$Dokimasia Suspicious");
// user_pref("mailnews.tags.$dokimasiasuspicious.color", "#FF9900");
// user_pref("mailnews.tags.$dokimasiaphishing.tag", "$Dokimasia Phishing");
// user_pref("mailnews.tags.$dokimasiaphishing.color", "#CC0000");
```

#### Cleaning up old keywords
Versions before #112 also wrote one keyword per intent (`MGAction<id>`, `MGInv<id>`, `MGClawback<id>`) and `$Dokimasia*` keywords, which clients like FairEmail list as separate labels. They stay recognised read-only (ownership and clean-up), but nothing writes them any more. To remove them, run the opt-in cleanup tool (dry-run by default, FLAGS-only, refuses Trash/Junk, never touches `\Seen`, `\Flagged`, colour bits or your own keywords):

```bash
python3 scripts/cleanup_imap_keywords.py --config config/mailboxes/<name>.toml                    # dry-run counts
python3 scripts/cleanup_imap_keywords.py --config config/mailboxes/<name>.toml --migrate-legacy --apply
```

`MG*<id>` keywords that are the *only* proof Dokimasia set a `\Flagged` are kept (reported as `kept_sole_proof`) so Dokimasia can still remove its own flag later.

In every mode:
- `\Seen` is **never** set (`EXAMINE` + `BODY.PEEK[]`).
- If a message is **already `\Flagged`** by a human (no Dokimasia ownership keyword on custom-keyword servers, or lacking ledger proof on Gmail), Dokimasia leaves its flags untouched.
- If a Dokimasia-owned `suspicious` message (orange) is confirmed `suspicious`, it stays flagged in `INBOX`. When the Investigator upgrades a `suspicious` message to `phishing` (or upgrades `safe`/`review` to `phishing` **with independent evidence**), Dokimasia recolours the Dokimasia-owned flag to red (removing stale colour bits and keywords via conditional store checks) and moves unread messages into `AI Quarantine`. Safe/review → phishing upgrades without independent evidence stay red-flagged in `INBOX`.
- Quarantine moves copy first, verify destination `Message-ID`, and delete the source copy using single-UID `UID EXPUNGE` when `UIDPLUS` is advertised (or guarded bare `EXPUNGE` otherwise).
- In `[folders]`, `quarantine` works as an alias for `review` (default `AI Quarantine`; existing `AI Reviewed` folders stay supported), and `spam`, `sent`, and `archive` accept `""` or `"auto"` for automatic RFC 6154 `SPECIAL-USE` discovery.
- **Custom context folders & consent-gated learning (`v2026.12.24`+):** You can allow Stage-2 investigations to inspect up to 5 custom folders alongside `Sent`, `INBOX`, and `Archive` via `[folders].context_extra` / `context_exclude` or by approving discovered folders in **Portal → Learning → Context folders** (`auto_discover_context_folders = true` by default; `Trash`, `Junk`/`Spam`, `Drafts`, and Quarantine are always excluded, and folder names are masked to opaque roles before reaching AI models). Hybrid discovery spans Mailcow/Dovecot (`.` and `/`), Fastmail, and Gmail (skipping redundant user-label suggestions while `[Gmail]/All Mail` is active). Folders explicitly approved for **Context + Learning** also allow clean, authenticated messages filed quickly out of `INBOX` to earn reversible sender familiarity once verified against Dokimasia's intake record and message digest.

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
- **Localized folder discovery (RFC 6154 `SPECIAL-USE`):** Dokimasia automatically finds localized Sent, All Mail/Archive, Spam, and Trash folders across Gmail account languages (e.g. `[Gmail]/Sent Mail`, Dutch `[Gmail]/Verzonden berichten` / `[Gmail]/Prullenbak`, German `[Google Mail]/Gesendet` / `[Google Mail]/Papierkorb`, or French `[Gmail]/Messages envoyés` / `[Gmail]/Corbeille`), skipping Trash and Spam during context reads and excluding drafts, self-sent copies in `\All`, and duplicate `Message-ID`s.
- **`AI Quarantine` & `UIDPLUS` / Auto-Expunge:** `AI Quarantine` appears as a Gmail label. Under `mode = "move"`, Dokimasia copies high-risk messages into `AI Quarantine`, verifies the destination `Message-ID`, and removes the `INBOX` label via single-UID `UID EXPUNGE` (`UIDPLUS`). Quarantined mail stays archived safely under `AI Quarantine` regardless of Gmail Auto-Expunge settings.
- **Gmail labels (`X-GM-EXT-1`), `\Flagged` (Star) & ledger-backed ownership:** Because Gmail omits custom IMAP keywords, Dokimasia applies native `Dokimasia/<State>` Gmail labels via `X-GM-EXT-1` (`Dokimasia/Review`, `Dokimasia/Suspicious`, `Dokimasia/Phishing`, plus optional `Dokimasia/Checked`). Set `gmail_star_warnings = false` to run in labels-only mode (keeping stars completely untouched); when starring is enabled, Dokimasia applies standard `\Flagged` (Star) and verifies PostgreSQL ledger ownership before any automated unflagging or Investigator quarantine move, leaving your own Gmail stars intact.
- **Consumer `@gmail.com` vs. Google Workspace custom domains:** Shared consumer domains (`gmail.com`, `googlemail.com`) never gain private own-domain trust, so strangers using `@gmail.com` never bypass first-contact, hidden-HTML, impersonation, or escalation checks. Google Workspace accounts on your own private domain retain private own-domain trust.
- **App Password scope transparency:** Unlike Mailcow or Fastmail, Google App Passwords apply account-wide rather than IMAP-only. Zero outbound sending on Gmail is guaranteed by Dokimasia's codebase, which contains **zero SMTP client code**.

---

### Generic IMAP Provider (Migadu, Mailbox.org, Posteo, iCloud, Proton Bridge)

1. Enable IMAP and create an app-specific password if available.
2. Set `rspamd_headers = false` in `config/instance.toml` unless your provider attaches `X-Spamd-Result` headers. Mailboxes without Rspamd work with full feature parity — two-way correspondence checks, context-aware IBAN verification, and Investigator clears all work identically without spam-score headers.
3. Check one received email's raw headers to confirm `[imap].authserv_id`.
4. Optionally add a `[mailbox_profile]` section in your mailbox config (`policy_preset` and `role_description`) if this mailbox has a specific role such as billing or customer support.
5. Start in `mode = "dark"` for 24 hours and check **Mail Stream** in the portal to confirm `SPF/DKIM/DMARC` parse properly before switching to `flag_only` or `move`.

---

### Not Supported: Outlook.com / Hotmail / Microsoft 365

Microsoft retired Basic Authentication / App Passwords for consumer and business Microsoft accounts, requiring OAuth2 (`XOAUTH2`) and Azure/Entra app registrations. Dokimasia focuses on standard IMAP app-password servers and Gmail App Passwords; Microsoft OAuth2 is not supported unless explicitly requested by users.

### Investigating missing authentication evidence

Check the mailbox's Analysis page after normal delivery. For a live message the
timeline distinguishes an absent stamp, an unmatched receiving host, and a
matched stamp. A match alone does not establish a pass. Review the separate
DKIM and DMARC results and whether this message requires either or both.
Imported and forwarded messages may lack the receiving server's evidence.
Never substitute a sender's signing domain, a wildcard or a forwarding host
for the configured trusted edge.

The mailbox warning appears when at least 18 of 20 eligible deliveries (90%
or more over the retained window, minimum 20) lack a matching host. Retries
count once. No-header, local, catch-up and unsuccessful runs are excluded.
Compare the exact host token on fresh incoming messages with
`[imap].authserv_id` and confirm your provider strips forged edge stamps.
After a configuration correction check a fresh delivery. The warning ages
out with the retained observations. It never changes authentication or scores.
