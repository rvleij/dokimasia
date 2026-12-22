# Portal Decision Choices & Review Effects

Only a confirmed human `POST` submission in the authenticated web portal records a decision. Automated classification and background investigation never move mail to `Junk`, block senders on their own, or train external spam filters.

## Active Portal Review Choices

When you open an item in the web portal and confirm a choice, each button executes one well-defined action:

| Decision | Effect |
|---|---|
| **This is spam** (`review_spam`) | Records your human spam verdict. When manual `Junk` moves are enabled for that mailbox, queues an audited move to the configured `[folders].spam` folder (`Junk` / `Spam` / `[Gmail]/Spam`) — locating messages cleanly even if the Investigator or legacy Tier-3 clawback previously quarantined them via synced `decision.source_folder` and quarantine fallback — and blocks that sender for your mailbox only after the move succeeds. |
| **Legitimate email** (`review_valid`) | Marks the email safe for your mailbox and learns its safe message pattern when no hard warning or manual contact label blocks learning. When the mailbox worker restores the inbox flag, it also reinforces the sender's and authenticated organization's behavioral baselines (known link hosts, attachment types, asks, and mail client family when DMARC passes) and saves any deferred thread turn cleanly when DMARC did not fail and participants did not shift. |
| **Legitimate & verify bank account** (`review_valid_anchor`) | Available when DMARC does not fail and authentication passes via DMARC, aligned DKIM, or local submission (with no changed-IBAN, uncertainty, or hard warning blocking verification): marks the email legitimate and pins the sender's single newly introduced IBAN as a verified payment anchor for future invoices. |
| **I'll handle it myself** (`review_self`) | Records that you will handle the message manually. Leaves the email, its IMAP flags, sender trust, and spam filters completely untouched. |
| **Restore from Junk** (`spam_restore`) | Available after a confirmed spam move to `Junk`: queues a verified move back from `Junk` to `INBOX` and withdraws the sender block created by that specific decision (while keeping any independent block reason). Reporting ham back to the server cannot retroactively undo prior spam training on external mail filters. |

## Historical Legacy Choices (Read-Only)

Older records created under earlier portal workflows stay readable in the portal audit history without ever being altered or re-executed:

| Legacy Choice | Historical Effect |
|---|---|
| `flag_spam` | Blocked the sender for that mailbox and kept a single hold flag without moving mail to `Junk` or training Rspamd. |
| `flag_real` | Recorded human trust for that exact sender while leaving manual labels intact and taking no IMAP action. |
| `flag_unneeded` | Recorded the human decision only, with no mailbox or trust change. |

## Transactional & Audit Guarantees

- Every confirmed decision stores your choice, any trust update, the audit entry, and the queued mailbox action inside a single atomic PostgreSQL transaction.
- Queuing a choice proves the portal saved your instruction — not that the IMAP server has already finished executing it. The portal displays live execution receipts once your mailbox worker completes the IMAP action.
- Closed-loop behavioral learning on safe approvals executes inside the mailbox worker rather than the web portal, keeping the web portal strictly restricted to the least-privilege `dokimasia_cards` database role.
- Previously recorded human decisions are immutable and are never rewritten or replayed automatically.
