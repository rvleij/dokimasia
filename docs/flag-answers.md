# Portal Decision Choices & Review Effects

Only a confirmed human `POST` submission in the web portal records a decision. Automated checks and the background Investigator never move mail to `Junk`, block senders, or train external spam filters.

## Active Portal Choices

| Decision | Effect |
|---|---|
| **This is spam** (`review_spam`) | Records your spam verdict. If manual `Junk` moves are enabled, queues an audited move to `[folders].spam` (checking `decision.source_folder` and quarantine if already quarantined) and blocks that sender for your mailbox only after the move succeeds. |
| **Legitimate email** (`review_valid`) | Marks the email safe for your mailbox and learns its safe pattern when no hard warning or manual label blocks learning. When the worker restores the inbox flag, it reinforces sender/org baselines (known link hosts, attachments, asks, client family when DMARC passes) and saves deferred thread turns when DMARC did not fail and participants did not shift. |
| **Legitimate & verify bank account** (`review_valid_anchor`) | Offered when DMARC does not fail and auth passes via DMARC, aligned DKIM, or local submission (with no changed-IBAN, uncertainty, or hard warning): marks the email safe and pins its single new IBAN as a verified payment anchor. |
| **I'll handle it myself** (`review_self`) | Records your choice without touching IMAP flags, folders, sender trust, or spam filters. |
| **Restore from Junk** (`spam_restore`) | Queues a verified move back from `[folders].spam` to `INBOX` and withdraws the sender block created by that decision (keeping any independent block). Does not undo prior external spam-filter training. |

## Historical Legacy Records (`/t3/<token>` & Old Choices)

Older records remain read-only in portal audit history without being re-executed (`flag_spam`, `flag_real`, `flag_unneeded`). Legacy `/t3/<token>` follow-up links remain valid for 72 hours using single-use HMAC tokens (`POST` choices: `verdict_spam`, `trust`, `discuss` — none grant IBAN anchor authority or move mail to `Junk`); the older external Tier-3 runner is retired.

## Transactional Guarantees

- Each choice, trust update, audit entry, and queued mailbox action commits in one atomic PostgreSQL transaction.
- Queuing a choice saves your instruction; the portal shows live receipts after the mailbox worker finishes the IMAP action.
- Closed-loop learning runs inside the mailbox worker, keeping the portal on the restricted `dokimasia_cards` role.
- Recorded human decisions are immutable.

