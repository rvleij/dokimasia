# Portal Decision Answers & Review Feedback Contracts

Only a confirmed human `POST` in the authenticated web portal records a decision. Automated investigation and classification never move mail to `Junk`, block senders, or train an external spam filter on their own.

## Active Review Contracts (`review_v3` / `review_v4`)

Defined in [`dokimasia/review_feedback.py`](../dokimasia/review_feedback.py) and executed via [`dokimasia/decisions.py`](../dokimasia/decisions.py) and [`dokimasia/profile_actions.py`](../dokimasia/profile_actions.py):

| Choice | Contract Meaning | Effect |
|---|---|---|
| `review_spam` | `spam` (`review_v3`) / `spam_to_junk` (`review_v4`) | Records the human spam judgment. Under `review_v4` (when manual Junk moves are enabled for the mailbox), queues an audited IMAP move to the configured `[folders].spam` folder (`Junk` / `Spam` / `[Gmail]/Spam`) and blocks the sender for that mailbox only after the move succeeds. |
| `review_valid` | `legitimate` | Marks the message as legitimate for that mailbox and optionally learns the isolated message shape when no hard veto or protected manual contact label blocks learning. When the mailbox daemon executes the queued `unflag_restore` intent (`dokimasia/card_intents.py`), it also applies closed-loop behavioral learning (gated on zero hard hits, zero review veto, and valid approval): reinforcing `sender_style_profile` and non-shared `domain_style_profile` (known link domains, attachment types, asks, mailer family) when `DMARC=pass`, and committing any deferred `thread_turn_snapshot` into `thread_state` when `dmarc != "fail"` and no `participant_shift` occurred. |
| `review_valid_anchor` | `legitimate_anchor` | Marks the message as legitimate and explicitly verifies the sender's new IBAN payment anchor (`portal_verify_payment_anchor`) when DMARC passes and no hard/changed-IBAN veto applies. |
| `review_self` | `self` | Records that the user will handle the email manually. Leaves the email and its flags unchanged — no sender block, no `Junk` move, and no spam-filter training. |
| Restore from Junk (`spam_restore`) | Correction on a confirmed `review_v4` Junk move | Queues a verified move back from `Junk` to `INBOX` and withdraws the sender block introduced by that specific decision (while preserving any independent reason to keep the sender blocked). Note: reversing the move reports ham to the mail server if supported, but cannot retroactively erase prior external spam training. |

## Historical Pre-Rank-4 Legacy Choices (`legacy_v1`, No Longer Active Write Paths)

Earlier versions of Dokimasia recorded flag-investigation answers under the `legacy_v1` contract. Existing historical rows remain readable in the audit trail without being modified or re-executed:

| Legacy Choice | Historical Effect |
|---|---|
| `flag_spam` | Blocked the sender for that mailbox and queued a single `hold` intent. The email remained in place with its existing or newly applied flag; no move and no Rspamd training occurred. |
| `flag_real` | Recorded human trust for that mailbox while preserving existing manual labels. No IMAP action; the email remained in place. |
| `flag_unneeded` | Recorded the judgment only, with no mailbox action and no change to sender trust. |

## Transactional & Audit Guarantees

- Each portal decision commits the choice, contact/trust update, audit record (`decision_audit`), and queued effect row (`card_action` or `profile_action_outbox`) inside a single PostgreSQL transaction.
- `decision_audit.result = spam_hold_queued_and_sender_blocked` (legacy) or queued outbox rows indicate that the intent has been persisted, not that the IMAP daemon has already executed it. The portal renders live execution receipts from `card_action` / `profile_action_receipt`.
- Closed-loop behavioral learning on valid approvals executes strictly inside the mailbox daemon writer (`dokimasia/card_intents.py`) after the `card_action` transaction commits, preserving zero direct write grants for the least-privilege `dokimasia_cards` portal role.
- Previously recorded answers are immutable and are never rewritten or re-executed automatically.
