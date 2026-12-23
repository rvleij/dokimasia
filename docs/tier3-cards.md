# Follow-Up Investigation Cards (Historical `/t3/<token>` Reference)

> **Note:** Autonomous and on-demand deep investigations run directly inside Dokimasia's built-in background Investigator ([`docs/target-architecture-agent-harness.md`](target-architecture-agent-harness.md)) alongside opt-in per-mailbox A2A agents ([`docs/a2a-agents.md`](a2a-agents.md)). The older external queue/cron runner and receipt bridge are retired; `[features].tier3_external_hook` remains accepted as a deprecated no-op so existing configuration files continue to upgrade smoothly. Historical case tables and `/t3/<token>` link verification stay available for audit compatibility.

## Signed View Tokens & Single-Use Choices

`/t3/<token>` is served by the portal HTTP server using `DOKIMASIA_CARD_SECRET`. Each signed link binds the mailbox, case ID, sender address, `Message-ID`, expiration timestamp, and a single-use token.

- Links must also match an active registered question in PostgreSQL.
- Link generation serializes per incident, persists before returning the link, and never silently refreshes expired links.
- Tokens remain valid for **72 hours**. Opening `GET /t3/<token>` verifies the link read-only and presents three `POST` buttons; chat or browser link previews never consume the token.

The three choices share one single-use nonce:

- **`verdict_spam`:** Records scam / do-not-reply feedback, case notes, and scoped sender reputation. **No IMAP flag change, no `Junk` move, no `EXPUNGE`, and no Rspamd training.**
- **`trust`:** Marks the exact sender address as human-trusted for this mailbox using the same portal trust rules while leaving unrelated human labels intact.
- **`discuss`:** Consumes the link and records a clarification request only; leaves the case verdict, contact trust, and sender reputation unchanged. Another choice cannot be applied later on the same token.

Each choice, token claim, and receipt commits in one atomic PostgreSQL transaction. No payment-anchor authority is granted by `/t3/<token>` actions, and manual follow-up answers require explicit mailbox, case ID, and `Message-ID` matching.

## Durable Audit History

Receipts from historical follow-up investigation actions remain stored in PostgreSQL for audit reconciliation alongside prior escalation records.

## Least-Privilege Permissions & Retention

All required portal database permissions for `/t3/<token>` are provisioned automatically by `python -m dokimasia.migrate`. The portal role (`dokimasia_cards`) has no direct `payment_anchors` table write permissions (standard portal IBAN verification runs through guarded `SECURITY DEFINER` RPCs, and `/t3/<token>` actions have no payment-anchor authority) and cannot overwrite or delete metadata watermarks. Never provide the writer `DOKIMASIA_DSN` to the portal service.

Keep historical case and receipt records in PostgreSQL for audit continuity rather than dropping tables or restoring an older backup over active mail data.

## Verification Tests

Run the unit, HTTP, and isolated PostgreSQL test suites for follow-up cards:

```bash
python3 -m unittest tests/test_tier3_cards.py tests/test_tier3_http.py
python3 scripts/test_disposable_pg.py tests/test_tier3_cards_pg.py
```

Never point PostgreSQL tests at a production database; acceptance tests should use only synthetic `TEST`-labeled records.
