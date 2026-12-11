# Tier-3 Incident Cards (Historical / Legacy Reference)

> **Note:** Since `v1.0.4`, Dokimasia's autonomous and on-demand deep investigations run completely in-process via the built-in Async Investigator harness ([`docs/target-architecture-agent-harness.md`](target-architecture-agent-harness.md)) and opt-in per-mailbox A2A agents ([`docs/a2a-agents.md`](a2a-agents.md)). The legacy external Tier-3 queue, cron runner, and receipt delivery bridge (`dokimasia-tier3-queue.py`, `dokimasia-tier3-receipts.py`, `dokimasia/research_ready.py`, `dokimasia/tier3_delivery.py`) have been retired; `[features].tier3_external_hook` is retained only as a deprecated no-op so existing configs upgrade cleanly. Historical PostgreSQL tables (`escalations`, `research_ready`, `tier3_receipt:*`) and `/t3/<token>` verification remain intact for audit compatibility.

## Signed View Tokens & Atomic Choices

`/t3/<token>` runs inside the existing portal HTTP server (`dokimasia/card_server.py`) using `DOKIMASIA_CARD_SECRET`. Each versioned HMAC payload (`tier3-view-v1`) binds mailbox, escalation ID, sender, `Message-ID`, expiry, and single-use nonce.

- A token must also be registered in PostgreSQL `meta[tier3_question:<mailbox>:<case>]`.
- Minting (`dokimasia/tier3_cards.py`) serializes on the incident, persists before returning, and never silently refreshes an expired link.
- Token TTL is **72 hours**. `GET /t3/<token>` performs read-only `SELECT` verification and displays three `POST` buttons; link previews never consume the token.

The three choices share a single `card_action` nonce:

- **`verdict_spam`:** Records scam / do-not-reply feedback, incident annotation, and scoped reputation. **No IMAP mutation, `Junk` move, `EXPUNGE`, or Rspamd training.**
- **`trust`:** Applies human contact trust (`kind_source='human'`) using the same shared P0 effects, scoped feedback, and incident update while protecting unrelated existing human labels.
- **`discuss`:** Consumes the question and queues an explanation request/receipt only; leaves incident verdict, contact trust, and sender reputation unchanged. The token cannot apply another answer later, and a typed answer cannot overwrite a consumed discussion question.

All choices, nonce consumption, and durable receipts commit in a single PostgreSQL transaction. `valid_feedback` and `matches_incident` remain mandatory for authoritative choices, and no payment-anchor authority is granted. Typed answers require explicit mailbox, case ID, and `Message-ID` (no bare-digit parsing or last-case inference).

## Durable Audit Receipts

Durable receipts from historical Tier-3 card actions remain in PostgreSQL `meta[tier3_receipt:<nonce>]` for audit reconciliation. The legacy external gateway receipt delivery bridge was retired in `v1.0.4`.

## Least-Privilege Grants & Audit Retention

All required `dokimasia_cards` grants for Tier-3 cards are included in [`deploy/sql/001-baseline.sql`](../deploy/sql/001-baseline.sql) and applied automatically by `python -m dokimasia.migrate`. The HTTP portal role (`dokimasia_cards`) receives no payment-anchor write grants and no `UPDATE`/`DELETE` on `meta`, preventing modification of cursors or watermarks. Never supply the writer `DOKIMASIA_DSN` to the portal process.

Retain historical `escalations`, `research_ready`, and `tier3_receipt:*` rows in PostgreSQL for audit reconciliation rather than dropping tables or restoring an older database snapshot over concurrent writes.

## Verification Tests

Run the dedicated Tier-3 unit, HTTP, and isolated PostgreSQL test suites:

```bash
python3 -m unittest tests/test_tier3_cards.py tests/test_tier3_http.py
python3 scripts/test_disposable_pg.py tests/test_tier3_cards_pg.py
```

Never point PostgreSQL tests at a production DSN; production acceptance checks must only use explicitly labeled synthetic `TEST` rows.
