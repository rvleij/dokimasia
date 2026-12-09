# Tier-3 Incident Cards (Optional External Hook)

> **Note:** Dokimasia's primary autonomous triage workflow is the built-in Async Investigator harness ([`docs/target-architecture-agent-harness.md`](target-architecture-agent-harness.md)) paired with the web portal. Tier-3 incident cards (`/t3/<token>`) remain supported for opt-in external Tier-3 hook integrations (`[features].tier3_external_hook = true`).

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

## Receipt Delivery Bridge

When an external gateway cron delivery queue is configured (`dokimasia/tier3_delivery.py` / `scripts/dokimasia-tier3-receipts.py`):

- The queue renderer emits a literal card block from the exact queue row for verbatim forwarding.
- `scripts/dokimasia-tier3-receipts.py` publishes committed feedback once by stable ID and enqueues the delivery receipt through the configured host gateway delivery queue using execution ID `dokimasia-tier3-receipt:<nonce>`. It does not open a separate E2EE client.
- Durable receipts remain in PostgreSQL `meta[tier3_receipt:<nonce>]`. `delivered_at` records gateway transport success (not end-to-end client readback). Pending deliveries survive gateway restarts; `unknown`/`failed`/`suppressed` states remain unacknowledged and surface an operational error rather than blindly resending (at-most-once queue dispatch).

## Least-Privilege Grants & Rollback

All required `dokimasia_cards` grants for Tier-3 cards are included in [`deploy/sql/001-baseline.sql`](../deploy/sql/001-baseline.sql) and applied automatically by `python -m dokimasia.migrate`. The HTTP portal role (`dokimasia_cards`) receives no payment-anchor write grants and no `UPDATE`/`DELETE` on `meta`, preventing modification of cursors or watermarks. Never supply the writer `DOKIMASIA_DSN` to the portal process.

If disabling the optional Tier-3 hook integration, set `[features].tier3_external_hook = false`, disable any external host receipt cron, and retain durable receipt rows in PostgreSQL for audit reconciliation rather than restoring an older database snapshot over concurrent writes.

## Verification Tests

Run the dedicated Tier-3 unit, HTTP, and isolated PostgreSQL test suites:

```bash
python3 -m unittest tests/test_tier3_cards.py tests/test_tier3_http.py tests/test_tier3_delivery.py tests/test_tier3_queue_card.py
python3 scripts/test_disposable_pg.py tests/test_tier3_cards_pg.py
```

Never point PostgreSQL tests at a production DSN; production acceptance checks must only use explicitly labeled synthetic `TEST` rows.
