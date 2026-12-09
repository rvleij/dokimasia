# Tier-3 Incident Cards — Verification & Acceptance Criteria

This document defines the behavioral contract, expected HTTP responses, safety boundaries, and verification procedure for the optional Tier-3 incident card endpoint (`/t3/<token>`, implemented in [`dokimasia/tier3_cards.py`](../dokimasia/tier3_cards.py), [`dokimasia/tier3_delivery.py`](../dokimasia/tier3_delivery.py), and [`dokimasia/card_server.py`](../dokimasia/card_server.py)).

## Functional & Security Contract

1. **Signed incident-bound view token:** Each `tier3-view-v1` HMAC token binds `mailbox`, escalation `case` ID, sender address, `Message-ID`, expiry (`TTL = 72 hours`), and single-use `nonce`, and must match its immutable registry record in `dokimasia.meta` (`tier3_question:<mailbox>:<case>`).
2. **Read-only `GET`:** `GET /t3/<token>` verifies the token and renders the three `POST` actions sharing one nonce without writing to PostgreSQL or consuming the token (neutralizing chat/browser link-preview bots).
3. **Strict choice semantics:**
   - `verdict_spam`: records scam feedback, incident annotation, and scoped reputation **only** — no IMAP flag/folder change, no `Junk` move, no `EXPUNGE`, and no Rspamd training.
   - `trust`: records human contact trust (`kind_source='human'`) using the shared P0 trust path without overwriting unrelated human labels.
   - `discuss`: consumes the nonce and queues an explanation request/receipt without changing incident verdict, contact trust, or sender reputation.
4. **No payment-anchor authority:** Tier-3 card actions cannot create or modify verified `payment_anchors`.

## Expected HTTP & State Acceptance Cases

| Scenario | Expected HTTP Status | Expected Database / Side Effect |
|---|---|---|
| Valid token + `POST trust` | `200 OK` | Records `genuine` feedback + human contact trust + durable `tier3_receipt:<nonce>` in one PG transaction. |
| Second `POST` with a different choice on the same consumed token | `409 Conflict` | Rejected; no second application or mutation. |
| Valid token + `POST verdict_spam` | `200 OK` | Records `scam` feedback and scoped reputation; zero IMAP/Junk/Rspamd effects; all unrelated escalation rows remain unchanged. |
| Valid token + `POST discuss` | `200 OK` | Consumes the nonce and records a discussion receipt; incident verdict, contact trust, and sender reputation remain unchanged; subsequent typed answers cannot overwrite the consumed question. |
| Validly signed but expired token (>72h) | `410 Gone` | Rejected; no escalation or contact mutations. |
| Validly signed token with unknown/mismatched nonce | `400 Bad Request` | Rejected; no escalation or contact mutations. |
| Concurrent submissions on the same nonce | One `200 OK`, others `409 Conflict` | Atomic nonce consumption prevents double-application. |

## Delivery & Operational Boundaries

- **At-most-once receipt dispatch:** When `scripts/dokimasia-tier3-receipts.py` bridges receipts into an external gateway delivery queue, durable `pending` rows survive gateway restarts. A crash mid-delivery may leave a receipt in `unknown` state: the receipt row remains in PostgreSQL and raises an operational error rather than blindly re-sending a duplicate notification.
- **Least-privilege HTTP role:** The portal connects exclusively as `dokimasia_cards` (no writer `DOKIMASIA_DSN`, no payment-anchor write grants, no `UPDATE`/`DELETE` on `dokimasia.meta`).
- **Safe rollback:** To disable Tier-3 cards, disable `[features].tier3_external_hook` and any external receipt-bridge cron job, leaving existing `tier3_receipt:*` rows in place for audit history. Never restore a full database backup over concurrent live mail or decision rows.

## Automated Verification Commands

Run the offline unit/HTTP tests and the isolated disposable PostgreSQL + pgvector suite:

```bash
# Offline unit, HTTP, delivery bridge, and queue renderer tests
python3 -m unittest \
  tests/test_tier3_cards.py \
  tests/test_tier3_http.py \
  tests/test_tier3_delivery.py \
  tests/test_tier3_queue_card.py

# Isolated disposable PostgreSQL + pgvector integration tests (concurrency, role isolation, rollback)
python3 scripts/test_disposable_pg.py tests/test_tier3_cards_pg.py
```
