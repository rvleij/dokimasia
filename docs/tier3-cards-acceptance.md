# Follow-Up Investigation Cards (`/t3/<token>`) — Verification & Acceptance Criteria

This document defines the HTTP contract, safety guarantees, and verification commands for the legacy follow-up investigation endpoint (`/t3/<token>`). Modern deep investigations and external A2A assistance run directly inside the built-in background Investigator.

## Functional & Security Guarantees

1. **Signed incident-bound token:** Each HMAC-signed link binds the mailbox, case ID, sender address, `Message-ID`, expiry (**72 hours**), and a single-use token registered in PostgreSQL.
2. **Read-only preview (`GET`):** `GET /t3/<token>` verifies the link and displays three `POST` buttons without writing to PostgreSQL or claiming the token (neutralizing chat/browser link-preview scanners).
3. **Strict choice semantics:**
   - `verdict_spam`: records spam feedback, case annotation, and scoped sender reputation **only** — no IMAP flag or folder change, no `Junk` move, no `EXPUNGE`, and no Rspamd training.
   - `trust`: records human trust for that exact sender within that mailbox using standard portal trust rules without overwriting unrelated human labels.
   - `discuss`: claims the token and records a clarification request without altering case verdict, contact trust, or sender reputation.
4. **No payment-anchor authority:** Follow-up card actions cannot create or modify verified IBAN payment anchors.

## Expected HTTP & State Acceptance Cases

| Scenario | Expected HTTP Status | Expected Database / Side Effect |
|---|---|---|
| Valid token + `POST trust` | `200 OK` | Records genuine feedback, human contact trust, and durable receipt in one PostgreSQL transaction. |
| Second `POST` with a different choice on the same claimed token | `409 Conflict` | Rejected; no second application or mutation. |
| Valid token + `POST verdict_spam` | `200 OK` | Records scam feedback and scoped reputation; zero IMAP/Junk/Rspamd changes; unrelated cases remain untouched. |
| Valid token + `POST discuss` | `200 OK` | Claims the token and records an explanation request; verdict, trust, and reputation remain unchanged and cannot be overwritten later. |
| Validly signed but expired token (>72h) | `410 Gone` | Rejected; no case or contact mutations. |
| Validly signed token with unknown/mismatched token record | `400 Bad Request` | Rejected; no case or contact mutations. |
| Concurrent submissions on the same token | One `200 OK`, others `409 Conflict` | Atomic token claim prevents double-application. |

## Operational Boundaries

- **Least-privilege HTTP role:** The portal runs solely under `dokimasia_cards` (no writer `DOKIMASIA_DSN`, no direct `payment_anchors` table write permissions — standard portal IBAN verification uses guarded `SECURITY DEFINER` RPCs and `/t3/<token>` has no payment-anchor authority — and no cursor/watermark deletion rights).
- **Audit retention:** Existing historical case and receipt rows stay intact in PostgreSQL for audit history. Never restore an older database snapshot over concurrent live mail or decision data.

## Automated Verification Commands

Run the offline unit/HTTP tests and the isolated disposable PostgreSQL test suite:

```bash
# Offline unit and HTTP tests
python3 -m unittest \
  tests/test_tier3_cards.py \
  tests/test_tier3_http.py

# Isolated disposable PostgreSQL + pgvector integration tests (concurrency, role isolation, rollback)
python3 scripts/test_disposable_pg.py tests/test_tier3_cards_pg.py
```
