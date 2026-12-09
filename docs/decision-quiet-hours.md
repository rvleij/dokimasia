# Quiet Hours for Dokimasia Decision Notifications

Dokimasia supports configurable quiet hours for non-urgent decision push notifications via the `dokimasia.decision_notice_hours` singleton table (included in [`deploy/sql/001-baseline.sql`](../deploy/sql/001-baseline.sql) and disabled by default).

## Behavior

- **Window & time zone:** Configured by `starts` (inclusive, default `00:00:00`), `ends` (exclusive, default `08:00:00`), and `timezone` (any valid IANA time zone such as `UTC` or `Europe/Amsterdam`, validated by a database trigger). Calculations do not depend on the PostgreSQL session time zone.
- **Immediate portal visibility:** Decisions are always published to the web portal immediately. Quiet hours only defer non-urgent push notifications.
- **Response deadlines:** For deferred decisions only, the existing response deadline starts when quiet hours end — **72 hours** for research cases and **14 days** for mail decisions.
- **Overnight summary batch:** Once quiet hours end, the scheduled flush (`dokimasia/decision_notices.py`) delivers a single consolidated overnight summary (`Dokimasia — Action: overnight summary (N cases)` in English, localized for `nl` and `de`) containing all queued cases over the recipient's configured notification backend (`ntfy`, `webhook`, `telegram`, or `matrix`; `none` stays portal-only).
- **Idempotency & retries:** After an outage or delivery error, the original batch remains pending with its fixed body, destination, and transaction key (`decision-notice:<batch_id>`). Delivery errors are logged and retried with exponential backoff starting at **60 seconds** (capped at 3600 seconds), including when a Matrix server returns HTTP 200 without an event ID for an overnight batch.
- **Urgent Class-1 bypass:** High-severity cases bypass quiet hours through a separate immediate lane (`notice_urgent = true`):
  - Recorded hard evidence (`decision_evidence.hard = true` with non-empty `hard_hits`), **or**
  - An unambiguous payment-account change against a verified payment anchor (`payment.changed = true`, `payment.anchor_status = 'verified'`, and `payment.uncertain = false`).
  - Research prose or high model confidence alone does not trigger the urgent bypass.
- **No IMAP or monitoring changes:** IMAP flagging/moving and health monitoring continue running normally during quiet hours.

## Activation & Rollback

1. **Ensure schema baseline is applied:** The `dokimasia.decision_notice_hours` table, trigger, and `decision_notice_quiet_end()` function are installed automatically by `python -m dokimasia.migrate` (`deploy/sql/001-baseline.sql`). Quiet hours start with `enabled = false` and do not alter existing decisions or delivery receipts.
2. **Enable and configure your local window:** Update the singleton row in PostgreSQL as the database owner, e.g.:
   ```sql
   UPDATE dokimasia.decision_notice_hours
   SET enabled = true,
       starts = '00:00:00',
       ends = '08:00:00',
       timezone = 'Europe/Amsterdam'
   WHERE singleton;
   ```
   Change `starts`, `ends`, or `timezone` outside active quiet hours after the latest overnight batch has been prepared; already-deferred decisions retain their recorded `notice_due_at` slot.
3. **Functional disable / rollback:** Set `enabled = false` while keeping the current application image running. This stops new deferrals while preserving existing pending overnight batches and their deadlines so queued summaries still deliver on schedule. Never restore a database backup over newer decisions or delivery receipts.
