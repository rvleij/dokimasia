# Quiet Hours for Dokimasia Decision Notifications

Dokimasia supports configurable quiet hours for non-urgent push notifications via PostgreSQL (`dokimasia.decision_notice_hours`, disabled by default).

## Behavior

- **Window & shared time zone:** Configured by `starts` (inclusive, default `00:00:00`), `ends` (exclusive, default `08:00:00`), and `timezone` (any valid IANA time zone such as `UTC` or `Europe/Amsterdam`, validated by the database). Calculations do not depend on the database session time zone. Flag-investigation daily budgets (`dokimasia.flag_investigation.reserve()`) and daily/monthly flag reports also use `dokimasia.decision_notice_hours.timezone` as the single shared calendar day boundary (falling back to `[instance].timezone` / `UTC`).
- **Immediate portal visibility:** All cases still appear in the web portal right away; quiet hours only hold non-urgent push notifications until morning.
- **Response deadlines:** For deferred items only, response windows start counting when quiet hours end — **72 hours** for follow-up cases and **14 days** for standard mail decisions.
- **Overnight summary batch:** As soon as quiet hours end, the scheduler sends a single consolidated morning summary (`Dokimasia — Action: overnight summary (N cases)` in English, localized for `nl` and `de`) listing queued cases through each recipient's configured channel (`ntfy`, `webhook`, `telegram`, or `matrix`; `none` stays portal-only).
- **Idempotency & retries:** During a delivery outage, the pending batch keeps its original body, destination, and deduplication key, retrying with exponential backoff starting at **60 seconds** (up to 3600 seconds) — including when a Matrix server returns HTTP 200 without an event ID.
- **Urgent bypass:** High-severity threats bypass quiet hours immediately:
  - Confirmed hard security evidence, **or**
  - An unambiguous bank-account/IBAN change against a verified or observed payment anchor.
  - Routine warning prose or AI confidence alone never triggers the urgent bypass.
- **Uninterrupted background protection:** IMAP inbox flagging, quarantine moves, and health monitoring continue running normally throughout quiet hours.

## Activation & Rollback

1. **Ensure database setup has run:** The quiet-hours configuration row and time-window logic are installed automatically by `python -m dokimasia.migrate`. When `[instance].timezone` is set to a non-UTC timezone and the quiet-hours row is still untouched (`enabled = false AND timezone = 'UTC'`), `migrate` seeds `decision_notice_hours.timezone` automatically from `instance.toml` without overwriting custom SQL settings. Quiet hours start disabled (`enabled = false`) and do not affect existing alerts.
2. **Enable and configure your schedule:** Update the configuration row in PostgreSQL as the database owner, for example:
   ```sql
   UPDATE dokimasia.decision_notice_hours
   SET enabled = true,
       starts = '00:00:00',
       ends = '08:00:00',
       timezone = 'Europe/Amsterdam'
   WHERE singleton;
   ```
   Adjust `starts`, `ends`, or `timezone` outside active quiet hours after the morning batch has sent; already-queued notifications keep their scheduled morning delivery time.
3. **Disable cleanly:** Set `enabled = false` while leaving services running. New notifications resume immediate delivery, while any already-queued overnight summary still delivers on schedule. Never restore an older database snapshot over live decision or delivery records.
