# Metadata Campaign Correlation, Arrival Anomalies & Flood Detection

## Privacy & Authority Boundaries

Cross-mailbox metadata correlation is strictly an observation hint — **never** a sender reputation score, verdict, or routing permission. Every mailbox's sender reputation and campaign decisions stay completely isolated per mailbox. Matching a shared metadata shape never elevates risk on its own, since newsletters and ordinary transactional alerts commonly share structure across mailboxes.

Correlation keys use only the offline Public Suffix List registrable sender domain paired with eight coarse structural booleans (such as whether an attachment container, mailing-list header, or reply header is present). No subject, body, link, filename, attachment content, content hash, or sender local-part enters shared tables.

The bundled Mozilla Public Suffix List (sourced verbatim from `/usr/share/publicsuffix/public_suffix_list.dat` with its MPL-2.0 notice at `dokimasia/public_suffix_list.dat`, SHA-256 `f3604fee29f4a2234547ca068da1e4c6a1c480418f1c418d4b4040633be501b4`) handles ICANN and private sections, longest-match rules, wildcards, and exceptions completely offline with zero runtime network traffic. Unknown suffixes keep the exact host instead of guessing two labels; bare public suffixes and invalid hosts are ignored. Internationalized DNS names are normalized carefully without merging unrelated tenants via lossy Unicode mappings.

## Correlation Windows & Retention

- **Rolling 24-hour campaign grouping:** Each newly seen message joins an existing random campaign reference when a matching observation was seen in the previous 24 hours (`arrival - 24h < observed_at <= arrival`), rather than rigid calendar-day buckets. Repeated observations of the same mailbox and `Message-ID` never extend or inflate counts.
- **Lazy 30-day expiration:** During shared campaign writes, observations older than 30 days and unreferenced campaigns anchored over 30 days ago expire automatically. Existing mailbox audit logs and `Message-ID` histories are never deleted by campaign cleanup.
- **Transactional updates:** Campaign observations and decision evidence commit atomically alongside the classified message record (never on dry runs, skipped mail, duplicates, or failed model calls).

## Per-Correspondent Arrival Anomalies

Only successfully classified messages with a valid `Message-ID` contribute to arrival statistics (duplicates, errors, and skipped messages are excluded). On live incoming mail, arrival time comes from first observation rather than the sender's `Date` header; during historical `INBOX` catch-up slices, arrival time uses the message's `Date` header clamped to `<= now` so older mail never inflates current-hour bursts.

For each exact mailbox and correspondent, current rolling hour, day, and week counts are compared against a historical baseline ending 24 hours earlier (looking back up to 28 days, using only complete observed baseline windows rather than fabricated zeros):

- **Hour anomaly:** At least 20 messages in the past hour **and** at least 10× the prior hourly rate (requires at least 7 measured days and 7 baseline messages).
- **Day anomaly:** Strictly above `max(20, 5 × median, median + 6 × max(1, MAD))` across complete observed 24-hour windows (7–28 days).
- **Week anomaly:** Strictly above `max(50, 5 × median, median + 6 × max(1, MAD))` across four complete 7-day windows.

Arrival-volume anomalies can raise a warning floor only to `review` — never to `suspicious` or `phishing` — and can never lower an existing security floor. Unseen UTC send hours (requiring at least 20 prior classified messages across 7+ days) are surfaced as context for review without raising risk on their own.

## Mailbox-Wide Email-Bombing Flood Detection

Dokimasia also detects **subscription-bombing / email-bombing floods** designed to bury genuine bank, MFA, or account-takeover alerts under sudden waves of confirmation signups — without false-triggering on legitimate company or family message threads:

- **Distinct domains & exclusions:** Scans classified arrivals in the mailbox over a rolling **15-minute window** (up to 500 recent messages, including the current arrival), **excluding** established two-way contacts, reply turns (`In-Reply-To` or `Re:`/`Aw:`/`Antw:`/`Sv:` subjects), and historical `INBOX` catch-up slices (catch-up bypasses live flood detection completely so backlog triage never triggers false flood alerts). Grouping by **registrable sender domain** collapses bursts from a single company or consumer provider cleanly.
- **Corroborated adaptive trigger (primary):**
  - Adaptive threshold: `max(adaptive_floor, 5.0 × baseline_p95_15m)`, where each mailbox's normal 15-minute pace comes from its 90-day learned baseline, and `adaptive_floor` is **12** for low-volume or personal mailboxes and **25** for high-cold support or billing mailboxes (or baseline `p95 > 2.0`).
  - **Corroboration requirement:** At least **50%** (and at least **8** distinct domains) of the surge must carry bulk, mailing-list, automated signup (`noreply`/`newsletter`/`welcome`/`confirm`), or multilingual signup/confirmation cues — never raw volume alone.
- **Extreme multi-domain safety net:** Even without subscription cues, an extraordinary surge exceeding `max(40, 8.0 × baseline_p95_15m)` distinct non-reply, non-mature domains triggers flood mode.
- **Alert consolidation & cooldown:** When a flood activates, Dokimasia holds flood status active for 30 minutes (extending while the surge continues), emits **one consolidated high-priority flood alert** per 6-hour cooldown, and shows an urgent flood banner on the portal **Overview** page.
- **Protecting buried real alerts:**
  - Any arriving security, MFA, password-reset, or bank alert while flood mode is active is flagged as a likely **buried flood alert** and pushed immediately without waiting for background investigation.
  - Routine low-severity cold-sender notifications are temporarily suppressed during an active flood to prevent notification fatigue, while hard security signals, IBAN warnings, and IMAP flagging remain unaffected.

## Cross-Mailbox Privacy Boundary

Evidence records shared with a worker carry only the anonymous campaign reference, sender domain, coarse shape booleans, and whether another local mailbox observed the same metadata — never another mailbox's address, `Message-ID`, subject, body, or human conclusion.

## Offline & PostgreSQL Verification

Run the isolated offline test suite (zero network or database credentials required) or the disposable PostgreSQL suite:

```bash
env -i PATH="$PATH" PYTHONDONTWRITEBYTECODE=1 python3 -B tests/run_campaign_offline.py
python3 scripts/test_disposable_pg.py tests/test_campaign_pg.py
```

Never point PostgreSQL tests at a production database.
