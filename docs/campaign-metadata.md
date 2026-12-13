# Metadata campaign correlation and scoped arrival anomalies

## Boundaries

The shared layer is a correlation hint, **not** reputation, trust, a verdict, or
permission to route mail. `escalation.campaign_key(sender, subject)` and all
`ledger_reputation` keys remain unchanged and mailbox-scoped. Shared matching
alone does not raise a floor: newsletters and ordinary transactional mail can
legitimately have the same shape across mailboxes.

The key is the offline PSL registrable sender domain and eight coarse
categorical MIME/header shapes: attachment-container present, list-header
present, reply-header present. Only these booleans are retained; no subject,
body, URL, filename, attachment text, content hash, or sender-local part enters
the shared tables. This is deliberately the bounded-category alternative to
`baseline.live_shape`, independent of content intent classification.
`public_suffix.py` uses the complete bundled Mozilla list, including ICANN and
PRIVATE sections, longest matching rules, wildcards and exceptions. The source
is `/usr/share/publicsuffix/public_suffix_list.dat`, copied verbatim with its
MPL-2.0 notice to `dokimasia/public_suffix_list.dat`; no runtime network is used.
Bundled SHA256: `f3604fee29f4a2234547ca068da1e4c6a1c480418f1c418d4b4040633be501b4`.
Unknown suffixes retain the **exact host**, never the guessed last two labels;
public suffixes themselves and invalid hosts fail correlation. Unicode DNS names
and ASCII A-labels are canonicalized with stdlib IDNA; lossy transitional Unicode
mappings (such as sharp-s to `ss`) fail correlation rather than merge tenants.
Unambiguous ASCII A-labels remain accepted for these names. This conservative
handling is not a claim of full IDNA2008 Unicode validation.
Both preview and commit in `main` pass the original `facts['from_domain']`, not
the already-truncated legacy registrable domain. The global
`features.registrable_domain` helper and its other callers remain unchanged.
The new module and list are attested by daemon/cards/plumbing manifests.
Shared metadata remains an observation-only feature, not sender authentication.

## Durable model and transactions

`SCOPED_SCHEMA` installs the same portable tables on SQLite and PostgreSQL:

- `shared_campaigns`: random `campaign-<uuidhex>` shared dossier reference,
  registrable sender domain, categorical shape, immutable anchor timestamp.
- `campaign_observations`: mailbox, SHA256 of the exact Message-ID (metadata,
  not content), reference, first observed timestamp. Unique mailbox/token
  prevents retries, duplicate UIDs and restarts from inflating observations.
- `campaign_locks`: one permanent `global/v1` row. PostgreSQL locks it with
  `SELECT ... FOR UPDATE` inside an explicit transaction; SQLite uses
  `BEGIN IMMEDIATE`. This intentionally serializes short shared writes and
  expiry, avoiding absent-row and lock-delete races. No domain lock registry
  grows indefinitely.

Each new message joins the reference with the latest matching **observation**
where `arrival - 24h < observed_at <= arrival`, not a calendar-day bucket or
fixed window from the anchor. Consecutive distinct arrivals can therefore keep
one reference alive beyond its first 24h. `anchored_at` is immutable audit data.
An already observed mailbox/Message-ID keeps its original reference and original
observation timestamp: a duplicate never extends the rolling window. An exact
24h gap from the last real observation creates a new reference; future
observations do not qualify. Matching previews do not extend the window either.
The API's `write=False` path is read-only and never creates a provisional UUID.

On each shared write, observations older than 30 days expire; unreferenced
campaigns with anchors older than 30 days also expire. Thus cleanup is lazy
(next successful classification), not a separately installed timer. Existing
mail rows and escalation evidence are never deleted by this cleanup, so they
retain their own Message-ID and reference as an audit trail. Mailbox identity
and Message-ID token remain sensitive metadata in the shared local database.

`process_uid` previews metadata and computes scoped anomalies before prompting
and `policy.decide`. Successful classification then commits its mail row,
shared observation/reference and decision evidence in one transaction. Failure
before evidence rolls the transaction back. Shared standalone API writes also
commit/rollback atomically. No campaign writes occur for dry runs, bypassed
mail, duplicate early returns, or model failures. Existing payment observation,
IMAP actions, escalation enqueue and alert outbox are outside this new atomic
unit; this does **not** claim end-to-end IMAP exactly-once delivery or repair
pre-existing enqueue crash gaps. Concurrent same-mailbox classification is not
made globally exclusive; the shared observation and statistical counts dedupe
by Message-ID, while legacy daemon/incident concurrency remains unchanged.

## Arrival anomalies

Only `mail.status='classified'` counts. Duplicate/error/skipped rows and empty
Message-IDs do not count. SQL groups by Message-ID using the first successful
`first_seen` before filtering windows, so a later duplicate cannot move an old
arrival into a recent window. All queries bind exact mailbox and correspondent.
Sender `Date` is never consulted; future timestamps are excluded.

Current rolling hour/day/week counts include the current candidate once. The
comparison baseline ends at `now - DAY` and looks back at most 28 days. Its
measured span is from the oldest classified historical arrival for this exact
mailbox/correspondent to that baseline end, capped at 28 days. The hourly-rate
denominator is `max(7 days, measured span)`; it is not always 28 days. Older
history can establish capped coverage without adding old events to volume.
Only complete observed daily/seven-day windows are built, working backward
from baseline end, with zero windows **within that coverage** retained. No
zero-filled prehistory or partial window is fabricated. Raising hour/day rules
requires at least seven distinct baseline observations and seven measured days;
raising week rules additionally requires four complete observed weeks.
Non-finite candidate times are rejected explicitly before statistical queries.

- Hour: count >=20 **and** >=10 times prior hourly rate
  (`baseline events / (24 * prior_days)`, with `7 <= prior_days <= 28`).
- Day: strictly above max(20, 5*median, median+6*max(1,MAD)) across only complete
  observed daily windows (at least seven, at most 28).
- Week: strictly above max(50, 5*median, median+6*max(1,MAD)) across four
  non-overlapping seven-day baseline windows. Four samples are sparse, hence
  conservative absolute/ratio gates; thresholds are explicit heuristics.

These rules only raise to `review`, never hard/phishing/junk, and cannot lower
an existing floor. Safe model or known sender/campaign reputation cannot erase
them. Enabled escalation gets explicit anomaly reasons and still honors the
existing daily queue cap. Policy keeps a safe-model rule-only lift flagged in
INBOX. Existing per-mailbox `alert_recipient` delivery and routing remain untouched.

Time-of-day requires >=20 prior classified arrivals across >=7 days in the
previous 28 days. An unseen UTC hour is an **observation only**, appended to
signal context/evidence; it never raises a floor or triggers research by itself.
UTC avoids sender timezone/Date manipulation. Missing Message-ID disables the
new statistics/shared observation rather than guessing a content fingerprint.

## Mailbox-wide email-bombing flood detection (`mailbox_flood_state`)

In addition to per-correspondent arrival anomalies, [`dokimasia/campaign_metadata.py`](../dokimasia/campaign_metadata.py) (`evaluate_mailbox_flood`, backed by `deploy/sql/004-behavioral-profiles-v2.sql`) detects subscription-bombing / email-bombing attacks aimed at burying genuine bank, MFA, or account-takeover alerts under dozens of sudden signups — without false-triggering on legitimate work or life-event email bursts:

- **Distinct registrable domains & reply/mature exclusion:** Evaluates arrivals in `dokimasia.mail` over a rolling **15-minute window** (`FLOOD_WINDOW_S = 900`, bounded by `FLOOD_SCAN_LIMIT = 500`, including the current arriving message), **excluding** established `mature_two_way` contacts from `dokimasia.contact_identity_graph` and **excluding reply turns** (`:r1` shape / `In-Reply-To` or `Re:`/`Aw:`/`Antw:`/`Sv:` subjects). Grouping by **distinct registrable sender domains** naturally collapses single-organization and freemail human bursts (e.g., 30 colleagues at one company or 30 friends on Gmail each count as 1 domain).
- **Multi-signal adaptive corroboration (primary trigger):**
  - Adaptive threshold: `threshold = max(adaptive_floor, 5.0 * distinct_senders_15m_p95)` where `distinct_senders_15m_p95` is auto-learned from each mailbox's 90-day baseline in `dokimasia.mailbox_profile`, and `adaptive_floor` is **`12`** for `low_volume` / `personal_general` mailboxes (or unknown archetype with `p95 <= 2.0`) and **`25`** for `high_cold_support` / `transactional_billing` mailboxes or `p95 > 2.0`.
  - **Corroboration requirement (never volume alone):** Requires at least `>= 50%` (and `>= 8` distinct domains) of the burst to carry unsolicited subscription/bulk indicators (`List-Id` / `:l1:`, `newsletter` category, automated signup local-parts such as `noreply`/`newsletter`/`welcome`/`confirm`, or multilingual EN/NL/DE/FR signup/confirmation/welcome subject cues).
- **Extreme multi-domain safety net:** Keeps an uncorroborated high-bar fallback strictly at `max(40, 8.0 * distinct_senders_15m_p95)` distinct non-reply, non-mature registrable domains (`trigger_mode = "extreme_multi_domain"`).
- **State machine & alert cooldown:** Once triggered, `dokimasia.mailbox_flood_state` marks the mailbox flood active for 30 minutes (`FLOOD_DURATION_S = 1800`, extended while the burst continues), records peak distinct domains in `peak_distinct_15m`, and emits **one consolidated high-priority alert** per 6-hour cooldown (`FLOOD_ALERT_COOLDOWN_S = 21600`) plus an urgent banner on the portal **Overview** via the read-only `SECURITY BARRIER` view `portal_flood_status`.
- **Buried alert elevation vs. cold flood push suppression:**
  - Any message matching security, MFA, password-reset, or financial-alert heuristics (`features.is_security_or_financial_alert`) while `flood_active` is true receives `flood_buried_alert_candidate` (`review` floor) with **`hold_alert=False`** so it is immediately flagged and pushed — never held back for async `soft_clear` by the Investigator.
  - Low-level (`level == 1`) push notifications from `cold` / `inbound_only` senders during an active flood are suppressed (`suppressed_count` incremented) to prevent alert fatigue, while **never** suppressing hard signals, `payment.changed`, `bill_warning`, or `flood_buried_alert_candidate`, and **never** downgrading IMAP flagging or PostgreSQL decision records.

## Worker handoff and privacy

`decision_evidence.campaign_metadata` carries only shared reference, sender
domain, categorical shape, anchor and boolean `cross_mailbox`. It never carries
another mailbox name, Message-ID, escalation ID, subject/body, conclusion or
reputation. `decision_evidence.correspondent_anomaly` contains only this
mailbox/correspondent's aggregate statistics. Each mailbox keeps its own mail
row, exact Message-ID, escalation and scoped feedback. The queue renderer makes
the reference explicit and instructs workers to coordinate metadata research
under that reference without importing sibling content or conclusions. It does
not implement a shared worker lease, shared reputation ingestion, cross-user
dossier content export, or a shared filesystem dossier containing mail.

## Offline checks

Run from an isolated worktree:

```sh
env -i PATH="$PATH" PYTHONDONTWRITEBYTECODE=1 python3 -B tests/run_campaign_offline.py
```

The runner clears environment, uses a task-owned HOME/TMPDIR under
`.offline-campaign-tests`, blocks non-test file writes, live source/profile
reads, non-test SQLite paths, all PostgreSQL connections and Python network/
subprocess calls. It probes these denials before production imports. Tests use
SQLite and bounded fake model/IMAP/action transports through real `process_uid`.
The PG adapter test exercises real `_rows`/`_write` placeholder dispatch and
lock/transaction SQL over SQLite; **it is not real PostgreSQL concurrency proof**.
No production mailbox, secrets, config or deployment is needed by this runner.
Real PostgreSQL checks live separately in `tests/test_campaign_pg.py` and can be
run safely against a disposable network-isolated PostgreSQL + pgvector container
via `python3 scripts/test_disposable_pg.py tests/test_campaign_pg.py` (never
point PostgreSQL tests at a production DSN).
