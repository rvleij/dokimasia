"""Local metadata correlation and scoped arrival statistics. No content fingerprints."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
from math import isfinite as math_isfinite
import re
import statistics
import time
import uuid

DAY = 86400
FLOOD_WINDOW_S = 900
FLOOD_MIN_DISTINCT = 25
FLOOD_MIN_DISTINCT_LOW_VOL = 12
FLOOD_LOW_VOL_P95_MAX = 2.0
FLOOD_MULT = 5.0
FLOOD_CORROBORATION_MIN_SHARE = 0.50
FLOOD_CORROBORATION_MIN_DOMAINS = 8
FLOOD_EXTREME_DOMAINS = 40
FLOOD_EXTREME_MULT = 8.0
FLOOD_DURATION_S = 1800
FLOOD_ALERT_COOLDOWN_S = 21600
FLOOD_SCAN_LIMIT = 500

_FLOOD_REPLY_SUBJECT_RE = re.compile(r"^\s*(?:re|aw|antw|sv)\s*:", re.I)
_FLOOD_AUTO_LOCAL_TOKENS = frozenset({
    "noreply", "no-reply", "donotreply", "do-not-reply", "newsletter", "news",
    "subscribe", "subscriptions", "marketing", "promo", "promotions", "mailer",
    "digest", "notifications", "notification", "welcome", "confirm",
    "confirmation", "signup", "sign-up", "register", "registration", "bounce",
    "automated", "auto", "updates", "offers", "mailing", "list",
})
_FLOOD_LOCAL_SPLIT_RE = re.compile(r"[._+-]+")
_FLOOD_SIGNUP_SUBJECT_RE = re.compile(
    r"\b(?:"
    r"confirm\s+your\s+(?:subscription|email|e-mail|account|registration)|"
    r"verify\s+your\s+(?:email|e-mail|account|address)|"
    r"welcome\s+to|thanks?\s+for\s+(?:subscribing|signing\s+up|joining|registering)|"
    r"you(?:'re|\s+are)\s+subscribed|opt[\s-]?in|mailing\s+list|newsletter|"
    r"activate\s+your\s+account|complete\s+your\s+registration|account\s+created|"
    r"bevestig\s+(?:je|uw)\s+(?:aanmelding|inschrijving|e-mail|account|abonnement)|"
    r"welkom\s+bij|bedankt\s+voor\s+(?:je|uw)\s+(?:aanmelding|inschrijving)|nieuwsbrief|"
    r"bestätig(?:e|en)\s+(?:sie\s+)?(?:ihre|deine)\s+(?:anmeldung|e-mail|registrierung)|"
    r"willkommen\s+bei|vielen\s+dank\s+für\s+(?:ihre|deine)\s+anmeldung|abonnement|"
    r"confirmez\s+votre\s+(?:inscription|adresse|abonnement)|bienvenue\s+(?:chez|sur)"
    r")\b",
    re.I,
)


def coarse_shape(msg):
    """Eight categorical shapes, no subject/body/URLs, filenames or arbitrary headers."""
    return 'v1:a%d:l%d:r%d' % (
        'multipart/mixed' in (msg.get('Content-Type') or '').lower(),
        bool(msg.get('List-Id')), bool((msg.get('In-Reply-To') or '').strip()))


def campaign(store, domain, shape, message_id, *, now=None, write=False, in_transaction=False):
    box = store._scope()
    now = time.time() if now is None else float(now)
    # Only the exact bounded vocabulary can enter the shared layer.
    shapes = {'v1:a%d:l%d:r%d' % (a, l, r)
              for a in (0, 1) for l in (0, 1) for r in (0, 1)}
    if not domain or shape not in shapes or not message_id:
        return {}
    from .public_suffix import registrable_domain
    domain = registrable_domain(domain)
    if not domain:
        return {}
    if not math_isfinite(now):
        raise ValueError('finite observation time required')
    token = hashlib.sha256(message_id.encode('utf-8')).hexdigest()
    if write and not in_transaction:
        store._write('BEGIN' if hasattr(store, 'dsn') else 'BEGIN IMMEDIATE')
    try:
        if write:
            # One permanent lock row also serializes expiry with inserts. No unbounded
            # domain lock registry, no delete/recreate lock race across PG processes.
            store._write("INSERT INTO campaign_locks(sender_domain,shape) VALUES('global','v1') ON CONFLICT(sender_domain,shape) DO NOTHING")
            prune_globally = False
            if hasattr(store, 'dsn'):
                lock = store._rows(
                    "SELECT to_regprocedure('prune_shared_campaigns(double precision)') IS NOT NULL AS installed "
                    "FROM campaign_locks WHERE sender_domain='global' AND shape='v1' FOR UPDATE"
                )
                prune_globally = lock[0]['installed']
            cutoff = now - 30 * DAY
            store._write('DELETE FROM campaign_observations WHERE observed_at<?', (cutoff,))
            if prune_globally:
                store._write('SELECT prune_shared_campaigns(?)', (cutoff,))
            else:
                # SQLite and standalone schemas have no mailbox RLS.
                store._write('DELETE FROM shared_campaigns WHERE anchored_at<? AND NOT EXISTS '
                             '(SELECT 1 FROM campaign_observations o WHERE o.ref=shared_campaigns.ref)', (cutoff,))
        rows = store._rows('SELECT c.* FROM shared_campaigns c JOIN campaign_observations o ON o.ref=c.ref WHERE o.mailbox=? AND o.message_token=?', (box, token))
        if not rows:
            rows = store._rows('SELECT c.* FROM shared_campaigns c JOIN campaign_observations o ON o.ref=c.ref WHERE c.sender_domain=? AND c.shape=? AND o.observed_at>? AND o.observed_at<=? GROUP BY c.ref,c.sender_domain,c.shape,c.anchored_at ORDER BY MAX(o.observed_at) DESC,c.ref LIMIT 1', (domain, shape, now-DAY, now))
        if rows:
            ref = rows[0]['ref']; anchor = rows[0]['anchored_at']
        elif write:
            ref = 'campaign-' + uuid.uuid4().hex; anchor = now
            store._write('INSERT INTO shared_campaigns(ref,sender_domain,shape,anchored_at) VALUES(?,?,?,?)', (ref, domain, shape, now))
        else:
            return {}
        # How often this reference was already observed before this arrival: the only
        # honest "second mail of the campaign" counter, and it excludes a redelivery of
        # the same Message-ID (token) so a copy never looks like a repeat.
        prior = len(store._rows('SELECT 1 FROM campaign_observations WHERE ref=? AND message_token<>?',
                                (ref, token)))
        if write:
            store._write('INSERT INTO campaign_observations(mailbox,message_token,ref,observed_at) VALUES(?,?,?,?) ON CONFLICT(mailbox,message_token) DO NOTHING', (box, token, ref, now))
        cross = bool(store._rows('SELECT 1 FROM campaign_observations WHERE ref=? AND mailbox<>? LIMIT 1', (ref, box)))
        result = dict(shared_dossier_ref=ref, sender_domain=domain, shape=shape,
                      anchored_at=anchor, cross_mailbox=cross, prior=prior)
        if write and not in_transaction:
            store._write('COMMIT')
        return result
    except BaseException:
        if write and not in_transaction:
            store._write('ROLLBACK')
        raise


def anomalies(store, addr, message_id, *, now=None):
    """Count classified arrivals, not sender Date, within this mailbox/sender only."""
    now = time.time() if now is None else float(now)
    if not math_isfinite(now):
        raise ValueError('finite observation time required')
    if not addr or not message_id:
        return dict(hits=[], floor='safe', reason='missing_sender_or_message_id')
    # Dedup BEFORE window filtering: the first successful classification is the
    # arrival even when a later UID copy falls inside our 28-day window.
    rows = store._rows("SELECT message_id,MIN(first_seen) AS t FROM mail WHERE mailbox=? AND from_addr=? AND status='classified' AND message_id IS NOT NULL AND message_id<>'' GROUP BY message_id HAVING MIN(first_seen)>=? OR message_id=?", (store._scope(), addr, now-29*DAY, message_id))
    times = [float(r['t']) for r in rows if r['message_id'] != message_id and now-29*DAY <= float(r['t']) < now]
    counts = {name: 1 + sum(t >= now-width for t in times)
              for name, width in (('hour', 3600), ('day', DAY), ('week', 7*DAY))}
    # No future observations and no redelivery inflation of the current arrival.
    repeated = any(r['message_id'] == message_id for r in rows)
    if repeated:
        return dict(hits=[], floor='safe', reason='duplicate_message_id')
    prior = [t for t in times if now-29*DAY <= t < now-DAY]
    baseline_end = now-DAY
    # A sender observed before the capped lookback establishes full coverage;
    # do not mistake an older quiet period for unobserved prehistory.
    history = store._rows("SELECT MIN(first_seen) AS t FROM mail WHERE mailbox=? AND from_addr=? AND status='classified' AND message_id IS NOT NULL AND message_id<>'' AND first_seen<?", (store._scope(), addr, baseline_end))
    oldest = history[0]['t'] if history and history[0]['t'] is not None else baseline_end
    span = min(28*DAY, max(0, baseline_end-float(oldest)))
    prior_days = max(7*DAY, span)/DAY
    eligible = len(prior) >= 7 and span >= 7*DAY
    hits = []
    # Only windows fully covered by observed history, never invented prehistory.
    daily = [sum(baseline_end-(i+1)*DAY <= t < baseline_end-i*DAY for t in prior)
             for i in range(int(span//DAY))]
    def threshold(values, minimum):
        median = statistics.median(values)
        mad = statistics.median(abs(x-median) for x in values)
        return max(minimum, median*5, median+6*max(1, mad))
    rate = len(prior)/(prior_days*24)
    if eligible:
        if counts['hour'] >= 20 and counts['hour'] >= 10*rate:
            hits.append('correspondent volume: >=20 in rolling hour and >=10x prior hourly rate')
        if counts['day'] > threshold(daily, 20):
            hits.append('correspondent volume: unusual rolling day')
        weeks = [sum(daily[i:i+7]) for i in range(0, len(daily)-6, 7)]
        if len(weeks) >= 4 and counts['week'] > threshold(weeks, 50):
            hits.append('correspondent volume: unusual rolling week')
    # Time is descriptive only: never a floor, even for a previously unseen hour.
    hour = int(now//3600) % 24
    time_history = [t for t in times if t >= now-28*DAY]
    unusual = (len(time_history) >= 20 and now-min(time_history, default=now) >= 7*DAY
               and all(int(t//3600) % 24 != hour for t in time_history))
    return dict(hits=hits, floor='review' if hits else 'safe', counts=counts,
                prior_events=len(prior), prior_days=prior_days, eligible=eligible,
                baseline_span_days=span/DAY, daily_windows=len(daily),
                weekly_windows=len(daily)//7,
                prior_hourly_rate=rate, utc_hour=hour, unusual_utc_hour=unusual)


def _row_values(row) -> tuple:
    if isinstance(row, dict):
        return tuple(row.values())
    return tuple(row)


def _ts_to_epoch(val) -> float | None:
    if val is None:
        return None
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        fval = float(val)
        return fval if math_isfinite(fval) else None
    if isinstance(val, datetime):
        dt = val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    if isinstance(val, str) and val.strip():
        try:
            dt = datetime.fromisoformat(val.strip().replace('Z', '+00:00'))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _safe_commit(conn) -> None:
    if not getattr(conn, 'autocommit', False):
        commit = getattr(conn, 'commit', None)
        if callable(commit):
            commit()


def _safe_rollback(conn) -> None:
    try:
        if not getattr(conn, 'autocommit', False):
            rollback = getattr(conn, 'rollback', None)
            if callable(rollback):
                rollback()
    except Exception:
        pass


def _registrable_sender_domain(from_domain: str, from_addr: str) -> str:
    """Resolve registrable domain for flood aggregation, falling back cleanly for non-PSL test domains."""
    from . import features, public_suffix
    cand = (from_domain or '').strip().lower().rstrip('.')
    if not cand and '@' in (from_addr or ''):
        cand = from_addr.rsplit('@', 1)[-1].strip().lower().rstrip('.')
    if not cand:
        return ''
    reg = public_suffix.registrable_domain(cand, require_known_suffix=True)
    if reg:
        return reg.lower()
    return (features.registrable_domain(cand) or cand).lower()


def _is_auto_signup_local(from_addr: str) -> bool:
    if '@' not in (from_addr or ''):
        return False
    local = from_addr.split('@', 1)[0].strip().lower()
    if not local:
        return False
    if local in _FLOOD_AUTO_LOCAL_TOKENS:
        return True
    parts = [p for p in _FLOOD_LOCAL_SPLIT_RE.split(local) if p]
    if any(p in _FLOOD_AUTO_LOCAL_TOKENS for p in parts):
        return True
    return any(local.startswith(tok) for tok in ('noreply', 'no-reply', 'donotreply', 'do-not-reply', 'newsletter'))


def _classify_flood_candidate(
    *,
    from_addr: str,
    from_domain: str = '',
    subject: str = '',
    category: str = '',
    decision_evidence=None,
    is_reply_hint: bool | None = None,
    is_list_hint: bool | None = None,
) -> tuple[bool, str, str, bool]:
    """Return `(is_reply, norm_addr, registrable_domain, is_signup_like)` for one 15m arrival."""
    addr = (from_addr or '').strip().lower()
    if not addr:
        return False, '', '', False
    ev: dict = {}
    if isinstance(decision_evidence, dict):
        ev = decision_evidence
    elif isinstance(decision_evidence, str) and decision_evidence.strip().startswith('{'):
        try:
            parsed = json.loads(decision_evidence)
            if isinstance(parsed, dict):
                ev = parsed
        except ValueError:
            ev = {}
    cm_meta = ev.get('campaign_metadata') if isinstance(ev.get('campaign_metadata'), dict) else {}
    shape = str(cm_meta.get('shape') or '')
    subj = str(subject or '')
    is_reply = bool(
        is_reply_hint is True
        or shape.endswith(':r1')
        or bool(_FLOOD_REPLY_SUBJECT_RE.match(subj))
    )
    reg_dom = _registrable_sender_domain(from_domain, addr)
    is_list = bool(is_list_hint is True or ':l1:' in shape)
    is_newsletter = str(category or '').strip().lower() == 'newsletter'
    is_signup_like = bool(
        is_list
        or is_newsletter
        or _is_auto_signup_local(addr)
        or bool(_FLOOD_SIGNUP_SUBJECT_RE.search(subj))
    )
    return is_reply, addr, reg_dom, is_signup_like


def _flood_adaptive_floor(baseline_p95: float, archetype: str = '') -> float:
    arch = (archetype or '').strip().lower()
    if arch in ('high_cold_support', 'transactional_billing'):
        return float(FLOOD_MIN_DISTINCT)
    if arch in ('low_volume', 'personal_general'):
        return float(FLOOD_MIN_DISTINCT_LOW_VOL)
    if baseline_p95 <= FLOOD_LOW_VOL_P95_MAX:
        return float(FLOOD_MIN_DISTINCT_LOW_VOL)
    return float(FLOOD_MIN_DISTINCT)


def evaluate_mailbox_flood(
    store,
    mailbox: str,
    *,
    baseline_p95: float = 0.0,
    archetype: str = '',
    current_msg: dict | None = None,
    now: float | None = None,
    write: bool = True,
) -> dict:
    """Detect per-mailbox email-bombing floods using multi-signal adaptive corroboration.

    Excludes established `mature_two_way` contacts and reply turns (`In-Reply-To` / `Re:`),
    aggregates by distinct registrable sender domains (collapsing single-org and freemail
    human bursts), and requires cold/subscription corroboration (`List-Id`, `newsletter`,
    automated signup local-part, or signup/confirmation subject) for the adaptive threshold
    (`max(12, 5*p95)` on low-volume/personal mailboxes; `max(25, 5*p95)` on high-cold/billing
    or higher-p95 mailboxes). Keeps a high-bar `max(40, 8*p95)` distinct-domain safety net
    for uncorroborated automated multi-domain floods.

    Fails open on SQLite/test stores or missing PostgreSQL tables so mail processing never stalls.
    """
    now_ts = time.time() if now is None else float(now)
    if not math_isfinite(now_ts):
        raise ValueError('finite observation time required')
    p95 = float(baseline_p95 or 0.0)
    if not math_isfinite(p95) or p95 < 0.0:
        p95 = 0.0
    adaptive_floor = _flood_adaptive_floor(p95, archetype)
    threshold = max(adaptive_floor, FLOOD_MULT * p95)
    extreme_threshold = max(float(FLOOD_EXTREME_DOMAINS), FLOOD_EXTREME_MULT * p95)
    default = {
        'flood_active': False,
        'just_triggered': False,
        'should_alert': False,
        'distinct_new_15m': 0,
        'distinct_domains_15m': 0,
        'signup_like_domains_15m': 0,
        'corroboration_ratio': 0.0,
        'corroborated': False,
        'excluded_replies_15m': 0,
        'trigger_mode': '',
        'threshold': threshold,
        'extreme_threshold': extreme_threshold,
        'baseline_p95': p95,
        'suppressed_count': 0,
        'alert_text': '',
    }
    mb = (mailbox or '').strip().lower()
    if not mb or store is None:
        return default
    conn = getattr(store, 'db', store)
    if conn is None or not hasattr(conn, 'cursor'):
        return default
    if type(conn).__module__.startswith('sqlite3'):
        return default

    try:
        cur = conn.cursor()
        try:
            cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL")
            mail_tbl = cur.fetchone()
            if not mail_tbl or not _row_values(mail_tbl)[0]:
                return default

            cur.execute("SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL")
            cig_tbl = cur.fetchone()
            has_cig = bool(cig_tbl and _row_values(cig_tbl)[0])

            cur.execute("SELECT to_regclass('dokimasia.mailbox_flood_state') IS NOT NULL")
            fs_tbl = cur.fetchone()
            has_flood_state = bool(fs_tbl and _row_values(fs_tbl)[0])

            window_start = now_ts - FLOOD_WINDOW_S
            if has_cig:
                cur.execute(
                    """SELECT m.from_addr, m.from_domain, m.subject, m.category, m.decision_evidence
                    FROM dokimasia.mail m
                    WHERE m.mailbox = %s
                      AND m.first_seen >= %s
                      AND m.first_seen <= %s
                      AND m.from_addr IS NOT NULL
                      AND btrim(m.from_addr) <> ''
                      AND NOT EXISTS (
                          SELECT 1
                          FROM dokimasia.contact_identity_graph c
                          WHERE c.mailbox = %s
                            AND c.addr = lower(btrim(m.from_addr))
                            AND c.maturity_tier = 'mature_two_way'
                      )
                    ORDER BY m.first_seen DESC
                    LIMIT %s""",
                    (mb, window_start, now_ts, mb, FLOOD_SCAN_LIMIT),
                )
            else:
                cur.execute(
                    """SELECT m.from_addr, m.from_domain, m.subject, m.category, m.decision_evidence
                    FROM dokimasia.mail m
                    WHERE m.mailbox = %s
                      AND m.first_seen >= %s
                      AND m.first_seen <= %s
                      AND m.from_addr IS NOT NULL
                      AND btrim(m.from_addr) <> ''
                    ORDER BY m.first_seen DESC
                    LIMIT %s""",
                    (mb, window_start, now_ts, FLOOD_SCAN_LIMIT),
                )
            mail_rows = cur.fetchall() or []

            distinct_addrs: set[str] = set()
            distinct_domains: set[str] = set()
            signup_domains: set[str] = set()
            excluded_replies = 0

            for row in mail_rows:
                vals = _row_values(row)
                r_addr = vals[0] if len(vals) > 0 else ''
                r_dom = vals[1] if len(vals) > 1 else ''
                r_subj = vals[2] if len(vals) > 2 else ''
                r_cat = vals[3] if len(vals) > 3 else ''
                r_ev = vals[4] if len(vals) > 4 else None
                is_rep, norm_addr, reg_dom, is_signup = _classify_flood_candidate(
                    from_addr=str(r_addr or ''),
                    from_domain=str(r_dom or ''),
                    subject=str(r_subj or ''),
                    category=str(r_cat or ''),
                    decision_evidence=r_ev,
                )
                if not norm_addr:
                    continue
                if is_rep:
                    excluded_replies += 1
                    continue
                distinct_addrs.add(norm_addr)
                dom_key = reg_dom or norm_addr
                distinct_domains.add(dom_key)
                if is_signup:
                    signup_domains.add(dom_key)

            if isinstance(current_msg, dict) and not current_msg.get('is_mature'):
                c_rep, c_addr, c_dom, c_signup = _classify_flood_candidate(
                    from_addr=str(current_msg.get('from_addr') or ''),
                    from_domain=str(current_msg.get('from_domain') or ''),
                    subject=str(current_msg.get('subject') or ''),
                    category=str(current_msg.get('category') or ''),
                    decision_evidence=current_msg.get('decision_evidence'),
                    is_reply_hint=bool(current_msg.get('is_reply')) if 'is_reply' in current_msg else None,
                    is_list_hint=bool(current_msg.get('is_list')) if 'is_list' in current_msg else None,
                )
                if c_addr:
                    if c_rep:
                        excluded_replies += 1
                    else:
                        distinct_addrs.add(c_addr)
                        dom_key = c_dom or c_addr
                        distinct_domains.add(dom_key)
                        if c_signup:
                            signup_domains.add(dom_key)

            distinct_new_15m = len(distinct_addrs)
            distinct_domains_15m = len(distinct_domains)
            signup_like_domains_15m = len(signup_domains)
            corroboration_ratio = (
                round(signup_like_domains_15m / distinct_domains_15m, 4)
                if distinct_domains_15m > 0
                else 0.0
            )
            min_corroborated = max(
                FLOOD_CORROBORATION_MIN_DOMAINS,
                math.ceil(FLOOD_CORROBORATION_MIN_SHARE * distinct_domains_15m),
            )
            corroborated = bool(
                distinct_domains_15m > 0
                and signup_like_domains_15m >= min_corroborated
            )

            prev_expires_at: float | None = None
            prev_last_alert_at: float | None = None
            prev_suppressed = 0
            if has_flood_state:
                cur.execute(
                    """SELECT active_since, expires_at, last_alert_at,
                              peak_distinct_15m, baseline_p95, suppressed_count
                    FROM dokimasia.mailbox_flood_state
                    WHERE mailbox = %s""",
                    (mb,),
                )
                state_row = cur.fetchone()
                if state_row:
                    vals = _row_values(state_row)
                    prev_expires_at = _ts_to_epoch(vals[1])
                    prev_last_alert_at = _ts_to_epoch(vals[2])
                    prev_suppressed = int(vals[5] or 0)

            was_active = bool(prev_expires_at is not None and prev_expires_at > now_ts)
            corroborated_triggered = bool(distinct_domains_15m >= threshold and corroborated)
            extreme_triggered = bool(distinct_domains_15m >= extreme_threshold)
            triggered_now = bool(corroborated_triggered or extreme_triggered)
            trigger_mode = (
                'corroborated_adaptive' if corroborated_triggered else
                'extreme_multi_domain' if extreme_triggered else
                'active_window' if was_active else ''
            )
            flood_active = bool(triggered_now or was_active)
            just_triggered = bool(triggered_now and not was_active)
            should_alert = False
            suppressed_count = prev_suppressed if was_active else 0

            if write and has_flood_state and triggered_now:
                should_alert = bool(
                    prev_last_alert_at is None
                    or (now_ts - prev_last_alert_at) >= FLOOD_ALERT_COOLDOWN_S
                )
                now_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
                expires_dt = datetime.fromtimestamp(now_ts + FLOOD_DURATION_S, tz=timezone.utc)
                alert_dt = now_dt if should_alert else None
                p95_stored = min(999999.99, round(p95, 2))
                cur.execute(
                    """INSERT INTO dokimasia.mailbox_flood_state
                        (mailbox, active_since, expires_at, last_alert_at,
                         peak_distinct_15m, baseline_p95, suppressed_count, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, 0, %s)
                    ON CONFLICT (mailbox) DO UPDATE SET
                        active_since = CASE
                            WHEN dokimasia.mailbox_flood_state.expires_at IS NOT NULL
                                 AND dokimasia.mailbox_flood_state.expires_at > EXCLUDED.updated_at
                            THEN COALESCE(dokimasia.mailbox_flood_state.active_since, EXCLUDED.active_since)
                            ELSE EXCLUDED.active_since
                        END,
                        expires_at = GREATEST(
                            COALESCE(dokimasia.mailbox_flood_state.expires_at, EXCLUDED.expires_at),
                            EXCLUDED.expires_at
                        ),
                        last_alert_at = COALESCE(EXCLUDED.last_alert_at, dokimasia.mailbox_flood_state.last_alert_at),
                        peak_distinct_15m = CASE
                            WHEN dokimasia.mailbox_flood_state.expires_at IS NOT NULL
                                 AND dokimasia.mailbox_flood_state.expires_at > EXCLUDED.updated_at
                            THEN GREATEST(dokimasia.mailbox_flood_state.peak_distinct_15m, EXCLUDED.peak_distinct_15m)
                            ELSE EXCLUDED.peak_distinct_15m
                        END,
                        baseline_p95 = EXCLUDED.baseline_p95,
                        suppressed_count = CASE
                            WHEN dokimasia.mailbox_flood_state.expires_at IS NOT NULL
                                 AND dokimasia.mailbox_flood_state.expires_at > EXCLUDED.updated_at
                            THEN dokimasia.mailbox_flood_state.suppressed_count
                            ELSE 0
                        END,
                        updated_at = EXCLUDED.updated_at""",
                    (mb, now_dt, expires_dt, alert_dt, distinct_domains_15m, p95_stored, now_dt),
                )
                _safe_commit(conn)
        finally:
            close = getattr(cur, 'close', None)
            if callable(close):
                close()

        alert_text = ''
        if should_alert:
            from . import i18n
            alert_text = i18n.t('flood.urgent_alert', count=distinct_domains_15m, p95=p95)

        return {
            'flood_active': flood_active,
            'just_triggered': just_triggered,
            'should_alert': should_alert,
            'distinct_new_15m': distinct_new_15m,
            'distinct_domains_15m': distinct_domains_15m,
            'signup_like_domains_15m': signup_like_domains_15m,
            'corroboration_ratio': corroboration_ratio,
            'corroborated': corroborated,
            'excluded_replies_15m': excluded_replies,
            'trigger_mode': trigger_mode,
            'threshold': threshold,
            'extreme_threshold': extreme_threshold,
            'baseline_p95': p95,
            'suppressed_count': suppressed_count,
            'alert_text': alert_text,
        }
    except Exception:
        _safe_rollback(conn)
        return default


def increment_flood_suppressed(store, mailbox: str) -> None:
    """Fail-open increment of suppressed_count in dokimasia.mailbox_flood_state."""
    mb = (mailbox or '').strip().lower()
    if not mb or store is None:
        return
    conn = getattr(store, 'db', store)
    if conn is None or not hasattr(conn, 'cursor'):
        return
    if type(conn).__module__.startswith('sqlite3'):
        return
    try:
        cur = conn.cursor()
        try:
            cur.execute("SELECT to_regclass('dokimasia.mailbox_flood_state') IS NOT NULL")
            row = cur.fetchone()
            if not row or not _row_values(row)[0]:
                return
            cur.execute(
                """UPDATE dokimasia.mailbox_flood_state
                SET suppressed_count = suppressed_count + 1,
                    updated_at = now()
                WHERE mailbox = %s""",
                (mb,),
            )
        finally:
            close = getattr(cur, 'close', None)
            if callable(close):
                close()
        _safe_commit(conn)
    except Exception:
        _safe_rollback(conn)

