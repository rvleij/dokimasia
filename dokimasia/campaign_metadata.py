"""Local metadata correlation and scoped arrival statistics. No content fingerprints."""
from __future__ import annotations

import hashlib
from math import isfinite as math_isfinite
import statistics
import time
import uuid

DAY = 86400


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
            if hasattr(store, 'dsn'):
                store._rows("SELECT shape FROM campaign_locks WHERE sender_domain='global' AND shape='v1' FOR UPDATE")
            store._write('DELETE FROM campaign_observations WHERE observed_at<?', (now-30*DAY,))
            store._write('DELETE FROM shared_campaigns WHERE anchored_at<? AND NOT EXISTS (SELECT 1 FROM campaign_observations o WHERE o.ref=shared_campaigns.ref)', (now-30*DAY,))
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
