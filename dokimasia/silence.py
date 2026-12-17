"""Read-only deployment tripwire: absence is not evidence of successful processing.

The cursor is the daemon's last_uid meta key, NOT the baseline harvester cursor.
State is supplied by the caller so tests need no DB, mail credentials or network.
"""
from __future__ import annotations


def _notice_deadline(alert, delivery_seconds):
    """When a decision notice may legitimately still be unsent.

    The notice lane holds a non-urgent decision until the next notification
    window, so between publication and that window the row is not late. The
    receipt guard already honours ``notice_due_epoch`` (``due + 180``); this
    tripwire used ``created_at + delivery_seconds`` and therefore reddened the
    whole quiet-hours stretch for every overnight decision.
    """
    deadline = alert['created_at'] + delivery_seconds
    if not alert.get('decision_candidate'):
        return deadline
    try:
        due = float(alert.get('notice_due_epoch'))
    except (TypeError, ValueError):
        return deadline          # older callers do not select it: keep old behaviour
    return max(deadline, due + delivery_seconds + 60)


def evaluate(samples, alerts, previous, *, now, silence_seconds=1800, delivery_seconds=120):
    if silence_seconds <= 0 or delivery_seconds < 0:
        raise ValueError('invalid tripwire interval')
    state, failures = {}, []
    for mailbox, sample in samples.items():
        if not mailbox or sample.get('cursor') is None:
            failures.append({'mailbox': mailbox, 'reason': 'missing_daemon_cursor'})
        old = previous.get(mailbox)
        if old and now < old['observed_at']:
            failures.append({'mailbox': mailbox, 'reason': 'clock_regressed'})
        mail_changed = not old or sample['mail_stamp'] != old['mail_stamp']
        cursor_changed = not old or sample['cursor'] != old['cursor']
        row = dict(sample, observed_at=now,
                   mail_changed_at=now if mail_changed else old['mail_changed_at'],
                   cursor_changed_at=now if cursor_changed else old['cursor_changed_at'])
        state[mailbox] = row
        # A completed real daemon poll (including new=0) proves the live loop.
        # No new mail alone is normal overnight, not a processing outage.
        poll_at = sample.get('poll_at')
        poll_stalled = poll_at is None or now - poll_at >= silence_seconds
        if (now - row['mail_changed_at'] >= silence_seconds and
                now - row['cursor_changed_at'] >= silence_seconds and poll_stalled):
            failures.append({'mailbox': mailbox, 'reason': 'no_mail_and_cursor_stalled',
                             'seconds': min(now-row['mail_changed_at'], now-row['cursor_changed_at'])})
    for alert in alerts:
        if alert.get('suppress_push'):
            continue
        mailbox = alert['mailbox']
        if not mailbox or mailbox not in samples:
            failures.append({'mailbox': mailbox, 'reason': 'unroutable_alert', 'alert_id': alert['id']})
        if alert.get('decision_candidate') or alert.get('service_notice'):
            event_id = alert.get('batch_event_id')
            delivered = (alert.get('batch_id') is not None
                         and alert.get('batch_state') == 'sent'
                         and isinstance(event_id, str) and bool(event_id.strip())
                         and alert.get('batch_confirmed_at') is not None)
        else:
            delivered = alert['printed_at'] is not None
        if not delivered and now >= _notice_deadline(alert, delivery_seconds):
            failures.append({'mailbox': mailbox, 'reason': 'undelivered_alert', 'alert_id': alert['id']})
    return state, failures
