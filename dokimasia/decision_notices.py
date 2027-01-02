"""Decision inbox outbox. Only committed questions can enter a Matrix batch."""

import argparse
import json
import logging
import math
import re
import sys
import unicodedata
from datetime import datetime, timezone
from uuid import uuid4

from psycopg2.extras import RealDictCursor

from . import instance as _instance, matrix_send
from .lane_source import ROUTES, active_routes, alerts_after, ledger_mode, mailbox_route, matrix_on, open_ledger

log = logging.getLogger(__name__)
LINK = ''
MAIL_WARNING_KINDS = frozenset({'review', 'high'})
SERVICE_KINDS = sorted(matrix_send.OPERATOR_KINDS | {'ingest', 'card'} | MAIL_WARNING_KINDS)


def _link() -> str:
    if _instance.has_explicit_instance():
        url = _instance.current_instance().instance.public_url
        return (url.rstrip('/') + '/') if url else ''
    return LINK


def _labels() -> dict[str, str]:
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        return {entry.address: label.capitalize() for label, entry in inst.mailboxes.items()}
    return dict(LABELS)


def standalone_target(alert):
    mb = alert['mailbox']
    key = mb if _instance.has_explicit_instance() else mb.split('@', 1)[0]
    _, target = mailbox_route(key)
    return matrix_send.delivery_target(target, alert['text'], alert)


def historical_floor(conn):
    """Keep the original notice boundary; never enqueue historical questions."""
    with conn.cursor() as cur:
        cur.execute('SELECT cutover_at FROM dokimasia.decision_rollout WHERE singleton')
        row = cur.fetchone()
    if not row or not isinstance(row[0], datetime) or row[0].utcoffset() is None:
        raise RuntimeError('historical decision notice boundary missing')
    return row[0]

LABELS: dict[str, str] = {}
TITLES = {'mail': 'nieuwe mailbeslissing. Bekijk het rapport en de status van het AI-onderzoek.',
          'research': 'AI-onderzoek afgerond. Bekijk het rapport en geef je oordeel.'}
RESEARCH_REASON = {
    'Onvoldoende besluitbewijs': 'De vastgelegde gegevens volstaan niet voor een oordeel.',
    'Betaalgegevens wijken af': 'De betaalcontrole heeft een afwijking vastgelegd.',
    'Verdacht': 'Dokimasia heeft een hard risicosignaal vastgelegd.',
    'Legitimiteit niet bevestigd': 'Geen vastgelegd hard risicosignaal; legitimiteit is niet bewezen.',
}



def _identifier(value, missing):
    # Untrusted headers, not Markdown. Prefer omission when a field could contain
    # a link, attachment filename, amount, incident number or an opaque token.
    value = unicodedata.normalize('NFKC', value or '')
    if len(value) > 160 or any(not (c.isalpha() or c in " -'’.,!?()–—") for c in value):
        return missing
    if re.search(r'\b\w+\.\w|\w{25,}|\b[A-Za-z]{16,}\b|\b(?:euro|dollar|gbp|usd|iban|token|zaaknummer)\b', value, re.I):
        return missing
    return ' '.join(value.split()) or missing


PAYMENT_WARNINGS = {
    'iban_changed': 'Rekeningnummer gewijzigd — zie portaal.',
    'amount_outlier': 'Afwijkend bedrag — zie portaal.',
}


def _payment_warning(row, *, lang: str | None = None):
    from . import i18n
    code = row.get('bill_warning_code')
    if not code:
        return None
    if lang is None and i18n.active_language() == 'nl':
        return PAYMENT_WARNINGS.get(code)
    return i18n.lookup('NOTICE_PAYMENT_WARNINGS', code, lang=lang)


def _safe_raise(reason):
    # Only the counts in the known display templates are numeric. A generic
    # reason with a number, currency mark or link stays behind portal login.
    reason = unicodedata.normalize('NFKC', reason)
    checked = re.sub(
        r'(?<=eerder: )[0-9]+(?=× )|(?<=previously: )[0-9]+(?=× )|(?<=zuvor: )[0-9]+(?=× )'
        r'|(?<=; )[0-9]+(?=× )'
        r'|(?<=de )[0-9]+(?= eerdere vastgelegde berichten)'
        r'|(?<=the )[0-9]+(?= previously recorded messages)'
        r'|(?<=die )[0-9]+(?= zuvor erfassten Nachrichten)'
        r'|(?<=dormant thread revived after )[0-9]+(?=d )'
        r'|(?<=slapende thread heropend na )[0-9]+(?=d )'
        r'|(?<=ruhender Thread nach )[0-9]+(?=T )'
        r'|(?<=\()[0-9]+(?=x\), (?:now|nu|jetzt) )',
        '', reason)
    if (not all(c.isalpha() or c in " -'’.,!?():;/×–—" for c in checked)
            or '://' in checked or re.search(r'\b(?:EUR|USD|GBP|euro|dollar|iban)\b', checked, re.I)):
        return None
    return re.sub(r'(?<=[A-Za-z])\.(?=[A-Za-z])', '[.]', reason)


def _mail_explanation(row):
    from .decision_explanation import explain, risk_snapshot, text_sections
    evidence = row.get('decision_evidence')
    raises, _, _ = explain(evidence, row.get('model_verdict'), row.get('category'))
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except ValueError:
            return []
    if not isinstance(evidence, dict) or not evidence:
        return []
    # Only fixed authentication values and a labelled scanner score may carry
    # numbers. Never serialize arbitrary strings from the model or a bill.
    risk = evidence.get('display_risk') or {}
    auth = {k: v for k, v in (risk.get('auth') or {}).items()
            if v in ('pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror')}
    score = risk.get('spam_score')
    score = score if isinstance(score, (int, float)) and not isinstance(score, bool) and -1000 <= score <= 1000 else None
    safe_raises = [safe for reason in raises if (safe := _safe_raise(reason))]
    safe = dict(raises=[dict(reasons=safe_raises, hits=[])],
                display_risk=risk_snapshot(dict(auth=auth, spam_score=score),
                    risk.get('asks_for') or (evidence.get('model_contact') or {}).get('asks_for'),
                    has_attachments=risk.get('has_attachments') is True if 'has_attachments' in risk else None))
    return text_sections(safe, context=False)


def render(kind, rows, count, *, explanation=True, include_warning=True, lang: str | None = None):
    from . import i18n
    from .i18n.localize import localize_research_text
    active = i18n.active_language(lang)
    row = rows[0]
    labels = _labels()
    link = _link()
    label = labels[row['mailbox']]
    if kind == 'mail':
        sender = _identifier(row['notice_sender'], i18n.t('notice.sender_hidden', lang=active))
        subject = _identifier(row['subject'], i18n.t('notice.subject_hidden', lang=active))
        ident = i18n.t('notice.from', lang=active, sender=sender, subject=subject)
    elif kind == 'research':
        verdict = row.get('research_summary')
        reason = i18n.lookup('NOTICE_RESEARCH_REASON', verdict, lang=active) if verdict else None
        if reason is not None:
            extra = i18n.t('notice.more', lang=active, n=count - 1) if count > 1 else ''
            verdict_loc = localize_research_text(verdict, active)
            if active == 'nl':
                heading = f'Dokimasia — {label}: AI-onderzoek — {verdict_loc}{extra}'
            elif active == 'de':
                heading = f'Dokimasia — {label}: KI-Untersuchung — {verdict_loc}{extra}'
            elif active == 'fr':
                heading = f'Dokimasia — {label} : enquête IA — {verdict_loc}{extra}'
            else:
                heading = f'Dokimasia — {label}: AI investigation — {verdict_loc}{extra}'
            return f"{heading}\n{reason}\n{i18n.t('notice.open_report', lang=active, link=link)}"
        ident = i18n.t('notice.case', lang=active,
                       subject=_identifier(row['subject'], i18n.t('notice.subject_hidden', lang=active)))
    else:
        raise ValueError('unknown notice type')
    # Detail for the named case only; the other cases remain in the inbox.
    if count > 1:
        ident += i18n.t('notice.more', lang=active, n=count - 1)
    title = i18n.lookup('NOTICE_TITLES', kind, lang=active)
    lines = [f'Dokimasia — {label}: {title}', ident]
    if kind == 'mail' and explanation:
        with i18n.use_language(active):
            lines.extend(_mail_explanation(row))
    if kind == 'mail' and include_warning:
        lines.extend(dict.fromkeys(warning for r in rows if (warning := _payment_warning(r, lang=active))))
    return '\n'.join([*lines, _inbox_link(active, link)])


def _inbox_link(active, link):
    from . import i18n
    return i18n.t('notice.open_short', lang=active, link=link) if active == 'fr' else f'Open: {link}'


def render_night(rows, *, lang: str | None = None):
    from . import i18n
    active = i18n.active_language(lang)
    labels = _labels()
    link_url = _link()
    lines = [i18n.t('notice.night_header', lang=active, n=len(rows))]
    inbox = False
    inbox_link = _inbox_link(active, link_url)
    case_prefix = {'en': 'Case: ', 'de': 'Fall: ', 'fr': 'Dossier : '}.get(active, 'Zaak: ')
    for row in rows:
        heading, detail, link = render(
            row['kind'], [row], 1, explanation=False, include_warning=False, lang=active
        ).splitlines()
        if row['kind'] == 'research' and not detail.startswith(case_prefix):
            subject = _identifier(row['subject'], i18n.t('notice.subject_hidden', lang=active))
            detail = f'{case_prefix}{subject} — {heading.split(": ", 1)[1]}. {detail}'
        lines.append(f'• {labels[row["mailbox"]]}: {detail}')
        if row['kind'] == 'mail':
            with i18n.use_language(active):
                lines.extend(_mail_explanation(row))
        if row['kind'] == 'mail' and (warning := _payment_warning(row, lang=active)):
            lines.append(warning)
        if link == inbox_link:
            inbox = True
        else:
            lines.append(link)
    if inbox:
        lines.append(inbox_link)
    return '\n'.join(lines)


def _scope(recipient):
    routes = active_routes()
    valid_recipients = set(routes.values()) if _instance.has_explicit_instance() else set(matrix_send.RECIPIENTS)
    if recipient not in valid_recipients:
        raise ValueError('unknown decision recipient')
    return [mailbox_route(user)[0] for user, target in routes.items() if target == recipient]


def _prepare(conn, recipient, kind, after, *, urgent=None, slot=None):
    boxes = _scope(recipient)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        # Fences competing flush workers without taking locks on intake/effects.
        if slot is not None:
            cur.execute('SELECT pg_advisory_xact_lock(74128931, 7)')
            cur.execute('SELECT id FROM decision_notice_batch WHERE recipient=%s AND quiet_until=%s',
                        (recipient, slot))
        else:
            cur.execute('SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))',
                        ('dokimasia-decision-notice-v1', recipient + ':' + kind))
            sql = "SELECT id FROM decision_notice_batch WHERE recipient=%s AND kind=%s AND state='pending'"
            cur.execute(sql + (' AND urgent=%s' if urgent is not None else ''),
                        (recipient, kind) + (() if urgent is None else (urgent,)))
        pending = cur.fetchone()
        if pending:
            return pending['id']
        if slot is not None:
            selection = "d.notice_due_at=%s AND d.status<>'withdrawn' AND to_jsonb(d)->>'advice_for' IS NULL"
            params = (slot,)
        else:
            # Advice on an existing mail is visible in its authenticated case,
            # not a second DM for that same source.
            selection = """d.kind=%s AND d.status='open' AND d.deadline > CURRENT_TIMESTAMP
                         AND to_jsonb(d)->>'advice_for' IS NULL"""
            params = (kind,)
            if urgent is not None:
                selection += ' AND d.notice_due_at IS NULL AND d.notice_urgent=%s'
                params += (urgent,)
        cur.execute('''SELECT d.id,d.kind,d.mailbox,d.notice_sender,r.report->>'summary' AS research_summary,
                        m.decision_evidence, m.verdict AS model_verdict, m.category,
                        CASE WHEN pg_input_is_valid(m.decision_evidence, 'jsonb') THEN
                             CASE WHEN m.decision_evidence::jsonb #> '{payment,changed}' = 'true'::jsonb
                                  THEN 'iban_changed' ELSE m.decision_evidence::jsonb->>'bill_warning_code' END
                             END AS bill_warning_code,
                        CASE WHEN d.kind='mail' THEN m.subject ELSE coalesce(e.subject, em.subject) END AS subject
                       FROM decision d
                       LEFT JOIN mail m ON d.kind='mail' AND m.mailbox=d.mailbox
                           AND m.uidvalidity=split_part(d.source_id,':',1)::bigint
                           AND m.uid=NULLIF(split_part(d.source_id,':',2),'')::bigint
                       LEFT JOIN escalations e ON d.kind='research' AND e.mailbox=d.mailbox
                           AND e.id=split_part(d.source_id,':',1)::bigint
                       LEFT JOIN research_ready r ON d.kind='research' AND r.mailbox=d.mailbox
                           AND r.escalation_id=e.id AND r.version=d.source_version
                       LEFT JOIN LATERAL (SELECT min(subject) AS subject FROM mail
                           WHERE e.subject IS NULL AND mailbox=e.mailbox AND from_addr=e.from_addr
                             AND message_id=e.message_id AND status='classified'
                           HAVING count(*)=1) em ON TRUE
                       WHERE d.mailbox=ANY(%s) AND d.published_at >= %s AND (''' + selection + ''')
                         AND (d.kind <> 'mail' OR d.alert_id IS NOT NULL)
                         AND COALESCE((to_jsonb(d)->>'suppress_push')::boolean, false) IS NOT TRUE
                         AND NOT EXISTS (SELECT 1 FROM decision_notice_member o
                             WHERE o.decision_id=d.id AND o.recipient=%s)
                       ORDER BY d.published_at, d.id LIMIT %s''', (boxes, after, *params, recipient,
                                                                  1 if kind == 'research' else None))
        rows = cur.fetchall()
        if not rows:
            return None
        from . import notify
        batch_sev = _batch_severity(kind, rows, urgent=bool(urgent))
        if not notify.should_push(batch_sev, recipient):
            # Below recipient's push_min_severity (e.g. soft Review when threshold is 'suspicious'):
            # stays visible in portal + daily digest without firing an immediate push notification.
            return None
        batch = str(uuid4())
        if slot is not None or urgent is not None:
            cur.execute('INSERT INTO decision_notice_batch(id,recipient,kind,body,quiet_until,urgent) '
                        'VALUES(%s,%s,%s,%s,%s,%s)',
                        (batch, recipient, kind, render_night(rows) if slot else render(kind, rows, len(rows)),
                         slot, bool(urgent)))
        else:
            cur.execute('INSERT INTO decision_notice_batch(id,recipient,kind,body) VALUES(%s,%s,%s,%s)',
                        (batch, recipient, kind, render(kind, rows, len(rows))))
        cur.execute('''INSERT INTO decision_notice_member(decision_id,recipient,batch_id)
                       SELECT unnest(%s::bigint[]),%s,%s''', ([r['id'] for r in rows], recipient, batch))
        return batch


def _batch_severity(kind: str, rows: list[dict], *, urgent: bool = False) -> str:
    """Classify a decision notice batch into 'urgent' | 'suspicious' | 'review'."""
    if urgent or kind == 'service':
        return 'urgent'
    if kind == 'research':
        return 'suspicious'
    best = 1
    for r in rows:
        if r.get('bill_warning_code'):
            return 'urgent'
        ev = r.get('decision_evidence')
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except ValueError:
                ev = None
        if isinstance(ev, dict):
            eff = int(ev.get('effective_level') or 0)
            if eff >= 3 or (ev.get('result') or {}).get('moved'):
                return 'urgent'
            if eff >= 2:
                best = max(best, 2)
        mv = str(r.get('model_verdict') or '').strip().lower()
        if mv == 'phishing':
            return 'urgent'
        if mv == 'suspicious':
            best = max(best, 2)
    return 'suspicious' if best >= 2 else 'review'


def _room(recipient):
    from . import notify
    notifier = notify.get_notifier(recipient=recipient)
    if notifier.backend == 'matrix':
        try:
            return notify.enforce_distinct_destinations(notifier, recipient)
        except notify.NotifyRoutingError as exc:
            msg = str(exc).replace('share a destination', 'share a room')
            raise matrix_send.MatrixRoutingError(msg) from None
    if notifier.backend == 'multi':
        return notifier.resolve_destination(recipient)
    return notify.enforce_distinct_destinations(notifier, recipient)


def _notice_tz():
    if _instance.has_explicit_instance():
        return _instance.current_instance().tzinfo
    return timezone.utc


def _format_ts(epoch) -> str:
    if isinstance(epoch, bool):
        return ''
    try:
        val = float(epoch)
    except (TypeError, ValueError):
        return ''
    if not math.isfinite(val) or val <= 0:
        return ''
    dt_obj = datetime.fromtimestamp(val, _notice_tz())
    tz_name = dt_obj.tzname() or 'UTC'
    return f'{dt_obj:%Y-%m-%d %H:%M:%S} {tz_name}'


_VT_DISABLED_RE = re.compile(
    r'^\[(?:dokimasia|mailguard)\s+ops\]\s+VirusTotal\b.*?'
    r'\b(minute_limit|day_limit|month_limit|api_429_backoff|api_429|outage_cooldown)\b'
    r'.*?(\d{9,12})\s*$'
)
_VT_OUTAGE_RE = re.compile(
    r'^\[(?:dokimasia|mailguard)\s+ops\]\s+VirusTotal\b[^\d]*'
    r'(\d+)[^\d]+(\d+)\s*[Mm]in\.?[^(]*\([^:]+:\s*(timeout|api_error|invalid|unavailable)[\);]'
    r'[^0-9]*(\d{9,12})\)?\s*$'
)
_BRAND_CANDIDATE_RE = re.compile(
    r'^\[(?:dokimasia|mailguard)\s+ops\]\s+'
    r'(?:Brand domain candidate|Merk-?domeinkandidaat|Markendomain-Kandidat)\b'
)
_INTEGRITY_RE = re.compile(r'^\[(?:dokimasia|mailguard)\s+health\]\s+integrity\s+(\{.*\})\s*$', re.S)
_HEALTH_FAIL_RE = re.compile(r'^\[(?:dokimasia|mailguard)\s+health\]\s+FAIL\s+([a-z][a-z0-9 _-]{0,24}):\s*(.+)$')
_DAEMON_ITEM_RE = re.compile(r'^([a-z0-9_-]{1,32}):([a-z0-9_,]{1,120})$')
_EXC_TYPE_RE = re.compile(r'^[A-Z][A-Za-z0-9_]{1,40}$')
_INTEGRITY_UNIT_RE = re.compile(r'^[a-z0-9_-]{1,40}$')
_INTEGRITY_CODE_RE = re.compile(r'^[a-z0-9_ -]{1,50}$')


def _summarize_service_event(kind: str, text: str, *, lang: str | None = None) -> str:
    """Allowlisted, privacy-safe summary of the triggering operational event."""
    from . import i18n
    active = i18n.active_language(lang)
    raw = str(text or '').strip()

    if m := _VT_OUTAGE_RE.match(raw):
        failures, minutes, reason, until = m.groups()
        until_txt = _format_ts(until) or until
        return i18n.t('notice.event.vt_outage', lang=active,
                      failures=failures, minutes=minutes, reason=reason, until=until_txt)

    if m := _VT_DISABLED_RE.match(raw):
        reason, until = m.groups()
        until_txt = _format_ts(until) or until
        return i18n.t('notice.event.vt_disabled', lang=active, reason=reason, until=until_txt)

    if _BRAND_CANDIDATE_RE.match(raw):
        return i18n.t('notice.event.brand_candidate', lang=active)

    if m := _INTEGRITY_RE.match(raw):
        parts = []
        try:
            payload = json.loads(m.group(1))
        except ValueError:
            payload = {}
        for prob in (payload.get('problems') or [])[:6]:
            if not isinstance(prob, (list, tuple)) or len(prob) < 2:
                continue
            unit, state = str(prob[0]), str(prob[1])
            if not _INTEGRITY_UNIT_RE.fullmatch(unit) or state not in ('degraded', 'drift', 'unproven'):
                continue
            codes = []
            for comp in (prob[4] if len(prob) >= 5 and isinstance(prob[4], (list, tuple)) else ()):
                if isinstance(comp, (list, tuple)) and len(comp) >= 3 and isinstance(comp[2], (list, tuple)):
                    for code in comp[2]:
                        cs = str(code).strip()
                        if _INTEGRITY_CODE_RE.fullmatch(cs) and cs not in codes:
                            codes.append(cs)
            suffix = f" [{', '.join(codes[:3])}]" if codes else ''
            parts.append(f'{unit}: {state}{suffix}')
        detail = '; '.join(parts) if parts else 'integrity'
        return i18n.t('notice.event.integrity_fail', lang=active, detail=detail)

    if m := _HEALTH_FAIL_RE.match(raw):
        ch = m.group(1).strip().lower()
        rest = m.group(2).strip()
        detail = ch
        if ch == 'daemon':
            items = []
            for part in rest.split('|'):
                dm = _DAEMON_ITEM_RE.fullmatch(part.strip())
                if dm:
                    items.append(f'{dm.group(1)}: {dm.group(2)}')
            if items:
                detail = f"daemon ({'; '.join(items[:6])})"
        elif ch == 'db':
            if 'vector extension missing' in rest:
                detail = 'db (vector extension missing)'
            elif _EXC_TYPE_RE.fullmatch(rest):
                detail = f'db ({rest})'
        elif ch == 'baseline':
            if 'no cursor rows' in rest:
                detail = 'baseline (no cursor rows)'
            elif am := re.search(r'\b(\d+(?:\.\d)?h)\s+old\b', rest):
                detail = f'baseline (harvest cursor {am.group(1)} old)'
            elif _EXC_TYPE_RE.fullmatch(rest):
                detail = f'baseline ({rest})'
        elif ch == 'imap':
            if 'status failed' in rest:
                detail = 'imap (status check failed)'
            elif 'invalid IMAP port' in rest:
                detail = 'imap (invalid IMAP port)'
            elif 'not configured' in rest:
                detail = 'imap (host not configured)'
        elif ch == 'image':
            detail = 'image (freshness check failed)'
        elif ch in ('dry daemon', 'healthcheck', 'wrapper'):
            if 'not running' in rest:
                detail = f'{ch} (container not running)'
            elif 'no log lines' in rest:
                detail = f'{ch} (no log lines)'
            elif re.search(r'\bold\b', rest):
                detail = f'{ch} (last log stale)'
            elif _EXC_TYPE_RE.fullmatch(rest):
                detail = f'{ch} ({rest})'
        return i18n.t('notice.event.health_fail', lang=active, detail=detail)

    norm_kind = str(kind or '').strip().lower()
    if norm_kind == 'ingest':
        em = re.search(r'\b([A-Z][A-Za-z0-9_]{1,40}(?:Error|Exception))\b', raw)
        if em:
            return i18n.t('notice.event.ingest_fail', lang=active, detail=em.group(1))
        return i18n.t('notice.event.ingest_generic', lang=active)
    if norm_kind == 'card':
        return i18n.t('notice.event.card_fail', lang=active)
    safe_kind = norm_kind if norm_kind in ('ops', 'health', 'service') else 'service'
    return i18n.t('notice.event.generic', lang=active, kind=safe_kind)


def format_service_ops(row: dict, *, lang: str | None = None) -> str:
    from . import i18n
    active = i18n.active_language(lang)
    ts = _format_ts(row.get('created_at'))
    event = _summarize_service_event(row.get('kind', ''), row.get('text', ''), lang=active)
    header = (i18n.t('notice.service_ops_header', lang=active, ts=ts) if ts
              else i18n.t('notice.service_ops', lang=active).splitlines()[0])
    event_line = i18n.t('notice.service_ops_event', lang=active, event=event)
    footer = i18n.t('notice.service_ops_footer', lang=active)
    return f'{header}\n{event_line}\n{footer}'


def _prepare_service(conn, recipient, after):
    """Queue an existing non-decision warning without any signed action links."""
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))',
                    ('dokimasia-decision-notice-v1', recipient + ':service'))
        cur.execute("SELECT id FROM decision_notice_batch WHERE recipient=%s AND kind='service' "
                    "AND state='pending'", (recipient,))
        pending = cur.fetchone()
        if pending:
            return pending['id']
        labels = _labels()
        link = _link()
        cur.execute('''SELECT a.id, a.mailbox, a.kind, a.text, a.created_at FROM alerts a
                       WHERE a.mailbox=ANY(%s) AND a.created_at > %s AND a.printed_at IS NULL
                         AND a.kind=ANY(%s) AND NOT a.decision_candidate
                         AND COALESCE((to_jsonb(a)->>'suppress_push')::boolean, false) IS NOT TRUE
                         AND NOT EXISTS (SELECT 1 FROM decision d WHERE d.alert_id=a.id)
                         AND NOT EXISTS (SELECT 1 FROM decision_notice_batch b WHERE b.source_alert=a.id)
                       ORDER BY a.id''', (list(labels), after, SERVICE_KINDS))
        for row in cur:
            if standalone_target(row) != recipient:
                continue
            from . import i18n
            label = labels[row['mailbox']]
            if row['kind'] in MAIL_WARNING_KINDS and not matrix_send.operator_only(row['text'], row):
                detail = i18n.t('notice.service_mail')
            else:
                detail = format_service_ops(row)
            body = f'Dokimasia — {label}: {detail}\n{i18n.t("notice.open_short", link=link)}'
            batch = str(uuid4())
            cur.execute('''INSERT INTO decision_notice_batch(id,recipient,kind,body,source_alert,urgent)
                           VALUES (%s,%s,'service',%s,%s,true) RETURNING id''',
                        (batch, recipient, body, row['id']))
            return cur.fetchone()['id']


def _send_batch(conn, batch, recipient, *, scheduled=False):
    from . import notify
    notifier = notify.get_notifier(recipient=recipient)
    if notifier.backend == 'none':
        return
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT * FROM decision_notice_batch WHERE id=%s AND recipient=%s AND state='pending' "
                    'AND retry_at <= CURRENT_TIMESTAMP FOR UPDATE SKIP LOCKED', (batch, recipient))
        row = cur.fetchone()
        if not row:
            return
        try:
            room = _room(recipient)
            if row['room'] and row['room'] != room:
                raise notify.NotifyRoutingError('decision destination changed')
        except (notify.NotifyError, matrix_send.MatrixSendError, OSError, ValueError):
            _failed(cur, batch)
            return
        # Destination is committed before transport to prevent response-loss rerouting.
        cur.execute('UPDATE decision_notice_batch SET room=%s WHERE id=%s', (room, batch))
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT * FROM decision_notice_batch WHERE id=%s AND recipient=%s AND room=%s "
                    "AND state='pending' AND retry_at <= CURRENT_TIMESTAMP FOR UPDATE SKIP LOCKED",
                    (batch, recipient, room))
        row = cur.fetchone()
        if not row:
            return
        if scheduled and not row['urgent']:
            cur.execute('SELECT decision_notice_quiet_end(decision_notice_clock()) AS quiet_end')
            if cur.fetchone()['quiet_end'] is not None:
                return
        cur.execute('''SELECT d.id FROM decision_notice_member o
                       JOIN decision d ON d.id=o.decision_id
                       WHERE o.batch_id=%s AND d.status<>'withdrawn' AND to_jsonb(d)->>'advice_for' IS NULL
                         AND (d.kind <> 'mail' OR d.alert_id IS NOT NULL)
                         AND (%s OR (d.status='open' AND d.deadline > CURRENT_TIMESTAMP))
                       ORDER BY d.id LIMIT 1''',
                    (batch, row['kind'] == 'night'))
        target = cur.fetchone()
        source_alert = row.get('source_alert')
        if not target and source_alert is None:
            cur.execute("UPDATE decision_notice_batch SET state='cancelled' WHERE id=%s", (batch,))
            return
        link = _link()
        click_url = (
            f"{link}decisions/{target['id']}" if (link and target and row['kind'] != 'night')
            else (link or None)
        )
        batch_sev = 'urgent' if (row.get('urgent') or row['kind'] == 'service') else (
            'suspicious' if row['kind'] in ('mail', 'research') else 'review'
        )
        proof = {}
        try:
            notifier.verify_destination(recipient, room)
            # Keep the original transport transaction identity for service warnings,
            # including when a previous image sent just before a crash or rollback.
            key = f'alert:{source_alert}' if source_alert is not None else 'decision-notice:' + batch
            event = notifier.send_to_destination(
                recipient, room, row['body'],
                txn_key=key,
                severity=batch_sev,
                click_url=click_url,
                receipt_hook=proof.update,
            )
        except (notify.NotifyError, matrix_send.MatrixSendError, OSError, ValueError):
            event = None
        if event or (proof.get('http_status') == 200 and row['kind'] != 'night'):
            cur.execute('''UPDATE decision_notice_batch SET state=%s,event_id=%s,
                           confirmed_at=clock_timestamp() WHERE id=%s
                           RETURNING extract(epoch FROM confirmed_at) AS confirmed_epoch''',
                        ('sent' if event else 'uncertain', event, batch))
            confirmed = cur.fetchone()['confirmed_epoch']
            if event and row['kind'] in ('mail', 'night'):
                # Stamp the exact source alerts in the same transaction as the receipt.
                cur.execute('''UPDATE alerts a SET printed_at=%s
                               FROM decision_notice_member m JOIN decision d ON d.id=m.decision_id
                               WHERE m.batch_id=%s AND m.recipient=%s AND d.kind='mail'
                                 AND a.id=d.alert_id AND a.mailbox=d.mailbox AND a.mailbox=ANY(%s)
                                 AND a.printed_at IS NULL''', (confirmed, batch, recipient, _scope(recipient)))
            elif event and source_alert is not None:
                # An image rollback must not re-send a confirmed standalone warning.
                cur.execute('UPDATE alerts SET printed_at=%s WHERE id=%s AND printed_at IS NULL',
                            (confirmed, source_alert))
        else:
            _failed(cur, batch)


def _failed(cur, batch):
    log.error('decision-notices: notification delivery failed; retry scheduled (batch=%s)', batch)
    cur.execute('''UPDATE decision_notice_batch SET attempts=attempts+1,
                   retry_at=clock_timestamp() + LEAST(60 * power(2, LEAST(attempts,6)),3600) * interval '1 second'
                   WHERE id=%s''', (batch,))


def flush(conn, recipient, after, *, service_after=None):
    """One batch per recipient/type/round. No delivery work on writer sessions."""
    from . import notify
    if notify.backend_name(recipient=recipient) == 'none':
        return {'backlog': 0, 'failed': 0, 'uncertain': 0, 'pending_effects': 0, 'disabled': True}
    boxes = _scope(recipient)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('decision_notice_hours') IS NOT NULL AS installed")
        scheduled = cur.fetchone()['installed']
        quiet_end = None
        if scheduled:
            cur.execute('SELECT decision_notice_quiet_end(decision_notice_clock()) AS quiet_end')
            quiet_end = cur.fetchone()['quiet_end']
    for urgent in ((True, False) if scheduled else (None,)):
        if not urgent and quiet_end is not None:
            continue
        if urgent is False:
            _flush_night(conn, recipient, after, boxes)
        for kind in TITLES:
            batch = _prepare(conn, recipient, kind, after, urgent=urgent)
            if batch:
                _send_batch(conn, batch, recipient, scheduled=scheduled)
    if service_after is not None:
        for _ in range(15):
            batch = _prepare_service(conn, recipient, service_after)
            if not batch:
                break
            _send_batch(conn, batch, recipient, scheduled=scheduled)
            with conn, conn.cursor() as cur:
                cur.execute('SELECT state FROM decision_notice_batch WHERE id=%s', (batch,))
                if cur.fetchone()[0] == 'pending':
                    break  # Respect retry_at; don't spin on a failed batch.

    ready = ' AND (d.notice_due_at IS NULL OR d.notice_due_at <= decision_notice_clock())' if scheduled else ''
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('''SELECT
            (SELECT count(*) FROM decision d WHERE d.mailbox=ANY(%s) AND d.published_at >= %s''' + ready + '''
             AND d.status='open' AND d.deadline > CURRENT_TIMESTAMP AND to_jsonb(d)->>'advice_for' IS NULL
             AND (d.kind <> 'mail' OR d.alert_id IS NOT NULL)
             AND COALESCE((to_jsonb(d)->>'suppress_push')::boolean, false) IS NOT TRUE
             AND NOT EXISTS (
                 SELECT 1 FROM decision_notice_member o JOIN decision_notice_batch b ON b.id=o.batch_id
                 WHERE o.decision_id=d.id AND o.recipient=%s AND b.state != 'pending')) AS backlog,
            (SELECT count(*) FROM decision_notice_batch WHERE recipient=%s AND state='pending'
             AND attempts > 0) AS failed,
            (SELECT count(*) FROM decision_notice_batch WHERE recipient=%s AND state='uncertain') AS uncertain,
            (SELECT count(*) FROM card_action a JOIN decision d ON d.effect_ref=a.nonce AND d.mailbox=a.mailbox
             WHERE d.mailbox=ANY(%s) AND a.action IN ('junk','hold') AND a.result='wacht'
             AND a.applied_at IS NULL) AS pending_effects''', (boxes, after, recipient, recipient, recipient, boxes))
        return dict(cur.fetchone())


def _flush_night(conn, recipient, after, boxes):
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('''SELECT DISTINCT d.notice_due_at FROM decision d
                       WHERE d.mailbox=ANY(%s) AND d.published_at >= %s
                         AND d.status<>'withdrawn' AND d.notice_due_at <= decision_notice_clock()
                         AND (d.kind <> 'mail' OR d.alert_id IS NOT NULL)
                         AND COALESCE((to_jsonb(d)->>'suppress_push')::boolean, false) IS NOT TRUE
                         AND NOT EXISTS (SELECT 1 FROM decision_notice_member m
                             WHERE m.decision_id=d.id AND m.recipient=%s)
                       ORDER BY d.notice_due_at''', (boxes, after, recipient))
        slots = [r['notice_due_at'] for r in cur.fetchall()]
    for slot in slots:
        _prepare(conn, recipient, 'night', after, slot=slot)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT id FROM decision_notice_batch WHERE recipient=%s AND kind='night' "
                    "AND state='pending' AND retry_at <= CURRENT_TIMESTAMP ORDER BY quiet_until", (recipient,))
        batches = [r['id'] for r in cur.fetchall()]
    for batch in batches:
        _send_batch(conn, batch, recipient, scheduled=True)


def expire_decisions(conn):
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regprocedure('expire_decisions()') AS sweep")
        if cur.fetchone()['sweep']:  # The release is safe before SQL 010 is applied.
            cur.execute('SELECT expire_decisions() AS expired')
            return cur.fetchone()['expired']
        return 0


def main(argv=None):
    from . import notify
    routes = active_routes()
    parser = argparse.ArgumentParser(description='Deliver the decision outbox for one recipient.')
    parser.add_argument('--recipient', required=True, choices=sorted(set(routes.values())))
    recipient = parser.parse_args(argv).recipient
    try:
        ready = notify.notifications_ready(recipient=recipient) if _instance.has_explicit_instance() else matrix_on()
        if ledger_mode() != 'pg' or not ready:
            raise ValueError('decision notices require PG and an enabled notification backend')
        ledger_user = recipient if recipient in routes else next(
            user for user, target in routes.items() if target == recipient
        )
        store = open_ledger(ledger_user, mode='pg')
        try:
            expired = expire_decisions(store.db)
            if notify.backend_name(recipient=recipient) == 'none':
                counts = {'backend': 'none', 'disabled': True, 'expired': expired}
            else:
                counts = flush(store.db, recipient, historical_floor(store.db), service_after=alerts_after())
                counts['expired'] = expired
        finally:
            store.close()
    except Exception:
        # Never dump identifiers, payload, DSNs or remote response text.
        print('decision-notices: outbox unavailable', file=sys.stderr)
        return 1
    print('decision-notices: ' + json.dumps(counts, sort_keys=True), file=sys.stderr)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
