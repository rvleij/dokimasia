"""Read-only portal queries for Wave 4 views (Mailstroom, Afzenders & Leren, Statistiek).

Strictly ACL-scoped by mailbox labels BEFORE filtering, aggregation, or counting.
Reads only least-privilege views and SELECT-granted tables accessible to dokimasia_cards.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import time

from psycopg2.errors import InsufficientPrivilege, UndefinedColumn, UndefinedTable
from psycopg2.extras import RealDictCursor

MIN_BOUND_TRANSITIONS = 20
VERDICT_FILTER_VALUES = frozenset({'', 'safe', 'review', 'suspicious', 'phishing', 'flagged'})
KIND_FILTER_VALUES = frozenset({'', 'persoonlijk', 'organisatie', 'nieuwsbrief', 'marketing', 'vertrouwd', 'geblokkeerd'})
INVESTIGATOR_OUTCOME_FILTERS = frozenset({
    '', 'active', 'soft_clear', 'iban_verified_clear', 'iban_observed_clear', 'upgrade', 'keep_human', 'no_change', 'error',
})
IBAN_RECEIPT_ACTIONS = frozenset({'anchor', 'dismiss', 'flag', 'revoke'})
PAYMENT_ANCHOR_ACTIONS = frozenset({'verify', 'revoke'})
MATURITY_TIER_ORDER = ('mature_two_way', 'fresh_two_way', 'inbound_only', 'dormant', 'cold')
CATCHUP_COMMANDS = frozenset({'start', 'pause', 'resume', 'cancel', 'dismiss', 'probe'})
CATCHUP_SCOPES = ('next_500', 'days_90', 'days_365', 'all_remaining')
CATCHUP_BATCH_SIZES = (10, 25, 50, 100)
CATCHUP_ESTIMATED_TOKENS_PER_MAIL = 2200
PORTAL_PAGE_LIMITS = (20, 50, 100)
PORTAL_PAGE_LIMIT_STRS = frozenset(str(n) for n in PORTAL_PAGE_LIMITS)
MAIL_STREAM_DEFAULT_LIMIT = 20
LEARNING_DEFAULT_LIMIT = 20
INVESTIGATED_DEFAULT_LIMIT = 20


from . import instance as _instance


def _scope(labels) -> list[str]:
    return list(dict.fromkeys(_instance.scope_addresses(labels)))


def _safe_query(cur, sql: str, params=()):
    """Execute an optional view/table SELECT inside a SAVEPOINT; return None if missing/denied."""
    cur.execute('SAVEPOINT portal_opt')
    try:
        cur.execute(sql, params)
        rows = cur.fetchall()
    except (UndefinedTable, UndefinedColumn, InsufficientPrivilege):
        cur.execute('ROLLBACK TO SAVEPOINT portal_opt')
        cur.execute('RELEASE SAVEPOINT portal_opt')
        return None
    except Exception:
        cur.execute('ROLLBACK TO SAVEPOINT portal_opt')
        cur.execute('RELEASE SAVEPOINT portal_opt')
        raise
    cur.execute('RELEASE SAVEPOINT portal_opt')
    return rows


def _regclass_exists(cur, regname: str) -> bool:
    """Return True when a view or table exists on the active search_path (fail-open)."""
    rows = _safe_query(cur, 'SELECT to_regclass(%s) IS NOT NULL AS ok', (regname,))
    return bool(rows and rows[0].get('ok'))


_UNSET = object()


def get_user_prefs(conn, actor_id: str | None) -> dict[str, str | None]:
    """Read per-user portal language and mailbox scope preferences (fail-open)."""
    empty: dict[str, str | None] = {'language': None, 'selected_mailbox': None}
    actor = str(actor_id or '').strip()
    if not actor or len(actor) > 128 or conn is None:
        return empty
    try:
        with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY')
            rows = _safe_query(
                cur,
                'SELECT language, selected_mailbox FROM portal_user_prefs WHERE actor_id = %s',
                (actor,),
            )
    except Exception:
        return empty
    if not rows:
        return empty
    row = rows[0]
    lang = str(row.get('language') or '').strip().lower() or None
    raw_mb = row.get('selected_mailbox')
    mb = None if raw_mb is None else str(raw_mb).strip()
    return {'language': lang, 'selected_mailbox': mb}


def set_user_pref(
    conn,
    actor_id: str | None,
    *,
    language=_UNSET,
    selected_mailbox=_UNSET,
) -> bool:
    """Persist per-user portal language and/or mailbox scope preference (fail-open)."""
    actor = str(actor_id or '').strip()
    if not actor or len(actor) > 128 or conn is None:
        return False
    if language is _UNSET and selected_mailbox is _UNSET:
        return False
    lang_val = None
    if language is not _UNSET and language is not None:
        from . import i18n
        cand = str(language).strip().lower()
        lang_val = cand if cand in i18n.SUPPORTED else None
    mb_val = None
    if selected_mailbox is not _UNSET and selected_mailbox is not None:
        cand_mb = str(selected_mailbox).strip()
        if cand_mb == '':
            mb_val = ''
        elif len(cand_mb) <= 64:
            mb_val = cand_mb
    try:
        with conn, conn.cursor() as cur:
            cur.execute('SAVEPOINT portal_prefs_write')
            try:
                if language is not _UNSET and selected_mailbox is not _UNSET:
                    cur.execute(
                        '''INSERT INTO portal_user_prefs (actor_id, language, selected_mailbox, updated_at)
                           VALUES (%s, %s, %s, now())
                           ON CONFLICT (actor_id) DO UPDATE
                           SET language = EXCLUDED.language,
                               selected_mailbox = EXCLUDED.selected_mailbox,
                               updated_at = now()''',
                        (actor, lang_val, mb_val),
                    )
                elif language is not _UNSET:
                    cur.execute(
                        '''INSERT INTO portal_user_prefs (actor_id, language, updated_at)
                           VALUES (%s, %s, now())
                           ON CONFLICT (actor_id) DO UPDATE
                           SET language = EXCLUDED.language,
                               updated_at = now()''',
                        (actor, lang_val),
                    )
                else:
                    cur.execute(
                        '''INSERT INTO portal_user_prefs (actor_id, selected_mailbox, updated_at)
                           VALUES (%s, %s, now())
                           ON CONFLICT (actor_id) DO UPDATE
                           SET selected_mailbox = EXCLUDED.selected_mailbox,
                               updated_at = now()''',
                        (actor, mb_val),
                    )
            except (UndefinedTable, UndefinedColumn, InsufficientPrivilege):
                cur.execute('ROLLBACK TO SAVEPOINT portal_prefs_write')
                cur.execute('RELEASE SAVEPOINT portal_prefs_write')
                return False
            cur.execute('RELEASE SAVEPOINT portal_prefs_write')
        return True
    except Exception:
        return False



def _mailbox_profile_rows(cur, scope: list[str]) -> list[dict]:
    """Read per-mailbox profiles via portal_mailbox_profiles (004) with pre-004 mailbox_profile fallback."""
    if not scope:
        return []
    rows = None
    if _regclass_exists(cur, 'portal_mailbox_profiles'):
        rows = _safe_query(
            cur,
            '''SELECT mailbox, window_days, total_mails, cold_rate, freemail_cold_rate,
                      primary_langs, top_link_domains, intent_dist, ask_rate_by_type,
                      attach_type_dist, two_way_ratio, user_initiation_rate,
                      distinct_senders_15m_p95, hourly_arrivals_p95, derived_archetype,
                      computed_at
               FROM portal_mailbox_profiles
               WHERE mailbox = ANY(%s)
               ORDER BY mailbox''',
            (scope,),
        )
    if rows is None:
        rows = _safe_query(
            cur,
            '''SELECT mailbox, window_days, total_mails, cold_rate, primary_langs,
                      top_link_domains, computed_at
               FROM mailbox_profile
               WHERE mailbox = ANY(%s)
               ORDER BY mailbox''',
            (scope,),
        )
    return [dict(r) for r in (rows or ())]


def _flood_status_rows(cur, scope: list[str]) -> list[dict]:
    """Read active mailbox email-bombing flood rows via SECURITY BARRIER view (ACL-scoped, fail-open)."""
    if not scope or not _regclass_exists(cur, 'portal_flood_status'):
        return []
    rows = _safe_query(
        cur,
        '''SELECT mailbox, active_since, expires_at, is_active, last_alert_at,
                  peak_distinct_15m, baseline_p95, suppressed_count, updated_at
           FROM portal_flood_status
           WHERE mailbox = ANY(%s) AND is_active
           ORDER BY active_since DESC NULLS LAST, mailbox''',
        (scope,),
    )
    return [dict(r) for r in (rows or ())]


def _flood_history_rows(cur, scope: list[str]) -> list[dict]:
    """Read inactive historical flood windows via SECURITY BARRIER view (ACL-scoped, fail-open)."""
    if not scope or not _regclass_exists(cur, 'portal_flood_status'):
        return []
    rows = _safe_query(
        cur,
        '''SELECT mailbox, active_since, expires_at, is_active, last_alert_at,
                  peak_distinct_15m, baseline_p95, suppressed_count, updated_at
           FROM portal_flood_status
           WHERE mailbox = ANY(%s)
             AND NOT is_active
             AND (last_alert_at IS NOT NULL OR active_since IS NOT NULL)
           ORDER BY COALESCE(last_alert_at, active_since, updated_at) DESC NULLS LAST, mailbox''',
        (scope,),
    )
    return [dict(r) for r in (rows or ())]


def _domain_style_rows(cur, scope: list[str], *, limit: int = 30) -> list[dict]:
    """Read organization domain style profiles via SECURITY BARRIER view (ACL-scoped, fail-open)."""
    if not scope or not _regclass_exists(cur, 'portal_domain_style_profiles'):
        return []
    lim = max(1, min(100, int(limit)))
    rows = _safe_query(
        cur,
        '''SELECT mailbox, registrable_domain, typical_link_domains, typical_attach_types,
                  dkim_selectors, relay_domains, mailer_families, ask_counts,
                  sample_n, updated_at
           FROM portal_domain_style_profiles
           WHERE mailbox = ANY(%s) AND sample_n > 0
           ORDER BY sample_n DESC, updated_at DESC, registrable_domain
           LIMIT %s''',
        (scope, lim),
    )
    return [dict(r) for r in (rows or ())]


def _load_detection_packs_summary() -> dict:
    """Load read-only metadata for bundled community SaaS and tactic detection packs."""
    try:
        from . import detection_packs
        saas_entries = detection_packs.load_saas_packs()
        tactic_rules = detection_packs.load_tactic_packs()
    except Exception:
        return {'saas_count': 0, 'saas_by_category': {}, 'tactic_count': 0, 'tactic_rules': []}
    by_cat: dict[str, list[str]] = {}
    for entry in saas_entries:
        cat = str(entry.get('category') or 'other')
        by_cat.setdefault(cat, []).append(str(entry.get('domain') or ''))
    for cat in by_cat:
        by_cat[cat].sort()
    rules = [
        {
            'id': str(r.get('id') or ''),
            'lang': str(r.get('lang') or 'any'),
            'category': str(r.get('category') or ''),
            'severity': str(r.get('severity') or 'soft'),
            'description': str(r.get('description') or ''),
        }
        for r in tactic_rules
    ]
    return {
        'saas_count': len(saas_entries),
        'saas_by_category': by_cat,
        'tactic_count': len(rules),
        'tactic_rules': rules,
    }


def _conversation_summary(cur, scope: list[str]) -> dict:
    """Aggregate Phase 1 conversation identity graph, style profiles, and threads (ACL-scoped)."""
    maturity_rows = _safe_query(
        cur,
        '''SELECT maturity_tier, count(*)::int AS n
           FROM contact_identity_graph
           WHERE mailbox = ANY(%s)
           GROUP BY maturity_tier''',
        (scope,),
    )
    maturity_counts = {
        str(r['maturity_tier']): int(r['n'])
        for r in (maturity_rows or ())
        if r.get('maturity_tier')
    }
    style_rows = _safe_query(
        cur,
        '''SELECT count(*)::int AS total,
                  count(*) FILTER (WHERE sample_n >= 3)::int AS active
           FROM sender_style_profile
           WHERE mailbox = ANY(%s)''',
        (scope,),
    )
    style_total = int(style_rows[0]['total']) if style_rows else 0
    style_active = int(style_rows[0]['active']) if style_rows else 0

    thread_rows = _safe_query(
        cur,
        '''SELECT count(*)::int AS total,
                  count(*) FILTER (WHERE initiated_by = 'user_sent')::int AS user_sent,
                  count(*) FILTER (WHERE initiated_by = 'external')::int AS external,
                  count(*) FILTER (WHERE turn_count > 1)::int AS multi_turn
           FROM thread_state
           WHERE mailbox = ANY(%s)''',
        (scope,),
    )
    threads = dict(thread_rows[0]) if thread_rows else {
        'total': 0, 'user_sent': 0, 'external': 0, 'multi_turn': 0,
    }
    return {
        'available': maturity_rows is not None or style_rows is not None or thread_rows is not None,
        'maturity_counts': maturity_counts,
        'contacts_total': sum(maturity_counts.values()),
        'mature_two_way': int(maturity_counts.get('mature_two_way', 0)),
        'style_total': style_total,
        'style_active': style_active,
        'threads': threads,
    }


def _backfill_rows(cur, scope: list[str]) -> list[dict]:
    """Read per-mailbox historical IMAP backfill checkpoints (ACL-scoped)."""
    rows = _safe_query(
        cur,
        '''SELECT mailbox, folder, backfill_version, target_days,
                  processed_n, skipped_n, status, updated_at
           FROM profile_backfill_state
           WHERE mailbox = ANY(%s)
           ORDER BY mailbox, folder, backfill_version''',
        (scope,),
    )
    return [dict(r) for r in (rows or ())]


def investigator_run_for_mail(cur, mailbox: str, uidvalidity: int, uid: int) -> dict | None:
    """Return latest sanitized Investigator run for one mail via SECURITY BARRIER view."""
    rows = _safe_query(
        cur,
        '''SELECT job_id, mailbox, uidvalidity, uid, message_id, gate_reasons,
                  phase1_level, phase1_verdict, phase1_confidence, hold_alert,
                  job_status, job_created_at, job_finished_at,
                  trace_id, verdict, confidence, pivot_detected, solicitation_verified,
                  contract_outcome, contract_reason, blocked_reason, summary, reasoning, evidence_refs,
                  tool_call_count, model, latency_ms
           FROM portal_investigator_runs
           WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
           ORDER BY job_created_at DESC, job_id DESC
           LIMIT 1''',
        (mailbox, int(uidvalidity), int(uid)),
    )
    return dict(rows[0]) if rows else None


def _inbox_catchup_rows(cur, scope: list[str]) -> list[dict]:
    if not scope:
        return []
    rows = _safe_query(
        cur,
        '''SELECT mailbox, uidvalidity, anchor_uid, phase, status, target_scope,
                  target_max_count, cursor_uid, batch_size, apply_actions,
                  total_inbox_at_start, planned_n, processed_run_n, processed_total_n,
                  skipped_total_n, remaining_older_n, oldest_remaining_at, prompt_eligible,
                  pending_command, pending_scope, pending_batch_size, pending_apply_actions,
                  requested_at, last_error, started_at, completed_at, updated_at
           FROM portal_inbox_catchup
           WHERE mailbox = ANY(%s)
           ORDER BY mailbox''',
        (scope,),
    )
    return [dict(r) for r in rows]


def _mailbox_toml_mode(mailbox: str) -> str | None:
    """Read only [actions].mode from non-secret manifest, worker health file, or mailbox TOML (never secrets)."""
    try:
        import json
        import os
        from pathlib import Path
        import tomllib
        from . import instance as _instance
        inst = _instance.current_instance()
        lbl = inst.label_for(mailbox)
        entry = inst.mailboxes.get(lbl)
        if not entry:
            return None
        # 1. Prefer non-secret .portal-manifest.json when mounted (zero mailbox TOML mount required).
        for mf in (inst.config_dir / '.portal-manifest.json', Path('/config/.portal-manifest.json')):
            if mf.is_file():
                try:
                    data = json.loads(mf.read_text(encoding='utf-8'))
                    mb = (data.get('mailboxes') or {}).get(lbl) if isinstance(data, dict) else None
                    mode = str((mb or {}).get('mode') or '').strip().lower()
                    if mode in ('dark', 'card_only', 'flag_only', 'move'):
                        return mode
                except (OSError, ValueError):
                    pass
        # 2. Fall back to mounted mailbox TOML if present.
        if entry.config:
            path = inst.resolve_path(entry.config)
            if path.is_file():
                with open(path, 'rb') as fh:
                    raw = tomllib.load(fh)
                acts = raw.get('actions')
                mode = str(acts.get('mode') or '').strip().lower() if isinstance(acts, dict) else ''
                if mode in ('dark', 'card_only', 'flag_only', 'move'):
                    return mode
        # 3. Fall back to worker health file in read-only state dir.
        state_dir = Path(os.environ.get('DOKIMASIA_STATE_DIR', '/state'))
        for cand in (state_dir / f'{lbl}.db.health', state_dir / f'{lbl}.health'):
            if cand.is_file():
                try:
                    hdata = json.loads(cand.read_text(encoding='utf-8'))
                    mode = str(hdata.get('mode') or '').strip().lower() if isinstance(hdata, dict) else ''
                    if mode in ('dark', 'card_only', 'flag_only', 'move'):
                        return mode
                except (OSError, ValueError):
                    pass
        return None
    except Exception:
        return None


def _mailbox_action_status_rows(cur, scope: list[str]) -> list[dict]:
    if not scope or not _regclass_exists(cur, 'dokimasia.mailbox_action_status'):
        return []
    rows = _safe_query(
        cur,
        '''SELECT mailbox, policy_mode, paused, policy_actor, policy_reason,
                  policy_recorded_at, pending_count, applying_count, uncertain_count,
                  latest_uncertain_action_id, latest_uncertain_action,
                  latest_uncertain_reason, latest_uncertain_at, manual_gate_mode
           FROM dokimasia.mailbox_action_status
           WHERE mailbox = ANY(%s)
           ORDER BY mailbox''',
        (scope,),
    )
    uncertain_by_mb: dict[str, list[dict]] = {}
    if rows and _regclass_exists(cur, 'dokimasia.portal_uncertain_actions'):
        u_rows = _safe_query(
            cur,
            '''SELECT action_id, mailbox, effective_action, created_at,
                      receipt_status, receipt_reason, receipt_recorded_at
               FROM dokimasia.portal_uncertain_actions
               WHERE mailbox = ANY(%s)
               ORDER BY action_id ASC''',
            (scope,),
        )
        for ur in (u_rows or ()):
            uncertain_by_mb.setdefault(str(ur['mailbox']), []).append(dict(ur))
    out = []
    for r in (rows or ()):
        d = dict(r)
        mb_str = str(d.get('mailbox') or '')
        toml_mode = _mailbox_toml_mode(mb_str)
        d['toml_mode'] = toml_mode
        u_list = uncertain_by_mb.get(mb_str, [])
        d['uncertain_actions'] = u_list
        raw_ids = d.get('uncertain_action_ids')
        if raw_ids is not None:
            d['uncertain_action_ids'] = sorted(int(x) for x in raw_ids if x is not None)
        elif u_list:
            d['uncertain_action_ids'] = sorted(int(u['action_id']) for u in u_list)
        elif d.get('latest_uncertain_action_id') is not None:
            d['uncertain_action_ids'] = [int(d['latest_uncertain_action_id'])]
        else:
            d['uncertain_action_ids'] = []
        if bool(d.get('paused')) or int(d.get('uncertain_count') or 0) > 0:
            d['effective_mode'] = 'paused'
        elif toml_mode:
            d['effective_mode'] = toml_mode
        else:
            d['effective_mode'] = 'active'
        out.append(d)
    return out


def dismiss_sent_watch_alert(conn, labels, alert_id: int, actor: str) -> bool:
    with conn, conn.cursor() as cur:
        cur.execute('SELECT dokimasia.dismiss_sent_watch_alert(%s, %s, %s)',
                    (alert_id, _scope(labels), actor))
        return cur.fetchone()[0]


def overview_agent_summary(cur, scope: list[str], *, actor=None) -> dict:
    """Read-only Agent Harness summary for Overview: Sent Watch alerts, pending IBAN receipts, Investigator, flood status."""
    out = {
        'sent_watch_alerts': [],
        'pending_iban_receipts': 0,
        'investigator_active': 0,
        'investigator_7d': {'total': 0, 'cleared': 0, 'upgraded': 0},
        'flood_status': [],
        'inbox_catchup': [],
        'mailbox_action_status': [],
    }
    if not scope:
        return out
    # During a rolling upgrade keep showing alerts until migration 011 is available.
    can_filter = bool(actor and _regclass_exists(cur, 'dokimasia.portal_sent_watch_dismissals'))
    out['sent_watch_dismissible'] = can_filter
    exclude = '''AND NOT EXISTS (
        SELECT 1 FROM portal_sent_watch_dismissals d
        WHERE d.alert_id = a.alert_id AND d.actor = %s
    )''' if can_filter else ''
    sw_rows = _safe_query(
        cur,
        f'''SELECT alert_id, mailbox, alert_kind, thread_root_mid,
                   mail_uidvalidity, mail_uid, summary, created_at
            FROM portal_sent_watch_alerts a
            WHERE mailbox = ANY(%s)
              AND created_at >= now() - interval '14 days'
              {exclude}
            ORDER BY created_at DESC, alert_id DESC
            LIMIT 5''',
        (scope, actor) if can_filter else (scope,),
    )
    if sw_rows:
        out['sent_watch_alerts'] = [dict(r) for r in sw_rows]

    rec_rows = _safe_query(
        cur,
        '''SELECT count(*)::int AS n
           FROM portal_verified_iban_receipts
           WHERE mailbox = ANY(%s) AND status = 'pending' ''',
        (scope,),
    )
    if rec_rows:
        out['pending_iban_receipts'] = int(rec_rows[0]['n'] or 0)

    inv_view = (
        'portal_investigator_outcomes'
        if _regclass_exists(cur, 'portal_investigator_outcomes')
        else 'portal_investigator_runs'
    )
    inv_rows = _safe_query(
        cur,
        f'''SELECT count(*) FILTER (WHERE job_status IN ('queued', 'running'))::int AS active_n,
                   count(*) FILTER (WHERE job_created_at >= now() - interval '7 days')::int AS total_7d,
                   count(*) FILTER (WHERE job_created_at >= now() - interval '7 days'
                                      AND contract_outcome IN ('soft_clear', 'iban_verified_clear', 'iban_observed_clear'))::int AS cleared_7d,
                   count(*) FILTER (WHERE job_created_at >= now() - interval '7 days'
                                      AND contract_outcome = 'upgrade')::int AS upgraded_7d
            FROM {inv_view}
            WHERE mailbox = ANY(%s)
              AND (job_status IN ('queued', 'running') OR job_created_at >= now() - interval '7 days')''',
        (scope,),
    )
    if inv_rows:
        r = inv_rows[0]
        out['investigator_active'] = int(r['active_n'] or 0)
        out['investigator_7d'] = {
            'total': int(r['total_7d'] or 0),
            'cleared': int(r['cleared_7d'] or 0),
            'upgraded': int(r['upgraded_7d'] or 0),
        }
    out['flood_status'] = _flood_status_rows(cur, scope)
    out['inbox_catchup'] = _inbox_catchup_rows(cur, scope)
    out['mailbox_action_status'] = _mailbox_action_status_rows(cur, scope)
    return out


def mailclient_states(cur, scope: list[str], decision_ids: list[int]) -> dict[int, dict]:
    """Return {decision_id: {'kind': ..., 'observed_at': ...}} for open decisions moved in mailapp."""
    if not scope or not decision_ids:
        return {}
    rows = _safe_query(
        cur,
        '''SELECT decision_id, mailclient_kind, observed_at
           FROM portal_decision_mailclient_state
           WHERE mailbox = ANY(%s) AND decision_id = ANY(%s)''',
        (scope, decision_ids),
    )
    if not rows:
        return {}
    return {
        int(r['decision_id']): {'kind': r['mailclient_kind'], 'observed_at': r['observed_at']}
        for r in rows
    }


def mail_stream(conn, labels, *, verdict: str = '', query: str = '', offset: int = 0, limit: int = MAIL_STREAM_DEFAULT_LIMIT) -> dict:
    """List recent classified mails (including safe/unflagged mails) within ACL scope."""
    scope = _scope(labels)
    if not scope:
        return {'available': False, 'rows': [], 'counts': {}, 'has_more': False}
    q_clean = (query or '').strip()[:80]
    like_pat = f'%{q_clean}%' if q_clean else ''
    lim = max(1, min(100, int(limit)))
    off = max(0, int(offset))

    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        since_7d = time.time() - 7 * 86400
        has_light = _regclass_exists(cur, 'portal_mail_stream_light')
        has_inv_out = _regclass_exists(cur, 'portal_investigator_outcomes')
        has_inv_runs = False if has_inv_out else _regclass_exists(cur, 'portal_investigator_runs')
        inv_view = 'portal_investigator_outcomes' if has_inv_out else ('portal_investigator_runs' if has_inv_runs else None)
        eff_expr = (
            "CASE WHEN ir.contract_outcome IN ('soft_clear', 'iban_verified_clear', 'iban_observed_clear') "
            "AND ir.verdict IS NOT NULL THEN ir.verdict ELSE ms.verdict END"
        )

        if has_light:
            counts_rows = None
            active_inv = inv_view
            if active_inv:
                inv_join = (
                    f'LEFT JOIN {active_inv} ir '
                    'ON ir.mailbox = ms.mailbox AND ir.uidvalidity = ms.uidvalidity AND ir.uid = ms.uid'
                )
                counts_rows = _safe_query(
                    cur,
                    f'''SELECT COALESCE({eff_expr}, 'overig') AS verdict, count(*)::int AS n
                        FROM portal_mail_stream_light ms
                        {inv_join}
                        WHERE ms.mailbox = ANY(%s) AND ms.first_seen >= %s
                        GROUP BY COALESCE({eff_expr}, 'overig')''',
                    (scope, since_7d),
                )
                if counts_rows is None:
                    active_inv = None
            if counts_rows is None:
                counts_rows = _safe_query(
                    cur,
                    '''SELECT COALESCE(verdict, 'overig') AS verdict, count(*)::int AS n
                       FROM portal_mail_stream_light
                       WHERE mailbox = ANY(%s) AND first_seen >= %s
                       GROUP BY COALESCE(verdict, 'overig')''',
                    (scope, since_7d),
                )
            if counts_rows is not None:
                counts = {r['verdict']: int(r['n']) for r in counts_rows}
                if not verdict and not like_pat and off <= 5000:
                    key_rows = _safe_query(
                        cur,
                        '''SELECT v.mailbox, v.uidvalidity, v.uid, v.first_seen
                           FROM unnest(%s::text[]) AS s(mb)
                           CROSS JOIN LATERAL (
                               SELECT ms.mailbox, ms.uidvalidity, ms.uid, ms.first_seen
                               FROM portal_mail_stream_light ms
                               WHERE ms.mailbox = s.mb
                               ORDER BY ms.first_seen DESC, ms.uid DESC
                               LIMIT %s
                           ) v
                           ORDER BY v.first_seen DESC, v.uid DESC
                           LIMIT %s OFFSET %s''',
                        (scope, off + lim + 1, lim + 1, off),
                    )
                else:
                    clauses = ['ms.mailbox = ANY(%s)']
                    params: list = [scope]
                    join_sql = ''
                    if verdict and active_inv:
                        join_sql = (
                            f'LEFT JOIN {active_inv} ir '
                            'ON ir.mailbox = ms.mailbox AND ir.uidvalidity = ms.uidvalidity AND ir.uid = ms.uid'
                        )
                        if verdict == 'flagged':
                            clauses.append(f"{eff_expr} IN ('review', 'suspicious', 'phishing')")
                        elif verdict in ('safe', 'review', 'suspicious', 'phishing'):
                            clauses.append(f'{eff_expr} = %s')
                            params.append(verdict)
                    elif verdict == 'flagged':
                        clauses.append("ms.verdict IN ('review', 'suspicious', 'phishing')")
                    elif verdict in ('safe', 'review', 'suspicious', 'phishing'):
                        clauses.append('ms.verdict = %s')
                        params.append(verdict)
                    if like_pat:
                        clauses.append("(ms.from_addr ILIKE %s OR ms.from_domain ILIKE %s OR COALESCE(ms.subject, '') ILIKE %s)")
                        params.extend([like_pat, like_pat, like_pat])
                    params.extend([lim + 1, off])
                    key_rows = _safe_query(
                        cur,
                        f'''SELECT ms.mailbox, ms.uidvalidity, ms.uid, ms.first_seen
                            FROM portal_mail_stream_light ms
                            {join_sql}
                            WHERE {' AND '.join(clauses)}
                            ORDER BY ms.first_seen DESC, ms.uid DESC
                            LIMIT %s OFFSET %s''',
                        tuple(params),
                    )

                if key_rows is None:
                    return {'available': False, 'rows': [], 'counts': {}, 'has_more': False}
                has_more = len(key_rows) > lim
                page_keys = key_rows[:lim]
                page_rows: list[dict] = []
                if page_keys:
                    k_mbs = [str(k['mailbox']) for k in page_keys]
                    k_uvs = [int(k['uidvalidity']) for k in page_keys]
                    k_uids = [int(k['uid']) for k in page_keys]
                    hydrated = _safe_query(
                        cur,
                        '''SELECT ms.mailbox, ms.uidvalidity, ms.uid, ms.first_seen, ms.from_addr, ms.from_domain, ms.subject,
                                  ms.verdict, ms.confidence, ms.category, ms.model, ms.latency_ms,
                                  ms.decision_id, ms.decision_status, ms.decision_choice, ms.measured
                           FROM unnest(%s::text[], %s::bigint[], %s::bigint[]) WITH ORDINALITY AS k(mailbox, uidvalidity, uid, ord)
                           JOIN portal_mail_stream ms
                             ON ms.mailbox = k.mailbox AND ms.uidvalidity = k.uidvalidity AND ms.uid = k.uid
                           WHERE ms.mailbox = ANY(%s)
                           ORDER BY k.ord''',
                        (k_mbs, k_uvs, k_uids, scope),
                    )
                    if hydrated is None:
                        return {'available': False, 'rows': [], 'counts': {}, 'has_more': False}
                    page_rows = [dict(r) for r in hydrated]
                    if active_inv and page_rows:
                        inv_rows = _safe_query(
                            cur,
                            f'''SELECT ir.mailbox, ir.uidvalidity, ir.uid,
                                       ir.job_id AS inv_job_id,
                                       ir.contract_outcome AS inv_contract_outcome,
                                       ir.job_status AS inv_job_status,
                                       ir.verdict AS inv_verdict,
                                       ir.pivot_detected AS inv_pivot_detected
                                FROM unnest(%s::text[], %s::bigint[], %s::bigint[]) AS k(mailbox, uidvalidity, uid)
                                JOIN {active_inv} ir
                                  ON ir.mailbox = k.mailbox AND ir.uidvalidity = k.uidvalidity AND ir.uid = k.uid
                                WHERE ir.mailbox = ANY(%s)
                                ORDER BY ir.job_id ASC''',
                            (k_mbs, k_uvs, k_uids, scope),
                        ) or []
                        inv_by_key = {
                            (str(r['mailbox']), int(r['uidvalidity']), int(r['uid'])): r
                            for r in inv_rows
                        }
                        for row in page_rows:
                            ir = inv_by_key.get((str(row['mailbox']), int(row['uidvalidity']), int(row['uid'])))
                            if ir and (ir.get('inv_job_id') is not None or ir.get('inv_contract_outcome') or ir.get('inv_job_status')):
                                row['investigator'] = {
                                    'outcome': ir.get('inv_contract_outcome') or ir.get('inv_job_status'),
                                    'status': ir.get('inv_job_status'),
                                    'verdict': ir.get('inv_verdict'),
                                    'pivot_detected': bool(ir.get('inv_pivot_detected')),
                                }
                return {
                    'available': True,
                    'rows': page_rows,
                    'counts': counts,
                    'has_more': has_more,
                }

        # Pre-036 fallback: read directly from portal_mail_stream.
        has_inv = _regclass_exists(cur, 'portal_investigator_runs')
        inv_join = (
            'LEFT JOIN portal_investigator_runs ir '
            'ON ir.mailbox = ms.mailbox AND ir.uidvalidity = ms.uidvalidity AND ir.uid = ms.uid'
        )
        counts_rows = None
        if has_inv:
            counts_rows = _safe_query(
                cur,
                f'''SELECT COALESCE({eff_expr}, 'overig') AS verdict, count(*)::int AS n
                    FROM portal_mail_stream ms
                    {inv_join}
                    WHERE ms.mailbox = ANY(%s) AND ms.first_seen >= %s
                    GROUP BY COALESCE({eff_expr}, 'overig')''',
                (scope, since_7d),
            )
            if counts_rows is None:
                has_inv = False
        if not has_inv:
            counts_rows = _safe_query(
                cur,
                '''SELECT COALESCE(verdict, 'overig') AS verdict, count(*)::int AS n
                   FROM portal_mail_stream
                   WHERE mailbox = ANY(%s) AND first_seen >= %s
                   GROUP BY COALESCE(verdict, 'overig')''',
                (scope, since_7d),
            )
        if counts_rows is None:
            return {'available': False, 'rows': [], 'counts': {}, 'has_more': False}
        counts = {r['verdict']: int(r['n']) for r in counts_rows}

        if has_inv:
            clauses = ['ms.mailbox = ANY(%s)']
            params: list = [scope]
            if verdict == 'flagged':
                clauses.append(f"{eff_expr} IN ('review', 'suspicious', 'phishing')")
            elif verdict in ('safe', 'review', 'suspicious', 'phishing'):
                clauses.append(f'{eff_expr} = %s')
                params.append(verdict)
            if like_pat:
                clauses.append('(ms.from_addr ILIKE %s OR ms.from_domain ILIKE %s OR COALESCE(ms.subject, \'\') ILIKE %s)')
                params.extend([like_pat, like_pat, like_pat])
            params.extend([lim + 1, off])

            rows = _safe_query(
                cur,
                f'''SELECT ms.mailbox, ms.uidvalidity, ms.uid, ms.first_seen, ms.from_addr, ms.from_domain, ms.subject,
                           ms.verdict, ms.confidence, ms.category, ms.model, ms.latency_ms,
                           ms.decision_id, ms.decision_status, ms.decision_choice, ms.measured,
                           ir.job_id AS inv_job_id, ir.contract_outcome AS inv_contract_outcome,
                           ir.job_status AS inv_job_status, ir.verdict AS inv_verdict,
                           ir.pivot_detected AS inv_pivot_detected
                    FROM portal_mail_stream ms
                    {inv_join}
                    WHERE {' AND '.join(clauses)}
                    ORDER BY ms.first_seen DESC, ms.uid DESC
                    LIMIT %s OFFSET %s''',
                tuple(params),
            ) or []
            has_more = len(rows) > lim
            page_rows = []
            for r in rows[:lim]:
                row = dict(r)
                inv_job_id = row.pop('inv_job_id', None)
                inv_outcome = row.pop('inv_contract_outcome', None)
                inv_status = row.pop('inv_job_status', None)
                inv_verdict = row.pop('inv_verdict', None)
                inv_pivot = row.pop('inv_pivot_detected', None)
                if inv_job_id is not None or inv_outcome or inv_status:
                    row['investigator'] = {
                        'outcome': inv_outcome or inv_status,
                        'status': inv_status,
                        'verdict': inv_verdict,
                        'pivot_detected': bool(inv_pivot),
                    }
                page_rows.append(row)
        else:
            clauses = ['mailbox = ANY(%s)']
            params = [scope]
            if verdict == 'flagged':
                clauses.append("verdict IN ('review', 'suspicious', 'phishing')")
            elif verdict in ('safe', 'review', 'suspicious', 'phishing'):
                clauses.append('verdict = %s')
                params.append(verdict)
            if like_pat:
                clauses.append('(from_addr ILIKE %s OR from_domain ILIKE %s OR COALESCE(subject, \'\') ILIKE %s)')
                params.extend([like_pat, like_pat, like_pat])
            params.extend([lim + 1, off])

            rows = _safe_query(
                cur,
                f'''SELECT mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject,
                           verdict, confidence, category, model, latency_ms,
                           decision_id, decision_status, decision_choice, measured
                    FROM portal_mail_stream
                    WHERE {' AND '.join(clauses)}
                    ORDER BY first_seen DESC, uid DESC
                    LIMIT %s OFFSET %s''',
                tuple(params),
            ) or []
            has_more = len(rows) > lim
            page_rows = [dict(r) for r in rows[:lim]]

        return {
            'available': True,
            'rows': page_rows,
            'counts': counts,
            'has_more': has_more,
        }


def mail_detail(conn, labels, mailbox_label: str, uidvalidity: int, uid: int) -> dict | None:
    """Single classified mail detail (including safe/unflagged mails) within ACL scope."""
    if mailbox_label not in labels:
        return None
    try:
        mailbox = _instance.current_instance().address_for(mailbox_label)
    except KeyError:
        return None
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        rows = _safe_query(
            cur,
            '''SELECT mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject,
                      verdict, confidence, category, model, latency_ms,
                      decision_id, decision_status, decision_choice, measured
               FROM portal_mail_stream
               WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
               LIMIT 1''',
            (mailbox, int(uidvalidity), int(uid)),
        )
        if not rows:
            return None
        row = dict(rows[0])
        sender = (row.get('from_addr') or '').strip().lower()
        dom = (row.get('from_domain') or '').strip().lower()
        if sender:
            c_rows = _safe_query(
                cur,
                '''SELECT addr, dom, kind, kind_source, approved_by, first_seen, last_seen
                   FROM contact WHERE mailbox = %s AND lower(addr) = %s LIMIT 1''',
                (mailbox, sender),
            )
            row['contact'] = dict(c_rows[0]) if c_rows else None
            cig_rows = _safe_query(
                cur,
                '''SELECT addr, display_name_norm, registrable_domain,
                          in_n, out_n, first_seen, last_seen, maturity_tier
                   FROM contact_identity_graph
                   WHERE mailbox = %s AND addr = %s LIMIT 1''',
                (mailbox, sender),
            )
            row['identity_profile'] = dict(cig_rows[0]) if cig_rows else None
            style_rows = _safe_query(
                cur,
                '''SELECT primary_lang, formality, typical_link_domains,
                          typical_attach_types, dkim_domains, relay_domains,
                          ask_counts, mailer_families,
                          sample_n, updated_at
                   FROM sender_style_profile
                   WHERE mailbox = %s AND addr = %s LIMIT 1''',
                (mailbox, sender),
            )
            if style_rows is None:
                style_rows = _safe_query(
                    cur,
                    '''SELECT primary_lang, formality, typical_link_domains,
                              typical_attach_types, dkim_domains, relay_domains,
                              sample_n, updated_at
                       FROM sender_style_profile
                       WHERE mailbox = %s AND addr = %s LIMIT 1''',
                    (mailbox, sender),
                )
            row['style_profile'] = dict(style_rows[0]) if style_rows else None
        row['domain_style_profile'] = None
        if dom:
            from . import features as _features
            reg_dom = _features.registrable_domain(dom) or dom
            i_rows = _safe_query(
                cur,
                '''SELECT dkim_d, return_path_dom, primary_lang, n, last_seen
                   FROM sender_infra
                   WHERE mailbox = %s AND registrable_domain = %s
                   ORDER BY n DESC, last_seen DESC LIMIT 5''',
                (mailbox, reg_dom),
            )
            row['sender_infra'] = [dict(r) for r in (i_rows or ())]
            if _regclass_exists(cur, 'portal_domain_style_profiles'):
                dsp_rows = _safe_query(
                    cur,
                    '''SELECT mailbox, registrable_domain, typical_link_domains,
                              typical_attach_types, dkim_selectors, relay_domains,
                              mailer_families, ask_counts, sample_n, updated_at
                       FROM portal_domain_style_profiles
                       WHERE mailbox = %s AND registrable_domain = %s
                       LIMIT 1''',
                    (mailbox, reg_dom),
                )
                if dsp_rows:
                    row['domain_style_profile'] = dict(dsp_rows[0])
        from . import diagnostics
        row['analysis'] = diagnostics.history(cur, mailbox, int(uidvalidity), int(uid))
        row['investigator'] = investigator_run_for_mail(cur, mailbox, int(uidvalidity), int(uid))
        return row


def mail_detail_neighbors(
    conn,
    labels,
    *,
    first_seen: float,
    uid: int,
    verdict: str = '',
    query: str = '',
) -> dict[str, dict | None]:
    """Return immediately newer ('prev') and older ('next') mail keys matching the active Mail Stream filter."""
    empty: dict[str, dict | None] = {'prev': None, 'next': None}
    scope = _scope(labels)
    if not scope or conn is None:
        return empty
    q_clean = (query or '').strip()[:80]
    like_pat = f'%{q_clean}%' if q_clean else ''
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        stream_view = (
            'portal_mail_stream_light'
            if _regclass_exists(cur, 'portal_mail_stream_light')
            else 'portal_mail_stream'
        )
        has_inv_out = _regclass_exists(cur, 'portal_investigator_outcomes')
        has_inv_runs = False if has_inv_out else _regclass_exists(cur, 'portal_investigator_runs')
        inv_view = 'portal_investigator_outcomes' if has_inv_out else ('portal_investigator_runs' if has_inv_runs else None)
        eff_expr = (
            "CASE WHEN ir.contract_outcome IN ('soft_clear', 'iban_verified_clear', 'iban_observed_clear') "
            "AND ir.verdict IS NOT NULL THEN ir.verdict ELSE ms.verdict END"
        )

        clauses = ['ms.mailbox = ANY(%s)']
        base_params: list = [scope]
        join_sql = ''
        if verdict and inv_view:
            join_sql = (
                f'LEFT JOIN {inv_view} ir '
                'ON ir.mailbox = ms.mailbox AND ir.uidvalidity = ms.uidvalidity AND ir.uid = ms.uid'
            )
            if verdict == 'flagged':
                clauses.append(f"{eff_expr} IN ('review', 'suspicious', 'phishing')")
            elif verdict in ('safe', 'review', 'suspicious', 'phishing'):
                clauses.append(f'{eff_expr} = %s')
                base_params.append(verdict)
        elif verdict == 'flagged':
            clauses.append("ms.verdict IN ('review', 'suspicious', 'phishing')")
        elif verdict in ('safe', 'review', 'suspicious', 'phishing'):
            clauses.append('ms.verdict = %s')
            base_params.append(verdict)
        if like_pat:
            clauses.append("(ms.from_addr ILIKE %s OR ms.from_domain ILIKE %s OR COALESCE(ms.subject, '') ILIKE %s)")
            base_params.extend([like_pat, like_pat, like_pat])

        base_where = ' AND '.join(clauses)
        prev_rows = _safe_query(
            cur,
            f'''SELECT ms.mailbox, ms.uidvalidity, ms.uid
                FROM {stream_view} ms
                {join_sql}
                WHERE {base_where}
                  AND (ms.first_seen > %s OR (ms.first_seen = %s AND ms.uid > %s))
                ORDER BY ms.first_seen ASC, ms.uid ASC
                LIMIT 1''',
            (*base_params, first_seen, first_seen, int(uid)),
        ) or []
        next_rows = _safe_query(
            cur,
            f'''SELECT ms.mailbox, ms.uidvalidity, ms.uid
                FROM {stream_view} ms
                {join_sql}
                WHERE {base_where}
                  AND (ms.first_seen < %s OR (ms.first_seen = %s AND ms.uid < %s))
                ORDER BY ms.first_seen DESC, ms.uid DESC
                LIMIT 1''',
            (*base_params, first_seen, first_seen, int(uid)),
        ) or []
        return {
            'prev': dict(prev_rows[0]) if prev_rows else None,
            'next': dict(next_rows[0]) if next_rows else None,
        }


def learning_overview(conn, labels, *, query: str = '', kind: str = '', offset: int = 0, limit: int = LEARNING_DEFAULT_LIMIT) -> dict:
    """Read learned sender/relation profiles, conversation profiles, backfill, packs, and tactic memory."""
    scope = _scope(labels)
    if not scope:
        return {'contacts': [], 'has_more_contacts': False, 'infra': [], 'profiles': [],
                'flood_status': [], 'flood_history': [], 'domain_style_profiles': [],
                'personal_tactics': [], 'public_tactics': [], 'payment_anchors': [],
                'trusted_link_hosts': [], 'trusted_sister_domains': [], 'approved_brand_domains': [],
                'context_folders': [],
                'conversation_summary': {'available': False, 'maturity_counts': {}, 'threads': {}},
                'backfill': [], 'inbox_catchup': [], 'detection_packs': _load_detection_packs_summary(), 'summary': {}}
    q_clean = (query or '').strip()[:80]
    like_pat = f'%{q_clean}%' if q_clean else ''
    lim = max(1, min(100, int(limit)))
    off = max(0, int(offset))

    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')

        # 1. Learned contacts enriched with relation_snapshot_v2 + conversation identity/style (if available)
        clauses = ['c.mailbox = ANY(%s)']
        params: list = [scope]
        if kind and kind in KIND_FILTER_VALUES:
            clauses.append('c.kind = %s')
            params.append(kind)
        if like_pat:
            clauses.append('(c.addr ILIKE %s OR c.dom ILIKE %s)')
            params.extend([like_pat, like_pat])
        params.extend([lim + 1, off])

        contacts = _safe_query(
            cur,
            f'''SELECT c.mailbox, c.addr, c.dom, c.kind, c.kind_source, c.approved_by,
                       c.first_seen, c.last_seen,
                       rs.claims AS v2_claims,
                       cig.maturity_tier, cig.in_n AS cig_in_n, cig.out_n AS cig_out_n,
                       cig.display_name_norm,
                       ssp.formality AS style_formality, ssp.primary_lang AS style_lang,
                       ssp.sample_n AS style_samples, ssp.typical_attach_types AS style_attach_types
                FROM contact c
                LEFT JOIN LATERAL (
                    SELECT s.claims
                    FROM relation_snapshot_v2 s
                    WHERE s.mailbox = c.mailbox AND lower(s.addr) = lower(c.addr)
                    ORDER BY s.computed_at DESC LIMIT 1
                ) rs ON true
                LEFT JOIN contact_identity_graph cig
                  ON cig.mailbox = c.mailbox AND cig.addr = lower(btrim(c.addr))
                LEFT JOIN sender_style_profile ssp
                  ON ssp.mailbox = c.mailbox AND ssp.addr = lower(btrim(c.addr))
                WHERE {' AND '.join(clauses)}
                ORDER BY (c.kind_source = 'human') DESC, c.last_seen DESC NULLS LAST, c.addr
                LIMIT %s OFFSET %s''',
            tuple(params),
        )
        if contacts is None:
            contacts = _safe_query(
                cur,
                f'''SELECT c.mailbox, c.addr, c.dom, c.kind, c.kind_source, c.approved_by,
                           c.first_seen, c.last_seen,
                           rs.claims AS v2_claims
                    FROM contact c
                    LEFT JOIN LATERAL (
                        SELECT s.claims
                        FROM relation_snapshot_v2 s
                        WHERE s.mailbox = c.mailbox AND lower(s.addr) = lower(c.addr)
                        ORDER BY s.computed_at DESC LIMIT 1
                    ) rs ON true
                    WHERE {' AND '.join(clauses)}
                    ORDER BY (c.kind_source = 'human') DESC, c.last_seen DESC NULLS LAST, c.addr
                    LIMIT %s OFFSET %s''',
                tuple(params),
            )
        if contacts is None:
            contacts = _safe_query(
                cur,
                f'''SELECT c.mailbox, c.addr, c.dom, c.kind, c.kind_source, c.approved_by,
                           c.first_seen, c.last_seen, NULL::jsonb AS v2_claims
                    FROM contact c
                    WHERE {' AND '.join(clauses)}
                    ORDER BY (c.kind_source = 'human') DESC, c.last_seen DESC NULLS LAST, c.addr
                    LIMIT %s OFFSET %s''',
                tuple(params),
            ) or []
        has_more = len(contacts) > lim
        contacts = [dict(r) for r in contacts[:lim]]

        # Summary counts across contacts (ACL-scoped)
        c_sum_rows = _safe_query(
            cur,
            '''SELECT count(*)::int AS total,
                      count(*) FILTER (WHERE kind = 'vertrouwd' AND kind_source = 'human')::int AS trusted,
                      count(*) FILTER (WHERE kind = 'geblokkeerd' AND kind_source = 'human')::int AS blocked,
                      count(DISTINCT dom)::int AS domains
               FROM contact WHERE mailbox = ANY(%s)''',
            (scope,),
        )
        c_summary = dict(c_sum_rows[0]) if c_sum_rows else {'total': 0, 'trusted': 0, 'blocked': 0, 'domains': 0}

        # 2. Mailbox profiles (Rank 6 + Behavioral Profiling v2 via portal_mailbox_profiles)
        profiles = _mailbox_profile_rows(cur, scope)
        flood_status = _flood_status_rows(cur, scope)
        flood_history = _flood_history_rows(cur, scope)
        domain_style_profiles = _domain_style_rows(cur, scope)

        # 3. Sender infrastructure & language baseline (Rank 6)
        infra = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT mailbox, registrable_domain,
                      array_remove(array_agg(DISTINCT NULLIF(dkim_d, '')), NULL) AS dkim_domains,
                      array_remove(array_agg(DISTINCT NULLIF(primary_lang, '')), NULL) AS langs,
                      sum(n)::int AS observations,
                      max(last_seen) AS last_seen
               FROM sender_infra
               WHERE mailbox = ANY(%s)
               GROUP BY mailbox, registrable_domain
               ORDER BY sum(n) DESC, max(last_seen) DESC
               LIMIT 25''',
            (scope,),
        ) or ())]

        # 4. Personal PII-stripped tactic memory (ACL-scoped)
        personal_tactics = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT id, mailbox, label, source_kind, tactic_summary, tags, updated_at
               FROM portal_tactic_memory
               WHERE mailbox = ANY(%s)
               ORDER BY updated_at DESC, id DESC
               LIMIT 30''',
            (scope,),
        ) or ())]

        # 5. Shared read-only public scam playbooks (no PII)
        public_tactics = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT tactic_key, category, lang, tactic_summary, tags, updated_at
               FROM public_tactic_memory
               WHERE active
               ORDER BY lang, category, tactic_key''',
        ) or ())]

        # 6. Payment anchors (ACL-scoped via portal_payment_anchors security_barrier view)
        anchor_rows = _safe_query(
            cur,
            '''SELECT mailbox, from_addr, iban, verified_by, verified_at,
                      trust_state, revoked_at, revoked_by
               FROM portal_payment_anchors
               WHERE mailbox = ANY(%s)
               ORDER BY verified_at DESC, from_addr, iban
               LIMIT 100''',
            (scope,),
        )
        if anchor_rows is None:
            anchor_rows = _safe_query(
                cur,
                '''SELECT mailbox, from_addr, iban, verified_by, verified_at
                   FROM portal_payment_anchors
                   WHERE mailbox = ANY(%s)
                   ORDER BY verified_at DESC, from_addr, iban
                   LIMIT 100''',
                (scope,),
            )
        payment_anchors = [dict(r) for r in (anchor_rows or ())]

        # 6b. Approved link hosts & sister domains (ACL-scoped via security_barrier views)
        trusted_link_hosts = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT id, mailbox, sender_domain, href_host, created_at, created_by, decision_id
               FROM portal_trusted_link_hosts
               WHERE mailbox = ANY(%s)
               ORDER BY created_at DESC, id DESC
               LIMIT 100''',
            (scope,),
        ) or ())]

        trusted_sister_domains = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT id, mailbox, sender_domain, related_domain, created_at, created_by, decision_id
               FROM portal_trusted_sister_domains
               WHERE mailbox = ANY(%s)
               ORDER BY created_at DESC, id DESC
               LIMIT 100''',
            (scope,),
        ) or ())]

        scope_set = {str(m).strip().lower() for m in scope if m}
        approved_brand_domains: list[dict] = []
        if scope_set:
            for r in (_safe_query(
                cur,
                "SELECT k, v FROM meta "
                "WHERE k LIKE %s AND lower(split_part(k, ':', 2)) = ANY(%s) "
                "ORDER BY k LIMIT 500",
                ('brand-approved:%', sorted(scope_set)),
            ) or ()):
                try:
                    parts = str(r['k'] or '').split(':', 2)
                    key_mb = parts[1].strip().lower() if len(parts) >= 2 else ''
                    p = json.loads(r['v'])
                    if not isinstance(p, dict) or p.get('source') != 'human_post':
                        continue
                    mb = str(p.get('mailbox') or '').strip().lower()
                    brand = str(p.get('brand') or '').strip()
                    dom = str(p.get('domain') or '').strip().lower()
                    if not mb or mb != key_mb or mb not in scope_set or not brand or not dom:
                        continue
                    approved_brand_domains.append({
                        'mailbox': mb,
                        'brand': brand,
                        'domain': dom,
                        'approved_at': p.get('approved_at'),
                        'source': 'human_post',
                    })
                except (ValueError, TypeError, KeyError):
                    continue
        approved_brand_domains.sort(
            key=lambda row: (float(row.get('approved_at') or 0.0), row['brand'].casefold(), row['domain']),
            reverse=True,
        )
        approved_brand_domains = approved_brand_domains[:100]

        context_folders = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT folder_id, mailbox, folder_name, folder_uidvalidity, status, revision,
                      provider_kind, discovery_source, message_count, uidnext,
                      human_move_count, rule_move_count, noise_flags,
                      first_seen_at, last_seen_at, last_activity_at,
                      decided_at, decided_by, suspended_reason, updated_at
               FROM portal_context_folders
               WHERE mailbox = ANY(%s)
               ORDER BY CASE status
                            WHEN 'approved_context' THEN 0
                            WHEN 'approved_learning' THEN 0
                            WHEN 'suggested' THEN 1
                            ELSE 2
                        END,
                        last_activity_at DESC,
                        human_move_count DESC,
                        folder_id ASC
               LIMIT 100''',
            (scope,),
        ) or ())]

        # 7. Phase 1–2 Conversation Identity Graph, Thread Continuity & 180-Day Backfill
        conv_summary = _conversation_summary(cur, scope)
        backfill = _backfill_rows(cur, scope)
        inbox_catchup = _inbox_catchup_rows(cur, scope)
        action_status = _mailbox_action_status_rows(cur, scope)

        return {
            'contacts': contacts,
            'has_more_contacts': has_more,
            'summary': c_summary,
            'profiles': profiles,
            'flood_status': flood_status,
            'flood_history': flood_history,
            'domain_style_profiles': domain_style_profiles,
            'infra': infra,
            'personal_tactics': personal_tactics,
            'public_tactics': public_tactics,
            'payment_anchors': payment_anchors,
            'trusted_link_hosts': trusted_link_hosts,
            'trusted_sister_domains': trusted_sister_domains,
            'approved_brand_domains': approved_brand_domains,
            'context_folders': context_folders,
            'conversation_summary': conv_summary,
            'backfill': backfill,
            'inbox_catchup': inbox_catchup,
            'mailbox_action_status': action_status,
            'detection_packs': _load_detection_packs_summary(),
        }


def _extract_signal_tags(evidence) -> set[str]:
    from .signals import extract_signal_tags
    return extract_signal_tags(evidence)


def statistics_overview(conn, labels, *, days: int = 30) -> dict:
    """Live portal calibration, Agent Harness performance, signal precision, Sent Watch & telemetry."""
    period_days = 7 if int(days or 30) == 7 else 30
    scope = _scope(labels)
    now = time.time()
    since_7d = now - 7 * 86400
    since_30d = now - 30 * 86400
    packs_summary = _load_detection_packs_summary()
    out: dict = {
        'generated_at': datetime.fromtimestamp(now, timezone.utc),
        'period_days': period_days,
        'verdicts_7d': {'total': 0, 'by_verdict': {}, 'by_mailbox': {}},
        'verdicts_30d': {'total': 0, 'by_verdict': {}},
        'decisions_7d': {'total': 0, 'scam': 0, 'valid': 0, 'self': 0},
        'decisions_30d': {'total': 0, 'scam': 0, 'valid': 0, 'self': 0},
        'flow': {
            'total': 0,
            'triage': {'safe': 0, 'review': 0, 'suspicious': 0, 'phishing': 0, 'other': 0},
            'investigator': {'cleared': 0, 'held': 0, 'upgraded': 0, 'other': 0, 'total': 0},
            'decisions': {'scam': 0, 'valid': 0, 'self': 0, 'open': 0},
        },
        'daily_series': [],
        'signals_30d': {},
        'signals_all_30d': {},
        'feeds': [],
        'memory': {'personal': 0, 'public': 0},
        'rdap': {'cached': 0, 'young': 0},
        'clawbacks_30d': {'applied': 0, 'skipped': 0, 'queued': 0},
        'behavior': [],
        'investigator': {
            'available': False,
            'total_7d': 0, 'total_30d': 0,
            'cleared_7d': 0, 'upgraded_7d': 0,
            'cleared_30d': 0, 'upgraded_30d': 0,
            'rate_7d_pct': 0.0, 'rate_30d_pct': 0.0,
            'by_outcome_7d': {},
            'by_outcome_30d': {},
            'top_gate_reasons_30d': [],
            'avg_latency_ms': 0, 'avg_tools': 0.0,
            'outbox_30d': {'applied': 0, 'skipped': 0, 'queued': 0, 'uncertain': 0, 'fallback': 0},
            'iban_receipts': {'pending': 0, 'anchored': 0, 'dismissed': 0, 'flagged': 0},
        },
        'sent_watch': {
            'status': [],
            'recent_alerts': [],
            'totals_30d': {'total': 0, 'replied_to_phishing': 0, 'outbound_ato_burst': 0},
        },
        'telemetry': {
            'cache': {
                'passive_cached': 0, 'passive_missing_dmarc': 0,
                'passive_missing_spf': 0, 'passive_ct_young': 0,
                'web_cached': 0, 'web_iban_verified': 0,
            },
            'quotas': {
                'passive_today': 0, 'passive_7d': 0,
                'web_today': 0, 'web_7d': 0,
                'a2a_today': 0, 'a2a_7d': 0,
            },
            'a2a_agents': [],
            'ocr_30d': {'scanned': 0, 'clean': 0, 'link_hits': 0, 'lookalike_hits': 0, 'flagged': 0, 'timed_out': 0, 'budget_exceeded': 0},
        },
        'flood_history': [],
        'conversation_summary': {
            'available': False, 'maturity_counts': {}, 'contacts_total': 0,
            'mature_two_way': 0, 'style_total': 0, 'style_active': 0,
            'threads': {'total': 0, 'user_sent': 0, 'external': 0, 'multi_turn': 0},
        },
        'backfill': [],
        'detection_packs': {
            'saas_count': packs_summary['saas_count'],
            'tactic_count': packs_summary['tactic_count'],
        },
    }
    if not scope:
        return out

    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')

        # 1. Verdicts 7d and 30d from portal_mail_stream_light (ACL-scoped, pre-036 fallback)
        v30_view = (
            'portal_mail_stream_light'
            if _regclass_exists(cur, 'portal_mail_stream_light')
            else 'portal_mail_stream'
        )
        v30_rows = _safe_query(
            cur,
            f'''SELECT mailbox, COALESCE(verdict, 'overig') AS verdict,
                       count(*) FILTER (WHERE first_seen >= %s)::int AS n7,
                       count(*)::int AS n30
                FROM {v30_view}
                WHERE mailbox = ANY(%s) AND first_seen >= %s
                GROUP BY mailbox, COALESCE(verdict, 'overig')
                ORDER BY mailbox, verdict''',
            (since_7d, scope, since_30d),
        ) or []
        by_v7: dict[str, int] = {}
        by_mb7: dict[str, dict[str, int]] = {}
        by_v30: dict[str, int] = {}
        for r in v30_rows:
            v = r['verdict'] if r['verdict'] in ('safe', 'review', 'suspicious', 'phishing') else 'overig'
            n7, n30 = int(r['n7'] or 0), int(r['n30'] or 0)
            if n7:
                by_v7[v] = by_v7.get(v, 0) + n7
                by_mb7.setdefault(r['mailbox'], {})[v] = by_mb7.get(r['mailbox'], {}).get(v, 0) + n7
            if n30:
                by_v30[v] = by_v30.get(v, 0) + n30
        out['verdicts_7d'] = {'total': sum(by_v7.values()), 'by_verdict': by_v7, 'by_mailbox': by_mb7}
        out['verdicts_30d'] = {'total': sum(by_v30.values()), 'by_verdict': by_v30}

        # 1b. Daily mailflow series across the selected period (7d or 30d)
        from datetime import timedelta
        from . import decision_read as _dr
        tz = _dr._active_tz()
        today_local = datetime.fromtimestamp(now, timezone.utc).astimezone(tz).date()
        start_day = today_local - timedelta(days=period_days - 1)
        since_daily = datetime.combine(start_day, datetime.min.time(), tzinfo=tz).timestamp()
        daily_rows = _safe_query(
            cur,
            f'''SELECT (to_timestamp(first_seen) AT TIME ZONE %s)::date AS d,
                       count(*) FILTER (WHERE verdict = 'safe')::int AS safe_n,
                       count(*) FILTER (WHERE verdict = 'review')::int AS review_n,
                       count(*) FILTER (WHERE verdict IN ('suspicious', 'phishing'))::int AS high_n,
                       count(*)::int AS total_n
                FROM {v30_view}
                WHERE mailbox = ANY(%s) AND first_seen >= %s
                GROUP BY 1
                ORDER BY 1''',
            (_dr._active_tz_name(), scope, since_daily),
        ) or []
        by_day = {r['d']: r for r in daily_rows if r.get('d') is not None}
        series: list[dict] = []
        for offset in range(period_days):
            cur_d = start_day + timedelta(days=offset)
            hit = by_day.get(cur_d)
            safe_n = int(hit['safe_n'] or 0) if hit else 0
            rev_n = int(hit['review_n'] or 0) if hit else 0
            high_n = int(hit['high_n'] or 0) if hit else 0
            tot_n = int(hit['total_n'] or 0) if hit else 0
            series.append({
                'day': cur_d.isoformat(),
                'label': cur_d.strftime('%d-%m'),
                'safe': safe_n,
                'review': rev_n,
                'high': high_n,
                'total': tot_n,
            })
        out['daily_series'] = series

        # 2. Human decisions & 30d signal precision (ACL-scoped)
        dec_rows = _safe_query(
            cur,
            '''SELECT r.choice, r.decided_at, e.evidence
               FROM decision_review_result r
               LEFT JOIN decision_mail_explanation e
                 ON e.id = r.decision_id AND e.mailbox = r.mailbox
               WHERE r.mailbox = ANY(%s) AND r.decided_at >= to_timestamp(%s)''',
            (scope, since_30d),
        ) or []
        d7 = {'total': 0, 'scam': 0, 'valid': 0, 'self': 0}
        d30 = {'total': 0, 'scam': 0, 'valid': 0, 'self': 0}
        sig30: dict[str, dict[str, int]] = {}
        for r in dec_rows:
            ch = str(r['choice'] or '')
            is_scam = ch == 'review_spam'
            is_valid = ch in (
                'review_valid', 'review_valid_learn', 'review_valid_anchor',
                'review_valid_link_host', 'review_valid_sister_domain',
            )
            is_self = ch == 'review_self'
            d30['total'] += 1
            if is_scam:
                d30['scam'] += 1
            elif is_valid:
                d30['valid'] += 1
            elif is_self:
                d30['self'] += 1
            ts = r['decided_at'].timestamp() if r.get('decided_at') else 0.0
            if ts >= since_7d:
                d7['total'] += 1
                if is_scam:
                    d7['scam'] += 1
                elif is_valid:
                    d7['valid'] += 1
                elif is_self:
                    d7['self'] += 1
            for tag in _extract_signal_tags(r.get('evidence')):
                b = sig30.setdefault(tag, {'total': 0, 'scam': 0, 'valid': 0})
                b['total'] += 1
                if is_scam:
                    b['scam'] += 1
                elif is_valid:
                    b['valid'] += 1
        out['decisions_7d'] = d7
        out['decisions_30d'] = d30
        out['signals_30d'] = sig30

        # 2b. All-mail 30d signal detections across Phase 1–4 signals (ACL-scoped, bounded).
        all_sig_rows = None
        if _regclass_exists(cur, 'portal_mail_signals_light'):
            all_sig_rows = _safe_query(
                cur,
                '''SELECT verdict, measured
                   FROM portal_mail_signals_light
                   WHERE mailbox = ANY(%s)
                     AND first_seen >= %s
                   ORDER BY first_seen DESC
                   LIMIT 5000''',
                (scope, since_30d),
            )
        if all_sig_rows is None:
            all_sig_rows = _safe_query(
                cur,
                '''SELECT verdict, measured
                   FROM portal_mail_stream
                   WHERE mailbox = ANY(%s)
                     AND first_seen >= %s
                     AND measured IS NOT NULL
                   ORDER BY first_seen DESC
                   LIMIT 5000''',
                (scope, since_30d),
            ) or []
        sig_all_30d: dict[str, dict[str, int]] = {}
        for r in all_sig_rows:
            is_flagged = str(r.get('verdict') or '') in ('review', 'suspicious', 'phishing')
            for tag in _extract_signal_tags(r.get('measured')):
                b = sig_all_30d.setdefault(tag, {'total': 0, 'flagged': 0})
                b['total'] += 1
                if is_flagged:
                    b['flagged'] += 1
        out['signals_all_30d'] = sig_all_30d

        # 3. Public feeds & tactic memory counts
        from . import instance as _instance, public_intel as _public_intel
        feeds_enabled = (
            bool(_instance.current_instance().features.public_intel_feeds)
            if _instance.has_explicit_instance() else True
        )
        feed_rows: list[dict] = []
        try:
            cur.execute('SAVEPOINT portal_feeds')
            health = _public_intel.inspect_feed_health(cur, enabled=feeds_enabled)
            cur.execute('RELEASE SAVEPOINT portal_feeds')
            for fname in _public_intel.THREAT_FEEDS:
                info = health[fname]
                feed_rows.append({
                    'feed': fname,
                    'status': info['status'],
                    'state': info['state'],
                    'usable': bool(info['usable']),
                    'item_count': int(info['item_count']),
                    'url_hash_count': int(info.get('url_hash_count') or 0),
                    'url_hash_coverage': str(info.get('url_hash_coverage') or ''),
                    'synced_at': info['synced_at'],
                    'age_seconds': info['age_seconds'],
                    'ttl_seconds': info['ttl_seconds'],
                    'detail': info['detail'],
                })
        except Exception:
            try:
                cur.execute('ROLLBACK TO SAVEPOINT portal_feeds')
                cur.execute('RELEASE SAVEPOINT portal_feeds')
            except Exception:
                pass
            for r in (_safe_query(
                cur,
                "SELECT feed, status, item_count, synced_at FROM public_feed_sync WHERE feed <> 'public_tactics' ORDER BY feed",
            ) or ()):
                feed_rows.append(dict(r))
        # Retain public_tactics row separately without applying threat-feed expiry.
        for r in (_safe_query(
            cur,
            "SELECT feed, status, item_count, synced_at FROM public_feed_sync WHERE feed = 'public_tactics'",
        ) or ()):
            row_d = dict(r)
            if row_d.get('status') == 'ok':
                row_d['state'] = 'fresh'
            elif int(row_d.get('item_count') or 0) <= 0:
                row_d['state'] = 'never_synced'
            else:
                row_d['state'] = 'failing_usable'
            feed_rows.append(row_d)
        out['feeds'] = feed_rows
        pm = _safe_query(cur, 'SELECT count(*)::int AS n FROM portal_tactic_memory WHERE mailbox = ANY(%s)', (scope,))
        pubm = _safe_query(cur, 'SELECT count(*)::int AS n FROM public_tactic_memory WHERE active')
        out['memory'] = {
            'personal': int(pm[0]['n']) if pm else 0,
            'public': int(pubm[0]['n']) if pubm else 0,
        }

        # 4. RDAP cache & Tier-3 clawbacks (clawbacks ACL-scoped)
        rdap = _safe_query(
            cur,
            '''SELECT count(*)::int AS cached,
                      count(*) FILTER (WHERE age_days IS NOT NULL AND age_days < 90)::int AS young
               FROM rdap_cache''',
        )
        if rdap:
            out['rdap'] = {'cached': int(rdap[0]['cached']), 'young': int(rdap[0]['young'])}

        cb_rows = _safe_query(
            cur,
            '''SELECT status, count(*)::int AS n
               FROM tier3_clawback_outbox
               WHERE mailbox = ANY(%s) AND created_at >= to_timestamp(%s)
               GROUP BY status''',
            (scope, since_30d),
        ) or []
        cb = {'applied': 0, 'skipped': 0, 'queued': 0}
        for r in cb_rows:
            st = r['status']
            if st in cb:
                cb[st] = int(r['n'])
            elif st in ('applying', 'uncertain'):
                cb['queued'] += int(r['n'])
        out['clawbacks_30d'] = cb

        # 5. Rank 4a behavior readiness (ACL-scoped)
        out['behavior'] = [dict(r) for r in (_safe_query(
            cur,
            '''SELECT mailbox, active, archive_qualified, bound_transitions,
                      junk_transitions, archive_kept, latest_event_at
               FROM portal_behavior_readiness
               WHERE mailbox = ANY(%s)
               ORDER BY mailbox''',
            (scope,),
        ) or ())]

        # 6. Phase 2–3 Investigator performance, gate reasons, outbox & IBAN receipts (ACL-scoped)
        inv_stats_view = (
            'portal_investigator_outcomes'
            if _regclass_exists(cur, 'portal_investigator_outcomes')
            else 'portal_investigator_runs'
        )
        inv_outcome_rows = _safe_query(
            cur,
            f'''SELECT COALESCE(contract_outcome, job_status) AS outcome,
                       count(*) FILTER (WHERE job_created_at >= now() - interval '7 days')::int AS n7,
                       count(*)::int AS n30,
                       COALESCE(sum(latency_ms) FILTER (WHERE latency_ms IS NOT NULL AND latency_ms > 0), 0)::bigint AS lat_sum,
                       count(*) FILTER (WHERE latency_ms IS NOT NULL AND latency_ms > 0)::int AS lat_n,
                       COALESCE(sum(tool_call_count) FILTER (WHERE trace_id IS NOT NULL), 0)::bigint AS tools_sum,
                       count(*) FILTER (WHERE trace_id IS NOT NULL)::int AS traced_n
                FROM {inv_stats_view}
                WHERE mailbox = ANY(%s)
                  AND job_created_at >= now() - interval '30 days'
                GROUP BY COALESCE(contract_outcome, job_status)''',
            (scope,),
        )
        if inv_outcome_rows is not None:
            inv = out['investigator']
            inv['available'] = True
            by_out7: dict[str, int] = {}
            by_out30: dict[str, int] = {}
            tot7 = 0
            tot30 = 0
            clr7 = 0
            upg7 = 0
            clr30 = 0
            upg30 = 0
            lat_sum = 0
            lat_tot = 0
            tools_sum = 0
            traced_tot = 0
            for r in inv_outcome_rows:
                oc = str(r['outcome'] or '')
                n7 = int(r['n7'] or 0)
                n30 = int(r['n30'] or 0)
                if n7:
                    by_out7[oc] = by_out7.get(oc, 0) + n7
                by_out30[oc] = by_out30.get(oc, 0) + n30
                tot7 += n7
                tot30 += n30
                if oc in ('soft_clear', 'iban_verified_clear', 'iban_observed_clear'):
                    clr7 += n7
                    clr30 += n30
                elif oc == 'upgrade':
                    upg7 += n7
                    upg30 += n30
                lat_sum += int(r['lat_sum'] or 0)
                lat_tot += int(r['lat_n'] or 0)
                tools_sum += int(r['tools_sum'] or 0)
                traced_tot += int(r['traced_n'] or 0)
            inv['total_7d'] = tot7
            inv['total_30d'] = tot30
            inv['cleared_7d'] = clr7
            inv['upgraded_7d'] = upg7
            inv['cleared_30d'] = clr30
            inv['upgraded_30d'] = upg30
            v7_tot = int(out['verdicts_7d']['total'] or 0)
            v30_tot = int(out['verdicts_30d']['total'] or 0)
            inv['rate_7d_pct'] = round(100.0 * tot7 / v7_tot, 1) if v7_tot else 0.0
            inv['rate_30d_pct'] = round(100.0 * tot30 / v30_tot, 1) if v30_tot else 0.0
            inv['by_outcome_7d'] = by_out7
            inv['by_outcome_30d'] = by_out30
            if lat_tot > 0:
                inv['avg_latency_ms'] = int(round(lat_sum / lat_tot))
            if traced_tot > 0:
                inv['avg_tools'] = round(tools_sum / traced_tot, 1)

            gate_rows = _safe_query(
                cur,
                f'''SELECT reason, count(*)::int AS n
                    FROM {inv_stats_view},
                         LATERAL unnest(gate_reasons) AS reason
                    WHERE mailbox = ANY(%s)
                      AND job_created_at >= now() - interval '30 days'
                      AND reason <> ''
                    GROUP BY reason
                    ORDER BY n DESC, reason
                    LIMIT 10''',
                (scope,),
            ) or []
            inv['top_gate_reasons_30d'] = [{'reason': str(r['reason']), 'count': int(r['n'])} for r in gate_rows]

            ob_rows = _safe_query(
                cur,
                '''SELECT COALESCE(sum(applied_30d), 0)::int AS applied,
                          COALESCE(sum(skipped_30d), 0)::int AS skipped,
                          COALESCE(sum(queued_now), 0)::int AS queued,
                          COALESCE(sum(uncertain_30d), 0)::int AS uncertain,
                          COALESCE(sum(fallback_alerts_30d), 0)::int AS fallback
                   FROM portal_investigator_outbox_stats
                   WHERE mailbox = ANY(%s)''',
                (scope,),
            )
            if ob_rows:
                inv['outbox_30d'] = {k: int(ob_rows[0][k] or 0) for k in ('applied', 'skipped', 'queued', 'uncertain', 'fallback')}

            rec_rows = _safe_query(
                cur,
                '''SELECT status, count(*)::int AS n
                   FROM portal_verified_iban_receipts
                   WHERE mailbox = ANY(%s)
                   GROUP BY status''',
                (scope,),
            ) or []
            for r in rec_rows:
                st = str(r['status'] or '')
                if st in inv['iban_receipts']:
                    inv['iban_receipts'][st] = int(r['n'] or 0)

        # 7. Phase 4 Outbound Sent Watch status & 30d alerts (ACL-scoped)
        sw_status = _safe_query(
            cur,
            '''SELECT mailbox, sent_folder, hourly_msg_avg_7d, hourly_recip_avg_7d,
                      last_polled_at, events_7d, events_30d, alerts_30d,
                      phish_reply_alerts_30d, ato_burst_alerts_30d
               FROM portal_sent_watch_status
               WHERE mailbox = ANY(%s)
               ORDER BY mailbox''',
            (scope,),
        ) or []
        sw_alerts = _safe_query(
            cur,
            '''SELECT alert_id, mailbox, alert_kind, thread_root_mid,
                      mail_uidvalidity, mail_uid, summary, created_at
               FROM portal_sent_watch_alerts
               WHERE mailbox = ANY(%s)
                 AND created_at >= now() - interval '30 days'
               ORDER BY created_at DESC, alert_id DESC
               LIMIT 10''',
            (scope,),
        ) or []
        sw_counts = _safe_query(
            cur,
            '''SELECT alert_kind, count(*)::int AS n
               FROM portal_sent_watch_alerts
               WHERE mailbox = ANY(%s)
                 AND created_at >= now() - interval '30 days'
               GROUP BY alert_kind''',
            (scope,),
        ) or []
        sw_totals = {'total': 0, 'replied_to_phishing': 0, 'outbound_ato_burst': 0}
        for r in sw_counts:
            ak = str(r['alert_kind'] or '')
            n = int(r['n'] or 0)
            sw_totals['total'] += n
            if ak in sw_totals:
                sw_totals[ak] = n
        out['sent_watch'] = {
            'status': [dict(r) for r in sw_status],
            'recent_alerts': [dict(r) for r in sw_alerts],
            'totals_30d': sw_totals,
        }

        # 8. Phase 2–3 Domain Intel cache, Web Verify & A2A telemetry (quotas & A2A ACL-scoped)
        cache_rows = _safe_query(
            cur,
            '''SELECT passive_cached, passive_missing_dmarc, passive_missing_spf,
                      passive_ct_young, web_cached, web_iban_verified
               FROM portal_intel_cache_stats LIMIT 1''',
        )
        if cache_rows:
            out['telemetry']['cache'] = {k: int(cache_rows[0][k] or 0) for k in out['telemetry']['cache']}

        quota_rows = _safe_query(
            cur,
            '''SELECT COALESCE(sum(passive_today), 0)::int AS passive_today,
                      COALESCE(sum(passive_7d), 0)::int AS passive_7d,
                      COALESCE(sum(web_today), 0)::int AS web_today,
                      COALESCE(sum(web_7d), 0)::int AS web_7d,
                      COALESCE(sum(a2a_today), 0)::int AS a2a_today,
                      COALESCE(sum(a2a_7d), 0)::int AS a2a_7d
               FROM portal_agent_telemetry
               WHERE mailbox = ANY(%s)''',
            (scope,),
        )
        if quota_rows:
            out['telemetry']['quotas'] = {k: int(quota_rows[0][k] or 0) for k in out['telemetry']['quotas']}

        a2a_rows = _safe_query(
            cur,
            '''SELECT mailbox, agent_name, calls_today, calls_7d
               FROM portal_a2a_usage
               WHERE mailbox = ANY(%s)
               ORDER BY calls_7d DESC, agent_name, mailbox
               LIMIT 20''',
            (scope,),
        ) or []
        out['telemetry']['a2a_agents'] = [dict(r) for r in a2a_rows]

        # 8b. Offline OCR 30-day scan volume (ACL-scoped, safe JSONB equality & ?)
        # Timeout-only messages do not contribute to any successful scan denominator.
        ocr_rows = None
        if _regclass_exists(cur, 'portal_mail_ocr_events'):
            ocr_rows = _safe_query(cur, '''
                SELECT count(*) FILTER (WHERE used OR link OR lookalike) AS scanned,
                       count(*) FILTER (WHERE used AND NOT link AND NOT lookalike) AS clean,
                       count(*) FILTER (WHERE link) AS link_hits,
                       count(*) FILTER (WHERE lookalike) AS lookalike_hits,
                       count(*) FILTER (WHERE (used OR link OR lookalike)
                             AND verdict IN ('review','suspicious','phishing')) AS flagged,
                       count(*) FILTER (WHERE timed_out) AS timed_out,
                       count(*) FILTER (WHERE budget_exceeded) AS budget_exceeded
                FROM portal_mail_ocr_events
                WHERE mailbox = ANY(%s) AND first_seen >= %s''', (scope, since_30d))
        if ocr_rows is None:
            ocr_rows = _safe_query(cur, '''
                WITH scans AS (
                    SELECT verdict, measured,
                           COALESCE(measured->'signal_codes', '[]'::jsonb) ? 'ocr_link_host' AS link,
                           COALESCE(measured->'signal_codes', '[]'::jsonb) ? 'ocr_lookalike_domain' AS lookalike,
                           measured->'ocr_used' = 'true'::jsonb AS used
                    FROM portal_mail_stream
                    WHERE mailbox = ANY(%s) AND first_seen >= %s AND measured IS NOT NULL
                )
                SELECT count(*) FILTER (WHERE used OR link OR lookalike) AS scanned,
                       count(*) FILTER (WHERE used AND NOT link AND NOT lookalike) AS clean,
                       count(*) FILTER (WHERE link) AS link_hits,
                       count(*) FILTER (WHERE lookalike) AS lookalike_hits,
                       count(*) FILTER (WHERE (used OR link OR lookalike)
                             AND verdict IN ('review','suspicious','phishing')) AS flagged,
                       count(*) FILTER (WHERE measured->'ocr_timed_out'='true') AS timed_out,
                       count(*) FILTER (WHERE measured->'attachment_budget_exceeded'='true') AS budget_exceeded
                FROM scans''', (scope, since_30d))
        if ocr_rows:
            out['telemetry']['ocr_30d'].update({k: int(v or 0) for k,v in ocr_rows[0].items()})
        from . import diagnostics
        out['telemetry']['analysis'] = diagnostics.statistics(cur, scope)

        # 9. Phase 1–2 Conversation Identity Maturity & 180-Day Backfill + Flood History (ACL-scoped)
        out['flood_history'] = _flood_history_rows(cur, scope)
        out['conversation_summary'] = _conversation_summary(cur, scope)
        out['backfill'] = _backfill_rows(cur, scope)

        # 10. End-to-end Mail & Decision Flow summary for the active period (7d or 30d)
        open_q_rows = _safe_query(
            cur,
            '''SELECT count(*)::int AS n
               FROM decision_open_queue
               WHERE mailbox = ANY(%s) AND published_at <= CURRENT_TIMESTAMP''',
            (scope,),
        )
        open_n = int(open_q_rows[0]['n'] or 0) if open_q_rows else 0
        v_win = out['verdicts_7d'] if period_days == 7 else out['verdicts_30d']
        bv_win = v_win.get('by_verdict') or {}
        d_win = out['decisions_7d'] if period_days == 7 else out['decisions_30d']
        inv_map = (
            out['investigator'].get('by_outcome_7d')
            if period_days == 7
            else out['investigator'].get('by_outcome_30d')
        ) or {}
        inv_cleared = sum(int(inv_map.get(k) or 0) for k in ('soft_clear', 'iban_verified_clear', 'iban_observed_clear'))
        inv_upgraded = int(inv_map.get('upgrade') or 0)
        inv_held = int(inv_map.get('keep_human') or 0) + int(inv_map.get('no_change') or 0)
        inv_total_win = sum(int(v or 0) for v in inv_map.values())
        inv_other = max(0, inv_total_win - inv_cleared - inv_upgraded - inv_held)
        out['flow'] = {
            'total': int(v_win.get('total') or 0),
            'triage': {
                'safe': int(bv_win.get('safe') or 0),
                'review': int(bv_win.get('review') or 0),
                'suspicious': int(bv_win.get('suspicious') or 0),
                'phishing': int(bv_win.get('phishing') or 0),
                'other': int(bv_win.get('overig') or 0),
            },
            'investigator': {
                'cleared': inv_cleared,
                'held': inv_held,
                'upgraded': inv_upgraded,
                'other': inv_other,
                'total': inv_total_win,
            },
            'decisions': {
                'scam': int(d_win.get('scam') or 0),
                'valid': int(d_win.get('valid') or 0),
                'self': int(d_win.get('self') or 0),
                'open': open_n,
            },
        }

    return out


def investigated_overview(conn, labels, *, outcome: str = '', offset: int = 0, limit: int = INVESTIGATED_DEFAULT_LIMIT) -> dict:
    """Read ACL-scoped AI investigator runs (7d counts + paginated runs), receipts, and outbox/tool telemetry."""
    empty = {
        'available': False,
        'runs': [],
        'counts_7d': {},
        'pending_receipts': [],
        'resolved_receipts': [],
        'outbox_30d': None,
        'quotas_7d': None,
        'has_more': False,
    }
    scope = _scope(labels)
    if not scope:
        return empty
    out_filter = outcome if outcome in INVESTIGATOR_OUTCOME_FILTERS else ''
    lim = max(1, min(100, int(limit)))
    off = max(0, int(offset))

    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        inv_counts_view = (
            'portal_investigator_outcomes'
            if _regclass_exists(cur, 'portal_investigator_outcomes')
            else 'portal_investigator_runs'
        )
        counts_rows = _safe_query(
            cur,
            f'''SELECT COALESCE(contract_outcome, job_status) AS outcome, count(*)::int AS n
                FROM {inv_counts_view}
                WHERE mailbox = ANY(%s)
                  AND job_created_at >= now() - interval '7 days'
                GROUP BY COALESCE(contract_outcome, job_status)''',
            (scope,),
        )
        if counts_rows is None:
            return empty
        counts_7d = {str(r['outcome']): int(r['n']) for r in counts_rows}

        clauses = ['mailbox = ANY(%s)']
        params: list = [scope]
        if out_filter == 'active':
            clauses.append("job_status IN ('queued', 'running')")
        elif out_filter:
            clauses.append('contract_outcome = %s')
            params.append(out_filter)
        params.extend([lim + 1, off])

        runs_rows = _safe_query(
            cur,
            f'''SELECT job_id, mailbox, uidvalidity, uid, message_id, gate_reasons,
                       phase1_level, phase1_verdict, phase1_confidence, hold_alert,
                       job_status, job_created_at, job_finished_at,
                       trace_id, verdict, confidence, pivot_detected, solicitation_verified,
                       contract_outcome, contract_reason, blocked_reason, summary, reasoning, evidence_refs,
                       tool_call_count, model, latency_ms, from_addr, from_domain, subject
                FROM portal_investigator_runs
                WHERE {' AND '.join(clauses)}
                ORDER BY job_created_at DESC, job_id DESC
                LIMIT %s OFFSET %s''',
            tuple(params),
        ) or []
        has_more = len(runs_rows) > lim

        pending_rows = _safe_query(
            cur,
            '''SELECT receipt_id, mailbox, from_addr, iban, verified_domain, verified_url,
                      source_message_id, job_id, status, created_at, resolved_at, receipt_source
               FROM portal_verified_iban_receipts
               WHERE mailbox = ANY(%s) AND status = 'pending'
               ORDER BY created_at DESC, receipt_id DESC
               LIMIT 50''',
            (scope,),
        )
        if pending_rows is None:
            pending_rows = _safe_query(
                cur,
                '''SELECT receipt_id, mailbox, from_addr, iban, verified_domain, verified_url,
                          source_message_id, job_id, status, created_at, resolved_at
                   FROM portal_verified_iban_receipts
                   WHERE mailbox = ANY(%s) AND status = 'pending'
                   ORDER BY created_at DESC, receipt_id DESC
                   LIMIT 50''',
                (scope,),
            )
        pending_receipts = [dict(r) for r in (pending_rows or ())]

        resolved_rows = _safe_query(
            cur,
            '''SELECT receipt_id, mailbox, from_addr, iban, verified_domain, verified_url,
                      source_message_id, job_id, status, created_at, resolved_at, receipt_source
               FROM portal_verified_iban_receipts
               WHERE mailbox = ANY(%s) AND status <> 'pending'
               ORDER BY resolved_at DESC NULLS LAST, receipt_id DESC
               LIMIT 20''',
            (scope,),
        )
        if resolved_rows is None:
            resolved_rows = _safe_query(
                cur,
                '''SELECT receipt_id, mailbox, from_addr, iban, verified_domain, verified_url,
                          source_message_id, job_id, status, created_at, resolved_at
                   FROM portal_verified_iban_receipts
                   WHERE mailbox = ANY(%s) AND status <> 'pending'
                   ORDER BY resolved_at DESC NULLS LAST, receipt_id DESC
                   LIMIT 20''',
                (scope,),
            )
        resolved_receipts = [dict(r) for r in (resolved_rows or ())]

        ob_rows = _safe_query(
            cur,
            '''SELECT COALESCE(sum(applied_30d), 0)::int AS applied,
                      COALESCE(sum(skipped_30d), 0)::int AS skipped,
                      COALESCE(sum(queued_now), 0)::int AS queued,
                      COALESCE(sum(fallback_alerts_30d), 0)::int AS fallback
               FROM portal_investigator_outbox_stats
               WHERE mailbox = ANY(%s)''',
            (scope,),
        )
        outbox_30d = (
            {k: int(ob_rows[0][k] or 0) for k in ('applied', 'skipped', 'queued', 'fallback')}
            if ob_rows else None
        )

        q_rows = _safe_query(
            cur,
            '''SELECT COALESCE(sum(passive_7d), 0)::int AS passive,
                      COALESCE(sum(web_7d), 0)::int AS web,
                      COALESCE(sum(a2a_7d), 0)::int AS a2a
               FROM portal_agent_telemetry
               WHERE mailbox = ANY(%s)''',
            (scope,),
        )
        quotas_7d = (
            {k: int(q_rows[0][k] or 0) for k in ('passive', 'web', 'a2a')}
            if q_rows else None
        )

        return {
            'available': True,
            'runs': [dict(r) for r in runs_rows[:lim]],
            'counts_7d': counts_7d,
            'pending_receipts': pending_receipts,
            'resolved_receipts': resolved_receipts,
            'outbox_30d': outbox_30d,
            'quotas_7d': quotas_7d,
            'has_more': has_more,
        }


def pending_iban_receipt_count(conn, labels) -> int:
    """Return ACL-scoped count of pending verified IBAN receipts (0 if migration 028 is absent)."""
    scope = _scope(labels)
    if not scope:
        return 0
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        rows = _safe_query(
            cur,
            '''SELECT count(*)::int AS n
               FROM portal_verified_iban_receipts
               WHERE mailbox = ANY(%s) AND status = 'pending' ''',
            (scope,),
        )
        return int(rows[0]['n'] or 0) if rows else 0


def iban_receipt_mailbox(conn, labels, receipt_id: int) -> str | None:
    """Return the mailbox of receipt_id if it falls within labels' ACL scope, else None."""
    scope = _scope(labels)
    if not scope or int(receipt_id) <= 0:
        return None
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        rows = _safe_query(
            cur,
            '''SELECT mailbox
               FROM portal_verified_iban_receipts
               WHERE receipt_id = %s AND mailbox = ANY(%s)
               LIMIT 1''',
            (int(receipt_id), scope),
        )
        if not rows:
            return None
        return str(rows[0]['mailbox'])


def resolve_iban_receipt(conn, *, mailbox: str, receipt_id: int, action: str, actor: str) -> str:
    """Resolve a pending verified IBAN receipt via least-privilege SECURITY DEFINER function."""
    if action not in IBAN_RECEIPT_ACTIONS:
        raise ValueError(f'unsupported iban receipt action: {action!r}')
    with conn, conn.cursor() as cur:
        cur.execute(
            'SELECT dokimasia.resolve_verified_iban_receipt(%s, %s, %s, %s)',
            (mailbox, int(receipt_id), action, actor),
        )
        row = cur.fetchone()
    return str(row[0]) if row and row[0] is not None else 'not_found'


def manage_payment_anchor(
    conn, *, mailbox: str, from_addr: str, iban: str, action: str, actor: str,
) -> str:
    """Verify or revoke a payment anchor via least-privilege SECURITY DEFINER function."""
    if action not in PAYMENT_ANCHOR_ACTIONS:
        raise ValueError(f'unsupported payment anchor action: {action!r}')
    with conn, conn.cursor() as cur:
        cur.execute(
            'SELECT dokimasia.manage_payment_anchor(%s, %s, %s, %s, %s)',
            (mailbox, from_addr, iban, action, actor),
        )
        row = cur.fetchone()
    return str(row[0]) if row and row[0] is not None else 'not_found'


def execute_catchup_command(
    conn,
    *,
    mailbox: str,
    command: str,
    scope: str | None = None,
    batch_size: int | None = None,
    apply_actions: bool | None = None,
    actor: str,
) -> str:
    """Queue or update an operator historical INBOX catch-up command via SECURITY DEFINER RPC."""
    cmd = (command or '').strip().lower()
    if cmd not in CATCHUP_COMMANDS:
        return 'invalid_command'
    sc = (scope or '').strip().lower() or None
    if sc is not None and sc not in CATCHUP_SCOPES:
        return 'invalid_scope'
    bs = int(batch_size) if batch_size is not None else None
    if bs is not None and bs not in CATCHUP_BATCH_SIZES:
        return 'invalid_batch_size'
    aa = bool(apply_actions) if apply_actions is not None else None
    with conn, conn.cursor() as cur:
        cur.execute(
            'SELECT dokimasia.portal_catchup_command(%s, %s, %s, %s, %s, %s)',
            (mailbox, cmd, sc, bs, aa, actor),
        )
        row = cur.fetchone()
    return str(row[0]) if row and row[0] is not None else 'invalid'


WRITE_POLICY_COMMANDS = frozenset({'pause', 'resume'})


def mailbox_recovery_view(conn, mailbox: str, *, max_display: int = 200) -> dict | None:
    """Read complete mailbox recovery state inside one REPEATABLE READ snapshot.

    Displays up to `max_display` (default 200) uncertain actions in full; when
    more than `max_display` exist, omits `state_digest` so the browser can never
    submit a partial acknowledgement and routes the operator to the full-set CLI.
    """
    from . import profile_actions as _pa

    lim = max(1, int(max_display))
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        rows = _safe_query(
            cur,
            '''SELECT mailbox, policy_id, policy_mode, paused, policy_actor, policy_reason,
                      policy_recorded_at, applying_count, uncertain_count
               FROM dokimasia.mailbox_recovery_state
               WHERE mailbox = %s
               LIMIT 1''',
            (mailbox,),
        )
        if not rows:
            return None
        status_row = dict(rows[0])
        policy_id = int(status_row.get('policy_id') or 0)
        uncertain_total = int(status_row.get('uncertain_count') or 0)
        u_rows = _safe_query(
            cur,
            '''SELECT action_id, mailbox, effective_action, created_at,
                      receipt_status, receipt_reason, receipt_recorded_at
               FROM dokimasia.portal_uncertain_actions
               WHERE mailbox = %s
               ORDER BY action_id ASC
               LIMIT %s''',
            (mailbox, lim + 1),
        ) or []
        actions = [dict(r) for r in u_rows]
        exceeds_limit = len(actions) > lim or uncertain_total > lim
        displayed = actions[:lim]
        total_count = max(uncertain_total, len(actions))
        state_digest = (
            None
            if exceeds_limit
            else _pa.canonical_recovery_digest(mailbox, policy_id, displayed)
        )
        return {
            'mailbox': mailbox,
            'policy_id': policy_id,
            'policy_mode': str(status_row.get('policy_mode') or 'active'),
            'paused': bool(status_row.get('paused')),
            'policy_actor': status_row.get('policy_actor'),
            'policy_reason': status_row.get('policy_reason'),
            'policy_recorded_at': status_row.get('policy_recorded_at'),
            'applying_count': int(status_row.get('applying_count') or 0),
            'uncertain_count': total_count,
            'max_display': lim,
            'exceeds_limit': exceeds_limit,
            'actions': displayed,
            'state_digest': state_digest,
        }


def execute_mailbox_write_pause(
    conn,
    *,
    mailbox: str,
    command: str,
    actor: str,
) -> str:
    """Pause or cleanly resume (0 uncertain actions) automatic IMAP writes via hardened 8-arg RPC."""
    cmd = (command or '').strip().lower()
    if cmd not in WRITE_POLICY_COMMANDS:
        return 'invalid'
    if cmd == 'pause':
        paused, reason = True, 'portal_manual_pause'
    else:
        paused, reason = False, 'portal_resumed'
    with conn, conn.cursor() as cur:
        cur.execute(
            'SELECT dokimasia.set_mailbox_write_pause(%s, %s, %s, %s, false, NULL, NULL, NULL)',
            (mailbox, paused, actor, reason),
        )
        row = cur.fetchone()
    payload = row[0] if row else None
    if isinstance(payload, dict):
        status = str(payload.get('status') or '')
        if status == 'uncertain_pending':
            return 'blocked_uncertain'
        if status == 'uncertain_set_changed':
            return 'uncertain_set_changed'
        if status in ('paused', 'resumed', 'busy'):
            return status
    return 'invalid'


def execute_mailbox_recovery_ack(
    conn,
    *,
    mailbox: str,
    actor: str,
    policy_id: int,
    count: int,
    state_digest: str,
    reason: str = 'portal_ack_resumed',
) -> str:
    """Acknowledge a complete, digest-verified uncertain action set and resume writes atomically."""
    if int(count) <= 0 or not state_digest or len(str(state_digest).strip()) != 64:
        return 'uncertain_set_changed'
    with conn, conn.cursor() as cur:
        cur.execute(
            'SELECT dokimasia.set_mailbox_write_pause(%s, false, %s, %s, true, %s, %s, %s)',
            (mailbox, actor, reason, int(policy_id), int(count), str(state_digest).strip().lower()),
        )
        row = cur.fetchone()
    payload = row[0] if row else None
    if isinstance(payload, dict):
        status = str(payload.get('status') or '')
        if status == 'uncertain_pending':
            return 'blocked_uncertain'
        if status == 'uncertain_set_changed':
            return 'uncertain_set_changed'
        if status in ('resumed', 'busy'):
            return status
    return 'invalid'


