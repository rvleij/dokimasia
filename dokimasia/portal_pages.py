"""Server-rendered modern Dutch pages for Wave 4 portal tabs: Mailstroom, Afzenders & Leren, Statistiek."""
from __future__ import annotations

from datetime import datetime, timezone
from html import escape
import time

from . import decision_pages as dp, diagnostics_pages, instance as _instance

VERDICT_META = {
    'safe': ('Veilig', 'ok'),
    'review': ('Review', 'warn'),
    'suspicious': ('Verdacht', 'risk'),
    'phishing': ('Phishing', 'risk'),
    'overig': ('Overig', 'info'),
}

SIGNAL_LABELS = {
    'nieuwe_vorm': 'Nieuwe vorm',
    'brand_mismatch': 'Merkmismatch',
    'disposable_email': 'Wegwerpdomein',
    'public_intel_url_exact': 'OpenPhish (exacte URL)',
    'public_intel_corroborated_host': 'Publieke feeds (bevestigde host)',
    'openphish_host': 'OpenPhish (host)',
    'rdap_young': 'Jong domein (<90d)',
    'tactic_memory': 'Eigen geheugen',
    'public_tactic_memory': 'Publiek geheugen',
    'infra_tone_drift': 'Infra-/taalafwijking',
    'qr_link': 'QR-link',
    'off_channel': 'off-channel',
    'personal_display_impersonation': 'Naam-impersonatie contact',
    'personal_domain_lookalike': 'Lookalike contactdomein',
    'prompt_injection_suspected': 'Vermoedelijke prompt-injectie',
    'hidden_html_text': 'Verborgen HTML/onzichtbare tekst',
    'thread_cc_drop': 'CC weggevallen in thread',
    'thread_participant_shift': 'Deelnemerwissel in thread',
    'sender_style_drift': 'Stijlafwijking afzender',
    'abused_saas_novelty': 'Nieuwe gedeelde SaaS-link',
    'weaponized_attachment_active_content': 'Actieve inhoud in bijlage',
    'attachment_external_link': 'Externe link in bijlage',
    'community_tactic_match': 'Community-aanvalspatroon',
    'thread_dormant_revival': 'Slapende thread heropend',
    'thread_partial_cc_drop': 'CC deels verwijderd in thread',
    'thread_channel_shift': 'Nieuw kanaal in tekst-thread',
    'composite_behavioral_drift': 'Gecombineerde gedragsafwijking',
    'sender_first_time_sensitive_ask': 'Eerste gevoelige vraag van bekend contact',
    'mailbox_ask_surprise': 'Ongebruikelijke vraag voor deze mailbox',
    'callback_phishing_candidate': 'Terugbel-phishing (TOAD)',
    'flood_buried_alert_candidate': 'Beveiligings-/bankmelding tijdens mailvloed',
    'ocr_lookalike_domain': 'Lookalike-domein in afbeelding (OCR)',
    'ocr_link_host': 'Externe link in afbeelding (OCR)',
    'ai_brand_domain_mismatch': 'AI merk-/domeinmismatch',
    'lookalike_domain_soft': 'Mogelijke domeingelijkenis (controle nodig)',
    'opaque_click_wrapper': 'Ondoorzichtige clicktracker op eigen link (controle nodig)',
    'foreign_brand_dkim_fail': 'Mislukte DKIM-handtekening van extern merkdomein',
    'url_userinfo': 'Link met gebruikersnaam/@ in adresautoriteit',
    'url_ip_host': 'Link naar direct IP-adres',
    'mixed_script_display': 'Gemengd schrift of onzichtbare tekens in afzendernaam',
    'lead_link_content_split': 'Afwijkende eerste link boven gekopieerde externe linkgroep',
}

FEED_LABELS = {
    'disposable_email': 'Wegwerpdomeinen (disposable-email-domains)',
    'openphish_host': 'OpenPhish actieve phishinghosts',
    'public_tactics': 'Gecureerde NL/EN aanvalspatronen',
}


def _mailbox_switcher(labels, selected: str, *, weergave: str, **extra) -> str:
    # Mailbox scope selection now lives in the persistent global header switcher.
    return ''


def _verdict_badge(verdict: str | None) -> str:
    from . import i18n
    meta = i18n.lookup('VERDICT_META', (verdict or '').lower())
    lbl, tone = meta if meta is not None else (i18n.t('verdict.unknown'), 'info')
    return dp._badge(lbl, tone)


def _maturity_badge(tier: str | None) -> str:
    from . import i18n
    key = (tier or '').strip().lower()
    if not key:
        return ''
    meta = i18n.lookup('MATURITY_META', key)
    lbl, tone = meta if meta is not None else (key, 'info')
    return dp._badge(lbl, tone)


def _archetype_badge(archetype: str | None) -> str:
    from . import i18n
    key = (archetype or '').strip().lower()
    if not key:
        return ''
    meta = i18n.lookup('MAILBOX_ARCHETYPE_META', key)
    lbl, tone = meta if meta is not None else (key, 'info')
    return dp._badge(lbl, tone)


def _signal_label(code: str) -> str:
    from . import i18n
    return str(i18n.lookup('SIGNAL_LABELS', code, SIGNAL_LABELS.get(code, code)))


def flood_banner(flood_rows) -> str:
    """Render an urgent warning banner whenever any scoped mailbox has an active flood row."""
    from . import i18n
    active = [r for r in (flood_rows or ()) if isinstance(r, dict) and r.get('is_active') is True]
    if not active:
        return ''
    items: list[str] = []
    for row in active:
        peak = int(row.get('peak_distinct_15m') or 0)
        suppressed = int(row.get('suppressed_count') or 0)
        msg = i18n.t('portal.learning.flood_banner', peak=peak, suppressed=suppressed)
        mb_html = dp.label(row['mailbox']) if row.get('mailbox') else ''
        since_html = f' · {dp.stamp(row["active_since"])}' if row.get('active_since') else ''
        meta_html = f'<span class="row-meta">{mb_html}{since_html}</span>' if (mb_html or since_html) else ''
        items.append(
            f'<li><div class="row">'
            f'<span>{dp._badge(i18n.t("portal.learning.flood_active"), "risk")} '
            f'<bdi>{escape(msg)}</bdi></span>'
            f'{meta_html}</div></li>'
        )
    return (
        f'<section class="panel urgent-banner" role="alert" aria-labelledby="flood-status-urgent">'
        f'<h2 id="flood-status-urgent">{escape(i18n.t("portal.learning.flood_active"))}</h2>'
        f'<ul class="rows">{"".join(items)}</ul></section>'
    )


def _inspection_labels(codes: set[str]) -> list[str]:
    from . import i18n
    return [i18n.t('portal.measured.' + key) for key in (
        'inspection_limit', 'inspection_attachment', 'inspection_model',
        'inspection_investigation', 'inspection_disabled',
    ) if key in codes]


def measured_v2_rows(measured: dict | None) -> list[tuple[str, str]]:
    """Build localized (label, html) Quick-Check rows for Behavioral Profiling v2 signals."""
    from . import i18n
    if not isinstance(measured, dict) or not measured:
        return []
    codes = {str(c).strip() for c in (measured.get('signal_codes') or ()) if c}
    rows: list[tuple[str, str]] = []

    labels = _inspection_labels(codes)
    if labels:
        rows.append((i18n.t('portal.measured.inspection'), escape(' · '.join(labels))))

    # 1. Callback phishing (TOAD) — never display raw phone numbers
    cb = measured.get('callback_phishing')
    if 'callback_phishing_candidate' in codes or (isinstance(cb, dict) and cb.get('matched')):
        cb_chips: list[str] = []
        if isinstance(cb, dict):
            for cue in (cb.get('cue_hits') or ())[:3]:
                if cue:
                    cb_chips.append(f'<span class="chip">{escape(str(cue))}</span>')
        tail = (' ' + ' '.join(cb_chips)) if cb_chips else ''
        rows.append((
            i18n.t('portal.measured.callback_label'),
            dp._badge(i18n.t('portal.measured.callback_badge'), 'risk') + tail,
        ))

    # 2. Image / scanned PDF OCR links & lookalike domains (hosts only, never raw OCR text)
    ocr_lookalikes = [str(h) for h in (measured.get('ocr_lookalike_domains') or ()) if h]
    ocr_hosts = [str(h) for h in (measured.get('ocr_link_hosts') or ()) if h]
    has_ocr_lk = 'ocr_lookalike_domain' in codes or bool(ocr_lookalikes)
    has_ocr_link = 'ocr_link_host' in codes or bool(ocr_hosts)
    if has_ocr_lk or has_ocr_link:
        ocr_parts = [dp._badge(i18n.t('portal.measured.ocr_badge'), 'risk' if has_ocr_lk else 'warn')]
        if has_ocr_lk:
            ocr_parts.append(f'<span class="chip">{escape(_signal_label("ocr_lookalike_domain"))}</span>')
        if has_ocr_link:
            ocr_parts.append(f'<span class="chip">{escape(_signal_label("ocr_link_host"))}</span>')
        shown_hosts: list[str] = []
        for h in (*ocr_lookalikes, *ocr_hosts):
            if h not in shown_hosts:
                shown_hosts.append(h)
            if len(shown_hosts) >= 3:
                break
        if shown_hosts:
            ocr_parts.append('— ' + escape(', '.join(shown_hosts)))
        rows.append((i18n.t('portal.measured.ocr_label'), ' '.join(ocr_parts)))

    # 3. Composite behavioral drift
    comp = measured.get('composite_drift')
    if 'composite_behavioral_drift' in codes or (isinstance(comp, dict) and comp.get('drifted')):
        from .i18n.localize import localize_signal_text
        comp_chips: list[str] = []
        if isinstance(comp, dict):
            for cue in (comp.get('cues') or comp.get('reasons') or ())[:4]:
                if cue:
                    comp_chips.append(f'<span class="chip">{escape(localize_signal_text(str(cue)))}</span>')
        tail = (' ' + ' '.join(comp_chips)) if comp_chips else ''
        rows.append((
            i18n.t('portal.measured.composite_label'),
            dp._badge(i18n.t('portal.measured.composite_badge'), 'warn') + tail,
        ))

    # 4. Thread v2 anomalies (dormant revival, partial Cc drop, channel shift)
    tp = measured.get('thread_pivot') if isinstance(measured.get('thread_pivot'), dict) else {}
    thread_v2_codes: list[str] = []
    for code, tp_key in (
        ('thread_dormant_revival', 'dormant_revival'),
        ('thread_partial_cc_drop', 'partial_cc_drop'),
        ('thread_channel_shift', 'channel_shift'),
    ):
        if code in codes or tp.get(tp_key):
            thread_v2_codes.append(code)
    if thread_v2_codes:
        t_badges = ' '.join(dp._badge(_signal_label(c), 'warn') for c in thread_v2_codes)
        rows.append((i18n.t('portal.measured.thread_pivot_label'), t_badges))

    # 5. First-time sensitive ask / mailbox ask surprise
    ask_v2_codes = [
        c for c in ('sender_first_time_sensitive_ask', 'mailbox_ask_surprise')
        if c in codes
    ]
    if ask_v2_codes:
        a_badges = ' '.join(dp._badge(_signal_label(c), 'warn') for c in ask_v2_codes)
        rows.append((i18n.t('portal.measured.style_drift_label'), a_badges))

    # 6. Buried security/financial alert during active mail flood
    if 'flood_buried_alert_candidate' in codes or measured.get('flood_buried_alert'):
        rows.append((
            i18n.t('portal.learning.flood_active'),
            dp._badge(_signal_label('flood_buried_alert_candidate'), 'risk'),
        ))

    return rows


def measured_evidence_summary(d: dict, *, include_verdict: bool = False, include_gate: bool = False) -> str:
    """Render Quick Checks Grid combining core dp._measured_summary with Behavioral Profiling v2 chips."""
    from . import i18n
    evidence = d.get('evidence') if isinstance(d, dict) else None
    if isinstance(evidence, str):
        import json
        try:
            evidence = json.loads(evidence)
        except ValueError:
            evidence = None
    base_html = dp._measured_summary(d, include_verdict=include_verdict, include_gate=include_gate)
    v2_rows = measured_v2_rows(evidence if isinstance(evidence, dict) else None)
    if not v2_rows:
        return base_html
    extra_tiles = ''.join(
        f'<div class="check-tile"><span class="check-tile-lbl">{escape(k)}</span>'
        f'<div class="check-tile-val">{v}</div></div>'
        for k, v in v2_rows
    )
    if base_html and '</div></section>' in base_html:
        idx = base_html.rfind('</div></section>')
        return base_html[:idx] + extra_tiles + base_html[idx:]
    measured_title = i18n.t('decisions.measured_heading')
    return (
        f'<section class="panel measured" aria-label="{escape(measured_title)}">'
        f'<h2>{escape(measured_title)}</h2>'
        f'<div class="checks-grid">{extra_tiles}</div></section>'
    )


def _backfill_badge(status: str | None) -> str:
    from . import i18n
    key = (status or '').strip().lower()
    meta = i18n.lookup('BACKFILL_STATUS_META', key)
    lbl, tone = meta if meta is not None else (key or i18n.t('verdict.unknown'), 'info')
    return dp._badge(lbl, tone)


def _sent_watch_badge(alert_kind: str | None) -> str:
    from . import i18n
    key = (alert_kind or '').strip().lower()
    meta = i18n.lookup('SENT_WATCH_ALERT_META', key)
    lbl, tone = meta if meta is not None else (key or 'Sent Watch', 'risk')
    return dp._badge(lbl, tone)


def _bar(pct: float, tone: str = '') -> str:
    clamped = max(0.0, min(100.0, float(pct)))
    cls = f'bar-meter {tone}'.strip()
    return f'<progress class="{cls}" max="100" value="{clamped:.1f}" aria-hidden="true"></progress>'


def _short_measured_line(measured: dict | None) -> str:
    from . import i18n
    if not isinstance(measured, dict) or not measured:
        return i18n.t('portal.measured.none')
    bits: list[str] = []
    codes = {str(c).strip() for c in (measured.get('signal_codes') or ()) if c}
    bits.extend(_inspection_labels(codes))
    risk = measured.get('display_risk') or {}
    auth = risk.get('auth') or {}
    if any(auth.get(k) for k in ('spf', 'dkim', 'dmarc')):
        a_txt = '/'.join(str(auth.get(k) or '?') for k in ('spf', 'dkim', 'dmarc'))
        bits.append(f'SPF/DKIM/DMARC {a_txt}')
    if risk.get('spam_score') is not None:
        bits.append(f'Rspamd {risk["spam_score"]}')
    hc = measured.get('hidden_content')
    if isinstance(hc, dict) and (hc.get('prompt_injection') or hc.get('hidden_text') or hc.get('zero_width')):
        bits.append(i18n.t('portal.measured.hidden_short'))
    if measured.get('attachment_active_content'):
        bits.append(i18n.t('portal.measured.sandbox_active_short'))
    elif measured.get('attachment_link_hosts'):
        bits.append(i18n.t('portal.measured.sandbox_links_short'))
    if 'callback_phishing_candidate' in codes:
        bits.append(i18n.t('portal.measured.callback_badge'))
    if 'ocr_lookalike_domain' in codes or 'ocr_link_host' in codes:
        bits.append(i18n.t('portal.measured.ocr_badge'))
    if 'composite_behavioral_drift' in codes:
        bits.append(i18n.t('portal.measured.composite_badge'))
    if measured.get('flood_suppressed_push'):
        bits.append(i18n.t('portal.measured.flood_suppressed_short'))
    elif isinstance(measured.get('mailbox_flood'), dict) and measured['mailbox_flood']:
        bits.append(i18n.t('portal.measured.flood_active_short'))
    tp = measured.get('thread_pivot')
    if (isinstance(tp, dict) and (tp.get('cc_drop') or tp.get('participant_shift') or tp.get('ask_escalation')
                                  or tp.get('dormant_revival') or tp.get('partial_cc_drop'))) \
            or ('thread_dormant_revival' in codes or 'thread_partial_cc_drop' in codes):
        bits.append(i18n.t('portal.measured.thread_pivot_short'))
    if measured.get('style_drift') or 'sender_first_time_sensitive_ask' in codes or 'mailbox_ask_surprise' in codes:
        bits.append(i18n.t('portal.measured.style_drift_short'))
    saas = measured.get('abused_saas_hosts')
    if isinstance(saas, list) and saas:
        bits.append(i18n.t('portal.measured.saas_short', hosts=', '.join(str(h) for h in saas[:2])))
    packs = measured.get('community_tactic_hits')
    if isinstance(packs, list) and packs and isinstance(packs[0], dict) and packs[0].get('id'):
        bits.append(i18n.t('portal.measured.packs_short', id=str(packs[0]['id'])))
    pi = measured.get('public_intel') or {}
    if isinstance(pi, dict):
        if pi.get('disposable_domain'):
            bits.append(i18n.t('portal.measured.disposable', domain=pi['disposable_domain']))
        if pi.get('exact_url_matches'):
            bits.append(i18n.t('portal.measured.openphish_url_exact'))
        elif pi.get('openphish_hosts'):
            bits.append(i18n.t('portal.measured.openphish'))
    if measured.get('tactic_matches'):
        bits.append(i18n.t('portal.measured.tactics', n=len(measured['tactic_matches'])))
    if measured.get('qr_hosts'):
        bits.append(i18n.t('portal.measured.qr'))
    if measured.get('infra_drift'):
        bits.append(i18n.t('portal.measured.infra_drift'))
    hits = measured.get('hits') if isinstance(measured.get('hits'), list) else []
    if hits and len(bits) < 3:
        from .i18n.localize import localize_signal_text
        bits.append(localize_signal_text(str(hits[0]))[:90])
    return ' · '.join(bits[:4]) if bits else i18n.t('portal.measured.standard')


def _range_meta(page_num: int, limit: int, count: int) -> str:
    from . import i18n
    if count <= 0:
        return ''
    start = page_num * limit + 1
    end = page_num * limit + count
    return f'<span class="row-meta">{escape(i18n.t("portal.list.showing", start=start, end=end))}</span>'


def _pager_nav(
    *,
    weergave: str,
    selected: str,
    page_num: int,
    limit: int,
    default_limit: int,
    has_more: bool,
    prev_label: str,
    next_label: str,
    aria_label: str,
    **extra,
) -> str:
    from . import i18n
    toon_param = str(limit) if limit != default_limit else ''
    pager: list[str] = []
    if page_num > 0:
        prev_href = dp._url(
            '/', weergave=weergave, mailbox=selected,
            pagina=str(page_num - 1), toon=toon_param, **extra,
        )
        pager.append(f'<a class="tap" href="{prev_href}">{escape(prev_label)}</a>')
    if page_num == 0 and has_more and limit < 100:
        next_limit = 50 if limit < 50 else 100
        more_href = dp._url(
            '/', weergave=weergave, mailbox=selected,
            toon=str(next_limit), **extra,
        )
        pager.append(
            f'<a class="tap pager-more" href="{more_href}">'
            f'{escape(i18n.t("portal.list.show_more", n=next_limit))}</a>'
        )
    if has_more:
        next_href = dp._url(
            '/', weergave=weergave, mailbox=selected,
            pagina=str(page_num + 1), toon=toon_param, **extra,
        )
        pager.append(f'<a class="tap" href="{next_href}">{escape(next_label)}</a>')
    if not pager:
        return ''
    return f'<nav class="pager" aria-label="{escape(aria_label)}">' + ''.join(pager) + '</nav>'


def mail_stream(data: dict, labels, selected: str, *, verdict: str = '', query: str = '', page_num: int = 0, limit: int = 20) -> str:
    from . import i18n
    title = i18n.t('portal.stream.title')
    content = [_mailbox_switcher(labels, selected, weergave='mailstroom', oordeel=verdict, q=query)]
    if not data.get('available'):
        content.append(f'<section class="panel"><p>{escape(i18n.t("portal.stream.unavailable"))}</p></section>')
        return dp.page(title, ''.join(content), wide=True, selected=selected, active_tab='mailstroom', labels=labels)

    counts = data.get('counts') or {}
    tot7 = sum(counts.values())
    safe7 = counts.get('safe', 0)
    rev7 = counts.get('review', 0)
    high7 = counts.get('suspicious', 0) + counts.get('phishing', 0)

    tiles = [
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stream.tile.total"))}</strong><span class="metric">{tot7}</span><small>{escape(i18n.t("portal.stream.tile.total_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stream.tile.safe"))}</strong><span class="metric">{safe7}</span><small>{escape(i18n.t("portal.stream.tile.safe_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stream.tile.review"))}</strong><span class="metric">{rev7}</span><small>{escape(i18n.t("portal.stream.tile.review_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stream.tile.high"))}</strong><span class="metric">{high7}</span><small>{escape(i18n.t("portal.stream.tile.high_sub"))}</small></div>',
    ]
    content.append('<div class="status-grid">' + ''.join(tiles) + '</div>')

    # Filter bar with verdict pills + sender/subject search
    pills = []
    for key, lbl_key in (('', 'portal.stream.pill.all'), ('safe', 'portal.stream.pill.safe'),
                         ('flagged', 'portal.stream.pill.flagged'), ('review', 'portal.stream.pill.review'),
                         ('suspicious', 'portal.stream.pill.suspicious'), ('phishing', 'portal.stream.pill.phishing')):
        cur = ' aria-current="true"' if key == verdict else ''
        href = dp._url('/', weergave='mailstroom', mailbox=selected, oordeel=key, q=query)
        pills.append(f'<a href="{href}"{cur}>{escape(i18n.t(lbl_key))}</a>')
    hidden_mb = f'<input type="hidden" name="mailbox" value="{escape(selected)}">' if selected else ''
    hidden_v = f'<input type="hidden" name="oordeel" value="{escape(verdict)}">' if verdict else ''
    content.append(
        f'<form class="filter-bar" method="get" action="/" aria-label="{escape(i18n.t("portal.stream.filter_aria"))}">'
        '<input type="hidden" name="weergave" value="mailstroom">'
        f'{hidden_mb}{hidden_v}'
        f'<div class="pill-group">{"".join(pills)}</div>'
        f'<input type="search" name="q" value="{escape(query)}" placeholder="{escape(i18n.t("portal.stream.search_placeholder"))}" maxlength="80">'
        f'<button type="submit">{escape(i18n.t("portal.stream.search_btn"))}</button></form>'
    )

    rows = data.get('rows') or []
    now = time.time()
    if not rows:
        content.append(f'<section class="panel"><p>{escape(i18n.t("portal.stream.empty"))}</p></section>')
    else:
        items = []
        for r in rows:
            mb_raw = r.get('mailbox') or ''
            try:
                mb_lbl = _instance.label_for_mailbox(mb_raw)
            except KeyError:
                mb_lbl = mb_raw.split('@', 1)[0]
            scope_arg = ('all' if not selected else selected) if len(labels) > 1 else ''
            detail_url = dp._url(
                '/',
                weergave='mail',
                mailbox=mb_lbl,
                uv=str(r['uidvalidity']),
                uid=str(r['uid']),
                scope=scope_arg,
                oordeel=verdict,
                q=query,
                pagina=str(page_num) if page_num > 0 else '',
                toon=str(limit) if limit != 20 else '',
            )
            age_s = max(0, now - float(r.get('first_seen') or now))
            sender = r.get('from_addr') or r.get('from_domain') or i18n.t('portal.stream.unknown_sender')
            subj = dp._subject(r.get('subject'))
            cat = r.get('category') or 'other'
            summary_txt = _short_measured_line(r.get('measured'))
            dec_link = ''
            if r.get('decision_id'):
                st_lbl = i18n.t('portal.stream.card_open') if r.get('decision_status') == 'open' else i18n.t('portal.stream.card_done')
                dec_link = f' · <a href="/decisions/{int(r["decision_id"])}">{escape(st_lbl)}</a>'
            inv_badge = ''
            inv_info = r.get('investigator')
            if isinstance(inv_info, dict) and inv_info.get('outcome'):
                inv_badge = ' ' + _outcome_badge(inv_info['outcome'])
            display_verdict = dp._final_verdict(r.get('verdict'), inv_info)
            items.append(
                '<li><div class="row">'
                f'<a href="{detail_url}" class="flex-link">'
                f'{_verdict_badge(display_verdict)}{inv_badge} <bdi>{subj}</bdi></a>'
                f'<span class="row-meta">{dp.label(r["mailbox"])} · {escape(i18n.t("time.ago", elapsed=dp._elapsed(age_s)))}</span>'
                f'<div class="row-sub"><span><strong>{escape(sender)}</strong> · {escape(cat)}</span>'
                f'<span>{escape(summary_txt)}{dec_link}</span></div>'
                '</div></li>'
            )
        content.append(
            f'<section class="panel"><div class="section-head"><h2>{escape(i18n.t("portal.stream.heading"))}</h2>'
            f'{_range_meta(page_num, limit, len(rows))}</div>'
            '<ul class="rows">' + ''.join(items) + '</ul></section>'
        )

    pager_html = _pager_nav(
        weergave='mailstroom',
        selected=selected,
        page_num=page_num,
        limit=limit,
        default_limit=20,
        has_more=bool(data.get('has_more')),
        prev_label=i18n.t('portal.stream.newer'),
        next_label=i18n.t('portal.stream.older'),
        aria_label=i18n.t('portal.stream.pager_aria'),
        oordeel=verdict,
        q=query,
    )
    if pager_html:
        content.append(pager_html)

    return dp.page(title, ''.join(content), wide=True, selected=selected, active_tab='mailstroom', labels=labels)


def _mail_detail_nav_bar(
    back_href: str,
    neighbors: dict | None,
    stream_ctx: dict,
    *,
    bottom: bool = False,
) -> str:
    from . import i18n
    cls = 'page-back-bar is-bottom' if bottom else 'page-back-bar'
    back_btn = f'<a class="back-btn" href="{back_href}">← {escape(i18n.t("portal.detail.back_to_stream"))}</a>'
    step_parts: list[str] = []
    nbr = neighbors if isinstance(neighbors, dict) else {}
    for key, lbl_key, prefix, suffix in (
        ('prev', 'portal.detail.newer_mail', '← ', ''),
        ('next', 'portal.detail.older_mail', '', ' →'),
    ):
        item = nbr.get(key)
        if isinstance(item, dict) and item.get('mailbox') and item.get('uidvalidity') is not None and item.get('uid') is not None:
            try:
                item_lbl = _instance.label_for_mailbox(item['mailbox'])
            except KeyError:
                item_lbl = str(item['mailbox']).split('@', 1)[0]
            href = dp._url(
                '/',
                weergave='mail',
                mailbox=item_lbl,
                uv=str(item['uidvalidity']),
                uid=str(item['uid']),
                **stream_ctx,
            )
            step_parts.append(f'<a class="step-btn" href="{href}">{prefix}{escape(i18n.t(lbl_key))}{suffix}</a>')
    step_html = f'<div class="step-nav">{"".join(step_parts)}</div>' if step_parts else ''
    return f'<nav class="{cls}" aria-label="{escape(i18n.t("portal.detail.nav_aria"))}">{back_btn}{step_html}</nav>'


def mail_detail(
    row: dict,
    labels,
    selected: str,
    *,
    is_operator: bool = False,
    stream_context: dict | None = None,
    neighbors: dict | None = None,
) -> str:
    from . import i18n
    from .i18n.localize import localize_research_text, localize_signal_text

    lang = i18n.active_language()
    back_ctx = {
        k: v for k, v in (stream_context or {}).items()
        if k in ('oordeel', 'q', 'pagina', 'toon') and v not in ('', None)
    }
    step_ctx = dict(back_ctx)
    scope_val = (stream_context or {}).get('scope')
    if scope_val:
        step_ctx['scope'] = scope_val
    back_href = dp._url('/', weergave='mailstroom', mailbox=selected, **back_ctx)
    detail_title = i18n.t('portal.detail.title')
    trail = (i18n.t('nav.mail_stream'), back_href, detail_title)
    seen_dt = datetime.fromtimestamp(float(row.get('first_seen') or 0), timezone.utc)
    conf = (i18n.t('portal.detail.confidence', pct=int(round(float(row['confidence']) * 100)))
            if row.get('confidence') is not None else '')
    lat = f' · {int(row["latency_ms"])} ms' if row.get('latency_ms') is not None else ''

    # 1. Prominent Back + Prev/Next Bar & Compact Header (subject is already in <h1>)
    nav_top = _mail_detail_nav_bar(back_href, neighbors, step_ctx, bottom=False)
    nav_bottom = _mail_detail_nav_bar(back_href, neighbors, step_ctx, bottom=True)
    top_bar = []
    if row.get('decision_id'):
        raw_st = str(row.get('decision_status') or '')
        loc_st = str(i18n.lookup('DECISION_STATUS_LABELS', raw_st, raw_st))
        case_txt = i18n.t('portal.detail.card_open_case', id=int(row['decision_id']),
                          status=loc_st)
        top_bar.append(f'<a class="jump-link" href="/decisions/{int(row["decision_id"])}">{escape(case_txt)} →</a>')
    top_bar_html = f'<div class="case-top">{"".join(top_bar)}</div>' if top_bar else ''
    header_html = (
        f'{nav_top}'
        f'<div class="case-header">{top_bar_html}'
        f'<p class="case-meta">{escape(i18n.t("decisions.from_label"))} <bdi><strong>{escape(row.get("from_addr") or "-")}</strong></bdi>'
        f' · {escape(i18n.t("decisions.to_label"))} <strong>{dp.label(row["mailbox"])}</strong></p>'
        f'<p class="case-meta">{escape(i18n.t("portal.detail.reviewed_at"))} {dp.stamp(seen_dt)}'
        f' · {escape(str(row.get("category") or "-"))}</p></div>'
    )

    # 2. Unified Verdict Hero Card
    measured = row.get('measured') if isinstance(row.get('measured'), dict) else {}
    inv = row.get('investigator') if isinstance(row.get('investigator'), dict) and row.get('investigator') else None
    fl = measured.get('floor') if measured else None
    auto_cleared = dp._is_auto_cleared(inv)
    hero_tone = dp._verdict_severity_tone(inv.get('verdict') if inv else row.get('verdict'), None if auto_cleared else fl)
    badges = []
    if inv:
        if inv.get('verdict'):
            inv_conf = (i18n.t('portal.detail.confidence', pct=int(round(float(inv['confidence']) * 100)))
                        if inv.get('confidence') is not None else '')
            v_key = str(inv.get('verdict') or '').strip().lower()
            v_meta = i18n.lookup('VERDICT_META', v_key)
            v_lbl, v_tone = v_meta if v_meta is not None else (v_key or i18n.t('verdict.unknown'), 'info')
            badges.append(dp._badge(f'{v_lbl}{inv_conf}', v_tone))
        outcome_key = inv.get('contract_outcome') or inv.get('job_status') or ''
        if outcome_key:
            badges.append(_outcome_badge(outcome_key))
        fl_lbl = dp._rule_floor_label(measured, cleared=auto_cleared)
        if fl_lbl:
            badges.append(dp._badge(fl_lbl, 'info'))
        if inv.get('pivot_detected'):
            badges.append(dp._badge(i18n.t('portal.investigated.chip.pivot'), 'risk'))
        if inv.get('solicitation_verified'):
            badges.append(dp._badge(i18n.t('portal.investigated.chip.solicitation'), 'ok'))
        if inv.get('hold_alert') and not auto_cleared:
            badges.append(dp._badge(i18n.t('portal.investigated.chip.held'), 'info'))
    else:
        v_key = str(row.get('verdict') or '').strip().lower()
        v_meta = i18n.lookup('VERDICT_META', v_key)
        v_lbl, v_tone = v_meta if v_meta is not None else (v_key or i18n.t('verdict.unknown'), 'info')
        badges.append(dp._badge(f'{v_lbl}{conf}', v_tone))
        fl_lbl = dp._rule_floor_label(measured)
        if fl_lbl:
            badges.append(dp._badge(fl_lbl, 'info'))

    summary_html = ''
    if inv and inv.get('summary'):
        summary_html = f'<p class="hero-summary"><bdi>{escape(localize_research_text(str(inv["summary"]), lang))}</bdi></p>'
    elif not measured:
        summary_html = f'<p class="hero-summary">{escape(i18n.t("portal.detail.measured_empty"))}</p>'

    hold_triggers = []
    seen_triggers = set()
    for ev in (measured.get('raises') or ()):
        if isinstance(ev, dict):
            for r in (ev.get('reasons') or ()):
                loc_r = localize_signal_text(str(r), lang)
                if loc_r and loc_r not in seen_triggers:
                    seen_triggers.add(loc_r)
                    hold_triggers.append(loc_r)
    hold_html, hold_ai_cleared = dp._held_reason_callout(inv, hold_triggers, mv=row.get('verdict'), lang=lang)
    triggers_cleared = bool(hold_triggers) and not hold_html and (
        auto_cleared or (not inv and hero_tone == 'ok')
    )

    hero_bullets = []
    seen_bullets = set()
    if not hold_html and not triggers_cleared:
        for item in hold_triggers:
            if item and item not in seen_bullets:
                seen_bullets.add(item)
                hero_bullets.append(item)
    if inv and inv.get('reasoning') and not hold_ai_cleared:
        for r_item in inv['reasoning']:
            loc_r = localize_research_text(str(r_item).strip(), lang)
            if loc_r and loc_r not in seen_bullets and len(hero_bullets) < 6:
                seen_bullets.add(loc_r)
                hero_bullets.append(loc_r)
    reasons_html = ''
    if hero_bullets:
        heading_key = 'decisions.why_cleared_heading' if (auto_cleared or (not inv and hero_tone == 'ok')) else 'decisions.why_review_heading'
        reasons_html = (
            f'<div class="hero-reasons"><h2>{escape(i18n.t(heading_key))}</h2>'
            f'<ul>{"".join(f"<li>{escape(b)}</li>" for b in hero_bullets)}</ul></div>'
        )
    asks_html = dp._asks_pills(measured, lang)
    hero_html = (
        f'<section class="panel hero hero-{hero_tone}">'
        f'<div class="hero-badges">{"".join(badges)}</div>'
        f'{hold_html}{summary_html}{reasons_html}{asks_html}</section>'
    )

    # 3. Quick Checks Grid (core measured checks + Behavioral Profiling v2 chips)
    measured_html = measured_evidence_summary(
        {'model_verdict': row.get('verdict'), 'evidence': measured},
        include_verdict=False,
        include_gate=False,
    )
    if not measured_html:
        measured_html = (f'<section class="panel measured"><h2>{escape(i18n.t("portal.detail.measured_heading"))}</h2>'
                         f'<p class="muted">{escape(i18n.t("portal.detail.measured_empty"))}</p></section>')

    # 4. Collapsible Audit Drawers (AI Investigator, Sender Profile, Technical Details)
    analysis = row.get('analysis')
    drawers = [diagnostics_pages.timeline(analysis, show_status=is_operator)]
    inv_drawer = dp._investigator_drawer_html(
        inv,
        lang=lang,
        cleared_triggers=hold_triggers if (inv and triggers_cleared) else None,
    )
    if inv_drawer:
        drawers.append(inv_drawer)

    sender_bits = []
    contact = row.get('contact')
    if contact:
        src = i18n.t('portal.detail.src_human') if contact.get('kind_source') == 'human' else i18n.t('portal.detail.src_auto')
        raw_kind = contact.get('kind') or 'onbekend'
        kind_lbl = i18n.lookup('CONTACT_KINDS', raw_kind, raw_kind)
        sender_bits.append(f'<dt>{escape(i18n.t("portal.detail.relation_label"))}</dt>'
                           f'<dd>{dp._badge(kind_lbl, "info")} ({escape(src)})</dd>')
        if contact.get('first_seen'):
            sender_bits.append(f'<dt>{escape(i18n.t("portal.detail.known_since"))}</dt><dd>{dp.stamp(contact["first_seen"])}</dd>')
    else:
        sender_bits.append(f'<dt>{escape(i18n.t("portal.detail.relation_label"))}</dt>'
                           f'<dd>{escape(i18n.t("portal.detail.no_contact"))}</dd>')

    id_prof = row.get('identity_profile')
    if isinstance(id_prof, dict) and id_prof:
        mat_html = _maturity_badge(id_prof.get('maturity_tier'))
        cnt_txt = i18n.contact_counts(id_prof.get('in_n'), id_prof.get('out_n'))
        cnt_html = f' <span class="muted">({escape(cnt_txt)})</span>' if cnt_txt else ''
        sender_bits.append(
            f'<dt>{escape(i18n.t("portal.detail.identity_maturity"))}</dt>'
            f'<dd>{mat_html}{cnt_html}</dd>'
        )
        if id_prof.get('display_name_norm'):
            sender_bits.append(
                f'<dt>{escape(i18n.t("portal.detail.display_name"))}</dt>'
                f'<dd><bdi>{escape(str(id_prof["display_name_norm"]))}</bdi></dd>'
            )

    style_prof = row.get('style_profile')
    if isinstance(style_prof, dict) and style_prof:
        raw_f = str(style_prof.get('formality') or 'unknown')
        st_txt = i18n.t(
            'portal.detail.style_summary',
            formality=str(i18n.lookup('FORMALITY_LABELS', raw_f, raw_f)),
            primary_lang=str(style_prof.get('primary_lang') or '-'),
            samples=int(style_prof.get('sample_n') or 0),
        )
        att_types = [str(x) for x in (style_prof.get('typical_attach_types') or ()) if x][:5]
        if att_types:
            st_txt += ' · ' + i18n.t('portal.detail.style_attach', types=', '.join(att_types))
        extra_chips: list[str] = []
        for ak, av in _sorted_count_items(style_prof.get('ask_counts'), limit=4):
            a_lbl = str(i18n.lookup('EXPLAIN_ASKS', ak, ak))
            extra_chips.append(f'<span class="chip">{escape(a_lbl)} ({int(round(av))})</span>')
        for mk, _ in _sorted_count_items(style_prof.get('mailer_families'), limit=3):
            extra_chips.append(f'<span class="chip">{escape(mk)}</span>')
        chips_tail = (' ' + ' '.join(extra_chips)) if extra_chips else ''
        sender_bits.append(
            f'<dt>{escape(i18n.t("portal.detail.style_profile"))}</dt><dd>{escape(st_txt)}{chips_tail}</dd>'
        )

    dsp = row.get('domain_style_profile')
    style_n = int(style_prof.get('sample_n') or 0) if isinstance(style_prof, dict) else 0
    if isinstance(dsp, dict) and dsp and (not isinstance(style_prof, dict) or not style_prof or style_n < 3):
        dsp_dom = str(dsp.get('registrable_domain') or row.get('from_domain') or '-')
        dsp_n = int(dsp.get('sample_n') or 0)
        dsp_parts = [escape(i18n.t('portal.detail.org_baseline_summary', domain=dsp_dom, samples=dsp_n))]
        dsp_links = [str(x) for x in (dsp.get('typical_link_domains') or ()) if x][:4]
        if dsp_links:
            dsp_parts.append(escape(i18n.t('portal.detail.org_links', links=', '.join(dsp_links))))
        dsp_att = [str(x) for x in (dsp.get('typical_attach_types') or ()) if x][:4]
        if dsp_att:
            dsp_parts.append(escape(i18n.t('portal.detail.style_attach', types=', '.join(dsp_att))))
        dsp_chips: list[str] = []
        for mk, _ in _sorted_count_items(dsp.get('mailer_families'), limit=3):
            dsp_chips.append(f'<span class="chip">{escape(mk)}</span>')
        for ak, av in _sorted_count_items(dsp.get('ask_counts'), limit=4):
            a_lbl = str(i18n.lookup('EXPLAIN_ASKS', ak, ak))
            dsp_chips.append(f'<span class="chip">{escape(a_lbl)} ({int(round(av))})</span>')
        dsp_tail = (' ' + ' '.join(dsp_chips)) if dsp_chips else ''
        sender_bits.append(
            f'<dt>{escape(i18n.t("portal.detail.org_baseline"))}</dt>'
            f'<dd>{" · ".join(dsp_parts)}{dsp_tail}</dd>'
        )

    infra = row.get('sender_infra') or []
    if infra:
        lang_word = i18n.t('portal.detail.lang_word')
        infra_txt = '; '.join(
            f'DKIM {r.get("dkim_d") or "-"} / {lang_word} {r.get("primary_lang") or "-"} ({int(r.get("n") or 0)}×)'
            for r in infra[:3]
        )
        sender_bits.append(f'<dt>{escape(i18n.t("portal.detail.infra_label"))}</dt><dd>{escape(infra_txt)}</dd>')
    drawers.append(
        f'<details class="audit-drawer">'
        f'<summary>{escape(i18n.t("portal.detail.sender_drawer"))}</summary>'
        f'<div class="audit-body"><dl class="measured-list">{"".join(sender_bits)}</dl></div></details>'
    )

    final_verdict = dp._final_verdict(row.get('verdict'), inv)
    final_conf = (
        i18n.t('portal.detail.confidence', pct=int(round(float(inv['confidence']) * 100)))
        if (auto_cleared and inv and inv.get('confidence') is not None) else conf
    )
    verdict_cell = f'{_verdict_badge(final_verdict)}{escape(final_conf)}'
    if auto_cleared and row.get('verdict') and str(final_verdict or '').strip().lower() != str(row.get('verdict') or '').strip().lower():
        p1_meta = i18n.lookup('VERDICT_META', str(row['verdict']).strip().lower())
        fin_meta = i18n.lookup('VERDICT_META', str(final_verdict).strip().lower())
        p1_lbl = p1_meta[0] if p1_meta is not None else str(row['verdict'])
        fin_lbl = fin_meta[0] if fin_meta is not None else str(final_verdict)
        verdict_cell += ' <span class="chip">' + escape(i18n.t('portal.investigated.phase1_arrow', p1=p1_lbl, final=fin_lbl)) + '</span>'
    tech_rows = [
        f'<dt>{escape(i18n.t("portal.detail.domain"))}</dt><dd>{escape(row.get("from_domain") or "-")}</dd>',
        f'<dt>{escape(i18n.t("portal.detail.verdict"))}</dt><dd>{verdict_cell}</dd>',
        f'<dt>{escape(i18n.t("portal.detail.category_model"))}</dt><dd>{escape(str(row.get("category") or "-"))} · '
        f'<code>{escape(str(row.get("model") or "-"))}</code>{escape(lat)}</dd>',
    ]
    if not inv and triggers_cleared and hold_triggers:
        tech_rows.append(
            f'<dt>{escape(i18n.t("decisions.cleared_initial_trigger"))}</dt>'
            f'<dd>{escape("; ".join(hold_triggers[:6]))}</dd>'
        )
    gate = measured.get('investigator_gate')
    if isinstance(gate, dict) and gate.get('investigate'):
        g_badge = (
            i18n.t('portal.measured.gate_held_badge')
            if gate.get('hold_active') else i18n.t('portal.measured.gate_enrichment_badge')
        )
        g_reasons = [str(r) for r in (gate.get('reasons') or ())[:4] if r]
        g_tail = ' ' + ' '.join(f'<span class="chip">{escape(r)}</span>' for r in g_reasons) if g_reasons else ''
        tech_rows.append(
            f'<dt>{escape(i18n.t("portal.measured.gate_label"))}</dt><dd>{dp._badge(g_badge, "info")}{g_tail}</dd>'
        )
    mb_flood = measured.get('mailbox_flood')
    if isinstance(mb_flood, dict) and mb_flood:
        mode_s = str(mb_flood.get('trigger_mode') or '-')
        doms_n = int(mb_flood.get('distinct_domains_15m') or 0)
        signup_n = int(mb_flood.get('signup_like_domains_15m') or 0)
        thr_val = float(mb_flood.get('threshold') or 0.0)
        corr_txt = i18n.t('common.yes') if mb_flood.get('corroborated') else i18n.t('common.no')
        fl_txt = i18n.t(
            'portal.detail.flood_context_val',
            mode=mode_s,
            domains=doms_n,
            signup=signup_n,
            threshold=thr_val,
            corroborated=corr_txt,
        )
        tech_rows.append(
            f'<dt>{escape(i18n.t("portal.detail.flood_context_label"))}</dt>'
            f'<dd>{escape(fl_txt)}</dd>'
        )
    if measured.get('flood_suppressed_push'):
        tech_rows.append(
            f'<dt>{escape(i18n.t("portal.detail.flood_push_label"))}</dt>'
            f'<dd>{dp._badge(i18n.t("portal.detail.flood_suppressed_badge"), "info")}</dd>'
        )
    drawers.append(
        f'<details class="audit-drawer">'
        f'<summary>{escape(i18n.t("portal.detail.tech_drawer"))}</summary>'
        f'<div class="audit-body"><dl class="measured-list">{"".join(tech_rows)}</dl></div></details>'
    )

    audit_html = (
        f'<section class="audit-section" aria-label="{escape(i18n.t("decisions.audit_heading"))}">'
        f'<p class="audit-heading">{escape(i18n.t("decisions.audit_heading"))}</p>'
        f'{"".join(drawers)}</section>'
    )

    title = (row.get('subject') or '').strip() or detail_title
    return dp.page(
        title,
        header_html + hero_html + measured_html + audit_html + nav_bottom,
        selected=selected,
        active_tab='mailstroom',
        trail=trail,
        diagnostics_script=diagnostics_pages.has_report(analysis),
        labels=labels,
    )


def _sorted_dist_items(raw: dict | None, limit: int = 5) -> list[tuple[str, float]]:
    """Parse positive numeric dict values, normalize >1.0 sums to [0,1], and sort descending."""
    import math
    if not isinstance(raw, dict) or not raw:
        return []
    pairs: list[tuple[str, float]] = []
    for k, v in raw.items():
        if isinstance(v, bool):
            continue
        try:
            fv = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(fv) and fv > 0:
            pairs.append((str(k), fv))
    if not pairs:
        return []
    pairs.sort(key=lambda kv: (-kv[1], kv[0]))
    max_v = max(v for _, v in pairs)
    tot_v = sum(v for _, v in pairs) if max_v > 1.0 else 1.0
    return [(k, v / tot_v) for k, v in pairs[:limit]]


def _sorted_count_items(raw: dict | None, limit: int = 5) -> list[tuple[str, float]]:
    import math
    if not isinstance(raw, dict) or not raw:
        return []
    pairs: list[tuple[str, float]] = []
    for k, v in raw.items():
        if isinstance(v, bool):
            continue
        try:
            fv = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(fv) and fv > 0:
            pairs.append((str(k), fv))
    pairs.sort(key=lambda kv: (-kv[1], kv[0]))
    return pairs[:limit]


def learning(
    data: dict,
    labels,
    selected: str,
    *,
    query: str = '',
    kind: str = '',
    page_num: int = 0,
    limit: int = 20,
    writable_mailboxes=(),
    write_manageable_mailboxes=None,
    csrf_token: str | None = None,
    can_manage_catchup: bool = False,
    notice: str = '',
) -> str:
    from . import campaign_metadata as _cm, i18n, portal_read
    content: list[str] = []

    # Urgent top banners (only shown when active/needed)
    notice_html = dp.catchup_notice_html(notice)
    if notice_html:
        content.append(notice_html)
    fb_html = flood_banner(data.get('flood_status'))
    if fb_html:
        content.append(fb_html)
    wp_rows = data.get('mailbox_action_status') or []
    wp_banner = dp._write_policy_banner(
        {'mailbox_action_status': wp_rows}, labels, selected,
        writable_mailboxes=writable_mailboxes,
        write_manageable_mailboxes=write_manageable_mailboxes,
        csrf_token=csrf_token or '', return_to='leren',
    )
    if wp_banner:
        content.append(wp_banner)

    summary = data.get('summary') or {}
    p_tac = data.get('personal_tactics') or []
    pub_tac = data.get('public_tactics') or []

    # Unified 4-tile KPI Strip
    tiles = [
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.learning.tile.senders"))}</strong><span class="metric">{int(summary.get("total") or 0)}</span><small>{escape(i18n.t("portal.learning.tile.senders_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.learning.tile.domains"))}</strong><span class="metric">{int(summary.get("domains") or 0)}</span><small>{escape(i18n.t("portal.learning.tile.domains_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.learning.tile.manual"))}</strong><span class="metric">{int(summary.get("trusted") or 0)} / {int(summary.get("blocked") or 0)}</span><small>{escape(i18n.t("portal.learning.tile.manual_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.learning.tile.memory"))}</strong><span class="metric">{len(p_tac)} · {len(pub_tac)}</span><small>{escape(i18n.t("portal.learning.tile.memory_sub"))}</small></div>',
    ]
    content.append('<div class="status-grid">' + ''.join(tiles) + '</div>')

    # Compact jump nav matching logical top-to-bottom order
    content.append(
        f'<nav class="jump-nav" aria-label="{escape(i18n.t("portal.nav.jump_aria"))}">'
        f'<a href="#senders">{escape(i18n.t("portal.learning.jump.senders"))}</a>'
        f'<a href="#approvals">{escape(i18n.t("portal.learning.jump.approvals"))}</a>'
        f'<a href="#norms">{escape(i18n.t("portal.learning.jump.norms"))}</a>'
        f'<a href="#context-folders">{escape(i18n.t("portal.learning.jump.context_folders"))}</a>'
        f'<a href="#secondary">{escape(i18n.t("portal.learning.jump.secondary"))}</a>'
        '</nav>'
    )

    # =========================================================================
    # Primary 1 (#senders): Learned Senders & Relations (unfolded, top priority)
    # =========================================================================
    content.append(f'<h2 class="section-group-head" id="senders">{escape(i18n.t("portal.learning.group.senders"))}</h2>')
    pills = []
    for key, lbl_key in (('', 'portal.learning.pill.all'), ('vertrouwd', 'portal.learning.pill.trusted'),
                         ('geblokkeerd', 'portal.learning.pill.blocked'), ('persoonlijk', 'portal.learning.pill.personal'),
                         ('organisatie', 'portal.learning.pill.org'), ('nieuwsbrief', 'portal.learning.pill.newsletter')):
        cur = ' aria-current="true"' if key == kind else ''
        href = dp._url('/', weergave='leren', mailbox=selected, soort=key, q=query)
        pills.append(f'<a href="{href}"{cur}>{escape(i18n.t(lbl_key))}</a>')
    hidden_mb = f'<input type="hidden" name="mailbox" value="{escape(selected)}">' if selected else ''
    hidden_k = f'<input type="hidden" name="soort" value="{escape(kind)}">' if kind else ''
    content.append(
        f'<form class="filter-bar" method="get" action="/" aria-label="{escape(i18n.t("portal.learning.filter_aria"))}">'
        '<input type="hidden" name="weergave" value="leren">'
        f'{hidden_mb}{hidden_k}'
        f'<div class="pill-group">{"".join(pills)}</div>'
        f'<input type="search" name="q" value="{escape(query)}" placeholder="{escape(i18n.t("portal.learning.search_placeholder"))}" maxlength="80">'
        f'<button type="submit">{escape(i18n.t("portal.stream.search_btn"))}</button></form>'
    )

    contacts = data.get('contacts') or []
    if not contacts:
        content.append(f'<section class="panel"><h3>{escape(i18n.t("portal.learning.heading"))}</h3>'
                       f'<p>{escape(i18n.t("portal.learning.empty"))}</p></section>')
    else:
        rows_html = []
        for c in contacts:
            k_val = c.get('kind') or 'onbekend'
            k_lbl = i18n.lookup('CONTACT_KINDS', k_val, k_val)
            tone = 'ok' if k_val == 'vertrouwd' else ('risk' if k_val == 'geblokkeerd' else 'info')
            human_tag = ' ' + dp._badge(i18n.t('portal.learning.manual_badge'), 'warn') if c.get('kind_source') == 'human' else ''
            claims = c.get('v2_claims') if isinstance(c.get('v2_claims'), dict) else {}
            beh = []
            rr = (claims.get('reply_rate') or {}).get('value') if isinstance(claims.get('reply_rate'), dict) else None
            if isinstance(rr, dict) and rr.get('basis'):
                beh.append(i18n.t('portal.learning.reply_pct', pct=rr.get('percentage', 0), count=rr.get('aantal', 0), base=rr.get('basis', 0)))
            lat = (claims.get('reply_latency_h') or {}).get('value') if isinstance(claims.get('reply_latency_h'), dict) else None
            if isinstance(lat, dict) and lat.get('uren') is not None:
                beh.append(i18n.t('portal.learning.median_hours', hours=float(lat['uren'])))
            last = dp.stamp(c['last_seen']) if c.get('last_seen') else '—'
            beh_html = escape(", ".join(beh)) if beh else f'<span class="muted">{escape(i18n.t("portal.learning.base_profile"))}</span>'
            id_bits = []
            if c.get('maturity_tier'):
                id_bits.append(_maturity_badge(c['maturity_tier']))
                if counts := i18n.contact_counts(c.get('cig_in_n'), c.get('cig_out_n')):
                    id_bits.append(f'<small>{escape(counts)}</small>')
            if c.get('style_samples'):
                raw_f = str(c.get('style_formality') or 'unknown')
                st_f = str(i18n.lookup('FORMALITY_LABELS', raw_f, raw_f))
                st_l = str(c.get('style_lang') or '-')
                id_bits.append(f'<small>{escape(st_f)} · {escape(st_l)} ({int(c["style_samples"])}×)</small>')
            id_html = ' '.join(id_bits) if id_bits else '<span class="muted">—</span>'
            rows_html.append(
                f'<tr><td><bdi><strong>{escape(c.get("addr") or "-")}</strong></bdi><br>'
                f'<small>{dp.label(c["mailbox"])} · {escape(c.get("dom") or "")}</small></td>'
                f'<td>{dp._badge(k_lbl, tone)}{human_tag}</td>'
                f'<td>{id_html}</td>'
                f'<td>{beh_html}</td>'
                f'<td>{last}</td></tr>'
            )
        content.append(
            f'<section class="panel"><div class="section-head"><h3>{escape(i18n.t("portal.learning.heading"))}</h3>'
            f'{_range_meta(page_num, limit, len(contacts))}</div>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.sender"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.label"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.maturity_style"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.behavior"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.last_seen"))}</th>'
            '</tr></thead><tbody>' + ''.join(rows_html) + '</tbody></table></div></section>'
        )
        pager_html = _pager_nav(
            weergave='leren',
            selected=selected,
            page_num=page_num,
            limit=limit,
            default_limit=20,
            has_more=bool(data.get('has_more_contacts')),
            prev_label=i18n.t('portal.learning.prev'),
            next_label=i18n.t('portal.learning.next'),
            aria_label=i18n.t('portal.learning.pager_aria'),
            soort=kind,
            q=query,
        )
        if pager_html:
            content.append(pager_html)

    # =========================================================================
    # Primary 2 (#approvals): Trust & Approvals (populated tables unfolded; empty folded)
    # =========================================================================
    content.append(f'<h2 class="section-group-head" id="approvals">{escape(i18n.t("portal.learning.group.approvals"))}</h2>')

    writable_set = {str(m).strip().lower() for m in (writable_mailboxes or ()) if m}
    can_revoke_any = bool(csrf_token and writable_set)
    empty_approvals: list[tuple[str, str]] = []

    def _fmt_dt(val) -> str:
        if isinstance(val, datetime):
            return dp.stamp(val)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0:
            try:
                return dp.stamp(datetime.fromtimestamp(float(val), tz=timezone.utc))
            except (OverflowError, OSError, ValueError):
                pass
        if val:
            return escape(str(val))
        return '—'

    def _revoke_cell(action_path: str, mailbox: str) -> str:
        mb_l = str(mailbox or '').strip().lower()
        if not (csrf_token and mb_l in writable_set):
            return '<td>—</td>'
        sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
        return (
            f'<td><form method="post" action="{escape(action_path)}">'
            f'<input type="hidden" name="csrf" value="{escape(csrf_token)}">'
            f'<input type="hidden" name="mailbox" value="{escape(mb_l)}">'
            f'{sel_input}'
            f'<button class="btn-sm" type="submit">{escape(i18n.t("portal.learning.revoke_btn"))}</button>'
            f'</form></td>'
        )

    anchors = data.get('payment_anchors') or []
    from . import bills as _bills
    if anchors:
        a_rows = []
        for a in anchors:
            t_state = _bills.anchor_trust_state(a)
            state_tone = {'verified': 'ok', 'observed': 'warn', 'revoked': 'risk'}.get(t_state, 'info')
            state_badge = dp._badge(i18n.t(f'portal.learning.anchor_state.{t_state}'), state_tone)
            v_ts = a.get('revoked_at') if t_state == 'revoked' and a.get('revoked_at') else a.get('verified_at')
            v_str = dp.stamp(datetime.fromtimestamp(float(v_ts), timezone.utc)) if v_ts else '—'
            prov_raw = (
                str(a.get('revoked_by') or a.get('verified_by') or '-')
                if t_state == 'revoked' else str(a.get('verified_by') or '-')
            )
            action_cell = ''
            if can_revoke_any:
                mb_l = str(a.get('mailbox') or '').strip().lower()
                if csrf_token and mb_l in writable_set and a.get('from_addr') and a.get('iban'):
                    sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
                    base_hidden = (
                        f'<input type="hidden" name="csrf" value="{escape(csrf_token, quote=True)}">'
                        f'<input type="hidden" name="mailbox" value="{escape(mb_l, quote=True)}">'
                        f'<input type="hidden" name="from_addr" value="{escape(str(a["from_addr"]), quote=True)}">'
                        f'<input type="hidden" name="iban" value="{escape(str(a["iban"]), quote=True)}">'
                        f'{sel_input}'
                    )
                    btns = []
                    if t_state != 'verified':
                        btns.append(
                            '<form method="post" action="/payment-anchors/manage">'
                            f'{base_hidden}<input type="hidden" name="action" value="verify">'
                            f'<button class="btn-sm btn-ok" type="submit">{escape(i18n.t("portal.learning.verify_btn"))}</button></form>'
                        )
                    if t_state != 'revoked':
                        btns.append(
                            '<form method="post" action="/payment-anchors/manage">'
                            f'{base_hidden}<input type="hidden" name="action" value="revoke">'
                            f'<button class="btn-sm btn-risk" type="submit">{escape(i18n.t("portal.learning.revoke_btn"))}</button></form>'
                        )
                    action_cell = f'<td><div class="receipt-actions">{"".join(btns)}</div></td>'
                else:
                    action_cell = '<td>—</td>'
            a_rows.append(
                f'<tr><td><bdi><strong>{escape(a.get("from_addr") or "-")}</strong></bdi><br>'
                f'<small>{dp.label(a["mailbox"])}</small></td>'
                f'<td><code>{escape(_bills.format_iban(a.get("iban") or ""))}</code></td>'
                f'<td>{state_badge}</td>'
                f'<td>{escape(prov_raw)}</td>'
                f'<td>{v_str}</td>{action_cell}</tr>'
            )
        action_th = f'<th>{escape(i18n.t("portal.learning.col.action"))}</th>' if can_revoke_any else ''
        content.append(
            f'<section class="panel"><h3>{escape(i18n.t("portal.learning.anchors_heading"))}</h3>'
            f'<p class="muted">{escape(i18n.t("portal.learning.anchors_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.sender"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.iban"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.status"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_by"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_at"))}</th>'
            f'{action_th}'
            '</tr></thead><tbody>' + ''.join(a_rows) + '</tbody></table></div></section>'
        )
    else:
        empty_approvals.append((i18n.t('portal.learning.anchors_heading'), i18n.t('portal.learning.anchors_empty')))

    link_hosts = data.get('trusted_link_hosts') or []
    if link_hosts:
        lh_rows = []
        for row in link_hosts:
            action_col = (
                _revoke_cell(f'/trusted-link-hosts/{int(row["id"])}/revoke', row.get('mailbox', ''))
                if can_revoke_any else ''
            )
            lh_rows.append(
                f'<tr><td><code>{escape(row.get("sender_domain") or "-")}</code><br>'
                f'<small>{dp.label(row["mailbox"])}</small></td>'
                f'<td><code>{escape(row.get("href_host") or "-")}</code></td>'
                f'<td>{escape(str(row.get("created_by") or "-"))}</td>'
                f'<td>{_fmt_dt(row.get("created_at"))}</td>{action_col}</tr>'
            )
        act_th = f'<th>{escape(i18n.t("portal.learning.col.action"))}</th>' if can_revoke_any else ''
        content.append(
            f'<section class="panel"><h3>{escape(i18n.t("portal.learning.link_hosts_heading"))}</h3>'
            f'<p class="muted">{escape(i18n.t("portal.learning.link_hosts_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.sender_domain"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.href_host"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_by"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_at"))}</th>'
            f'{act_th}</tr></thead><tbody>' + ''.join(lh_rows) + '</tbody></table></div></section>'
        )
    else:
        empty_approvals.append((i18n.t('portal.learning.link_hosts_heading'), i18n.t('portal.learning.link_hosts_empty')))

    sister_doms = data.get('trusted_sister_domains') or []
    if sister_doms:
        sd_rows = []
        for row in sister_doms:
            action_col = (
                _revoke_cell(f'/trusted-sister-domains/{int(row["id"])}/revoke', row.get('mailbox', ''))
                if can_revoke_any else ''
            )
            sd_rows.append(
                f'<tr><td><code>{escape(row.get("sender_domain") or "-")}</code><br>'
                f'<small>{dp.label(row["mailbox"])}</small></td>'
                f'<td><code>{escape(row.get("related_domain") or "-")}</code></td>'
                f'<td>{escape(str(row.get("created_by") or "-"))}</td>'
                f'<td>{_fmt_dt(row.get("created_at"))}</td>{action_col}</tr>'
            )
        act_th = f'<th>{escape(i18n.t("portal.learning.col.action"))}</th>' if can_revoke_any else ''
        content.append(
            f'<section class="panel"><h3>{escape(i18n.t("portal.learning.sister_domains_heading"))}</h3>'
            f'<p class="muted">{escape(i18n.t("portal.learning.sister_domains_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.sender_domain"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.related_domain"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_by"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_at"))}</th>'
            f'{act_th}</tr></thead><tbody>' + ''.join(sd_rows) + '</tbody></table></div></section>'
        )
    else:
        empty_approvals.append((i18n.t('portal.learning.sister_domains_heading'), i18n.t('portal.learning.sister_domains_empty')))

    brand_doms = data.get('approved_brand_domains') or []
    if brand_doms:
        bd_rows = []
        for row in brand_doms:
            bd_rows.append(
                f'<tr><td><strong>{escape(str(row.get("brand") or "-"))}</strong><br>'
                f'<small>{dp.label(row["mailbox"])}</small></td>'
                f'<td><code>{escape(str(row.get("domain") or "-"))}</code></td>'
                f'<td>{_fmt_dt(row.get("approved_at"))}</td></tr>'
            )
        content.append(
            f'<section class="panel"><h3>{escape(i18n.t("portal.learning.brand_domains_heading"))}</h3>'
            f'<p class="muted">{escape(i18n.t("portal.learning.brand_domains_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.brand"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.domain"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.verified_at"))}</th>'
            '</tr></thead><tbody>' + ''.join(bd_rows) + '</tbody></table></div></section>'
        )
    else:
        empty_approvals.append((i18n.t('portal.learning.brand_domains_heading'), i18n.t('portal.learning.brand_domains_empty')))

    if empty_approvals:
        empty_items = ''.join(
            f'<p><strong>{escape(hd)}:</strong> <span class="muted">{escape(msg)}</span></p>'
            for hd, msg in empty_approvals
        )
        content.append(
            f'<details class="panel-drawer">'
            f'<summary><span>{escape(i18n.t("portal.learning.empty_approvals_drawer", n=len(empty_approvals)))}</span></summary>'
            f'<div class="panel-drawer-body">{empty_items}</div></details>'
        )

    # =========================================================================
    # Primary 3 (#norms): Mailbox Norms & Conversation Baseline (unfolded)
    # =========================================================================
    content.append(f'<h2 class="section-group-head" id="norms">{escape(i18n.t("portal.learning.group.norms"))}</h2>')

    profiles = data.get('profiles') or []
    if profiles:
        cards = []
        for p in profiles:
            langs = p.get('primary_langs') if isinstance(p.get('primary_langs'), dict) else {}
            lang_chips = ' '.join(
                f'<span class="chip">{escape(k.upper())} {int(round(float(v) * 100))}%</span>'
                for k, v in sorted(langs.items(), key=lambda kv: -float(kv[1]))[:4]
            ) or f'<span class="muted">{escape(i18n.t("portal.learning.warming_up"))}</span>'
            cold_txt = f'{int(round(float(p["cold_rate"]) * 100))}%' if p.get('cold_rate') is not None else '—'
            arch_val = str(p.get('derived_archetype') or '').strip()
            arch_badge = _archetype_badge(arch_val)
            arch_line = (
                f'<p><strong>{escape(i18n.t("portal.learning.archetype"))}:</strong> {arch_badge}</p>'
                if arch_badge else ''
            )

            norm_tiles = [
                f'<div class="norm-stat"><span class="norm-stat-lbl">{escape(i18n.t("portal.learning.cold_contact"))}</span>'
                f'<span class="norm-stat-val">{escape(cold_txt)}</span></div>'
            ]
            if p.get('two_way_ratio') is not None:
                two_way_txt = f'{int(round(float(p["two_way_ratio"]) * 100))}%'
                norm_tiles.append(
                    f'<div class="norm-stat"><span class="norm-stat-lbl">{escape(i18n.t("portal.learning.two_way"))}</span>'
                    f'<span class="norm-stat-val">{escape(two_way_txt)}</span></div>'
                )
            if p.get('user_initiation_rate') is not None:
                init_txt = f'{int(round(float(p["user_initiation_rate"]) * 100))}%'
                norm_tiles.append(
                    f'<div class="norm-stat"><span class="norm-stat-lbl">{escape(i18n.t("portal.learning.user_initiated"))}</span>'
                    f'<span class="norm-stat-val">{escape(init_txt)}</span></div>'
                )
            if p.get('distinct_senders_15m_p95') is not None or p.get('hourly_arrivals_p95') is not None:
                p95_15m = float(p.get('distinct_senders_15m_p95') or 0.0)
                p95_1h_val = p.get('hourly_arrivals_p95')
                p95_15m_s = f'{p95_15m:.1f}' if p.get('distinct_senders_15m_p95') is not None else '—'
                p95_1h_s = f'{float(p95_1h_val):.1f}' if p95_1h_val is not None else '—'
                eff_floor = _cm._flood_adaptive_floor(p95_15m, arch_val)
                eff_thr = int(round(max(eff_floor, _cm.FLOOD_MULT * p95_15m)))
                norm_tiles.append(
                    f'<div class="norm-stat"><span class="norm-stat-lbl">{escape(i18n.t("portal.learning.rate_p95"))}</span>'
                    f'<span class="norm-stat-val">{escape(p95_15m_s)} / {escape(p95_1h_s)}</span>'
                    f'<span class="norm-stat-sub">{escape(i18n.t("portal.learning.flood_threshold", n=eff_thr))}</span></div>'
                )
            stats_grid = f'<div class="norm-stats">{"".join(norm_tiles)}</div>'

            intent_items = _sorted_dist_items(p.get('intent_dist'), limit=3)
            intent_chips = ' '.join(
                f'<span class="chip">{escape(str(i18n.lookup("INTENTS", k, k)))} {int(round(frac * 100))}%</span>'
                for k, frac in intent_items
            )

            detail_bits: list[str] = []
            if p.get('freemail_cold_rate') is not None:
                fm_pct = f'{int(round(float(p["freemail_cold_rate"]) * 100))}%'
                detail_bits.append(
                    f'<p><strong>{escape(i18n.t("portal.learning.freemail_cold"))}:</strong> {escape(fm_pct)}</p>'
                )
            ask_items = _sorted_count_items(p.get('ask_rate_by_type'), limit=5)
            if ask_items:
                ask_chips = ' '.join(
                    f'<span class="chip">{escape(str(i18n.lookup("EXPLAIN_ASKS", k, i18n.lookup("EXPLAIN_EXTRA_ASKS", k, k))))} '
                    f'{int(round((v * 100) if v <= 1.0 else v))}%</span>'
                    for k, v in ask_items
                )
                detail_bits.append(f'<p><strong>{escape(i18n.t("portal.learning.top_asks"))}:</strong> {ask_chips}</p>')
            att_items = _sorted_dist_items(p.get('attach_type_dist'), limit=5)
            if att_items:
                att_chips = ' '.join(
                    f'<span class="chip">{escape(k)} {int(round(frac * 100))}%</span>'
                    for k, frac in att_items
                )
                detail_bits.append(f'<p><strong>{escape(i18n.t("portal.learning.attach_dist"))}:</strong> {att_chips}</p>')
            doms = ' '.join(f'<span class="chip">{escape(d)}</span>' for d in (p.get('top_link_domains') or ())[:6])
            if doms:
                detail_bits.append(f'<p><strong>{escape(i18n.t("portal.learning.top_domains"))}</strong> {doms}</p>')
            details_html = (
                f'<details class="card-details"><summary>{escape(i18n.t("portal.learning.card_details"))}</summary>'
                f'{"".join(detail_bits)}</details>'
                if detail_bits else ''
            )

            cards.append(
                '<div class="panel">'
                f'<h3>{dp.label(p["mailbox"])} <span class="row-meta">({int(p.get("window_days") or 90)}d · N={int(p.get("total_mails") or 0)})</span></h3>'
                + arch_line
                + stats_grid
                + f'<p><strong>{escape(i18n.t("portal.learning.languages"))}</strong> {lang_chips}</p>'
                + (f'<p><strong>{escape(i18n.t("portal.learning.top_intents"))}:</strong> {intent_chips}</p>' if intent_chips else '')
                + details_html
                + '</div>'
            )
        content.append(f'<h3>{escape(i18n.t("portal.learning.mailbox_norms"))}</h3><div class="two-col">' + ''.join(cards) + '</div>')

    conv = data.get('conversation_summary') or {}
    backfill = data.get('backfill') or []
    if conv.get('available') or backfill:
        mat_counts = conv.get('maturity_counts') or {}
        mat_chips = ' '.join(
            f'{_maturity_badge(tier)} <strong>{int(mat_counts.get(tier, 0))}</strong>'
            for tier in portal_read.MATURITY_TIER_ORDER
            if int(mat_counts.get(tier, 0)) > 0
        )
        thr = conv.get('threads') or {}
        thr_line = i18n.t(
            'portal.learning.conv_threads',
            total=int(thr.get('total') or 0),
            user_sent=int(thr.get('user_sent') or 0),
            external=int(thr.get('external') or 0),
            multi=int(thr.get('multi_turn') or 0),
        )
        content.append(
            f'<section class="panel"><h3>{escape(i18n.t("portal.learning.conv_heading"))}</h3>'
            f'<p class="muted">{escape(i18n.t("portal.learning.conv_note"))}</p>'
            + (f'<p class="chip-row">{mat_chips}</p>'
               if mat_chips else f'<p class="muted">{escape(i18n.t("portal.learning.conv_empty"))}</p>')
            + f'<p class="muted">{escape(thr_line)}</p></section>'
        )

    # =========================================================================
    # Secondary (#secondary): Folders, Setup, Infrastructure & Tactic Memory (folded at bottom)
    # =========================================================================
    content.append(f'<h2 class="section-group-head" id="secondary">{escape(i18n.t("portal.learning.group.secondary"))}</h2>')

    # Secondary 1: Context Folders (auto-open if suggested folders await review)
    ctx_folders = [r for r in (data.get('context_folders') or ()) if isinstance(r, dict)]
    suggested_n = sum(1 for cf in ctx_folders if str(cf.get('status') or 'suggested').strip().lower() == 'suggested')
    if ctx_folders:
        cf_rows = []
        for cf in ctx_folders:
            fid = int(cf.get('folder_id') or 0)
            mb_l = str(cf.get('mailbox') or '').strip().lower()
            fname = str(cf.get('folder_name') or '')
            raw_status = str(cf.get('status') or 'suggested').strip().lower()
            disp_status = raw_status if raw_status in ('suggested', 'approved_context', 'approved_learning', 'excluded') else 'suggested'
            rev = max(1, int(cf.get('revision') or 1))
            prov = str(cf.get('provider_kind') or 'standard').strip().lower()
            if prov not in ('standard', 'dovecot_dot', 'fastmail', 'gmail_label'):
                prov = 'standard'
            msg_n = int(cf.get('message_count') or 0)
            h_moves = int(cf.get('human_move_count') or 0)
            r_moves = int(cf.get('rule_move_count') or 0)
            susp_reason = str(cf.get('suspended_reason') or '').strip()
            noise_list = [str(f).strip() for f in (cf.get('noise_flags') or ()) if str(f or '').strip()]

            st_tone = {
                'approved_context': 'ok',
                'approved_learning': 'ok',
                'suggested': 'info',
                'excluded': 'risk',
            }.get(disp_status, 'info')
            badges = [dp._badge(i18n.t(f'portal.learning.context_folders.status.{disp_status}'), st_tone)]
            if susp_reason in ('uidvalidity_changed', 'folder_missing', 'excluded_by_config'):
                susp_key = f'portal.learning.context_folders.suspended.{susp_reason}'
                badges.append(dp._badge(i18n.t(susp_key), 'warn'))
            if cf.get('toml_excluded'):
                badges.append(dp._badge(i18n.t('portal.learning.context_folders.toml_excluded'), 'risk'))
            elif cf.get('toml_extra'):
                badges.append(dp._badge(i18n.t('portal.learning.context_folders.toml_extra'), 'info'))

            meta_chips = [
                f'<span class="chip">{escape(i18n.t(f"portal.learning.context_folders.provider.{prov}"))}</span>',
                f'<span class="chip">{escape(i18n.t("portal.learning.context_folders.msgs_n", n=msg_n))}</span>',
            ]
            if h_moves > 0:
                meta_chips.append(
                    f'<span class="chip">{escape(i18n.t("portal.learning.context_folders.human_moves_n", n=h_moves))}</span>'
                )
            if r_moves > 0:
                meta_chips.append(
                    f'<span class="chip">{escape(i18n.t("portal.learning.context_folders.rule_moves_n", n=r_moves))}</span>'
                )
            for nf in noise_list[:4]:
                if nf in ('high_rule_burst', 'catchall_name_hint'):
                    meta_chips.append(dp._badge(i18n.t(f'portal.learning.context_folders.noise.{nf}'), 'warn'))

            action_cell = ''
            if can_revoke_any:
                if csrf_token and mb_l in writable_set and fid > 0 and fname:
                    sel_input = f'<input type="hidden" name="selected" value="{escape(selected, quote=True)}">' if selected else ''
                    base_hidden = (
                        f'<input type="hidden" name="csrf" value="{escape(csrf_token, quote=True)}">'
                        f'<input type="hidden" name="mailbox" value="{escape(mb_l, quote=True)}">'
                        f'<input type="hidden" name="folder_name" value="{escape(fname, quote=True)}">'
                        f'<input type="hidden" name="revision" value="{rev}">'
                        f'{sel_input}'
                    )
                    btns = []
                    if disp_status != 'approved_context' and not cf.get('toml_excluded'):
                        btns.append(
                            f'<form method="post" action="/context-folders/{fid}/action">'
                            f'{base_hidden}<input type="hidden" name="action" value="approve_context">'
                            f'<button class="btn-sm btn-ok" type="submit">{escape(i18n.t("portal.learning.context_folders.btn_approve_context"))}</button></form>'
                        )
                    if disp_status != 'approved_learning' and not cf.get('toml_excluded'):
                        btns.append(
                            f'<form method="post" action="/context-folders/{fid}/action">'
                            f'{base_hidden}<input type="hidden" name="action" value="approve_learning">'
                            f'<button class="btn-sm btn-ok" type="submit">{escape(i18n.t("portal.learning.context_folders.btn_approve_learning"))}</button></form>'
                        )
                    if disp_status != 'excluded':
                        btns.append(
                            f'<form method="post" action="/context-folders/{fid}/action">'
                            f'{base_hidden}<input type="hidden" name="action" value="exclude">'
                            f'<button class="btn-sm btn-risk" type="submit">{escape(i18n.t("portal.learning.context_folders.btn_exclude"))}</button></form>'
                        )
                    if disp_status != 'suggested':
                        btns.append(
                            f'<form method="post" action="/context-folders/{fid}/action">'
                            f'{base_hidden}<input type="hidden" name="action" value="reset_suggested">'
                            f'<button class="btn-sm" type="submit">{escape(i18n.t("portal.learning.context_folders.btn_reset"))}</button></form>'
                        )
                    action_cell = f'<td><div class="receipt-actions">{"".join(btns)}</div></td>'
                else:
                    action_cell = '<td>—</td>'

            act_ts = cf.get('last_activity_at') or cf.get('last_seen_at')
            act_html = _iso_or_epoch_stamp(act_ts) if act_ts else '—'
            cf_rows.append(
                f'<tr><td><bdi><code>{escape(fname)}</code></bdi><br><small>{dp.label(mb_l)}</small></td>'
                f'<td>{" ".join(badges)}</td>'
                f'<td>{" ".join(meta_chips)}</td>'
                f'<td>{act_html}</td>{action_cell}</tr>'
            )
        act_th = f'<th>{escape(i18n.t("portal.learning.col.action"))}</th>' if can_revoke_any else ''
        cf_body = (
            f'<p class="muted">{escape(i18n.t("portal.learning.context_folders.note"))}</p>'
            f'<p class="muted">{escape(i18n.t("portal.learning.context_folders.learning_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.context_folders.col_folder"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.status"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.context_folders.col_activity"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.context_folders.col_last_seen"))}</th>'
            f'{act_th}</tr></thead><tbody>' + ''.join(cf_rows) + '</tbody></table></div>'
        )
    else:
        cf_body = f'<p class="muted">{escape(i18n.t("portal.learning.context_folders.empty"))}</p>'
    cf_meta = dp._badge(str(suggested_n), 'info') if suggested_n > 0 else ''
    content.append(
        f'<details class="panel-drawer"{" open" if suggested_n > 0 else ""} id="context-folders">'
        f'<summary><span>{escape(i18n.t("portal.learning.context_folders.heading"))} ({len(ctx_folders)})</span>'
        f'<span class="drawer-meta">{cf_meta}</span></summary>'
        f'<div class="panel-drawer-body">{cf_body}</div></details>'
    )

    # Secondary 2: Mailbox Write Policy (folded when normal; urgent banner already shown at top if paused)
    if wp_rows:
        wp_items = []
        for wp in wp_rows:
            mb = str(wp.get('mailbox') or '')
            ctrl = dp.write_policy_controls(
                wp, labels, selected,
                writable_mailboxes=writable_mailboxes,
                write_manageable_mailboxes=write_manageable_mailboxes,
                csrf_token=csrf_token or '', return_to='leren',
            )
            wp_items.append(f'<li class="row"><strong>{dp.label(mb)}</strong>{ctrl}</li>')
        content.append(
            f'<details class="panel-drawer" id="leren-write-policy">'
            f'<summary><span>{escape(i18n.t("portal.write_policy.section_heading"))} ({len(wp_items)})</span></summary>'
            f'<div class="panel-drawer-body"><ul class="rows">{"".join(wp_items)}</ul></div></details>'
        )

    # Secondary 3: Inbox Catchup & 180-Day Historical Backfill
    if conv.get('available') or backfill:
        bf_rows = []
        for bf in backfill:
            upd = dp.stamp(bf['updated_at']) if bf.get('updated_at') else '—'
            bf_rows.append(
                f'<tr><td><strong>{dp.label(bf["mailbox"])}</strong> · {escape(str(bf.get("folder") or "-"))}</td>'
                f'<td>{_backfill_badge(bf.get("status"))}</td>'
                f'<td>{int(bf.get("processed_n") or 0)} / {int(bf.get("skipped_n") or 0)}</td>'
                f'<td>{int(bf.get("target_days") or 180)}d · {upd}</td></tr>'
            )
        bf_body = (
            f'<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.folder"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.status"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.processed"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.window"))}</th></tr></thead>'
            f'<tbody>{"".join(bf_rows)}</tbody></table></div>'
            if bf_rows else f'<p class="muted">{escape(i18n.t("portal.learning.backfill_empty"))}</p>'
        )
        cu_rows = list(data.get('inbox_catchup') or [])
        scoped_labels = [selected] if selected else sorted(labels)
        cu_by_label = {}
        extra_cu_rows = []
        for _cu_r in cu_rows:
            if not isinstance(_cu_r, dict):
                continue
            _mb_lbl = dp.mailbox_route_label(str(_cu_r.get('mailbox') or ''), labels)
            if _mb_lbl and _mb_lbl not in cu_by_label:
                cu_by_label[_mb_lbl] = _cu_r
            else:
                extra_cu_rows.append(_cu_r)
        cu_cards: list[str] = []
        can_probe_post = bool(can_manage_catchup and csrf_token)
        for _lbl in scoped_labels:
            _cu_r = cu_by_label.get(_lbl)
            if _cu_r is not None:
                cu_cards.append(
                    dp.render_catchup_card(
                        _cu_r, mb_label=_lbl, selected=selected, return_to='leren',
                        can_manage=can_manage_catchup, csrf_token=csrf_token or '',
                    )
                )
                if can_probe_post and str(_cu_r.get('status') or '') in ('complete', 'dismissed', 'cancelled', 'error'):
                    cu_cards.append(
                        f'<form method="post" action="/catchup/{escape(_lbl, quote=True)}" class="catchup-actions">'
                        f'<input type="hidden" name="csrf" value="{escape(csrf_token or "", quote=True)}">'
                        f'<input type="hidden" name="command" value="probe">'
                        f'<input type="hidden" name="return_to" value="leren">'
                        f'<input type="hidden" name="selected" value="{escape(selected, quote=True)}">'
                        f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_probe"))}</button>'
                        f'</form>'
                    )
            else:
                _probe_form = ''
                if can_probe_post:
                    _probe_form = (
                        f'<form method="post" action="/catchup/{escape(_lbl, quote=True)}" class="catchup-actions">'
                        f'<input type="hidden" name="csrf" value="{escape(csrf_token or "", quote=True)}">'
                        f'<input type="hidden" name="command" value="probe">'
                        f'<input type="hidden" name="return_to" value="leren">'
                        f'<input type="hidden" name="selected" value="{escape(selected, quote=True)}">'
                        f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_probe"))}</button>'
                        f'</form>'
                    )
                cu_cards.append(
                    f'<article class="catchup-card">'
                    f'<div class="catchup-head"><strong>{escape(_lbl.capitalize())}</strong></div>'
                    f'<p class="muted">{escape(i18n.t("portal.catchup.empty_note"))}</p>'
                    f'{_probe_form}</article>'
                )
        for _cu_r in extra_cu_rows:
            _mb_lbl = dp.mailbox_route_label(str(_cu_r.get('mailbox') or ''), labels)
            cu_cards.append(
                dp.render_catchup_card(
                    _cu_r, mb_label=_mb_lbl, selected=selected, return_to='leren',
                    can_manage=can_manage_catchup, csrf_token=csrf_token or '',
                )
            )
        _cu_open = bool(notice) or any(
            isinstance(r, dict) and str(r.get('status') or '') in ('running', 'paused', 'probe_requested', 'awaiting_choice', 'error')
            for r in cu_rows
        )
        content.append(
            f'<details class="panel-drawer"{" open" if _cu_open else ""} id="inbox-catchup">'
            f'<summary><span>{escape(i18n.t("portal.catchup.drawer", n=len(cu_rows)))}</span></summary>'
            f'<div class="panel-drawer-body"><p class="muted">{escape(i18n.t("portal.catchup.note"))}</p>{"".join(cu_cards)}</div>'
            f'</details>'
        )
        content.append(
            f'<details class="panel-drawer">'
            f'<summary><span>{escape(i18n.t("portal.learning.backfill_drawer", n=len(bf_rows)))}</span></summary>'
            f'<div class="panel-drawer-body"><p class="muted">{escape(i18n.t("portal.learning.backfill_note"))}</p>{bf_body}</div>'
            f'</details>'
        )

    # Secondary 4: Recent Flood History (only when non-empty; folded)
    flood_hist = [r for r in (data.get('flood_history') or ()) if isinstance(r, dict)]
    if flood_hist:
        fh_items = []
        for fh in flood_hist[:5]:
            ts_val = fh.get('last_alert_at') or fh.get('active_since') or fh.get('updated_at')
            ts_html = _iso_or_epoch_stamp(ts_val)
            row_txt = i18n.t(
                'portal.learning.flood_history_row',
                peak=int(fh.get('peak_distinct_15m') or 0),
                p95=float(fh.get('baseline_p95') or 0.0),
                suppressed=int(fh.get('suppressed_count') or 0),
            )
            mb_html = dp.label(fh['mailbox']) if fh.get('mailbox') else ''
            fh_items.append(
                f'<li><div class="row"><span><strong>{mb_html}</strong> · {escape(row_txt)}</span>'
                f'<span class="row-meta">{ts_html}</span></div></li>'
            )
        content.append(
            f'<details class="panel-drawer" id="flood-history-learn">'
            f'<summary><span>{escape(i18n.t("portal.learning.flood_history_heading"))} ({len(fh_items)})</span></summary>'
            f'<div class="panel-drawer-body"><ul class="rows">{"".join(fh_items)}</ul></div></details>'
        )

    # Secondary 5: Sender Infrastructure & Organization Domain Style Profiles (folded)
    infra = data.get('infra') or []
    if infra:
        i_rows = []
        for r in infra:
            dkims = ', '.join(r.get('dkim_domains') or ()) or '—'
            langs = ', '.join((r.get('langs') or ())) or '—'
            i_rows.append(
                f'<tr><td><strong>{escape(r.get("registrable_domain") or "-")}</strong> '
                f'<small>({dp.label(r["mailbox"])})</small></td>'
                f'<td>{escape(dkims)}</td><td>{escape(langs)}</td>'
                f'<td>{int(r.get("observations") or 0)}×</td></tr>'
            )
        content.append(
            f'<details class="panel-drawer" id="infra-org">'
            f'<summary><span>{escape(i18n.t("portal.learning.infra_drawer", n=len(i_rows)))}</span></summary>'
            f'<div class="panel-drawer-body"><p class="muted">{escape(i18n.t("portal.learning.infra_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.learning.col.domain"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.dkim"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.langs"))}</th>'
            f'<th>{escape(i18n.t("portal.learning.col.obs"))}</th>'
            '</tr></thead><tbody>' + ''.join(i_rows) + '</tbody></table></div></div></details>'
        )

    dsp_rows_data = [r for r in (data.get('domain_style_profiles') or ()) if isinstance(r, dict)]
    dsp_rows_html: list[str] = []
    for drow in dsp_rows_data:
        links_list = [str(x) for x in (drow.get('typical_link_domains') or ()) if x][:4]
        links_cell = ' '.join(f'<span class="chip">{escape(x)}</span>' for x in links_list) or '<span class="muted">—</span>'
        att_list = [str(x) for x in (drow.get('typical_attach_types') or ()) if x][:4]
        att_cell = escape(', '.join(att_list)) if att_list else '—'
        mf_items = _sorted_count_items(drow.get('mailer_families'), limit=3)
        dkim_sels = [str(x) for x in (drow.get('dkim_selectors') or ()) if x][:3]
        md_parts = [f'<span class="chip">{escape(k)}</span>' for k, _ in mf_items]
        md_parts.extend(f'<code>{escape(s)}</code>' for s in dkim_sels)
        md_cell = ' '.join(md_parts) or '<span class="muted">—</span>'
        ask_items = _sorted_count_items(drow.get('ask_counts'), limit=3)
        ask_cell = ' '.join(
            f'<span class="chip">{escape(str(i18n.lookup("EXPLAIN_ASKS", k, k)))} ({int(round(v))})</span>'
            for k, v in ask_items
        ) or '<span class="muted">—</span>'
        mb_sub = f'<br><small>({dp.label(drow["mailbox"])})</small>' if drow.get('mailbox') else ''
        dsp_rows_html.append(
            f'<tr><td><strong>{escape(str(drow.get("registrable_domain") or "-"))}</strong>{mb_sub}</td>'
            f'<td>{links_cell}</td><td>{att_cell}</td><td>{md_cell}</td><td>{ask_cell}</td>'
            f'<td>{int(drow.get("sample_n") or 0)}×</td></tr>'
        )
    dsp_body = (
        '<div class="table-wrap"><table><thead><tr>'
        f'<th>{escape(i18n.t("portal.learning.col.domain"))}</th>'
        f'<th>{escape(i18n.t("portal.learning.col.links"))}</th>'
        f'<th>{escape(i18n.t("portal.learning.col.attachments"))}</th>'
        f'<th>{escape(i18n.t("portal.learning.col.mailers_dkim"))}</th>'
        f'<th>{escape(i18n.t("portal.learning.col.asks"))}</th>'
        f'<th>{escape(i18n.t("portal.learning.col.samples"))}</th>'
        '</tr></thead><tbody>' + ''.join(dsp_rows_html) + '</tbody></table></div>'
        if dsp_rows_html else f'<p class="muted">{escape(i18n.t("portal.learning.domain_styles_empty"))}</p>'
    )
    content.append(
        f'<details class="panel-drawer">'
        f'<summary><span>{escape(i18n.t("portal.learning.domain_styles_drawer", n=len(dsp_rows_html)))}</span></summary>'
        f'<div class="panel-drawer-body"><p class="muted">{escape(i18n.t("portal.learning.domain_styles_note"))}</p>{dsp_body}</div>'
        f'</details>'
    )

    # Secondary 6: Personal & Public Tactic Memory + Community Detection Packs (all folded at bottom)
    p_items = []
    for t in p_tac:
        tone = 'risk' if t.get('label') == 'scam' else 'ok'
        lbl = i18n.t('portal.learning.tactic_scam') if t.get('label') == 'scam' else i18n.t('portal.learning.tactic_fp')
        p_items.append(
            f'<li><div class="row"><span>{dp._badge(lbl, tone)} <small>{dp.label(t["mailbox"])} · {escape(str(t.get("source_kind") or ""))}</small></span>'
            f'<div class="row-sub">{escape(str(t.get("tactic_summary") or ""))}</div></div></li>'
        )
    content.append(
        f'<details class="panel-drawer" id="memory">'
        f'<summary><span>{escape(i18n.t("portal.learning.personal_memory"))} ({len(p_items)})</span></summary>'
        f'<div class="panel-drawer-body">'
        + ('<ul class="rows">' + ''.join(p_items) + '</ul>' if p_items else f'<p class="muted">{escape(i18n.t("portal.learning.personal_empty"))}</p>')
        + '</div></details>'
    )

    if pub_tac:
        pub_items = [
            f'<li><div class="row"><span>{dp._badge(t.get("lang", "").upper(), "info")} '
            f'<strong>{escape(t.get("tactic_key") or "")}</strong> '
            f'<small>({escape(t.get("category") or "")})</small></span>'
            f'<div class="row-sub">{escape(t.get("tactic_summary") or "")}</div></div></li>'
            for t in pub_tac
        ]
        content.append(
            f'<details class="panel-drawer"><summary><span>{escape(i18n.t("portal.learning.public_summary", n=len(pub_tac)))}</span></summary>'
            '<div class="panel-drawer-body"><ul class="rows">' + ''.join(pub_items) + '</ul></div></details>'
        )

    packs = data.get('detection_packs') or {}
    if packs.get('saas_count') or packs.get('tactic_count'):
        saas_cat_items = []
        for cat, doms in sorted((packs.get('saas_by_category') or {}).items()):
            chips = ' '.join(f'<span class="chip">{escape(d)}</span>' for d in doms[:12])
            extra = f' <span class="muted">+{len(doms) - 12}</span>' if len(doms) > 12 else ''
            saas_cat_items.append(
                f'<li><div class="row"><span><strong>{escape(cat)}</strong> <small>({len(doms)})</small></span>'
                f'<div class="row-sub">{chips}{extra}</div></div></li>'
            )
        rule_items = [
            f'<li><div class="row"><span>{dp._badge(str(r.get("lang") or "").upper(), "info")} '
            f'<strong>{escape(str(r.get("id") or ""))}</strong> '
            f'<small>({escape(str(r.get("category") or ""))} · {escape(str(r.get("severity") or "soft"))})</small></span>'
            f'<div class="row-sub">{escape(str(r.get("description") or ""))}</div></div></li>'
            for r in (packs.get('tactic_rules') or ())
        ]
        content.append(
            f'<details class="panel-drawer"><summary><span>{escape(i18n.t("portal.learning.packs_summary", saas=int(packs.get("saas_count") or 0), rules=int(packs.get("tactic_count") or 0)))}</span></summary>'
            '<div class="panel-drawer-body">'
            + (f'<h3>{escape(i18n.t("portal.learning.packs_saas_heading"))}</h3><ul class="rows">{"".join(saas_cat_items)}</ul>' if saas_cat_items else '')
            + (f'<h3>{escape(i18n.t("portal.learning.packs_rules_heading"))}</h3><ul class="rows">{"".join(rule_items)}</ul>' if rule_items else '')
            + '</div></details>'
        )

    return dp.page(
        i18n.t('portal.learning.title'),
        ''.join(content),
        wide=True,
        selected=selected,
        active_tab='leren',
        labels=labels,
    )


def statistics(data: dict, labels, selected: str, *, period_days: int | None = None) -> str:
    from . import i18n, portal_charts, portal_read
    win_days = 7 if (period_days == 7 or (period_days is None and data.get('period_days') == 7)) else 30
    content: list[str] = []
    v7 = data.get('verdicts_7d') or {}
    v30 = data.get('verdicts_30d') or {}
    d7 = data.get('decisions_7d') or {}
    d30 = data.get('decisions_30d') or d7
    mem = data.get('memory') or {}
    rdap = data.get('rdap') or {}
    cb = data.get('clawbacks_30d') or {}
    inv = data.get('investigator') or {}
    sw = data.get('sent_watch') or {}
    sw_tot = sw.get('totals_30d') or {}
    conv = data.get('conversation_summary') or {}
    tel = data.get('telemetry') or {}
    packs = data.get('detection_packs') or {}

    v_win = v7 if win_days == 7 else (v30 if v30.get('total') or not v7.get('total') else v7)
    d_win = d7 if win_days == 7 else d30
    inv_total_win = int(inv.get('total_7d' if win_days == 7 else 'total_30d') or 0)
    inv_cleared_win = int(inv.get('cleared_7d' if win_days == 7 else 'cleared_30d') or 0)
    inv_upgraded_win = int(inv.get('upgraded_7d' if win_days == 7 else 'upgraded_30d') or 0)
    inv_rate_win = float(
        (inv.get('rate_7d_pct') or 0.0) if win_days == 7
        else (inv.get('rate_30d_pct') if inv.get('rate_30d_pct') is not None else (inv.get('rate_7d_pct') or 0.0))
    )
    by_out_win = (
        (inv.get('by_outcome_7d') or {})
        if win_days == 7 and inv.get('by_outcome_7d')
        else (inv.get('by_outcome_30d') or {})
    )
    if win_days == 30 and inv_cleared_win == 0 and inv_upgraded_win == 0 and by_out_win:
        inv_cleared_win = sum(int(by_out_win.get(k) or 0) for k in ('soft_clear', 'iban_verified_clear', 'iban_observed_clear'))
        inv_upgraded_win = int(by_out_win.get('upgrade') or 0)

    # Top bar: 7d / 30d period switch + compact jump nav
    p7_href = dp._url('/', weergave='statistiek', mailbox=selected, periode='7d')
    p30_href = dp._url('/', weergave='statistiek', mailbox=selected, periode='30d')
    period_nav = (
        f'<nav class="period-toggle" aria-label="{escape(i18n.t("portal.stats.period.aria"))}">'
        f'<a href="{p7_href}"{" aria-current=\"true\"" if win_days == 7 else ""}>{escape(i18n.t("portal.stats.period.7d"))}</a>'
        f'<a href="{p30_href}"{" aria-current=\"true\"" if win_days == 30 else ""}>{escape(i18n.t("portal.stats.period.30d"))}</a>'
        '</nav>'
    )
    jump_nav = (
        f'<nav class="jump-nav" aria-label="{escape(i18n.t("portal.nav.jump_aria"))}">'
        f'<a href="#flow">{escape(i18n.t("portal.stats.jump.flow"))}</a>'
        f'<a href="#activity">{escape(i18n.t("portal.stats.jump.activity"))}</a>'
        f'<a href="#details">{escape(i18n.t("portal.stats.jump.details"))}</a>'
        f'<a href="#signals">{escape(i18n.t("portal.stats.jump.signals"))}</a>'
        f'<a href="#feeds">{escape(i18n.t("portal.stats.jump.feeds"))}</a>'
        '</nav>'
    )
    content.append(f'<div class="period-bar">{period_nav}{jump_nav}</div>')

    # 1. Unified 4-tile Key KPI Strip (unfolded)
    dec_sub = i18n.t(
        'portal.stats.tile.decisions_sub',
        scam=int(d_win.get('scam') or 0),
        valid=int(d_win.get('valid') or 0),
        self=int(d_win.get('self') or 0),
    )
    inv_rate_sub = i18n.t('portal.stats.tile.investigator_sub', pct=f'{inv_rate_win:.1f}')
    tiles = [
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stats.tile.mails"))}</strong><span class="metric">{int(v7.get("total") or 0)} / {int(v30.get("total") or 0)}</span><small>{escape(i18n.t("portal.stats.tile.mails_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stats.tile.investigator"))}</strong><span class="metric">{inv_total_win}</span><small>{escape(inv_rate_sub)}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stats.tile.inv_outcomes"))}</strong><span class="metric">{inv_cleared_win} / {inv_upgraded_win}</span><small>{escape(i18n.t("portal.stats.tile.inv_outcomes_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.stats.tile.decisions"))}</strong><span class="metric">{int(d_win.get("total") or 0)}</span><small>{escape(dec_sub)}</small></div>',
    ]
    content.append('<div class="status-grid" id="kpis">' + ''.join(tiles) + '</div>')

    # 2. Mail & Decision Flow Diagram (Sankey-style inline SVG, unfolded)
    flow_data = data.get('flow')
    if not isinstance(flow_data, dict) or not flow_data.get('total'):
        bv_f = v_win.get('by_verdict') or {}
        flow_data = {
            'total': int(v_win.get('total') or 0),
            'triage': {
                'safe': int(bv_f.get('safe') or 0),
                'review': int(bv_f.get('review') or 0),
                'suspicious': int(bv_f.get('suspicious') or 0),
                'phishing': int(bv_f.get('phishing') or 0),
                'other': int(bv_f.get('overig') or 0),
            },
            'investigator': {
                'cleared': inv_cleared_win,
                'held': int(by_out_win.get('keep_human') or 0) + int(by_out_win.get('no_change') or 0),
                'upgraded': inv_upgraded_win,
                'other': max(0, inv_total_win - inv_cleared_win - inv_upgraded_win - int(by_out_win.get('keep_human') or 0) - int(by_out_win.get('no_change') or 0)),
                'total': inv_total_win,
            },
            'decisions': {
                'scam': int(d_win.get('scam') or 0),
                'valid': int(d_win.get('valid') or 0),
                'self': int(d_win.get('self') or 0),
                'open': 0,
            },
        }
    flow_svg = portal_charts.render_mail_flow_svg(flow_data, period_days=win_days)
    content.append(
        f'<section class="panel" id="flow" aria-labelledby="stats-flow-heading">'
        f'<div class="section-head"><h2 id="stats-flow-heading">{escape(i18n.t("portal.stats.flow.heading", days=win_days))}</h2>'
        f'<span class="row-meta">{escape(i18n.t("portal.stats.flow.note"))}</span></div>'
        f'{flow_svg}</section>'
    )

    # 3. Primary Visual Row (unfolded): Daily Stacked Mail Activity + Verdicts & AI Investigator Outcomes
    daily_svg = portal_charts.render_daily_trend_svg(data.get('daily_series') or [], period_days=win_days)
    trend_panel = (
        f'<section class="panel" aria-labelledby="stats-daily-heading">'
        f'<h2 id="stats-daily-heading">{escape(i18n.t("portal.stats.trend.heading", days=win_days))}</h2>'
        f'{daily_svg}</section>'
    )

    bv_win = v_win.get('by_verdict') or {}
    tot_win = max(1, int(v_win.get('total') or 0))
    v_rows = []
    for k in ('safe', 'review', 'suspicious', 'phishing', 'overig'):
        n = int(bv_win.get(k) or 0)
        if n == 0 and k == 'overig':
            continue
        lbl, tone = i18n.lookup('VERDICT_META', k, VERDICT_META[k])
        pct = 100.0 * n / tot_win if v_win.get('total') else 0.0
        v_rows.append(
            f'<tr><td>{dp._badge(lbl, tone)}</td><td><strong>{n}</strong> ({pct:.1f}%)</td>'
            f'<td class="col-bar-45">{_bar(pct, tone)}</td></tr>'
        )
    by_out_disp = by_out_win or (inv.get('by_outcome_30d') or {})
    inv_tot_disp = sum(int(v or 0) for v in by_out_disp.values())
    ob = inv.get('outbox_30d') or {}
    rec_f = inv.get('iban_receipts') or {}
    inv_compact_html = ''
    if inv_tot_disp > 0:
        out_rows = []
        for oc, n in sorted(by_out_disp.items(), key=lambda kv: (-int(kv[1]), kv[0])):
            pct = 100.0 * int(n) / max(1, inv_tot_disp)
            meta = i18n.lookup('INVESTIGATOR_OUTCOME_META', oc)
            tone = meta[1] if meta else 'info'
            out_rows.append(
                f'<tr><td>{_outcome_badge(oc)}</td><td><strong>{int(n)}</strong> ({pct:.1f}%)</td>'
                f'<td class="col-bar-42">{_bar(pct, tone)}</td></tr>'
            )
        inv_meta_line = i18n.t(
            'portal.stats.inv_meta',
            latency_ms=int(inv.get('avg_latency_ms') or 0),
            tools=f'{float(inv.get("avg_tools") or 0.0):.1f}',
            applied=int(ob.get('applied') or 0),
            skipped=int(ob.get('skipped') or 0),
            queued=int(ob.get('queued') or 0),
        )
        inv_compact_html = (
            f'<h3>{escape(i18n.t("portal.stats.inv_heading"))}</h3>'
            f'<div class="table-wrap"><table><thead><tr><th>{escape(i18n.t("portal.stats.col.outcome"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.count"))}</th><th>{escape(i18n.t("portal.stats.col.share"))}</th></tr></thead>'
            f'<tbody>{"".join(out_rows)}</tbody></table></div>'
            f'<p class="muted mt-md">{escape(inv_meta_line)}</p>'
        )
    else:
        inv_compact_html = f'<h3>{escape(i18n.t("portal.stats.inv_heading"))}</h3><p class="muted">{escape(i18n.t("portal.stats.inv_empty"))}</p>'

    breakdown_panel = (
        f'<section class="panel" aria-labelledby="stats-verdicts-heading">'
        f'<h2 id="stats-verdicts-heading">{escape(i18n.t("portal.stats.verdict_window_heading", days=win_days))}</h2>'
        f'<div class="table-wrap"><table><thead><tr><th>{escape(i18n.t("portal.stats.col.verdict"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.col.count"))}</th><th>{escape(i18n.t("portal.stats.col.share"))}</th></tr></thead>'
        f'<tbody>{"".join(v_rows)}</tbody></table></div>'
        f'{inv_compact_html}</section>'
    )
    content.append(f'<div class="two-col" id="activity">{trend_panel}{breakdown_panel}</div>')

    # =========================================================================
    # Secondary Operational Metrics, Diagnostics & Reference Tables (folded by default)
    # =========================================================================
    content.append(f'<h2 class="section-group-head" id="details">{escape(i18n.t("portal.stats.group.secondary"))}</h2>')

    # Secondary 1: AI Investigator Gate Triggers, Outbox & IBAN Receipts
    gate_list = inv.get('top_gate_reasons_30d') or []
    if gate_list:
        g_max = max(1, max(int(g['count']) for g in gate_list))
        g_rows = [
            f'<tr><td><span class="chip">{escape(str(g["reason"]))}</span></td>'
            f'<td><strong>{int(g["count"])}</strong></td>'
            f'<td class="col-bar-40">{_bar(100.0 * int(g["count"]) / g_max, "info")}</td></tr>'
            for g in gate_list
        ]
        gate_body = (
            f'<div class="table-wrap"><table><thead><tr><th>{escape(i18n.t("portal.stats.col.gate_reason"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.count"))}</th><th>{escape(i18n.t("portal.stats.col.share"))}</th></tr></thead>'
            f'<tbody>{"".join(g_rows)}</tbody></table></div>'
        )
    else:
        gate_body = f'<p class="muted">{escape(i18n.t("portal.stats.inv_empty"))}</p>'
    receipts_line = ''
    if any(int(rec_f.get(k) or 0) > 0 for k in ('pending', 'anchored', 'dismissed', 'flagged')):
        receipts_line = (
            f'<p class="muted mt-md">{escape(i18n.t("portal.stats.inv_receipts_funnel", pending=int(rec_f.get("pending") or 0), anchored=int(rec_f.get("anchored") or 0), dismissed=int(rec_f.get("dismissed") or 0), flagged=int(rec_f.get("flagged") or 0)))}</p>'
        )
    mem_rdap_line = (
        f'<p class="muted mt-sm">'
        f'<strong>{escape(i18n.t("portal.stats.tile.memory"))}:</strong> {int(mem.get("personal") or 0)} + {int(mem.get("public") or 0)}'
        f' · <strong>{escape(i18n.t("portal.stats.tile.rdap"))}:</strong> {int(rdap.get("young") or 0)} · {int(cb.get("applied") or 0)}'
        '</p>'
    )
    content.append(
        f'<details class="panel-drawer" id="investigator">'
        f'<summary><span>{escape(i18n.t("portal.stats.drawer.gates", n=len(gate_list)))}</span></summary>'
        f'<div class="panel-drawer-body"><p class="muted">{escape(i18n.t("portal.stats.inv_note"))}</p>'
        f'{gate_body}{receipts_line}{mem_rdap_line}</div></details>'
    )

    # Secondary 2: Outbound Sent Watch & Behavior Readiness (auto-open if any Sent Watch alert)
    sw_status = sw.get('status') or []
    sw_alerts = sw.get('recent_alerts') or []
    sw_alert_total = int(sw_tot.get('total') or 0)
    sw_body_parts = []
    if sw_status:
        sw_rows = []
        for s in sw_status:
            polled = dp.stamp(s['last_polled_at']) if s.get('last_polled_at') else '—'
            al_n = int(s.get('alerts_30d') or 0)
            al_badge = dp._badge(str(al_n), 'risk' if al_n > 0 else 'ok')
            base_txt = i18n.t(
                'portal.stats.sent_watch_rate',
                msgs=float(s.get('hourly_msg_avg_7d') or 0.0),
                recips=float(s.get('hourly_recip_avg_7d') or 0.0),
            )
            sw_rows.append(
                f'<tr><td><strong>{dp.label(s["mailbox"])}</strong><br><small>{escape(str(s.get("sent_folder") or "Sent"))}</small></td>'
                f'<td>{escape(base_txt)}</td>'
                f'<td>{int(s.get("events_7d") or 0)} / {int(s.get("events_30d") or 0)}</td>'
                f'<td>{al_badge}</td><td>{polled}</td></tr>'
            )
        sw_body_parts.append(
            f'<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.stats.col.mailbox"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.baseline"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.sent_events"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.alerts"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.last_poll"))}</th>'
            f'</tr></thead><tbody>{"".join(sw_rows)}</tbody></table></div>'
        )
    else:
        sw_body_parts.append(f'<p class="muted">{escape(i18n.t("portal.stats.sent_watch_empty"))}</p>')
    if sw_alerts:
        al_items = []
        for a in sw_alerts[:5]:
            when_html = dp.stamp(a['created_at']) if a.get('created_at') else '—'
            al_items.append(
                f'<li><div class="row"><span>{_sent_watch_badge(a.get("alert_kind"))} '
                f'<bdi>{escape(str(a.get("summary") or ""))}</bdi></span>'
                f'<span class="row-meta">{dp.label(a["mailbox"])} · {when_html}</span></div></li>'
            )
        sw_body_parts.append(
            f'<h4>{escape(i18n.t("portal.stats.sent_watch_recent"))}</h4>'
            f'<ul class="rows">{"".join(al_items)}</ul>'
        )

    beh_rows = []
    for b in (data.get('behavior') or ()):
        bt = int(b.get('bound_transitions') or 0)
        pct = min(100.0, 100.0 * bt / 20.0)
        st = dp._badge(i18n.t('portal.stats.ready'), 'ok') if (b.get('active') and b.get('archive_qualified') and bt >= 20) else dp._badge(f'{bt}/20', 'info')
        beh_rows.append(
            f'<tr><td><strong>{dp.label(b["mailbox"])}</strong></td>'
            f'<td>{st}<br><small>{escape(i18n.t("portal.stats.behavior_counts", junk=int(b.get("junk_transitions") or 0), archive=int(b.get("archive_kept") or 0)))}</small></td>'
            f'<td class="col-bar-42">{_bar(pct, "ok" if bt >= 20 else "")}</td></tr>'
        )
    beh_html = (
        f'<div class="table-wrap"><table><thead><tr><th>{escape(i18n.t("portal.stats.col.mailbox"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.col.progress"))}</th><th>{escape(i18n.t("portal.stats.col.meter"))}</th></tr></thead>'
        f'<tbody>{"".join(beh_rows)}</tbody></table></div>'
        if beh_rows else f'<p class="muted">{escape(i18n.t("portal.stats.behavior_empty"))}</p>'
    )
    sw_meta_badge = dp._badge(str(sw_alert_total), 'risk') if sw_alert_total > 0 else ''
    content.append(
        f'<details class="panel-drawer"{" open" if sw_alert_total > 0 else ""}>'
        f'<summary><span>{escape(i18n.t("portal.stats.drawer.sent_watch_behavior"))}</span>'
        f'<span class="drawer-meta">{sw_meta_badge}</span></summary>'
        f'<div class="panel-drawer-body"><div class="drawer-sub-grid">'
        f'<div class="drawer-sub-block"><h3>{escape(i18n.t("portal.stats.sent_watch_heading"))}</h3>'
        f'<p class="muted">{escape(i18n.t("portal.stats.sent_watch_note"))}</p>{"".join(sw_body_parts)}</div>'
        f'<div class="drawer-sub-block"><h3>{escape(i18n.t("portal.stats.behavior_heading"))}</h3>'
        f'<p class="muted">{escape(i18n.t("portal.stats.behavior_note"))}</p>{beh_html}</div>'
        '</div></div></details>'
    )

    # Secondary 3: Conversation Identity Maturity & Historical Backfill
    mat_counts = conv.get('maturity_counts') or {}
    mat_tot = max(1, int(conv.get('contacts_total') or 0))
    mat_rows = []
    for tier in portal_read.MATURITY_TIER_ORDER:
        n = int(mat_counts.get(tier, 0))
        if n == 0 and not mat_counts:
            continue
        pct = 100.0 * n / mat_tot if conv.get('contacts_total') else 0.0
        meta = i18n.lookup('MATURITY_META', tier)
        tone = meta[1] if meta else 'info'
        mat_rows.append(
            f'<tr><td>{_maturity_badge(tier)}</td><td><strong>{n}</strong> ({pct:.1f}%)</td>'
            f'<td class="col-bar-42">{_bar(pct, tone)}</td></tr>'
        )
    bf_list = data.get('backfill') or []
    bf_chips = ' '.join(
        f'{_backfill_badge(bf.get("status"))} <small>{dp.label(bf["mailbox"])} {escape(str(bf.get("folder") or ""))} ({int(bf.get("processed_n") or 0)})</small>'
        for bf in bf_list[:6]
    )
    mat_body = (
        f'<div class="table-wrap"><table><thead><tr><th>{escape(i18n.t("portal.stats.col.tier"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.col.count"))}</th><th>{escape(i18n.t("portal.stats.col.share"))}</th></tr></thead>'
        f'<tbody>{"".join(mat_rows)}</tbody></table></div>'
        if mat_rows else f'<p class="muted">{escape(i18n.t("portal.stats.maturity_empty"))}</p>'
    ) + (f'<p class="chip-row-sm">{bf_chips}</p>' if bf_chips else '')
    content.append(
        f'<details class="panel-drawer">'
        f'<summary><span>{escape(i18n.t("portal.stats.drawer.maturity", n=int(conv.get("contacts_total") or 0)))}</span></summary>'
        f'<div class="panel-drawer-body">{mat_body}</div></details>'
    )

    # Secondary 4: Domain Intel, Web Verification, A2A, OCR & Analysis Diagnostics (#telemetry)
    cache = tel.get('cache') or {}
    quotas = tel.get('quotas') or {}
    a2a_agents = tel.get('a2a_agents') or []
    ocr = tel.get('ocr_30d') or {}
    passive_line = i18n.t(
        'portal.stats.intel_passive_line',
        cached=int(cache.get('passive_cached') or 0),
        no_dmarc=int(cache.get('passive_missing_dmarc') or 0),
        no_spf=int(cache.get('passive_missing_spf') or 0),
        ct_young=int(cache.get('passive_ct_young') or 0),
        today=int(quotas.get('passive_today') or 0),
        week=int(quotas.get('passive_7d') or 0),
    )
    web_line = i18n.t(
        'portal.stats.intel_web_line',
        cached=int(cache.get('web_cached') or 0),
        verified=int(cache.get('web_iban_verified') or 0),
        today=int(quotas.get('web_today') or 0),
        week=int(quotas.get('web_7d') or 0),
    )
    a2a_line = i18n.t(
        'portal.stats.intel_a2a_line',
        today=int(quotas.get('a2a_today') or 0),
        week=int(quotas.get('a2a_7d') or 0),
    )
    ocr_line = i18n.t(
        'portal.stats.intel_ocr_line',
        scanned=int(ocr.get('scanned') or 0),
        clean=int(ocr.get('clean') or 0),
        link_hits=int(ocr.get('link_hits') or 0),
        lookalike_hits=int(ocr.get('lookalike_hits') or 0),
    )
    ocr_gaps = ''
    if 'timed_out' in ocr or 'budget_exceeded' in ocr:
        counts = i18n.t(
            'diagnostics.stats.ocr_gaps', timed_out=int(ocr.get('timed_out') or 0),
            budget_exceeded=int(ocr.get('budget_exceeded') or 0),
        )
        ocr_gaps = f'<li><div class="row"><span>{escape(counts)}</span></div></li>'
    a2a_html = ''
    if a2a_agents:
        a2a_rows = [
            f'<tr><td><strong>{escape(str(a.get("agent_name") or "-"))}</strong> <small>({dp.label(a["mailbox"])})</small></td>'
            f'<td>{int(a.get("calls_today") or 0)} / {int(a.get("calls_7d") or 0)}</td></tr>'
            for a in a2a_agents
        ]
        a2a_html = (
            f'<div class="table-wrap mt-sm"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.stats.col.agent"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.calls"))}</th></tr></thead>'
            f'<tbody>{"".join(a2a_rows)}</tbody></table></div>'
        )
    diag_html = diagnostics_pages.statistics(tel['analysis']) if isinstance(tel.get('analysis'), dict) else ''
    content.append(
        f'<details class="panel-drawer" id="telemetry">'
        f'<summary><span>{escape(i18n.t("portal.stats.intel_heading"))}</span></summary>'
        f'<div class="panel-drawer-body">'
        f'<ul class="rows">'
        f'<li><div class="row"><span>{escape(passive_line)}</span></div></li>'
        f'<li><div class="row"><span>{escape(web_line)}</span></div></li>'
        f'<li><div class="row"><span>{escape(a2a_line)}</span></div></li>'
        f'<li><div class="row"><span>{escape(ocr_line)}</span></div></li>'
        f'{ocr_gaps}</ul>{a2a_html}{diag_html}</div></details>'
    )

    # Secondary 5: Recent Email-Bombing Floods (only when non-empty; auto-open because urgent)
    flood_hist = [r for r in (data.get('flood_history') or ()) if isinstance(r, dict)]
    if flood_hist:
        fh_rows = []
        for fh in flood_hist[:10]:
            ts_val = fh.get('last_alert_at') or fh.get('active_since') or fh.get('updated_at')
            mb_cell = dp.label(fh['mailbox']) if fh.get('mailbox') else '—'
            fh_rows.append(
                f'<tr><td><strong>{mb_cell}</strong></td>'
                f'<td>{_iso_or_epoch_stamp(ts_val)}</td>'
                f'<td>{int(fh.get("peak_distinct_15m") or 0)}</td>'
                f'<td>{float(fh.get("baseline_p95") or 0.0):.1f}</td>'
                f'<td>{int(fh.get("suppressed_count") or 0)}</td></tr>'
            )
        content.append(
            f'<details class="panel-drawer" open>'
            f'<summary><span>{escape(i18n.t("portal.stats.flood_history_heading"))}</span>'
            f'<span class="drawer-meta">{dp._badge(str(len(flood_hist)), "warn")}</span></summary>'
            f'<div class="panel-drawer-body"><p class="muted">{escape(i18n.t("portal.stats.flood_history_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.stats.col.mailbox"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.last_alert"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.peak_15m"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.baseline_p95"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.suppressed"))}</th>'
            '</tr></thead><tbody>' + ''.join(fh_rows) + '</tbody></table></div></div></details>'
        )

    # Secondary 6: All Signal Detections (30d) & Signal Precision vs Human Decisions (30d)
    sig_all = data.get('signals_all_30d') or {}
    if sig_all:
        sa_max = max(1, max(int(v['total']) for v in sig_all.values()))
        sa_rows = []
        for tag, st in sorted(sig_all.items(), key=lambda kv: (-int(kv[1]['total']), kv[0])):
            tot = int(st['total'])
            fl = int(st['flagged'])
            sig_lbl = i18n.lookup('SIGNAL_LABELS', tag, SIGNAL_LABELS.get(tag, tag))
            pct = 100.0 * tot / sa_max
            sa_rows.append(
                f'<tr><td><strong>{escape(sig_lbl)}</strong> <small><code>{escape(tag)}</code></small></td>'
                f'<td>{tot}</td><td>{fl}</td>'
                f'<td class="col-bar-32">{_bar(pct, "warn" if fl else "info")}</td></tr>'
            )
        sa_body = (
            f'<p class="muted">{escape(i18n.t("portal.stats.signal_all_note"))}</p>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.stats.col.signal"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.detections"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.flagged_hits"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.share"))}</th>'
            '</tr></thead><tbody>' + ''.join(sa_rows) + '</tbody></table></div>'
        )
    else:
        sa_body = f'<p class="muted">{escape(i18n.t("portal.stats.signal_all_empty"))}</p>'
    content.append(
        f'<details class="panel-drawer" id="signals">'
        f'<summary><span>{escape(i18n.t("portal.stats.signal_all_drawer", n=len(sig_all)))}</span></summary>'
        f'<div class="panel-drawer-body">{sa_body}</div></details>'
    )

    sig30 = data.get('signals_30d') or {}
    if sig30:
        s_rows = []
        for tag, st in sorted(sig30.items(), key=lambda kv: (-int(kv[1]['total']), kv[0])):
            tot = int(st['total'])
            sc = int(st['scam'])
            val = int(st['valid'])
            prec = (100.0 * sc / tot) if tot else 0.0
            sig_lbl = i18n.lookup('SIGNAL_LABELS', tag, SIGNAL_LABELS.get(tag, tag))
            s_rows.append(
                f'<tr><td><strong>{escape(sig_lbl)}</strong></td>'
                f'<td>{tot}</td><td>{sc}</td><td>{val}</td>'
                f'<td class="col-bar-32">{_bar(prec, "ok" if prec >= 50 else "warn")}</td></tr>'
            )
        s_body = (
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("portal.stats.col.signal"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.reviewed"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.confirmed_scam"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.legitimate"))}</th>'
            f'<th>{escape(i18n.t("portal.stats.col.scam_share"))}</th>'
            '</tr></thead><tbody>' + ''.join(s_rows) + '</tbody></table></div>'
        )
    else:
        s_body = f'<p class="muted">{escape(i18n.t("portal.stats.signal_empty"))}</p>'
    content.append(
        f'<details class="panel-drawer">'
        f'<summary><span>{escape(i18n.t("portal.stats.signal_drawer", n=len(sig30)))}</span></summary>'
        f'<div class="panel-drawer-body">{s_body}</div></details>'
    )

    # Secondary 7: Threat Feeds & Detection Packs (auto-open if any feed is degraded/expired/error)
    feeds = data.get('feeds') or []
    f_rows = []
    feed_unhealthy = False
    for f in feeds:
        state = str(f.get('state') or '').strip().lower()
        if state == 'fresh':
            badge = dp._badge(i18n.t("portal.stats.feed_ok"), "ok")
        elif state == 'failing_usable':
            badge = dp._badge(i18n.t("portal.stats.feed_degraded"), "warn")
            feed_unhealthy = True
        elif state == 'expired':
            badge = dp._badge(i18n.t("portal.stats.feed_expired"), "risk")
            feed_unhealthy = True
        elif state == 'never_synced':
            badge = dp._badge(i18n.t("portal.stats.feed_never_synced"), "warn")
            feed_unhealthy = True
        elif state == 'disabled':
            badge = dp._badge(i18n.t("portal.stats.feed_disabled"), "info")
        else:
            ok = f.get('status') == 'ok'
            if not ok:
                feed_unhealthy = True
            badge = dp._badge(i18n.t("portal.stats.feed_ok") if ok else i18n.t("portal.stats.feed_err"), "ok" if ok else "risk")
        synced = dp.stamp(f['synced_at']) if f.get('synced_at') else '—'
        feed_lbl = i18n.lookup('FEED_LABELS', f['feed'], FEED_LABELS.get(f['feed'], f['feed']))
        count_fmt = f'{int(f.get("item_count") or 0):,}'
        if i18n.active_language() in ('nl', 'de'):
            count_fmt = count_fmt.replace(',', '.')
        elif i18n.active_language() == 'fr':
            count_fmt = count_fmt.replace(',', '\u202f')
        f_rows.append(
            f'<tr><td><strong>{escape(feed_lbl)}</strong></td>'
            f'<td>{badge}</td>'
            f'<td>{count_fmt}</td><td>{synced}</td></tr>'
        )
    if packs.get('saas_count'):
        f_rows.append(
            f'<tr><td><strong>{escape(i18n.t("portal.stats.packs_row_saas"))}</strong></td>'
            f'<td>{dp._badge(i18n.t("portal.stats.pack_loaded"), "ok")}</td>'
            f'<td>{int(packs["saas_count"])}</td><td>—</td></tr>'
        )
    if packs.get('tactic_count'):
        f_rows.append(
            f'<tr><td><strong>{escape(i18n.t("portal.stats.packs_row_tactics"))}</strong></td>'
            f'<td>{dp._badge(i18n.t("portal.stats.pack_loaded"), "ok")}</td>'
            f'<td>{int(packs["tactic_count"])}</td><td>—</td></tr>'
        )
    f_body = (
        f'<p class="muted">{escape(i18n.t("portal.stats.feeds_note"))}</p>'
        + (f'<div class="table-wrap"><table><thead><tr><th>{escape(i18n.t("portal.stats.col.source"))}</th>'
           f'<th>{escape(i18n.t("portal.stats.col.status"))}</th><th>{escape(i18n.t("portal.stats.col.items"))}</th>'
           f'<th>{escape(i18n.t("portal.stats.col.updated"))}</th></tr></thead>'
           f'<tbody>{"".join(f_rows)}</tbody></table></div>'
           if f_rows else f'<p class="muted">{escape(i18n.t("portal.stats.feeds_empty"))}</p>')
    )
    feed_alert_meta = dp._badge(i18n.t('portal.stats.feed_degraded'), 'warn') if feed_unhealthy else ''
    content.append(
        f'<details class="panel-drawer"{" open" if feed_unhealthy else ""} id="feeds">'
        f'<summary><span>{escape(i18n.t("portal.stats.feeds_drawer", n=len(f_rows)))}</span>'
        f'<span class="drawer-meta">{feed_alert_meta}</span></summary>'
        f'<div class="panel-drawer-body">{f_body}</div></details>'
    )

    return dp.page(
        i18n.t('portal.stats.title'),
        ''.join(content),
        wide=True,
        selected=selected,
        active_tab='statistiek',
        labels=labels,
    )


_INVESTIGATOR_NOTICES = frozenset({
    'anchored', 'dismissed', 'flagged', 'revoked', 'already_resolved', 'not_found', 'invalid_iban',
})


def _outcome_badge(outcome: str | None) -> str:
    from . import i18n
    key = (outcome or '').strip().lower()
    meta = i18n.lookup('INVESTIGATOR_OUTCOME_META', key)
    lbl, tone = meta if meta is not None else (key or i18n.t('verdict.unknown'), 'info')
    return dp._badge(lbl, tone)


def _receipt_status_badge(status: str | None) -> str:
    from . import i18n
    key = (status or '').strip().lower()
    meta = i18n.lookup('IBAN_RECEIPT_STATUS_META', key)
    lbl, tone = meta if meta is not None else (key or i18n.t('verdict.unknown'), 'info')
    return dp._badge(lbl, tone)


def _safe_https_link(url: str | None, fallback_text: str = '') -> str:
    raw = (url or '').strip()
    label = fallback_text or raw
    if raw.startswith('https://') and not any(ch.isspace() or ch in '<>"\'' for ch in raw):
        return f'<a href="{escape(raw, quote=True)}" target="_blank" rel="noopener noreferrer">{escape(label)}</a>'
    return escape(label or '—')


def _investigator_chips(inv: dict) -> str:
    from . import i18n
    chips: list[str] = []
    if inv.get('pivot_detected'):
        chips.append(dp._badge(i18n.t('portal.investigated.chip.pivot'), 'risk'))
    if inv.get('solicitation_verified'):
        chips.append(dp._badge(i18n.t('portal.investigated.chip.solicitation'), 'ok'))
    if inv.get('hold_alert'):
        if dp._is_auto_cleared(inv):
            chips.append(dp._badge(i18n.t('portal.investigated.chip.held_released'), 'ok'))
        else:
            chips.append(dp._badge(i18n.t('portal.investigated.chip.held'), 'info'))
    for reason in (inv.get('gate_reasons') or ())[:4]:
        chips.append(f'<span class="chip">{escape(str(reason))}</span>')
    return ' '.join(chips)


def _investigator_exec_meta(inv: dict) -> str:
    from . import i18n
    bits: list[str] = []
    if inv.get('model'):
        bits.append(f'<code>{escape(str(inv["model"]))}</code>')
    if inv.get('latency_ms') is not None:
        bits.append(f'{int(inv["latency_ms"])} ms')
    if inv.get('tool_call_count') is not None:
        bits.append(escape(i18n.t('portal.investigated.tools_count', n=int(inv['tool_call_count']))))
    return ' · '.join(bits)


def _investigator_detail_panel(inv: dict | None) -> str:
    from . import i18n
    from .i18n.localize import localize_research_text
    if not isinstance(inv, dict) or not inv:
        return ''
    lang = i18n.active_language()
    outcome_key = inv.get('contract_outcome') or inv.get('job_status') or ''
    reason_html = dp._investigator_reason_html(inv, lang)
    rows: list[str] = [
        f'<dt>{escape(i18n.t("portal.detail.investigator_outcome"))}</dt>'
        f'<dd>{_outcome_badge(outcome_key)}{reason_html}</dd>',
    ]
    if inv.get('verdict'):
        conf = (i18n.t('portal.detail.confidence', pct=int(round(float(inv['confidence']) * 100)))
                if inv.get('confidence') is not None else '')
        rows.append(
            f'<dt>{escape(i18n.t("portal.detail.investigator_verdict"))}</dt>'
            f'<dd>{_verdict_badge(inv.get("verdict"))}{escape(conf)}</dd>'
        )
    chips = _investigator_chips(inv)
    if chips:
        rows.append(f'<dt></dt><dd>{chips}</dd>')
    if inv.get('summary'):
        rows.append(
            f'<dt>{escape(i18n.t("portal.detail.investigator_summary"))}</dt>'
            f'<dd><bdi>{escape(localize_research_text(str(inv["summary"]), lang))}</bdi></dd>'
        )
    reasoning = [localize_research_text(str(r).strip(), lang) for r in (inv.get('reasoning') or ()) if str(r).strip()]
    if reasoning:
        bullets = ''.join(f'<li>{escape(item)}</li>' for item in reasoning[:8])
        rows.append(
            f'<dt>{escape(i18n.t("portal.detail.investigator_reasoning"))}</dt>'
            f'<dd><ul>{bullets}</ul></dd>'
        )
    ev_refs = [str(e).strip() for e in (inv.get('evidence_refs') or ()) if str(e).strip()]
    if ev_refs:
        ref_chips = ' '.join(f'<span class="chip">{escape(ref)}</span>' for ref in ev_refs[:8])
        rows.append(
            f'<dt>{escape(i18n.t("portal.detail.investigator_evidence"))}</dt>'
            f'<dd>{ref_chips}</dd>'
        )
    exec_meta = _investigator_exec_meta(inv)
    if exec_meta:
        rows.append(
            f'<dt>{escape(i18n.t("portal.detail.investigator_meta"))}</dt>'
            f'<dd>{exec_meta}</dd>'
        )
    return (
        f'<section class="panel measured"><h2>{escape(i18n.t("portal.detail.investigator_heading"))}</h2>'
        f'<dl class="measured-list">{"".join(rows)}</dl></section>'
    )


def _render_iban_receipts_panels(
    pending_receipts,
    resolved_receipts,
    *,
    csrf_token: str = '',
    writable: bool = False,
    writable_mailboxes=None,
) -> list[str]:
    from . import bills as _bills, i18n
    writable_set = (
        {str(m).strip().lower() for m in writable_mailboxes}
        if writable_mailboxes is not None else None
    )
    receipt_items: list[str] = []
    for rec in pending_receipts:
        rid = int(rec['receipt_id'])
        iban_fmt = _bills.format_iban(rec.get('iban') or '')
        sender = rec.get('from_addr') or '-'
        dom = rec.get('verified_domain') or ''
        src = str(rec.get('receipt_source') or 'website_verified').strip().lower()
        is_observed = src == 'observed_context'
        when_html = dp.stamp(rec['created_at']) if rec.get('created_at') else ''
        rec_mbox = str(rec.get('mailbox') or '').strip().lower()
        can_act = writable and bool(csrf_token) and (writable_set is None or rec_mbox in writable_set)
        actions_html = ''
        if can_act:
            tok_esc = escape(csrf_token, quote=True)
            form_action = f'/iban-receipts/{rid}'
            if is_observed:
                actions_html = (
                    '<div class="receipt-actions">'
                    f'<form method="post" action="{form_action}">'
                    f'<input type="hidden" name="csrf" value="{tok_esc}">'
                    '<input type="hidden" name="action" value="anchor">'
                    f'<button type="submit" class="btn-sm btn-ok">{escape(i18n.t("portal.investigated.btn.verify_observed"))}</button></form>'
                    f'<form method="post" action="{form_action}">'
                    f'<input type="hidden" name="csrf" value="{tok_esc}">'
                    '<input type="hidden" name="action" value="revoke">'
                    f'<button type="submit" class="btn-sm btn-risk">{escape(i18n.t("portal.investigated.btn.revoke"))}</button></form>'
                    f'<form method="post" action="{form_action}">'
                    f'<input type="hidden" name="csrf" value="{tok_esc}">'
                    '<input type="hidden" name="action" value="dismiss">'
                    f'<button type="submit" class="btn-sm">{escape(i18n.t("portal.investigated.btn.dismiss"))}</button></form>'
                    '</div>'
                )
            else:
                actions_html = (
                    '<div class="receipt-actions">'
                    f'<form method="post" action="{form_action}">'
                    f'<input type="hidden" name="csrf" value="{tok_esc}">'
                    '<input type="hidden" name="action" value="anchor">'
                    f'<button type="submit" class="btn-sm btn-ok">{escape(i18n.t("portal.investigated.btn.anchor"))}</button></form>'
                    f'<form method="post" action="{form_action}">'
                    f'<input type="hidden" name="csrf" value="{tok_esc}">'
                    '<input type="hidden" name="action" value="dismiss">'
                    f'<button type="submit" class="btn-sm">{escape(i18n.t("portal.investigated.btn.dismiss"))}</button></form>'
                    f'<form method="post" action="{form_action}">'
                    f'<input type="hidden" name="csrf" value="{tok_esc}">'
                    '<input type="hidden" name="action" value="flag">'
                    f'<button type="submit" class="btn-sm btn-risk">{escape(i18n.t("portal.investigated.btn.flag"))}</button></form>'
                    '</div>'
                )
        if is_observed:
            src_badge = dp._badge(i18n.t('portal.investigated.receipt_source.observed'), 'warn')
            sub_html = f'{src_badge} <span>{escape(i18n.t("portal.investigated.source_observed_note"))}</span>'
        else:
            url_html = _safe_https_link(rec.get('verified_url'), dom or str(rec.get('verified_url') or ''))
            sub_html = f'<span>{escape(i18n.t("portal.investigated.source_label"))}: {url_html}</span>'
        receipt_items.append(
            '<li><div class="row">'
            f'<span><code><strong>{escape(iban_fmt)}</strong></code> · <bdi><strong>{escape(sender)}</strong></bdi></span>'
            f'<span class="row-meta">{dp.label(rec["mailbox"])}' + (f' · {when_html}' if when_html else '') + '</span>'
            f'<div class="row-sub">{sub_html}</div>'
            f'{actions_html}'
            '</div></li>'
        )
    pending_body = (
        '<ul class="rows">' + ''.join(receipt_items) + '</ul>'
        if receipt_items else f'<p class="muted">{escape(i18n.t("portal.investigated.receipts_empty"))}</p>'
    )
    panels = [
        f'<section class="panel"><h2>{escape(i18n.t("portal.investigated.receipts_heading"))}</h2>'
        f'<p class="muted">{escape(i18n.t("portal.investigated.receipts_note"))}</p>'
        f'{pending_body}</section>'
    ]
    if resolved_receipts:
        res_items = []
        for rec in resolved_receipts:
            iban_fmt = _bills.format_iban(rec.get('iban') or '')
            resolved_ts = dp.stamp(rec['resolved_at']) if rec.get('resolved_at') else '—'
            res_items.append(
                '<li><div class="row">'
                f'<span>{_receipt_status_badge(rec.get("status"))} <code>{escape(iban_fmt)}</code> · '
                f'<bdi>{escape(rec.get("from_addr") or "-")}</bdi></span>'
                f'<span class="row-meta">{dp.label(rec["mailbox"])} · {resolved_ts}</span>'
                '</div></li>'
            )
        panels.append(
            f'<section class="panel"><h2>{escape(i18n.t("portal.investigated.receipts_resolved", n=len(resolved_receipts)))}</h2>'
            '<ul class="rows">' + ''.join(res_items) + '</ul></section>'
        )
    return panels


def investigated(
    data: dict,
    labels,
    selected: str,
    *,
    subtab: str = 'ai',
    outcome: str = '',
    page_num: int = 0,
    limit: int = 20,
    csrf_token: str = '',
    writable: bool = False,
    writable_mailboxes=None,
    notice: str = '',
) -> str:
    from . import i18n
    active_subtab = 'iban' if subtab == 'iban' else 'ai'
    title = i18n.t('nav.investigations')
    pending_receipts = data.get('pending_receipts') or []
    resolved_receipts = data.get('resolved_receipts') or []

    if active_subtab == 'iban':
        mb_href_fn = lambda k: dp._url('/', weergave='onderzocht', tab='iban', mailbox=k)
    else:
        mb_href_fn = lambda k: dp._url('/', weergave='onderzocht', mailbox=k, uitkomst=outcome)

    content = [
        dp.investigations_header(
            labels,
            selected,
            active_subtab=active_subtab,
            pending_iban=len(pending_receipts),
            mailbox_href_fn=mb_href_fn,
        )
    ]
    if not data.get('available'):
        content.append(f'<section class="panel"><p>{escape(i18n.t("portal.investigated.unavailable"))}</p></section>')
        return dp.page(title, ''.join(content), wide=True, selected=selected, active_tab='onderzocht', labels=labels)

    if notice in _INVESTIGATOR_NOTICES:
        content.append(
            f'<section class="panel outcome" role="status"><p>{escape(i18n.t(f"portal.investigated.notice.{notice}"))}</p></section>'
        )

    if active_subtab == 'iban':
        content.extend(
            _render_iban_receipts_panels(
                pending_receipts,
                resolved_receipts,
                csrf_token=csrf_token,
                writable=writable,
                writable_mailboxes=writable_mailboxes,
            )
        )
        return dp.page(title, ''.join(content), wide=True, selected=selected, active_tab='onderzocht', labels=labels)

    counts_7d = data.get('counts_7d') or {}
    tot7 = sum(int(v or 0) for v in counts_7d.values())
    cleared7 = (
        int(counts_7d.get('soft_clear') or 0)
        + int(counts_7d.get('iban_verified_clear') or 0)
        + int(counts_7d.get('iban_observed_clear') or 0)
    )
    upgraded7 = int(counts_7d.get('upgrade') or 0)

    iban_href = dp._url('/', weergave='onderzocht', tab='iban', mailbox=selected)
    iban_tile_cls = 'panel status-tile is-alert' if pending_receipts else 'panel status-tile'
    tiles = [
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.investigated.tile.total"))}</strong><span class="metric">{tot7}</span><small>{escape(i18n.t("portal.investigated.tile.total_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.investigated.tile.cleared"))}</strong><span class="metric">{cleared7}</span><small>{escape(i18n.t("portal.investigated.tile.cleared_sub"))}</small></div>',
        f'<div class="panel status-tile"><strong>{escape(i18n.t("portal.investigated.tile.upgraded"))}</strong><span class="metric">{upgraded7}</span><small>{escape(i18n.t("portal.investigated.tile.upgraded_sub"))}</small></div>',
        f'<a class="{iban_tile_cls}" href="{iban_href}"><strong>{escape(i18n.t("portal.investigated.tile.receipts"))}</strong><span class="metric">{len(pending_receipts)}</span><small>{escape(i18n.t("portal.investigated.tile.receipts_sub"))}</small></a>',
    ]
    content.append('<div class="status-grid">' + ''.join(tiles) + '</div>')

    # Compact Outbox & External Tool Telemetry strip (when SQL 030 views present & non-empty)
    ob30 = data.get('outbox_30d')
    q7 = data.get('quotas_7d')
    tel_bits = []
    if isinstance(ob30, dict) and any(int(ob30.get(k) or 0) > 0 for k in ('applied', 'skipped', 'queued', 'fallback')):
        tel_bits.append(escape(i18n.t(
            'portal.investigated.outbox_summary',
            applied=int(ob30.get('applied') or 0),
            skipped=int(ob30.get('skipped') or 0),
            queued=int(ob30.get('queued') or 0),
            fallback=int(ob30.get('fallback') or 0),
        )))
    if isinstance(q7, dict) and any(int(q7.get(k) or 0) > 0 for k in ('passive', 'web', 'a2a')):
        tel_bits.append(escape(i18n.t(
            'portal.investigated.quota_summary',
            passive=int(q7.get('passive') or 0),
            web=int(q7.get('web') or 0),
            a2a=int(q7.get('a2a') or 0),
        )))
    if tel_bits:
        content.append(
            f'<section class="panel harness-strip" aria-label="{escape(i18n.t("portal.investigated.telemetry_heading"))}">'
            f'<div class="harness-strip-items"><strong>{escape(i18n.t("portal.investigated.telemetry_heading"))}</strong>'
            + ''.join(f'<span class="muted">{b}</span>' for b in tel_bits)
            + '</div></section>'
        )

    # Filter pills for investigator outcomes
    pills = []
    for key, lbl_key in (
        ('', 'portal.investigated.pill.all'),
        ('active', 'portal.investigated.pill.active'),
        ('soft_clear', 'portal.investigated.pill.soft_clear'),
        ('iban_verified_clear', 'portal.investigated.pill.iban_verified_clear'),
        ('iban_observed_clear', 'portal.investigated.pill.iban_observed_clear'),
        ('upgrade', 'portal.investigated.pill.upgrade'),
        ('keep_human', 'portal.investigated.pill.keep_human'),
        ('no_change', 'portal.investigated.pill.no_change'),
        ('error', 'portal.investigated.pill.error'),
    ):
        cur = ' aria-current="true"' if key == outcome else ''
        href = dp._url('/', weergave='onderzocht', mailbox=selected, uitkomst=key)
        pills.append(f'<a href="{href}"{cur}>{escape(i18n.t(lbl_key))}</a>')
    content.append(
        f'<nav class="filter-bar" aria-label="{escape(i18n.t("portal.investigated.filter_aria"))}">'
        f'<div class="pill-group">{"".join(pills)}</div></nav>'
    )

    # Investigator runs list
    runs = data.get('runs') or []
    if not runs:
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("portal.investigated.runs_heading"))}</h2>'
            f'<p>{escape(i18n.t("portal.investigated.runs_empty"))}</p></section>'
        )
    else:
        run_items: list[str] = []
        for r in runs:
            mb_raw = r.get('mailbox') or ''
            try:
                mb_lbl = _instance.label_for_mailbox(mb_raw)
            except KeyError:
                mb_lbl = mb_raw.split('@', 1)[0]
            detail_url = dp._url('/', weergave='mail', mailbox=mb_lbl, uv=str(r['uidvalidity']), uid=str(r['uid']))
            subj = dp._subject(r.get('subject'))
            sender = r.get('from_addr') or r.get('from_domain') or i18n.t('portal.stream.unknown_sender')
            out_key = r.get('contract_outcome') or r.get('job_status') or ''
            when_html = dp.stamp(r['job_created_at']) if r.get('job_created_at') else ''
            chips = _investigator_chips(r)
            exec_meta = _investigator_exec_meta(r)
            transition_html = ''
            if r.get('phase1_verdict') and r.get('verdict'):
                p1_str = str(r['phase1_verdict'])
                if r.get('phase1_confidence') is not None:
                    p1_str += f' ({int(round(float(r["phase1_confidence"]) * 100))}%)'
                fin_str = str(r['verdict'])
                if r.get('confidence') is not None:
                    fin_str += f' ({int(round(float(r["confidence"]) * 100))}%)'
                transition_html = f'<span class="chip">{escape(i18n.t("portal.investigated.phase1_arrow", p1=p1_str, final=fin_str))}</span>'
            ev_refs = [str(e).strip() for e in (r.get('evidence_refs') or ()) if str(e).strip()]
            ev_html = (
                '<div>'
                + ' '.join(f'<span class="chip">{escape(ref)}</span>' for ref in ev_refs[:6])
                + '</div>'
                if ev_refs else ''
            )
            from .i18n.localize import localize_research_text
            lang = i18n.active_language()
            summary_txt = localize_research_text(str(r.get('summary') or '').strip(), lang)
            reasoning = [localize_research_text(str(x).strip(), lang) for x in (r.get('reasoning') or ()) if str(x).strip()]
            reasoning_html = (
                '<ul class="compact-list">'
                + ''.join(f'<li>{escape(x)}</li>' for x in reasoning[:5])
                + '</ul>'
                if reasoning else ''
            )
            hold_reason = dp._investigator_reason_html(r, lang) if out_key == 'keep_human' else ''
            detail_n = len(ev_refs[:6]) + len(reasoning[:5]) + bool(hold_reason)
            details_drawer = (
                f'<details class="row-details"><summary>{escape(i18n.t("portal.investigated.details_drawer", n=detail_n))}</summary>'
                f'{hold_reason}{ev_html}{reasoning_html}</details>'
                if detail_n else ''
            )
            run_items.append(
                '<li><div class="row">'
                f'<a href="{detail_url}" class="flex-link">'
                f'{_outcome_badge(out_key)} <bdi>{subj}</bdi></a>'
                f'<span class="row-meta">{dp.label(mb_raw)}' + (f' · {when_html}' if when_html else '') + '</span>'
                f'<div class="row-sub"><span><strong>{escape(sender)}</strong></span>'
                + (f'<span>{transition_html}</span>' if transition_html else '')
                + (f'<span>{chips}</span>' if chips else '')
                + (f'<span>{exec_meta}</span>' if exec_meta else '')
                + f'<span><a href="{detail_url}">{escape(i18n.t("portal.investigated.open_mail"))}</a></span></div>'
                + (f'<div class="row-sub"><bdi>{escape(summary_txt)}</bdi></div>' if summary_txt else '')
                + details_drawer
                + '</div></li>'
            )
        content.append(
            f'<section class="panel"><div class="section-head"><h2>{escape(i18n.t("portal.investigated.runs_heading"))}</h2>'
            f'{_range_meta(page_num, limit, len(runs))}</div>'
            '<ul class="rows">' + ''.join(run_items) + '</ul></section>'
        )

    pager_html = _pager_nav(
        weergave='onderzocht',
        selected=selected,
        page_num=page_num,
        limit=limit,
        default_limit=20,
        has_more=bool(data.get('has_more')),
        prev_label=i18n.t('portal.stream.newer'),
        next_label=i18n.t('portal.stream.older'),
        aria_label=i18n.t('portal.investigated.pager_aria'),
        uitkomst=outcome,
    )
    if pager_html:
        content.append(pager_html)

    return dp.page(title, ''.join(content), wide=True, selected=selected, active_tab='onderzocht', labels=labels)


def _container_state_badge(container: dict) -> str:
    from . import cluster_status, i18n
    if cluster_status.is_completed_oneshot(container):
        return dp._badge(i18n.t('status.state.completed'), 'ok')
    running = bool(container.get('running'))
    health = str(container.get('health') or 'none').lower()
    if not running:
        return dp._badge(i18n.t('status.state.stopped'), 'risk')
    if health == 'healthy':
        return dp._badge(i18n.t('status.state.healthy'), 'ok')
    if health == 'starting':
        return dp._badge(i18n.t('status.state.starting'), 'warn')
    if health == 'unhealthy':
        return dp._badge(i18n.t('status.state.unhealthy'), 'risk')
    return dp._badge(i18n.t('status.state.running'), 'info')


def _integrity_badge(state: str | None) -> str:
    from . import i18n
    key = str(state or '').strip().lower()
    if not key:
        return dp._badge(i18n.t('status.state.na'), 'info')
    mapping = {
        'ok': ('status.state.ok', 'ok'),
        'warning': ('status.state.warning', 'warn'),
        'degraded': ('status.state.degraded', 'warn'),
        'drift': ('status.state.drift', 'risk'),
        'unproven': ('status.state.unproven', 'risk'),
    }
    msg_key, tone = mapping.get(key, ('status.state.unproven', 'info'))
    return dp._badge(i18n.t(msg_key), tone)


def _iso_or_epoch_stamp(value) -> str:
    import math
    if value is None or value == '' or isinstance(value, bool):
        return '—'
    if isinstance(value, datetime):
        return dp.stamp(value)
    if isinstance(value, (int, float)):
        num = float(value)
        if not math.isfinite(num) or num <= 0:
            return '—'
        try:
            return dp.stamp(datetime.fromtimestamp(num, timezone.utc))
        except (OverflowError, OSError, ValueError):
            return '—'
    if isinstance(value, str):
        raw = value.strip()
        if not raw or raw.startswith('0001-'):
            return '—'
        try:
            parsed = datetime.fromisoformat(raw.replace('Z', '+00:00'))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return dp.stamp(parsed)
        except ValueError:
            return escape(raw)
    return '—'


def status_dashboard(
    data: dict,
    labels,
    selected: str = '',
    *,
    writable_mailboxes=frozenset(),
    write_manageable_mailboxes=None,
    csrf_token: str = '',
    notice: str = '',
) -> str:
    """Render the operator System & Cluster Status dashboard."""
    from . import i18n
    title = i18n.t('status.title')
    runtime = data.get('runtime') or {}
    deployment = data.get('deployment') or {}
    db_info = data.get('database') or {}
    containers = data.get('containers') or []
    mailboxes = data.get('mailboxes') or []
    integrity = data.get('integrity') or {}
    ops = data.get('ops')
    au = data.get('auto_update')
    au_status = str(au.get('status') or '').strip().lower() if isinstance(au, dict) else ''

    content: list[str] = []
    notice_html = dp.catchup_notice_html(notice)
    if notice_html:
        content.append(notice_html)
    wp_banner = dp._write_policy_banner(
        {'mailbox_action_status': data.get('mailbox_action_status') or ()},
        labels,
        selected,
        writable_mailboxes=writable_mailboxes,
        write_manageable_mailboxes=write_manageable_mailboxes,
        csrf_token=csrf_token,
        return_to='status',
    )
    if wp_banner:
        content.append(wp_banner)
    if au_status in ('misconfigured', 'failed', 'blocked', 'action_required'):
        banner_cls = 'panel urgent-banner' if au_status in ('failed', 'blocked') else 'panel mailclient-banner'
        ref_bits: list[str] = []
        avail_ver = str(au.get('available_version') or '').strip()
        if avail_ver:
            ref_bits.append(avail_ver if avail_ver.startswith('v') else f'v{avail_ver}')
        target_sha = str(au.get('blocked_sha') or au.get('available_sha') or '').strip()[:7]
        if target_sha:
            ref_bits.append(target_sha)
        detail_txt = str(au.get('blocked_reason') or au.get('last_result') or '').strip()[:160]
        parts: list[str] = []
        if ref_bits:
            parts.append(f'<code>{escape(" · ".join(ref_bits))}</code>')
        if detail_txt:
            parts.append(escape(detail_txt))
        parts.append(f'<a class="jump-link" href="#auto-update">{escape(i18n.t("status.auto_update.jump_details"))}</a>')
        content.append(
            f'<section class="{banner_cls}" role="alert" aria-labelledby="status-auto-update-alert">'
            f'<h2 id="status-auto-update-alert">{escape(i18n.t("status.auto_update.heading"))} {_auto_update_badge(au_status)}</h2>'
            f'<p>{" · ".join(parts)}</p></section>'
        )

    ver_display = str(runtime.get('display_version') or dp._version_string())
    attested = bool(runtime.get('attested'))
    ref_hint = str(deployment.get('commit') or runtime.get('revision') or runtime.get('manifest_sha') or '')
    ver_sub = (
        i18n.t('status.tile.version_attested', ref=ref_hint or 'attested')
        if attested else i18n.t('status.tile.version_runtime', py=str(runtime.get('python_version') or ''))
    )

    c_total = int(data.get('containers_total') or 0)
    c_running = int(data.get('containers_running') or 0)
    c_healthy = int(data.get('containers_healthy') or 0)
    c_unhealthy = int(data.get('containers_unhealthy') or 0)
    if data.get('cluster_available'):
        cluster_metric = f'{c_healthy}/{c_total}'
        cluster_sub = i18n.t('status.tile.cluster_sub', running=c_running, unhealthy=c_unhealthy)
    else:
        cluster_metric = i18n.t('status.tile.cluster_db_only')
        cluster_sub = i18n.t('status.tile.cluster_no_probe')

    mb_checked = int(data.get('mailboxes_checked') or 0)
    mb_ok = int(data.get('mailboxes_ok') or 0)
    if mb_checked > 0:
        mb_metric = f'{mb_ok}/{mb_checked}'
        mb_sub = i18n.t('status.tile.mailboxes_sub', ok=mb_ok, checked=mb_checked)
    else:
        mb_metric = str(len(mailboxes))
        mb_sub = i18n.t('status.tile.mailboxes_configured', n=len(mailboxes))

    integ_verdict = integrity.get('verdict') if isinstance(integrity, dict) else None
    integ_stale = bool(integrity.get('stale')) if isinstance(integrity, dict) else False
    if integ_verdict:
        integ_metric = _integrity_badge(integ_verdict)
        integ_sub = i18n.t('status.tile.integrity_stale' if integ_stale else 'status.tile.integrity_fresh')
    else:
        integ_metric = dp._badge(i18n.t('status.state.na'), 'info')
        integ_sub = i18n.t('status.tile.integrity_na')

    cluster_tile_cls = 'panel status-tile is-alert' if c_unhealthy > 0 else 'panel status-tile'
    mb_tile_cls = 'panel status-tile is-alert' if (mb_checked > 0 and mb_ok < mb_checked) else 'panel status-tile'
    integ_alert = integ_verdict in ('drift', 'degraded', 'unproven', 'warning') or (integ_verdict is not None and integ_stale)
    integ_tile_cls = 'panel status-tile is-alert' if integ_alert else 'panel status-tile'

    tiles = [
        f'<div class="panel status-tile"><strong>{escape(i18n.t("status.tile.version"))}</strong>'
        f'<span class="metric">{escape(ver_display)}</span><small>{escape(ver_sub)}</small></div>',
        f'<div class="{cluster_tile_cls}"><strong>{escape(i18n.t("status.tile.cluster"))}</strong>'
        f'<span class="metric">{escape(cluster_metric)}</span><small>{escape(cluster_sub)}</small></div>',
        f'<div class="{mb_tile_cls}"><strong>{escape(i18n.t("status.tile.mailboxes"))}</strong>'
        f'<span class="metric">{escape(mb_metric)}</span><small>{escape(mb_sub)}</small></div>',
        f'<div class="{integ_tile_cls}"><strong>{escape(i18n.t("status.tile.integrity"))}</strong>'
        f'<span class="metric metric-badge">{integ_metric}</span>'
        f'<small>{escape(integ_sub)}</small></div>',
    ]
    content.append('<div class="status-grid">' + ''.join(tiles) + '</div>')
    content.append(diagnostics_pages.lookup_panel(selected))
    telemetry = data.get('telemetry')
    if isinstance(telemetry, dict):
        state = ('unknown' if telemetry.get('enabled') is None
                 else 'enabled' if telemetry['enabled'] else 'disabled')
        summary = [f'<dt>{escape(i18n.t("diagnostics.health.state"))}</dt>'
                   f'<dd>{escape(i18n.t(f"diagnostics.health.{state}"))}</dd>']
        if telemetry.get('retention_days') is not None:
            retained = i18n.t('diagnostics.health.days', n=telemetry['retention_days'])
            summary.append(f'<dt>{escape(i18n.t("diagnostics.health.retention"))}</dt><dd>{escape(retained)}</dd>')
        if telemetry.get('dropped') is not None:
            summary.append(f'<dt>{escape(i18n.t("diagnostics.health.dropped"))}</dt>'
                           f'<dd>{escape(str(telemetry["dropped"]))}</dd>')
        cleanup = _iso_or_epoch_stamp(telemetry.get('last_cleanup'))
        summary.append(f'<dt>{escape(i18n.t("diagnostics.health.cleanup"))}</dt><dd>{cleanup}</dd>')
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("diagnostics.health.heading"))}</h2>'
            f'<dl class="measured-list">{"".join(summary)}</dl></section>'
        )

    # Stack Containers panel
    if not data.get('cluster_available'):
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("status.containers.heading"))}</h2>'
            f'<p class="muted">{escape(i18n.t("status.containers.unavailable"))}</p></section>'
        )
    elif not containers:
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("status.containers.heading"))}</h2>'
            f'<p class="muted">{escape(i18n.t("status.containers.empty"))}</p></section>'
        )
    else:
        c_rows: list[str] = []
        for c in containers:
            state_html = _container_state_badge(c)
            restarts = int(c.get('restarts') or 0)
            if restarts > 0:
                state_html += ' ' + dp._badge(i18n.t('status.containers.restarts', n=restarts), 'warn')
            img_txt = str(c.get('image') or c.get('image_id') or '—')
            meta_bits = []
            if c.get('version'):
                raw_v = str(c['version'])
                meta_bits.append(raw_v if raw_v.startswith('v') else f'v{raw_v}')
            if c.get('revision'):
                meta_bits.append(str(c['revision']))
            img_cell = f'<code>{escape(img_txt)}</code>'
            if meta_bits:
                img_cell += f'<br><small class="muted">{escape(" · ".join(meta_bits))}</small>'
            integ_cell = _integrity_badge(c.get('integrity_state')) if c.get('integrity_state') else '<span class="muted">—</span>'
            c_rows.append(
                '<tr>'
                f'<td><strong><code>{escape(str(c.get("name") or ""))}</code></strong></td>'
                f'<td>{escape(str(c.get("service") or ""))}</td>'
                f'<td>{state_html}</td>'
                f'<td>{img_cell}</td>'
                f'<td>{integ_cell}</td>'
                f'<td>{_iso_or_epoch_stamp(c.get("started_at"))}</td>'
                '</tr>'
            )
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("status.containers.heading"))}</h2>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("status.containers.col.name"))}</th>'
            f'<th>{escape(i18n.t("status.containers.col.service"))}</th>'
            f'<th>{escape(i18n.t("status.containers.col.state"))}</th>'
            f'<th>{escape(i18n.t("status.containers.col.image"))}</th>'
            f'<th>{escape(i18n.t("status.containers.col.integrity"))}</th>'
            f'<th>{escape(i18n.t("status.containers.col.started"))}</th>'
            '</tr></thead><tbody>' + ''.join(c_rows) + '</tbody></table></div></section>'
        )

    # Mailboxes panel
    if not mailboxes:
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("status.mailboxes.heading"))}</h2>'
            f'<p class="muted">{escape(i18n.t("status.mailboxes.empty"))}</p></section>'
        )
    else:
        m_rows: list[str] = []
        for mb in mailboxes:
            h_ok = mb.get('health_ok')
            if h_ok is True:
                h_html = dp._badge(i18n.t('status.state.healthy'), 'ok')
            elif h_ok is False:
                h_html = dp._badge(i18n.t('status.state.unhealthy'), 'risk')
            else:
                h_html = dp._badge(i18n.t('status.state.na'), 'info')
            detail_txt = str(mb.get('health_detail') or '').strip()
            if detail_txt and h_ok is False:
                h_html += f'<br><small class="muted">{escape(detail_txt[:120])}</small>'
            wp = mb.get('action_status')
            wp_cell = (
                dp.write_policy_controls(
                    wp, labels, selected,
                    writable_mailboxes=writable_mailboxes,
                    write_manageable_mailboxes=write_manageable_mailboxes,
                    csrf_token=csrf_token, return_to='status',
                )
                if isinstance(wp, dict) else dp._badge(i18n.t('status.state.na'), 'info')
            )
            m_rows.append(
                '<tr>'
                f'<td><strong>{dp.label(mb["mailbox"])}</strong><br><small class="muted">{escape(str(mb["mailbox"]))}</small></td>'
                f'<td>{h_html}</td>'
                f'<td>{wp_cell}</td>'
                f'<td>{_iso_or_epoch_stamp(mb.get("poll_at"))}</td>'
                f'<td>{_iso_or_epoch_stamp(mb.get("last_seen"))}</td>'
                f'<td>{int(mb.get("count_24h") or 0)}</td>'
                f'<td><code>{escape(str(mb.get("last_uid") or "—"))}</code></td>'
                '</tr>'
            )
        content.append(
            f'<section class="panel"><h2>{escape(i18n.t("status.mailboxes.heading"))}</h2>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{escape(i18n.t("status.mailboxes.col.mailbox"))}</th>'
            f'<th>{escape(i18n.t("status.mailboxes.col.health"))}</th>'
            f'<th>{escape(i18n.t("status.mailboxes.col.mode"))}</th>'
            f'<th>{escape(i18n.t("status.mailboxes.col.last_poll"))}</th>'
            f'<th>{escape(i18n.t("status.mailboxes.col.last_mail"))}</th>'
            f'<th>{escape(i18n.t("status.mailboxes.col.count_24h"))}</th>'
            f'<th>{escape(i18n.t("status.mailboxes.col.cursor"))}</th>'
            '</tr></thead><tbody>' + ''.join(m_rows) + '</tbody></table></div></section>'
        )

    # Bottom two-column Runtime & Database/Jobs cards
    build_txt = (
        i18n.t('status.runtime.build_attested', sha=str(runtime.get('manifest_sha') or '—'))
        if attested else i18n.t('status.runtime.build_runtime')
    )
    rt_dl = [
        f'<dt>{escape(i18n.t("status.runtime.version"))}</dt><dd><code>{escape(ver_display)}</code></dd>',
        f'<dt>{escape(i18n.t("status.runtime.build"))}</dt><dd>{escape(build_txt)}</dd>',
        f'<dt>{escape(i18n.t("status.runtime.python"))}</dt><dd><code>{escape(str(runtime.get("python_version") or ""))}</code></dd>',
    ]
    if deployment.get('tag'):
        rt_dl.append(f'<dt>{escape(i18n.t("status.runtime.deploy_tag"))}</dt><dd><code>{escape(str(deployment["tag"]))}</code></dd>')
    if deployment.get('commit') or runtime.get('revision'):
        c_val = str(deployment.get('commit') or runtime.get('revision') or '')
        rt_dl.append(f'<dt>{escape(i18n.t("status.runtime.deploy_commit"))}</dt><dd><code>{escape(c_val)}</code></dd>')
    if deployment.get('at'):
        rt_dl.append(f'<dt>{escape(i18n.t("status.runtime.deploy_at"))}</dt><dd>{_iso_or_epoch_stamp(deployment["at"])}</dd>')
    inst_sum = runtime.get('instance')
    if isinstance(inst_sum, dict):
        inst_txt = f'{inst_sum.get("language", "")} · {inst_sum.get("timezone", "")} · {inst_sum.get("auth_mode", "")} · {inst_sum.get("notify_backend", "")}'
        rt_dl.append(f'<dt>{escape(i18n.t("status.runtime.instance"))}</dt><dd>{escape(inst_txt)}</dd>')
    rt_dl.append(f'<dt>{escape(i18n.t("status.runtime.checked_at"))}</dt><dd>{_iso_or_epoch_stamp(data.get("checked_at"))}</dd>')

    db_dl = []
    if db_info.get('ok'):
        db_val = dp._badge(i18n.t('status.db.connected', ms=db_info.get('latency_ms')), 'ok')
    else:
        db_val = dp._badge(i18n.t('status.db.disconnected'), 'risk')
    db_dl.append(f'<dt>{escape(i18n.t("status.db.status"))}</dt><dd>{db_val}</dd>')
    if db_info.get('schema_version') is not None:
        sch_txt = escape(i18n.t('status.db.schema_v', v=db_info['schema_version']))
        if db_info.get('schema_applied_at'):
            sch_txt += f' · {_iso_or_epoch_stamp(db_info["schema_applied_at"])}'
        db_dl.append(f'<dt>{escape(i18n.t("status.db.schema"))}</dt><dd>{sch_txt}</dd>')
    if isinstance(ops, dict):
        ops_badge = (
            dp._badge(i18n.t('status.db.ops_ok', age=ops.get('age_s')), 'ok')
            if ops.get('ok') else dp._badge(i18n.t('status.db.ops_stale', age=ops.get('age_s')), 'warn')
        )
        db_dl.append(f'<dt>{escape(i18n.t("status.db.ops_heartbeat"))}</dt><dd>{ops_badge}</dd>')
        ops_jobs = ops.get('jobs') or []
        if ops_jobs:
            chips = []
            for j in ops_jobs:
                jname = str(j.get('name') or '')
                if j.get('running'):
                    jst = i18n.t('status.db.job_running')
                elif j.get('returncode') == 0:
                    jst = i18n.t('status.db.job_ok')
                elif j.get('returncode') is not None:
                    jst = i18n.t('status.db.job_err', rc=j['returncode'])
                else:
                    jst = '—'
                chips.append(f'<span class="chip"><strong>{escape(jname)}</strong>: {escape(jst)}</span>')
            db_dl.append(f'<dt>{escape(i18n.t("status.db.ops_jobs"))}</dt><dd>{"".join(chips)}</dd>')

    content.append(
        '<div class="two-col">'
        f'<section class="panel"><h2>{escape(i18n.t("status.runtime.heading"))}</h2>'
        f'<dl class="measured-list">{"".join(rt_dl)}</dl></section>'
        f'<section class="panel"><h2>{escape(i18n.t("status.db.heading"))}</h2>'
        f'<dl class="measured-list">{"".join(db_dl)}</dl></section>'
        '</div>'
    )

    if isinstance(au, dict) and au.get('status'):
        au_dl = [
            f'<dt>{escape(i18n.t("status.auto_update.status"))}</dt><dd>{_auto_update_badge(au_status)}</dd>',
            f'<dt>{escape(i18n.t("status.auto_update.channel"))}</dt><dd><code>{escape(str(au.get("channel") or "—"))}</code> · <code>{escape(str(au.get("mode") or "—"))}</code></dd>',
        ]
        if au.get('deployment_mode'):
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.track"))}</dt><dd><code>{escape(str(au["deployment_mode"]))}</code></dd>')
        cur_bits = []
        if au.get('current_version'):
            v = str(au['current_version'])
            cur_bits.append(v if v.startswith('v') else f'v{v}')
        if au.get('current_sha'):
            cur_bits.append(str(au['current_sha'])[:7])
        if cur_bits:
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.current"))}</dt><dd><code>{escape(" · ".join(cur_bits))}</code></dd>')
        avail_bits = []
        if au.get('available_version'):
            v = str(au['available_version'])
            avail_bits.append(v if v.startswith('v') else f'v{v}')
        if au.get('available_sha'):
            avail_bits.append(str(au['available_sha'])[:7])
        if avail_bits:
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.available"))}</dt><dd><code>{escape(" · ".join(avail_bits))}</code></dd>')
        if au.get('checked_at'):
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.last_check"))}</dt><dd>{_iso_or_epoch_stamp(au["checked_at"])}</dd>')
        if au.get('last_updated_at'):
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.last_updated"))}</dt><dd>{_iso_or_epoch_stamp(au["last_updated_at"])}</dd>')
        if au.get('last_result'):
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.last_result"))}</dt><dd>{escape(str(au["last_result"]))}</dd>')
        if au.get('last_backup'):
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.last_backup"))}</dt><dd><code>{escape(str(au["last_backup"]))}</code></dd>')
        if au.get('blocked_sha'):
            blk_txt = str(au['blocked_sha'])[:7]
            if au.get('blocked_reason'):
                blk_txt += f' — {au["blocked_reason"]}'
            au_dl.append(f'<dt>{escape(i18n.t("status.auto_update.blocked"))}</dt><dd>{escape(blk_txt)}</dd>')
        content.append(
            f'<section class="panel" id="auto-update"><h2>{escape(i18n.t("status.auto_update.heading"))}</h2>'
            f'<dl class="measured-list">{"".join(au_dl)}</dl></section>'
        )
    else:
        content.append(
            f'<section class="panel" id="auto-update"><h2>{escape(i18n.t("status.auto_update.heading"))}</h2>'
            f'<p class="muted">{escape(i18n.t("status.auto_update.disabled"))}</p></section>'
        )

    return dp.page(title, ''.join(content), wide=True, selected=selected, active_tab='status', show_status=True)


def status_case_report(selected: str, reference: str, analysis: dict | None, *, invalid: bool = False) -> str:
    from . import i18n
    content = diagnostics_pages.lookup_panel(selected, reference=reference, analysis=analysis, invalid=invalid)
    return dp.page(i18n.t('status.title'), content, wide=True, selected=selected, active_tab='status',
                   show_status=True, diagnostics_script=diagnostics_pages.has_report(analysis))


def _auto_update_badge(status: str | None) -> str:
    from . import i18n
    key = str(status or '').strip().lower()
    mapping = {
        'up_to_date': ('status.auto_update.state.up_to_date', 'ok'),
        'updated': ('status.auto_update.state.updated', 'ok'),
        'update_available': ('status.auto_update.state.update_available', 'info'),
        'action_required': ('status.auto_update.state.action_required', 'warn'),
        'updating': ('status.auto_update.state.updating', 'info'),
        'waiting_settle': ('status.auto_update.state.waiting_settle', 'info'),
        'waiting_extractor': ('status.auto_update.state.waiting_extractor', 'info'),
        'idle': ('status.auto_update.state.idle', 'info'),
        'disabled': ('status.auto_update.state.disabled', 'info'),
        'misconfigured': ('status.auto_update.state.misconfigured', 'warn'),
        'error': ('status.auto_update.state.error', 'warn'),
        'blocked': ('status.auto_update.state.blocked', 'risk'),
        'failed': ('status.auto_update.state.failed', 'risk'),
    }
    msg_key, tone = mapping.get(key, ('status.state.na', 'info'))
    return dp._badge(i18n.t(msg_key), tone)



