"""Server-rendered Dutch inbox, choice confirmation and durable receipt."""
from base64 import b64encode
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from pathlib import Path
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

import dokimasia as _dokimasia
from .card_intents import MAX_ATTEMPTS
from .decision_read import ACTIVE_RESEARCH
from .review_feedback import receipt_is_self, receipt_label
from .relation_projection import NAMES as RELATION_LABELS

_SHOW_STATUS: ContextVar[bool] = ContextVar('dokimasia_portal_show_status', default=False)


@contextmanager
def use_portal_context(*, show_status: bool = False):
    tok = _SHOW_STATUS.set(bool(show_status))
    try:
        yield
    finally:
        _SHOW_STATUS.reset(tok)


KINDS = {'mail': 'Mailbeslissing', 'research': 'Afgerond onderzoek'}
WHY = {'mail': 'Dokimasia heeft deze mail gemarkeerd voor je beoordeling.',
       'research': 'Het onderzoek is klaar en wacht op jouw oordeel.'}


STYLE = '''<style>
:root{color-scheme:light dark;--bg:#f5f7fb;--surface:#ffffff;--surface-2:#f8fafd;--border:#d4dde8;--border-strong:#aebcd0;--text:#162234;--muted:#4d5f78;--accent:#165293;--accent-hover:#0f3e73;--accent-soft:#e8f1fc;--ok-bg:#e3f5ea;--ok-fg:#12562f;--warn-bg:#fff4d6;--warn-fg:#7c4d00;--risk-bg:#fde8e8;--risk-fg:#961a1a;--info-bg:#e7f0fb;--info-fg:#144985;--shadow:0 1px 3px #0f1b2d0d,0 4px 14px #0f1b2d08}
@media(prefers-color-scheme:dark){:root{--bg:#0e1520;--surface:#152030;--surface-2:#1b283b;--border:#2b3b52;--border-strong:#435875;--text:#eaf0f8;--muted:#9fb0c7;--accent:#5ca3f0;--accent-hover:#7bb6f5;--accent-soft:#19304d;--ok-bg:#143625;--ok-fg:#8be3ae;--warn-bg:#3b2d0e;--warn-fg:#f6cb6a;--risk-bg:#3f181c;--risk-fg:#f79a9a;--info-bg:#162f4d;--info-fg:#8fc2ff;--shadow:0 2px 10px #00000040}}
*{box-sizing:border-box}
html{scroll-padding-top:5.5rem}
[id]{scroll-margin-top:5.5rem}
body{font:15.5px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);margin:0}
main{max-width:48rem;margin:auto;padding:1.25rem 1rem 3.5rem;overflow-wrap:anywhere}
main.wide{max-width:76rem}
h1{font-size:1.65rem;line-height:1.2;margin:.35rem 0 1rem;letter-spacing:-.015em}
h2{font-size:1.15rem;line-height:1.3;margin:0 0 .65rem}
h3{font-size:1rem;margin:1rem 0 .45rem}
nav ul,ol{padding-left:1.4rem}
a{color:var(--accent);text-underline-offset:.16em}
a:hover{color:var(--accent-hover)}
:focus-visible{outline:3px solid #d97706;outline-offset:2px}
.portal-nav{background:var(--surface);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:10}
.portal-nav nav{max-width:76rem;margin:auto;padding:.55rem 1rem;display:flex;flex-direction:column;gap:.35rem}
.nav-bar{display:flex;align-items:center;justify-content:space-between;gap:.75rem 1.25rem;flex-wrap:wrap}
.brand{font-weight:800;font-size:1.05rem;letter-spacing:-.02em;color:var(--text);text-decoration:none;display:inline-flex;align-items:center;gap:.45rem}
.brand-dot{width:.65rem;height:.65rem;border-radius:999px;background:var(--accent);display:inline-block}
.tabs,nav.mail-filter,.filters,.trail,.filter-bar,.pill-group{display:flex;align-items:center;gap:.35rem .55rem;flex-wrap:wrap}
.tabs a{display:inline-flex;align-items:center;min-height:40px;padding:.3rem .75rem;border-radius:.5rem;text-decoration:none;color:var(--muted);font-weight:600;font-size:.94rem}
.tabs a:hover{background:var(--surface-2);color:var(--text)}
.tabs a[aria-current]{background:var(--accent-soft);color:var(--accent);font-weight:700}
nav.mail-filter{margin:0 0 1rem;padding:.3rem;background:var(--surface);border:1px solid var(--border);border-radius:.65rem;width:fit-content;max-width:100%}
nav.mail-filter a{display:inline-flex;align-items:center;min-height:36px;padding:.25rem .75rem;border-radius:.45rem;text-decoration:none;color:var(--muted);font-weight:600;font-size:.9rem}
nav.mail-filter a[aria-current]{background:var(--accent);color:#fff}
.trail{gap:0 .4rem;margin:0;font-size:.88rem;color:var(--muted)}
.trail a{padding:0;min-height:auto;min-width:auto}
.tap,summary,select,.filters button,.filter-bar button,.filter-bar input[type=search]{display:inline-flex;align-items:center;min-height:40px;padding:.35rem .7rem;font:inherit;border-radius:.45rem}
summary{display:list-item;cursor:pointer;font-weight:600}
.filter-bar{margin:0 0 1rem;padding:.75rem;background:var(--surface);border:1px solid var(--border);border-radius:.75rem;gap:.6rem}
.filter-bar input[type=search],.filter-bar select,.filters select{border:1px solid var(--border-strong);background:var(--surface-2);color:var(--text);min-width:10rem;max-width:100%}
.filter-bar button,.filters button{border:1px solid var(--accent);background:var(--accent);color:#fff;font-weight:650;cursor:pointer}
.pill-group a{display:inline-flex;align-items:center;min-height:34px;padding:.2rem .65rem;border-radius:999px;border:1px solid var(--border);background:var(--surface-2);color:var(--muted);text-decoration:none;font-size:.86rem;font-weight:600}
.pill-group a[aria-current]{background:var(--accent);border-color:var(--accent);color:#fff}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:.85rem;padding:1.05rem 1.15rem;margin:.8rem 0;box-shadow:var(--shadow)}
.panel.recommended{border-color:var(--accent);border-width:2px;background:var(--accent-soft)}
.action{display:block;width:100%;padding:.7rem .95rem;text-align:left;background:var(--accent);color:#fff;border:2px solid transparent;border-radius:.5rem;font:inherit;font-weight:650;cursor:pointer;text-decoration:none}
.action:hover{background:var(--accent-hover);color:#fff}
dt{font-weight:650;color:var(--muted)} dd{margin:0 0 .55rem} .evidence{white-space:pre-wrap}
dialog{width:min(27rem,calc(100% - 2rem));max-height:calc(100% - 2rem);padding:1.25rem;border:1px solid var(--border-strong);border-radius:.85rem;background:var(--surface);color:var(--text);overflow:auto;overflow-wrap:anywhere;box-shadow:0 16px 40px #00000040}
dialog::backdrop{background:#0b1320a6}
dialog h2,.outcome h2{margin:0}
.dialog-actions{display:flex;gap:.75rem;flex-wrap:wrap;margin-top:1rem}
.dialog-actions button{flex:1 1 8rem;min-height:44px;text-align:center}
.dialog-cancel{background:var(--surface);color:var(--accent);border-color:var(--accent)}
.outcome{background:var(--accent-soft);border:1px solid var(--accent);border-inline-start:.4rem solid var(--accent)}
.outcome p{margin:.35rem 0 0}
.status-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.75rem;margin:.75rem 0 1rem}
.status-tile{display:flex;flex-direction:column;gap:.2rem;margin:0;text-decoration:none;color:var(--text)}
.status-tile strong{font-size:.88rem;color:var(--muted);font-weight:650}
a.status-tile:hover{border-color:var(--accent)}
.metric{font-size:1.85rem;font-weight:800;line-height:1.15;font-variant-numeric:tabular-nums;color:var(--text)}
.dashboard-grid{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:0 1rem}
.two-col{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 1rem}
.rows{padding:0;list-style:none;margin:.2rem 0}.rows li+li,.rows article+article{border-top:1px solid var(--border)}
.row{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:.2rem .8rem;min-height:44px;padding:.6rem .25rem;text-decoration:none;color:var(--text)}
a.row:hover{background:var(--surface-2);border-radius:.45rem}
a.row bdi{color:var(--accent)}
.row bdi{flex:1 1 13rem;min-width:0;font-weight:650}
.row-sub{flex-basis:100%;font-size:.87rem;color:var(--muted);display:flex;flex-wrap:wrap;gap:.25rem .65rem;align-items:center}
.row-meta,small,.muted{font-size:.86rem;color:var(--muted)}.trend{display:block;width:100%;height:auto}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:.92rem}
th{text-align:left;color:var(--muted);font-weight:650;border-bottom:2px solid var(--border);padding:.45rem .55rem}
td{padding:.5rem .55rem;border-bottom:1px solid var(--border);vertical-align:top;font-variant-numeric:tabular-nums}
.checks{display:inline-flex;align-items:center;min-height:40px;gap:.35rem}
.checks input{width:1.25rem;height:1.25rem}
.measured{border-inline-start:.4rem solid var(--accent);background:var(--surface-2)}
.measured h2{margin:0 0 .55rem}
.measured-list{margin:.35rem 0 0;display:grid;grid-template-columns:minmax(9.5rem,auto) minmax(0,1fr);gap:.4rem .9rem}
.measured-list dt{margin:0;color:var(--muted)}.measured-list dd{margin:0}
.mailclient-banner{border-inline-start:.4rem solid #d97706;background:var(--warn-bg);color:var(--text)}
.mailclient-banner.junk{border-inline-start-color:#b91c1c;background:var(--risk-bg)}
.badge{display:inline-flex;align-items:center;padding:.1rem .52rem;border-radius:999px;font-size:.79rem;font-weight:700;line-height:1.35;white-space:nowrap}
.badge-ok{background:var(--ok-bg);color:var(--ok-fg)}.badge-warn{background:var(--warn-bg);color:var(--warn-fg)}.badge-risk{background:var(--risk-bg);color:var(--risk-fg)}.badge-info{background:var(--info-bg);color:var(--info-fg)}
.chip{display:inline-block;padding:.12rem .5rem;border-radius:.4rem;background:var(--surface-2);border:1px solid var(--border);font-size:.82rem;margin:.12rem .2rem .12rem 0}
.bar-track{height:.55rem;background:var(--border);border-radius:999px;overflow:hidden;min-width:5rem}
.bar-fill{height:100%;background:var(--accent);border-radius:999px}
.bar-fill.ok{background:#1d8348}.bar-fill.warn{background:#d97706}.bar-fill.risk{background:#c0392b}
.choice-guide{margin:.35rem 0 .75rem;color:var(--muted)}
.pager{display:flex;gap:.6rem;margin-top:.85rem}
.receipt-actions{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:.45rem}
.receipt-actions form{margin:0}
.btn-sm{display:inline-flex;align-items:center;min-height:36px;padding:.25rem .7rem;border-radius:.45rem;font:inherit;font-size:.86rem;font-weight:650;cursor:pointer;border:1px solid var(--border-strong);background:var(--surface-2);color:var(--text)}
.btn-sm.btn-ok{background:var(--ok-bg);color:var(--ok-fg);border-color:var(--ok-fg)}
.btn-sm.btn-risk{background:var(--risk-bg);color:var(--risk-fg);border-color:var(--risk-fg)}
.urgent-banner{border-inline-start:.45rem solid #b91c1c;background:var(--risk-bg);color:var(--text)}
.urgent-banner h2{color:var(--risk-fg)}
.harness-strip{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem 1rem;border-inline-start:.4rem solid var(--accent);background:var(--surface-2)}
.harness-strip-items{display:flex;flex-wrap:wrap;align-items:center;gap:.45rem .85rem}
.lang-switch{display:inline-flex;align-items:center;gap:.2rem;padding:.15rem;border:1px solid var(--border);border-radius:.45rem;background:var(--surface-2)}
.lang-switch a{display:inline-flex;align-items:center;justify-content:center;min-height:30px;padding:.1rem .45rem;border-radius:.32rem;text-decoration:none;font-size:.78rem;font-weight:700;color:var(--muted)}
.lang-switch a:hover{color:var(--text)}
.lang-switch a[aria-current]{background:var(--accent);color:#fff}
.brand-ver{font-size:.74rem;font-weight:700;padding:.08rem .42rem;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);color:var(--muted);letter-spacing:0}
.portal-footer{max-width:76rem;margin:0 auto;padding:.75rem 1rem 2rem;display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;font-size:.82rem;color:var(--muted);border-top:1px solid var(--border)}
.portal-footer a{color:var(--muted);text-decoration:none}
.portal-footer a:hover{color:var(--accent);text-decoration:underline}
@media(max-width:54rem){html{scroll-padding-top:7.5rem}[id]{scroll-margin-top:7.5rem}.dashboard-grid,.two-col{grid-template-columns:minmax(0,1fr)}.status-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.measured-list{grid-template-columns:minmax(0,1fr)}}
@media(max-width:28rem){html{scroll-padding-top:9.5rem}[id]{scroll-margin-top:9.5rem}.status-tile{padding:.75rem}.row bdi{flex-basis:100%}}
</style>'''
TIMEZONE = ZoneInfo('Europe/Amsterdam')
CONFIRM_SCRIPT_PATH = '/decisions/confirm-choice.js'
CONFIRM_SCRIPT = Path(__file__).with_name('decision-confirm.js').read_text(encoding='utf-8')
CONFIRM_SCRIPT_HASH = 'sha256-' + b64encode(sha256(CONFIRM_SCRIPT.encode('utf-8')).digest()).decode('ascii')


def _version_string() -> str:
    raw = str(getattr(_dokimasia, '__version__', '') or '').strip()
    return raw if raw.startswith('v') else f'v{raw}'


def page(title, content, *, confirm_script=False, wide=False, selected='', research=False, active_tab='', trail=None, show_status=None):
    from . import i18n
    lang = i18n.active_language()
    status_visible = _SHOW_STATUS.get() if show_status is None else bool(show_status)
    script = (f'<script src="{CONFIRM_SCRIPT_PATH}" integrity="{CONFIRM_SCRIPT_HASH}" defer></script>'
              if confirm_script else '')
    main_class = ' class="wide"' if wide else ''
    tab = active_tab or ('investigations' if research else 'overview')
    ver = _version_string()
    footer_lbl = escape(i18n.t('footer.version', version=ver))
    footer_right = (
        f'<a href="{_url(weergave="status", mailbox=selected)}">{escape(i18n.t("nav.status"))}</a>'
        if status_visible else ''
    )
    footer = f'<footer class="portal-footer"><span>{footer_lbl}</span>{footer_right}</footer>'
    return (f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{escape(title)} — Dokimasia</title>{STYLE}{script}</head><body>'
            f'{_navigation(selected, active_tab=tab, trail=trail, show_status=status_visible)}<main{main_class}>'
            f'<h1>{escape(title)}</h1>{content}</main>{footer}</body></html>')


def _active_tz():
    from . import instance as _instance
    if _instance.has_explicit_instance():
        return _instance.current_instance().tzinfo
    return TIMEZONE


def stamp(value):
    local = value.astimezone(_active_tz())
    return f'<time datetime="{local.isoformat()}">{local:%d-%m-%Y %H:%M %Z}</time>'


def label(mailbox):
    from . import instance as _instance
    return escape(_instance.display_name_for_mailbox(mailbox))


PROGRESS = {
    'queued': 'in wachtrij',
    'investigating': 'in onderzoek',
    'finishing': 'afronden',
    'published': 'resultaat gepubliceerd',
    'missing': 'mislukt — geen onderzoek gevonden bij deze keuze',
    'failed': 'mislukt — het onderzoek stopte met een fout',
    'stalled': 'mislukt — na 48 uur nog geen onderzoeksuitkomst',
    'publication_stalled': 'mislukt — na 48 uur nog geen dossier gepubliceerd',
}


def _elapsed(seconds):
    from . import i18n
    hours = max(0, int(seconds)) // 3600
    if hours >= 24:
        days = hours // 24
        return i18n.t('time.day_one') if days == 1 else i18n.t('time.day_many', n=days)
    return i18n.t('time.hours', n=hours) if hours else i18n.t('time.less_than_hour')


def _url(path='/', **params):
    query = urlencode({k: v for k, v in params.items() if v != ''})
    return path + ('?' + escape(query) if query else '')


def _lang_switcher():
    from . import i18n
    active = i18n.active_language()
    items = []
    for code in i18n.SUPPORTED:
        cur = ' aria-current="true"' if code == active else ''
        href = _url('/language', lang=code)
        items.append(f'<a href="{href}"{cur}>{code.upper()}</a>')
    return (f'<div class="lang-switch" role="group" aria-label="{escape(i18n.t("lang.switch_aria"))}">'
            f'{"".join(items)}</div>')


def _navigation(selected, *, active_tab='overview', trail=None, show_status=False):
    from . import i18n
    overview = _url(mailbox=selected)
    stream = _url(weergave='mailstroom', mailbox=selected)
    investigated = _url(weergave='onderzocht', mailbox=selected)
    learning = _url(weergave='leren', mailbox=selected)
    stats = _url(weergave='statistiek', mailbox=selected)
    investigations = _url(onderzoek=1, mailbox=selected)
    status_href = _url(weergave='status', mailbox=selected)
    lbl_overview = i18n.t('nav.overview')
    lbl_stream = i18n.t('nav.mail_stream')
    lbl_investigated = i18n.t('nav.investigated')
    lbl_learning = i18n.t('nav.learning')
    lbl_stats = i18n.t('nav.statistics')
    lbl_inv = i18n.t('nav.investigations')
    lbl_status = i18n.t('nav.status')
    crumb = ''
    if trail:
        parent, href, child = trail
        if parent in ('Overzicht', 'Overview', 'Übersicht', lbl_overview):
            overview = href
        elif parent in ('Onderzoeken', 'Investigations', 'Untersuchungen', lbl_inv):
            investigations = href
        elif parent in ('Mailstroom', 'Mail Stream', 'E-Mail-Stream', lbl_stream):
            stream = href
        elif parent in ('Onderzocht', 'Investigated', 'Untersucht', lbl_investigated):
            investigated = href
        back_lbl = i18n.t('nav.back_to', parent=parent)
        crumb = (f'<p class="trail"><a href="{href}" aria-label="{escape(back_lbl)}">{escape(parent)}</a>'
                 f'<span aria-hidden="true">›</span><span>{escape(child)}</span></p>')
    cur = ' aria-current="page"'
    links = [
        f'<a href="{overview}"{cur if active_tab == "overview" else ""}>{escape(lbl_overview)}</a>',
        f'<a href="{stream}"{cur if active_tab == "mailstroom" else ""}>{escape(lbl_stream)}</a>',
        f'<a href="{investigated}"{cur if active_tab == "onderzocht" else ""}>{escape(lbl_investigated)}</a>',
        f'<a href="{learning}"{cur if active_tab == "leren" else ""}>{escape(lbl_learning)}</a>',
        f'<a href="{stats}"{cur if active_tab == "statistiek" else ""}>{escape(lbl_stats)}</a>',
        f'<a href="{investigations}"{cur if active_tab == "investigations" else ""}>{escape(lbl_inv)}</a>',
    ]
    if show_status:
        links.append(f'<a href="{status_href}"{cur if active_tab == "status" else ""}>{escape(lbl_status)}</a>')
    ver_pill = f'<span class="brand-ver">{escape(_version_string())}</span>'
    return (f'<header class="portal-nav"><nav aria-label="{escape(i18n.t("nav.aria"))}"><div class="nav-bar">'
            f'<a class="brand" href="{overview}"><span class="brand-dot" aria-hidden="true"></span>Dokimasia {ver_pill}</a>'
            f'<div class="tabs">{"".join(links)}</div>{_lang_switcher()}</div>{crumb}</nav></header>')


def _trail(context, child, default):
    from . import i18n
    origin = context.get('from', default)
    mailbox = context.get('mailbox', '')
    if origin == 'investigations':
        return (i18n.t('nav.investigations'), _url(onderzoek=1, mailbox=mailbox, regel=context.get('regel', ''),
                                     onterecht=context.get('onterecht', ''), pagina=context.get('pagina', ''))
                + '#investigations', child)
    return i18n.t('nav.overview'), _url(mailbox=mailbox) + '#' + origin, child


def _decision_page(title, content, context, child, *, default='pending', confirm_script=False):
    return page(title, content, confirm_script=confirm_script, selected=context.get('mailbox', ''),
                research=context.get('from') == 'investigations', trail=_trail(context, child, default))


def unknown_choice(ident, context):
    from . import i18n
    url = _url(f'/decisions/{ident}', **context)
    title = i18n.t('decisions.unknown_choice_title')
    return _decision_page(title, f'<p>{escape(i18n.t("decisions.unknown_choice_body"))}</p>'
                          f'<p><a class="tap" href="{url}">{escape(i18n.t("decisions.back_to_decision"))}</a></p>',
                          context, title)


def _subject(subject):
    from . import i18n
    if subject is None:
        return escape(i18n.t('subject.unavailable'))
    return escape(subject.strip() or i18n.t('subject.empty'))


def _row_contents(row, seconds):
    from . import i18n
    mc = row.get('mailclient_state') or {}
    pill = ''
    if mc.get('kind') == 'junk_transition':
        pill = ' ' + _badge(i18n.t('mailclient.junk'), 'risk')
    elif mc.get('kind') == 'archive_kept':
        pill = ' ' + _badge(i18n.t('mailclient.archive'), 'info')
    return (f'<bdi>{_subject(row["subject"])}</bdi>'
            f'<span class="row-meta">{label(row["mailbox"])} · {escape(i18n.t("time.ago", elapsed=_elapsed(seconds)))}{pill}</span>')


def _decision_rows(rows, now, since, selected, origin):
    links = []
    for row in rows:
        url = _url(f'/decisions/{row["id"]}', mailbox=selected, **{'from': origin})
        age = row['age_seconds'] if since is None else (now - row[since]).total_seconds()
        links.append(f'<li><a class="row" href="{url}">{_row_contents(row, age)}</a></li>')
    return '<ul class="rows">' + ''.join(links) + '</ul>'


def _section(key, title, items):
    return f'<section class="panel" aria-labelledby="{key}"><h2 id="{key}">{title}</h2>{items}</section>'


def _trend(days):
    from . import i18n
    if days is None:
        return f'<p>{escape(i18n.t("decisions.trend.unavailable"))}</p>'
    top = max((total or 0 for _, total in days), default=0)
    today_lbl = i18n.t('decisions.trend.today')
    bars, values = [], []
    for i, (day, total) in enumerate(days):
        x = 12 + 21 * i
        if total:
            h = 88 * total / top
            color = '#164880' if i == 13 else '#597b9e'
            bars.append(f'<rect x="{x}" y="{98-h:.4f}" width="13" height="{h:.4f}" fill="{color}"/>')
        if i == 13:
            bars.append(f'<path d="M{x} 103h13" stroke="#164880" stroke-width="3"/>')
        value = '— / ' + i18n.t('decisions.tile.unavailable_note') if total is None else str(total)
        values.append(f'<tr><th scope="row"><time datetime="{day.isoformat()}">{day:%d-%m-%Y}</time>'
                      f'{f" ({today_lbl})" if i == 13 else ""}</th><td>{value}</td></tr>')
    diagram = ('<svg class="trend" viewBox="0 0 320 130" aria-hidden="true">'
               '<path d="M11 98h300" stroke="#43536c"/>' + ''.join(bars) +
               f'<text x="0" y="102" font-size="10" fill="#192336">0</text>'
               f'<text x="12" y="121" font-size="11" fill="#192336">{days[0][0]:%d-%m}</text>'
               f'<text x="310" y="121" text-anchor="end" font-size="11" fill="#192336">{days[-1][0]:%d-%m} · {escape(today_lbl)}</text></svg>')
    empty = '' if top else f'<p>{escape(i18n.t("decisions.trend.empty"))}</p>'
    return (f'<p>{escape(i18n.t("decisions.trend.intro"))}</p>' + diagram + empty
            + f'<details><summary>{escape(i18n.t("decisions.trend.daily_numbers"))}</summary>'
            f'<table><thead><tr><th scope="col">{escape(i18n.t("decisions.trend.date"))}</th>'
            f'<th scope="col">{escape(i18n.t("decisions.trend.count"))}</th></tr></thead><tbody>'
            + ''.join(values) + '</tbody></table></details>')


def _activity(activity, complete):
    from . import i18n
    event_names = {
        'warning': i18n.t('decisions.activity.warning'),
        'question': i18n.t('decisions.activity.question'),
        'answer': i18n.t('decisions.activity.answer'),
    }
    items = []
    for mailbox, row in sorted(activity.items()):
        events = [(row[key], priority, title) for priority, (key, title) in enumerate(event_names.items()) if row.get(key)]
        if events:
            at, _, title = max(events)
            text = f'{title} · {stamp(at)}'
        else:
            text = i18n.t('decisions.activity.none') if complete else i18n.t('decisions.activity.partial')
        items.append(f'<li class="row"><strong>{label(mailbox)}</strong><span>{text}</span></li>')
    note = '' if complete else f'<p>{escape(i18n.t("decisions.activity.partial_note"))}</p>'
    return note + '<ul class="rows">' + ''.join(items) + '</ul>'


def _sent_watch_banner(alerts, labels):
    from . import i18n, instance as _instance
    if not alerts:
        return ''
    items = []
    for a in alerts[:5]:
        ak = str(a.get('alert_kind') or '')
        meta = i18n.lookup('SENT_WATCH_ALERT_META', ak)
        lbl, tone = meta if meta is not None else (ak or 'Sent Watch', 'risk')
        when_html = f' · {stamp(a["created_at"])}' if a.get('created_at') else ''
        summary = escape(str(a.get('summary') or ''))
        mail_link = ''
        uv = int(a.get('mail_uidvalidity') or 0)
        uid = int(a.get('mail_uid') or 0)
        if uv > 0 and uid > 0:
            mb_raw = str(a.get('mailbox') or '')
            try:
                mb_lbl = _instance.label_for_mailbox(mb_raw)
            except KeyError:
                mb_lbl = mb_raw.split('@', 1)[0]
            if mb_lbl in labels:
                href = _url('/', weergave='mail', mailbox=mb_lbl, uv=str(uv), uid=str(uid))
                mail_link = f' · <a href="{href}">{escape(i18n.t("portal.investigated.open_mail"))}</a>'
        items.append(
            f'<li><div class="row"><span>{_badge(lbl, tone)} '
            f'<bdi>{summary}</bdi></span>'
            f'<span class="row-meta">{label(a["mailbox"])}{when_html}{mail_link}</span></div></li>'
        )
    return (
        f'<section class="panel urgent-banner" role="alert" aria-labelledby="sent-watch-urgent">'
        f'<h2 id="sent-watch-urgent">{escape(i18n.t("portal.overview.sent_watch_heading"))}</h2>'
        f'<p class="muted">{escape(i18n.t("portal.overview.sent_watch_note"))}</p>'
        f'<ul class="rows">{"".join(items)}</ul></section>'
    )


def _harness_callout(harness, selected):
    from . import i18n
    if not isinstance(harness, dict):
        return ''
    active_n = int(harness.get('investigator_active') or 0)
    pending_iban = int(harness.get('pending_iban_receipts') or 0)
    inv7 = harness.get('investigator_7d') or {}
    tot7 = int(inv7.get('total') or 0)
    if not (active_n or pending_iban or tot7):
        return ''
    bits = []
    if active_n:
        bits.append(_badge(i18n.t('portal.overview.harness_active', n=active_n), 'info'))
    if pending_iban:
        bits.append(_badge(i18n.t('portal.overview.harness_iban_pending', n=pending_iban), 'warn'))
    if tot7:
        bits.append(
            f'<span class="muted">{escape(i18n.t("portal.overview.harness_7d", cleared=int(inv7.get("cleared") or 0), upgraded=int(inv7.get("upgraded") or 0)))}</span>'
        )
    href = _url('/', weergave='onderzocht', mailbox=selected)
    return (
        f'<section class="panel harness-strip" aria-label="{escape(i18n.t("portal.overview.harness_heading"))}">'
        f'<div class="harness-strip-items"><strong>{escape(i18n.t("portal.overview.harness_heading"))}</strong>'
        f'{"".join(bits)}</div>'
        f'<a class="tap" href="{href}">{escape(i18n.t("portal.overview.harness_open"))}</a></section>'
    )


def inbox(rows, recent, labels, selected, running, stats):
    from . import i18n
    content = []
    if len(labels) > 1:
        links = []
        for key, text in [('', i18n.t('nav.all_mailboxes')), *((k, k.capitalize()) for k in sorted(labels))]:
            current = ' aria-current="true"' if key == selected else ''
            links.append(f'<a href="{_url(mailbox=key)}"{current}>{escape(text)}</a>')
        content.append(f'<nav class="mail-filter" aria-label="{escape(i18n.t("nav.filter_mailbox"))}">{"".join(links)}</nav>')
    harness = stats.get('agent_harness') or {}
    sw_banner = _sent_watch_banner(harness.get('sent_watch_alerts') or (), labels)
    if sw_banner:
        content.append(sw_banner)
    current = [row for row in running if row['progress'] in ACTIVE_RESEARCH]
    incomplete = [row for row in running if row['progress'] not in ACTIVE_RESEARCH]
    now, days = stats['now'], stats['days']
    tiles = []
    for title, total, note, anchor in (
        (i18n.t('decisions.tile.pending_title'), len(rows), i18n.t('decisions.tile.pending_note'), 'pending'),
        (i18n.t('decisions.tile.running_title'), len(current), i18n.t('decisions.tile.running_note'), 'running'),
        (i18n.t('decisions.tile.today_title'), days[-1][1] if days is not None else '—',
         i18n.t('decisions.tile.today_note') if days is not None else i18n.t('decisions.tile.unavailable_note'), None),
        (i18n.t('decisions.tile.week_title'), stats['week'], i18n.t('decisions.tile.week_note'), None),
    ):
        tile = f'<strong>{escape(title)}</strong><span class="metric">{total}</span><small>{escape(note)}</small>'
        tiles.append(f'<a class="panel status-tile" href="#{anchor}">{tile}</a>' if anchor else
                     f'<div class="panel status-tile">{tile}</div>')
    callout = _harness_callout(harness, selected)
    pending = _decision_rows(rows, now, 'published_at', selected, 'pending') if rows else f'<p>{escape(i18n.t("decisions.empty.pending"))}</p>'
    active = _decision_rows(current, now, None, selected, 'running') if current else f'<p>{escape(i18n.t("decisions.empty.running"))}</p>'
    if incomplete:
        active += f'<h3>{escape(i18n.t("decisions.incomplete_heading"))}</h3>' + _decision_rows(incomplete, now, None, selected, 'running')
    receipts = (_decision_rows(recent, now, 'answered_at', selected, 'receipts') if recent else f'<p>{escape(i18n.t("decisions.empty.receipts"))}</p>')
    content.extend(['<div class="status-grid">', *tiles, '</div>', callout, '<div class="dashboard-grid"><div>',
                    _section('pending', escape(i18n.t('decisions.section.pending')), pending),
                    _section('running', escape(i18n.t('decisions.section.running')), active),
                    _section('receipts', escape(i18n.t('decisions.section.receipts')), receipts), '</div><div>',
                    _section('trend', escape(i18n.t('decisions.section.trend')), _trend(days)),
                    _section('mailboxes', escape(i18n.t('decisions.section.mailboxes')), _activity(stats['activity'], days is not None)), '</div></div>'])
    return page(i18n.t('decisions.overview_title'), ''.join(content), wide=True, selected=selected)


def _effect(d):
    from . import i18n
    r = d['effect'] or {}
    result = r.get('result')
    if result == 'wacht' and not (r['applied_at'] or r['skip_reason'] or r['attempts'] >= MAX_ATTEMPTS):
        return i18n.t('decisions.queued'), i18n.t('decisions.effect.queued_body')
    if result == 'dismissed':
        expiry = r['until_at']
        suffix = (i18n.t('decisions.effect.dismissed_until', stamp=stamp(datetime.fromtimestamp(expiry, timezone.utc)))
                  if expiry else '')
        return i18n.t('decisions.not_executed'), i18n.t('decisions.effect.dismissed_body', suffix=suffix)
    if result in {'junked', 'held'} and r['applied_at'] and not r['skip_reason']:
        message = i18n.t('decisions.effect.junked') if result == 'junked' else i18n.t('decisions.effect.held')
        return i18n.t('decisions.executed'), i18n.t('decisions.effect.processed_at', message=message, stamp=stamp(r['applied_at']))
    if result == 'queued' and not r['skip_reason']:
        return i18n.t('decisions.queued'), ''  # Report the actual research progress, not mailbox-worker status.
    known = {'trusted': i18n.t('decisions.effect.trusted'),
             'discuss': i18n.t('decisions.effect.discuss')}
    if result == 'verdict_spam' and not r['skip_reason']:
        return i18n.t('decisions.verdict_saved'), i18n.t('decisions.effect.verdict_spam')
    if result in known and not r['skip_reason']:
        return i18n.t('decisions.executed'), known[result]
    if result == 'skipped' or (result == 'wacht' and (r['skip_reason'] or r['attempts'] >= MAX_ATTEMPTS)):
        return i18n.t('decisions.not_executed'), i18n.t('decisions.effect.not_executed_body')
    return i18n.t('decisions.not_recorded'), i18n.t('decisions.execution_not_recorded')


def explanation(text):
    from . import i18n
    return f'<p><strong>{escape(i18n.t("decisions.what_happens"))}</strong></p><p>{escape(text)}</p>'


SPAM_TRAINING = ('Je Dokimasia-oordeel traint rspamd niet. '
                 'Rspamd leert alleen als jij de mail zelf naar Junk verplaatst.')


FLAG_VERDICTS = {'legitiem': 'Legitiem bevestigd voor deze mail', 'verdacht': 'Verdacht — niet bevestigd',
                 'schadelijk': 'Schadelijk bevestigd', 'onbeslist': 'Onbeslist'}


def actions_for(d):
    return d.get('choices', {})


def _confirmation_dialog(path, version, token, heading):
    from . import i18n
    return ('<dialog id="confirm-choice" role="dialog" aria-modal="true" '
            'aria-labelledby="confirm-title" aria-describedby="confirm-summary">'
            f'<h2 id="confirm-title">{escape(heading)}</h2><p id="confirm-summary"></p>'
            f'<form action="{path}/answer" method="post">'
            f'<input type="hidden" name="version" value="{version}">'
            f'<input type="hidden" name="csrf" value="{escape(token)}">'
            '<input type="hidden" name="review_basis" id="confirm-basis">'
            '<div class="dialog-actions">'
            f'<button class="action dialog-cancel" id="cancel-choice" type="button" autofocus>{escape(i18n.t("decisions.cancel"))}</button>'
            f'<button class="action" id="submit-choice" name="action" type="submit">{escape(i18n.t("decisions.confirm_choice"))}</button>'
            '</div></form></dialog>')


def _manual_receipt(action, *, restore):
    from . import i18n
    lang = i18n.active_language()
    proof = action['proof'] or {}
    status = action['status']
    if status == 'succeeded':
        title = i18n.t('decisions.restored_to_inbox') if restore else i18n.t('decisions.executed')
        if restore:
            block = {'prior_label_restored': 'Blokkade van deze keuze opgeheven.',
                     'later_label_retained': 'Een later label blijft gelden.',
                     'other_reason_remains': 'Een andere blokkadereden blijft gelden.',
                     'no_owned_block': 'Geen blokkade van deze keuze aanwezig.'}.get(proof.get('block'), '')
            text = (i18n.t('review.restore_text') if lang != 'nl'
                    else ('Het spam-signaal van deze keuze is ingetrokken. ' + block
                          + ' De eerdere rspamd-spamtraining is niet ongedaan gemaakt.'))
        else:
            text = (i18n.t('review.spam_move') if lang != 'nl'
                    else ('Verplaatst naar Junk en afzender geblokkeerd voor deze mailbox. '
                          'De Junk-kopie is bedoeld voor spamtraining van rspamd; het leerresultaat is hier niet zichtbaar.'))
    elif status in ('no_effect', 'failed'):
        title = i18n.t('decisions.not_executed')
        text = i18n.t('decisions.no_mailbox_action')
    elif status == 'pending':
        title = i18n.t('decisions.restore_queued') if restore else i18n.t('decisions.queued')
        text = i18n.t('decisions.manual.queued_body')
    elif status in ('applying', 'copy_verified'):
        title = i18n.t('decisions.in_progress_check')
        text = (i18n.t('decisions.manual.copy_verified_in_progress') if proof.get('copy_verified')
                else i18n.t('decisions.manual.copy_unverified_in_progress'))
    else:
        verified = proof.get('copy_verified') is True
        title = i18n.t('decisions.partially_executed') if verified else i18n.t('decisions.execution_unconfirmed')
        destination = 'INBOX' if restore else 'Junk'
        if lang == 'nl':
            source = {'absent': 'De oorspronkelijke bron-UID was afwezig bij controle.',
                      'present': 'De oorspronkelijke bron-UID was nog aanwezig bij controle.'}.get(
                          proof.get('source_state') or '', 'De bronstatus is niet bevestigd.')
            observed = {'present': 'De exacte doel-UID was bij controle aanwezig.',
                        'absent': 'De exacte doel-UID was bij controle afwezig.'}.get(
                            proof.get('target_state') or '', 'De huidige aanwezigheid van de doelkopie is niet bevestigd.')
            target = (f'De kopie naar {destination} is eerder bewezen. {observed}' if verified else
                      f'Geen bewezen doelkopie; mogelijk staat er al een kopie in {destination}.')
            block = ('Dokimasia heeft de blokkade van deze keuze en het spam-signaal nog niet ingetrokken.'
                     if restore else 'Dokimasia heeft geen nieuwe afzenderblokkade voor deze keuze toegepast.')
            text = (f'{source} {target} {block} Nieuwe handmatige mailboxacties zijn gepauzeerd. '
                    'Dokimasia probeert de kopie niet opnieuw. Controleer zo nodig de locaties in je mailclient.')
        else:
            text = i18n.t('decisions.manual.unconfirmed_body', destination=destination)
    when = f' · {stamp(action["recorded_at"])}' if action.get('recorded_at') else ''
    reason = f'<p>{escape(i18n.t("decisions.execution_status"))}: <code>{escape(action["reason"])}</code></p>' if action.get('reason') else ''
    return f'<section class="panel"><h2>{escape(title)}</h2><p>{text}{when}</p>{reason}</section>'


def _confirm_form(path, version, token, basis, choice, effect, heading, context):
    from . import i18n
    return (f'<section class="panel"><h2>{escape(heading)}</h2>'
            f'<h3>{escape(effect["label"])}</h3>{explanation(effect["text"])}'
            f'<form action="{path}/answer" method="post">'
            f'<input type="hidden" name="version" value="{version}">'
            f'<input type="hidden" name="csrf" value="{escape(token)}">'
            f'<input type="hidden" name="review_basis" value="{escape(basis)}">'
            f'<button class="action" name="action" value="{escape(choice)}">{escape(i18n.t("decisions.confirm_choice"))}</button></form>'
            f'<p><a class="tap" href="{_url(path, **context)}">{escape(i18n.t("decisions.cancel"))}</a></p></section>')


def _receipt(d, context, *, confirm=None, token=None):
    from . import i18n
    choice = d['choice']
    button = receipt_label(d)
    receipt = d.get('review_receipt')
    receipt_title = i18n.t('decisions.receipt_title')
    received_at = i18n.t('decisions.received_at')
    if receipt is not None:
        manual = d.get('manual_actions') or {}
        path = f'/decisions/{d["id"]}'
        extras = ''.join(_manual_receipt(r, restore=effect == 'restore_inbox') for effect, r in manual.items())
        if token and (basis := d.get('choice_bases', {}).get('restore_inbox')):
            effect = d['choices']['restore_inbox']
            if confirm == 'restore_inbox':
                extras += _confirm_form(
                    path, d['source_version'], token, basis, 'restore_inbox', effect,
                    i18n.t('decisions.confirm_restore_heading',
                           subject=d['subject'] or i18n.t('decisions.this_message'),
                           mailbox=d['mailbox']),
                    context,
                )
            else:
                extras += f'<p><a class="action" href="{_url(path, confirm="restore_inbox", **context)}">{escape(effect["label"])}</a></p>'
        status = i18n.t('decisions.verdict_not_recorded') if not button else (
            i18n.t('decisions.choice_saved') if receipt_is_self(d) else i18n.t('decisions.verdict_saved'))
        return _decision_page(receipt_title,
            f'<section class="panel outcome"><h2>{escape(status)}</h2>'
            f'<p><strong>{escape(button or i18n.t("decisions.unknown_contract"))}</strong> — '
            f'{escape(receipt["effect_text"] if button else i18n.t("decisions.not_recorded"))}</p></section>'
            f'<p><bdi>{_subject(d["subject"])}</bdi> · {label(d["mailbox"])} · {escape(received_at)} {stamp(d["answered_at"])}</p>'
            + extras + _decision_context(d), context, receipt_title, default='receipts')
    audit_only = choice == 'flag_unneeded' and not d['effect']
    status, message = (i18n.t('decisions.verdict_saved'), i18n.t('decisions.no_mailbox_action')) if audit_only else _effect(d)
    if not button:
        button = i18n.t('decisions.unknown_choice_label')
        status = i18n.t('decisions.not_recorded')
        message = i18n.t('decisions.execution_not_recorded')
    elif choice == 'flag_spam' and (d['effect'] or {}).get('action') == 'hold':
        message = f'{i18n.t("decisions.sender_blocked_prefix")} {message} {i18n.t("decisions.spam_training_note")}'
    progress = d.get('research_progress')
    if progress:
        state = progress['progress']
        if state not in ACTIVE_RESEARCH and state != 'published':
            status = i18n.t('decisions.not_executed')
        elif state == 'published':
            status = i18n.t('decisions.executed')
        prog_text = i18n.lookup('PROGRESS', state, PROGRESS.get(state, state))
        res_lbl = i18n.t('decisions.receipt.investigation_label')
        message += f' {escape(res_lbl)}: {escape(str(prog_text))}.'
    elif not message:
        message = escape(i18n.t('decisions.receipt.live_progress_unavailable'))
    archive = (f'<p>{escape(i18n.t("decisions.receipt.archived_note"))}</p>'
               if progress and progress['archived'] and progress['progress'] != 'published' else '')
    kind_lbl = i18n.lookup('KINDS', d['kind'], KINDS.get(d['kind'], d['kind']))
    return _decision_page(receipt_title,
                f'<section class="panel outcome"><h2>{escape(status)}</h2>'
                f'<p><strong>{escape(button)}</strong> — {message.strip()}</p>{archive}</section>'
                f'<p><bdi>{_subject(d["subject"])}</bdi> · {escape(kind_lbl)} · {label(d["mailbox"])} · {escape(received_at)} {stamp(d["answered_at"])}</p>'
                + _decision_context(d), context, receipt_title, default='receipts')


def investigations(rows, rules, labels, selected, rule, lowered, number):
    from . import i18n
    from .i18n.localize import localize_research_text, localize_signal_text

    def options(values, current, everything):
        return f'<option value="">{escape(everything)}</option>' + ''.join(
            f'<option value="{escape(v)}"{" selected" if v == current else ""}>{escape(v)}</option>' for v in values)

    lang = i18n.active_language()
    inv_title = i18n.t('decisions.investigations_title')
    if rows is None:
        return page(inv_title, f'<p>{escape(i18n.t("decisions.investigations_unavailable"))}</p>', wide=True,
                    selected=selected, research=True)
    filters = '<form class="filters" action="/" method="get"><input type="hidden" name="onderzoek" value="1">'
    if len(labels) > 1:
        filters += f'<label>{escape(i18n.t("decisions.mailbox"))} <select name="mailbox">' + options(labels, selected, i18n.t('nav.all_mailboxes')) + '</select></label>'
    elif selected:
        filters += f'<input type="hidden" name="mailbox" value="{escape(selected)}">'
    filters += f'<label>{escape(i18n.t("decisions.filter.rule"))} <select name="regel">' + options(rules, rule, i18n.t('decisions.filter.all_rules')) + '</select></label>'
    checked = ' checked' if lowered else ''
    filters += f'<label class="checks"><input type="checkbox" name="onterecht" value="1"{checked}> {escape(i18n.t("decisions.filter.only_lowered"))}</label> <button>{escape(i18n.t("decisions.filter.submit"))}</button></form>'
    content = [filters, '<div class="panel rows" id="investigations">']
    for row in rows[:100]:
        text = _row_contents(row, row['age'])
        if row['decision_id']:
            path = f'/decisions/{row["decision_id"]}'
            url = _url(path, mailbox=selected, regel=rule, onterecht=lowered,
                       pagina=number or '', **{'from': 'investigations'})
            content.append(f'<article><a class="row" href="{url}">{text}</a></article>')
            continue
        levels = {'safe': 0, 'review': 1, 'suspicious': 2, 'phishing': 3}
        reasons = [f'{localize_signal_text(reason, lang)} ({levels.get(event["floor"], 0) - levels.get(event["before"], 0):+d})'
                   for event in row['raises'] or [] for reason in event['reasons']]
        initial = [localize_signal_text(r, lang) for r in (row['initial_reasons'] or [])]
        why = ' · '.join(reasons or initial) or i18n.t('decisions.inv.color_only')
        outcome = i18n.lookup('INVESTIGATION_OUTCOMES', row['outcome'],
                              i18n.lookup('INVESTIGATION_OUTCOMES', 'default', 'Undecided'))
        judgement = i18n.lookup('INVESTIGATION_JUDGEMENTS', row['choice'],
                                i18n.lookup('INVESTIGATION_JUDGEMENTS', 'default', 'Not recorded'))
        verdict_lbl = i18n.lookup('FLAG_VERDICTS', row['verdict'],
                                  i18n.lookup('FLAG_VERDICTS', 'onbeslist', 'Undecided'))
        summary_txt = localize_research_text(row['summary'], lang) if row.get('summary') else i18n.t('decisions.inv.unavailable')
        content.append(f'<article><details><summary><span class="row">{text}</span></summary>'
                       f'<dl><dt>{escape(i18n.t("decisions.inv.original_reason"))}</dt><dd>{escape(why)}</dd>'
                       f'<dt>{escape(i18n.t("decisions.inv.result"))}</dt><dd>{escape(summary_txt)}<br>'
                       f'{escape(verdict_lbl)} · {escape(outcome)}</dd>'
                       f'<dt>{escape(i18n.t("decisions.inv.human_verdict"))}</dt><dd>{escape(judgement)}</dd></dl></details></article>')
    if not rows:
        content.append(f'<p>{escape(i18n.t("decisions.inv.empty"))}</p>')
    content.append(f'</div><nav class="tabs" aria-label="{escape(i18n.t("decisions.inv.pager_aria"))}">')
    for n, title in ((number - 1, i18n.t('decisions.inv.newer')), (number + 1, i18n.t('decisions.inv.older'))):
        if n >= 0 and (n < number or len(rows) > 100):
            url = _url(onderzoek=1, mailbox=selected, regel=rule, onterecht=lowered, pagina=n)
            content.append(f'<a href="{url}">{escape(title)}</a>')
    content.append('</nav>')
    return page(inv_title, ''.join(content), wide=True, selected=selected, research=True)


def _report(report):
    from . import i18n
    from .i18n.localize import localize_research_text
    lang = i18n.active_language()
    summary = localize_research_text(report['summary'], lang)
    findings = [localize_research_text(f, lang) for f in report['findings']]
    return (f'<p class="evidence">{escape(summary)}</p>'
            f'<h3>{escape(i18n.t("decisions.findings_heading"))}</h3><ul>'
            + ''.join(f'<li class="evidence">{escape(finding)}</li>' for finding in findings) + '</ul>')


def _relation_context(claims):
    if not claims:
        return ''
    from . import i18n
    rel_labels = i18n.catalog().get('RELATION_LABELS') or RELATION_LABELS
    states = i18n.catalog().get('RELATION_STATES') or {}
    names = i18n.catalog().get('RELATION_SAMPLE_NAMES') or {}
    reasons_map = i18n.catalog().get('RELATION_REASONS') or {}
    unavail = states.get('niet_beschikbaar', i18n.t('decisions.inv.unavailable'))
    out = [f'<section class="panel"><h2>{escape(i18n.t("decisions.relation.heading"))}</h2>',
           f'<p>{escape(i18n.t("decisions.relation.note"))}</p><dl>']
    for key in RELATION_LABELS:
        if key == 'shapes_top':  # same distribution; no duplicate count card
            continue
        title = rel_labels.get(key, RELATION_LABELS[key])
        data = claims.get(key) or {'status': 'niet_beschikbaar'}
        status = data['status']
        text = [states.get(status, unavail)]
        if data.get('as_of'):
            text.append(i18n.t('decisions.relation.as_of', stamp=stamp(datetime.fromisoformat(data['as_of']))))
        else:
            text.append(i18n.t('decisions.relation.as_of_unavailable'))
        if data.get('window_start'):
            text.append(i18n.t('decisions.relation.window_from', stamp=stamp(datetime.fromisoformat(data['window_start']))))
        if data.get('reason'):
            raw_reason = data['reason']
            text.append(reasons_map.get(raw_reason, raw_reason.replace('_', ' ')))
        if data.get('sample'):
            sample_str = ', '.join(f'{names[k]} {v}' for k, v in data['sample'].items() if k in names)
            if sample_str:
                text.append(i18n.t('decisions.relation.coverage', items=sample_str))
        val = data.get('value') if status == 'actueel' else None
        if val is not None:
            from .i18n.localize import localize_shape
            if key == 'shape_seen':
                text.append('; '.join(f"{localize_shape(x['vorm'])}: {x['aantal']} ({stamp(datetime.fromisoformat(x['eerste']))} — "
                                      f"{stamp(datetime.fromisoformat(x['laatste']))})" for x in val))
            elif key == 'twin':
                text.append(localize_shape(val))
            elif key == 'reply_latency_h':
                text.append(i18n.t('decisions.relation.latency_val', hours=val['uren'], pairs=val['paren']))
            else:
                text.append(f"{val['aantal']} / {val['basis']}" +
                            (f" ({val['percentage']:g}%)" if key == 'reply_rate' else ''))
        out.append(f'<dt>{escape(title)}</dt><dd>{escape(" · ".join(text))}</dd>')
    return ''.join(out) + '</dl></section>'


def _decision_context(d):
    from . import i18n
    from .i18n.localize import localize_research_text, localize_signal_text
    lang = i18n.active_language()
    advice = d.get('advice')
    source = d.get('review_source') or {}
    flag = d.get('flag_investigation') or {}
    content = [f'<h2>{escape(i18n.t("decisions.phase1_heading"))}</h2>']
    if profile := d.get('profile_source'):
        status_map = i18n.catalog(lang).get('PROFILE_ACTION_STATUS') or {}
        if profile['action_status'] == 'succeeded':
            state = (status_map.get('succeeded_moved') if profile['action_reason'] == 'moved_verified'
                     else status_map.get('succeeded_flagged')) or ''
        else:
            state = status_map.get(profile['action_status'], status_map.get('default', ''))
        proof = profile['action_proof'] or {}
        if proof.get('copy_verified') and profile['action_status'] == 'uncertain':
            state += status_map.get('uncertain_copy_verified_suffix', '')
        reason_map = i18n.catalog(lang).get('PROFILE_REASON') or {}
        reason = reason_map.get(profile['reason'], reason_map.get('default', ''))
        content.append(f'<section class="panel"><h3>{escape(i18n.t("decisions.auto_handling_heading"))}</h3>'
                       f'<p>{escape(reason)}.</p><p>{escape(state)}.</p></section>')
    reasons = list(dict.fromkeys(flag.get('initial_reasons') or source.get('initial_reasons') or []))
    evidence = d.get('evidence') or source.get('phase_one')
    # SQL 014 already exposes the exact frozen P1 dossier to the scoped reader.
    # Do not re-query the current contact or change any historical SQL projection.
    counts = ((d.get('profile_source') or {}).get('dossier') or {}).get('profile_relation')
    if counts:
        evidence = dict(evidence or {}, profile_relation=counts)
    if evidence:
        from .decision_explanation import explain
        warning = evidence.get('bill_warning') if isinstance(evidence, dict) else None
        if isinstance(warning, str) and warning:
            content.append(f'<section class="panel"><h2>{escape(i18n.t("decisions.payment_warning_heading"))}</h2>'
                           f'<p><bdi>{escape(localize_signal_text(warning[:500], lang))}</bdi></p></section>')
        raises, context, risk = explain(evidence, d.get('model_verdict'), d.get('category'), d.get('model_reasons'))
        if raises:
            content.append(f'<section class="panel"><h2>{escape(i18n.t("explain.raise_title"))}</h2><ul>'
                           + ''.join(f'<li>{escape(reason)}</li>' for reason in raises) + '</ul></section>')
            raises_set = set(raises)
            reasons = [r for r in reasons if r not in raises_set and localize_signal_text(r, lang) not in raises_set]
        if risk:
            content.append(f'<p>{escape(risk)}</p>')
        if context:
            content.append(f'<details><summary>{escape(i18n.t("decisions.context_summary"))}</summary><ul>'
                           + ''.join(f'<li>{escape(entry)}</li>' for entry in context) + '</ul></details>')
    hard = [*(source.get('hard_hits') or []), *(source.get('covered_hard_hits') or [])]
    if source.get('stamp_dmarc') == 'fail':
        hard.append(i18n.t('decisions.stamped_dmarc_fail'))
    if reasons or hard:
        loc_extra = [localize_signal_text(r, lang) for r in dict.fromkeys([*reasons, *hard])]
        content.append('<ul>' + ''.join(f'<li>{escape(reason)}</li>' for reason in dict.fromkeys(loc_extra)) + '</ul>')
    elif not evidence:
        content.append(f'<p>{escape(i18n.t("decisions.not_recorded"))}</p>')
    content.append(f'<section class="panel"><h2>{escape(i18n.t("decisions.phase2_heading"))}</h2>')
    local = source.get('local_summary') or flag.get('summary')
    verdict = (source.get('local_verdict') or flag.get('verdict')) if source.get('local_complete') else None
    report = d.get('report') or (advice or {}).get('report')
    if local:
        verdict_txt = i18n.lookup('FLAG_VERDICTS', verdict, i18n.t('decisions.not_recorded')) if verdict else i18n.t('decisions.not_recorded')
        content.append(f'<h3>{escape(i18n.t("decisions.local_second_opinion_heading"))}</h3>'
                       f'<p>{escape(localize_research_text(local, lang))}</p>'
                       f'<p>{escape(i18n.t("decisions.investigation_verdict_label"))} {escape(verdict_txt)}</p>')
    if report:
        content.append(f'<h3>{escape(i18n.t("decisions.dossier_review_heading"))}</h3>' + _report(report)
                       + f'<p>{escape(i18n.t("decisions.dossier_verdict_unrecorded"))}</p>')
    if advice and advice['state'] == 'queued':
        content.append(f'<p>{escape(i18n.t("decisions.ai_running"))}</p>')
    elif advice and advice['state'] != 'published' and not report:
        content.append(f'<p>{escape(i18n.t("decisions.deepening_unavailable"))}</p>')
    if not local and not report:
        content.append(f'<p>{escape(i18n.t("decisions.investigation_verdict_unrecorded"))}</p>')
    human = i18n.t('decisions.human_self_not_given') if receipt_is_self(d) else receipt_label(d)
    content.append(f'<p><strong>{escape(i18n.t("decisions.uncertainty_label"))}</strong> '
                   f'{escape(i18n.t("decisions.uncertainty_body"))}</p>'
                   f'<p><strong>{escape(i18n.t("decisions.human_verdict_label"))}</strong> '
                   f'{escape(human or i18n.t("decisions.not_recorded"))}</p></section>')
    return ''.join(content) + _relation_context(d.get('relation_context_v2'))


def _badge(text, tone='ok'):
    cls = {'ok': 'badge-ok', 'warn': 'badge-warn', 'risk': 'badge-risk', 'info': 'badge-info'}.get(tone, 'badge-ok')
    return f'<span class="badge {cls}">{escape(str(text))}</span>'


def _mailclient_banner(d):
    from . import i18n
    mc = d.get('mailclient_state') or {}
    kind = mc.get('kind')
    if d.get('status') != 'open' or kind not in ('junk_transition', 'archive_kept'):
        return '', None
    when = f' ({stamp(mc["observed_at"])})' if mc.get('observed_at') else ''
    aria = escape(i18n.t('mailclient.banner.aria'))
    if kind == 'junk_transition':
        html = (
            f'<section class="panel mailclient-banner junk" aria-label="{aria}">'
            f'<h2>{escape(i18n.t("mailclient.banner.junk_heading"))}</h2>'
            f'<p>{i18n.t("mailclient.banner.junk_body", when=when)}</p></section>'
        )
        return html, 'review_spam'
    html = (
        f'<section class="panel mailclient-banner" aria-label="{aria}">'
        f'<h2>{escape(i18n.t("mailclient.banner.archive_heading"))}</h2>'
        f'<p>{i18n.t("mailclient.banner.archive_body", when=when)}</p></section>'
    )
    return html, 'review_self'


def _measured_summary(d):
    """Localized structured summary of what Dokimasia actually measured for this mail."""
    from . import i18n
    source = d.get('review_source') or {}
    evidence = d.get('evidence') or source.get('phase_one')
    if isinstance(evidence, str):
        try:
            import json
            evidence = json.loads(evidence)
        except ValueError:
            evidence = None
    if not isinstance(evidence, dict) or not evidence:
        return ''

    rows = []
    # 1. Verdict & floor
    mv = d.get('model_verdict') or evidence.get('model_verdict')
    fl = evidence.get('floor')
    if mv or fl:
        tone = 'risk' if (mv in ('suspicious', 'phishing') or fl in ('suspicious', 'phishing')) else (
            'warn' if (mv == 'review' or fl == 'review') else 'ok')
        bits = []
        if mv:
            bits.append(i18n.t('portal.measured.ai_verdict', mv=mv))
        if fl:
            bits.append(i18n.t('portal.measured.rule_floor', fl=fl))
        rows.append((i18n.t('portal.measured.verdict_label'), _badge(' · '.join(bits), tone)))

    # 2. Authentication & spam score
    risk = evidence.get('display_risk') or {}
    auth = risk.get('auth') or {}
    score = risk.get('spam_score')
    if any(auth.get(k) for k in ('spf', 'dkim', 'dmarc')) or score is not None:
        parts = []
        failed = False
        for k in ('spf', 'dkim', 'dmarc'):
            val = auth.get(k)
            if val:
                if str(val).lower() in ('fail', 'softfail', 'permerror'):
                    failed = True
                parts.append(f'{k.upper()} {val}')
        if score is not None:
            parts.append(f'Rspamd {score}')
            if isinstance(score, (int, float)) and score >= 5:
                failed = True
        rows.append((i18n.t('portal.measured.checks_label'), _badge(' · '.join(parts), 'risk' if failed else 'ok')))

    # 3. Relation / contact history
    counts = evidence.get('profile_relation') or ((d.get('profile_source') or {}).get('dossier') or {}).get('profile_relation')
    hits = [str(h) for h in (evidence.get('hits') or [])]
    rel_label = i18n.t('portal.measured.relation_label')
    if isinstance(counts, dict) and counts.get('version') == 'profile_relation_v1':
        rel_status = counts.get('status')
        if rel_status == 'actueel' and isinstance(counts.get('in_n'), int) and isinstance(counts.get('out_n'), int):
            in_n = int(counts['in_n'])
            out_n = int(counts['out_n'])
            if in_n == 0 and out_n == 0:
                rows.append((rel_label, _badge(i18n.t('portal.measured.first_contact_badge'), 'warn') + ' — ' + escape(i18n.t('portal.measured.first_contact_note'))))
            else:
                rows.append((rel_label, _badge(i18n.t('portal.measured.known_contact_badge'), 'ok') + ' — ' + escape(i18n.t('portal.measured.known_contact_note', in_n=in_n, out_n=out_n))))
        elif rel_status == 'geen_telling':
            rows.append((rel_label, _badge(i18n.t('portal.measured.first_contact_badge'), 'warn') + ' — ' + escape(i18n.t('portal.measured.first_contact_note'))))
        else:
            rows.append((rel_label, _badge(i18n.t('portal.measured.count_stale_badge'), 'info') + ' — ' + escape(i18n.t('portal.measured.count_stale_note'))))
    elif any('eerste keer' in h.lower() for h in hits):
        rows.append((rel_label, _badge(i18n.t('portal.measured.deviation_badge'), 'warn') + ' — ' + escape(i18n.t('portal.measured.deviation_note'))))

    # 4. Public threat feeds & RDAP domain age
    pi = evidence.get('public_intel') or {}
    if isinstance(pi, dict) and pi:
        disp = pi.get('disposable_domain')
        oph = pi.get('openphish_hosts') or []
        if disp or oph:
            alerts = []
            if disp:
                alerts.append(i18n.t('portal.measured.disposable', domain=disp))
            if oph:
                names = [str(h.get('host') if isinstance(h, dict) else h) for h in oph[:3]]
                alerts.append('OpenPhish (' + ', '.join(n for n in names if n) + ')')
            rows.append((i18n.t('portal.measured.public_lists_label'), _badge(i18n.t('portal.measured.hit_badge'), 'risk') + ' — ' + escape('; '.join(alerts))))
        else:
            rows.append((i18n.t('portal.measured.public_lists_label'), _badge(i18n.t('portal.measured.no_hit_badge'), 'ok') + ' — ' + escape(i18n.t('portal.measured.no_hit_note'))))

    rdap = evidence.get('rdap') or {}
    age_label = i18n.t('portal.measured.domain_age_label')
    if isinstance(rdap, dict) and rdap.get('age_days') is not None:
        age = int(rdap['age_days'])
        dom = rdap.get('domain') or 'domain'
        if age < 90:
            rows.append((age_label, _badge(i18n.t('portal.measured.days_old', age=age), 'risk') + ' — ' + escape(i18n.t('portal.measured.domain_recent', dom=dom))))
        else:
            rows.append((age_label, _badge(i18n.t('portal.measured.days_old', age=age), 'ok') + ' — ' + escape(i18n.t('portal.measured.domain_established', dom=dom))))
    else:
        from .i18n.localize import localize_signal_text
        for h in hits:
            if 'dagen geleden geregistreerd' in h.lower():
                rows.append((age_label, _badge(i18n.t('portal.measured.young_domain_badge'), 'risk') + f' — {escape(localize_signal_text(h))}'))
                break

    # 5. VirusTotal
    vt = evidence.get('virustotal') or []
    if isinstance(vt, list) and vt:
        mal = sum(int(v.get('malicious') or 0) for v in vt if isinstance(v, dict))
        susp = sum(int(v.get('suspicious') or 0) for v in vt if isinstance(v, dict))
        hosts = [str(v.get('host')) for v in vt if isinstance(v, dict) and v.get('host')][:3]
        host_txt = f' ({escape(", ".join(hosts))})' if hosts else ''
        if mal or susp:
            rows.append((i18n.t('portal.measured.link_check_label'), _badge(i18n.t('portal.measured.vt_counts', mal=mal, susp=susp), 'risk') + host_txt))
        else:
            rows.append((i18n.t('portal.measured.link_check_label'), _badge(i18n.t('portal.measured.vt_zero'), 'ok') + host_txt))

    # 6. Tactic memory (personal + shared public playbooks)
    tmatches = evidence.get('tactic_matches') or []
    if isinstance(tmatches, list) and tmatches:
        personal = [m for m in tmatches if isinstance(m, dict) and not m.get('public')]
        public = [m for m in tmatches if isinstance(m, dict) and m.get('public')]
        if personal:
            top = personal[0]
            pct = int(round(float(top.get('similarity') or 0) * 100))
            lbl = top.get('label') or 'pattern'
            tone = 'risk' if lbl == 'scam' else 'ok'
            summary = f' — {escape(top["summary"])}' if top.get('summary') else ''
            rows.append((i18n.t('portal.measured.personal_memory_label'), _badge(f'{pct}% match ({lbl})', tone) + summary))
        if public:
            top = public[0]
            pct = int(round(float(top.get('similarity') or 0) * 100))
            key = top.get('tactic_key') or 'public pattern'
            summary = f' — {escape(top["summary"])}' if top.get('summary') else ''
            rows.append((i18n.t('portal.measured.public_pattern_label'), _badge(f'{pct}% match ({key})', 'warn') + summary))

    # 7. Infrastructure / language drift (Rank 6)
    drift = evidence.get('infra_drift') or {}
    if isinstance(drift, dict) and drift.get('reasons'):
        rows.append((i18n.t('portal.measured.sender_drift_label'), _badge(i18n.t('portal.measured.drift_measured_badge'), 'warn') + ' — ' + escape('; '.join(str(r) for r in drift['reasons'][:3]))))

    # 8. QR-code links in attachments/images (Rank 9 + first-party exception)
    qr_hosts = evidence.get('qr_hosts') or []
    qr_fp = evidence.get('qr_hosts_first_party') or []
    if isinstance(qr_hosts, list) and qr_hosts:
        rows.append((
            i18n.t('portal.measured.qr_label'),
            _badge(i18n.t('portal.measured.qr_external_badge'), 'warn')
            + ' — ' + escape(i18n.t('portal.measured.qr_points_to', hosts=', '.join(str(h) for h in qr_hosts[:3])))
        ))
    elif isinstance(qr_fp, list) and qr_fp:
        rows.append((
            i18n.t('portal.measured.qr_label'),
            _badge(i18n.t('portal.measured.qr_first_party_badge'), 'ok')
            + ' — ' + escape(i18n.t('portal.measured.qr_points_to', hosts=', '.join(str(h) for h in qr_fp[:3])))
        ))

    # 9. Relationship maturity tier (Phase 1 conversation profile)
    mat_tier = str(evidence.get('maturity_tier') or '').strip().lower()
    if mat_tier:
        m_meta = i18n.lookup('MATURITY_META', mat_tier)
        m_lbl, m_tone = m_meta if m_meta is not None else (mat_tier, 'info')
        rows.append((i18n.t('portal.measured.maturity_label'), _badge(m_lbl, m_tone)))

    # 10. Hidden HTML / zero-width / prompt injection (Phase 1 hard floor)
    hc = evidence.get('hidden_content')
    if isinstance(hc, dict) and (hc.get('prompt_injection') or hc.get('hidden_text') or hc.get('zero_width')):
        hc_badge = (
            i18n.t('portal.measured.hidden_pi_badge')
            if hc.get('prompt_injection') else i18n.t('portal.measured.hidden_text_badge')
        )
        hc_reasons = [str(r) for r in (hc.get('reasons') or ()) if r][:3]
        hc_tail = ' — ' + escape('; '.join(hc_reasons)) if hc_reasons else ''
        rows.append((i18n.t('portal.measured.hidden_label'), _badge(hc_badge, 'risk') + hc_tail))

    # 11. Thread continuity pivot (Phase 1: Cc-drop, Reply-To shift, ask escalation)
    tp = evidence.get('thread_pivot')
    if isinstance(tp, dict) and (tp.get('cc_drop') or tp.get('participant_shift') or tp.get('ask_escalation')):
        tp_reasons = [str(r) for r in (tp.get('reasons') or ()) if r][:3]
        tp_tail = ' — ' + escape('; '.join(tp_reasons)) if tp_reasons else ''
        rows.append((i18n.t('portal.measured.thread_pivot_label'), _badge(i18n.t('portal.measured.thread_pivot_badge'), 'warn') + tp_tail))

    # 12. Per-sender style drift (Phase 1)
    sd = evidence.get('style_drift')
    if isinstance(sd, dict) and (sd.get('reasons') or sd.get('summary')):
        sd_txt = '; '.join(str(r) for r in (sd.get('reasons') or ())[:3]) or str(sd.get('summary') or '')
        sd_tail = ' — ' + escape(sd_txt) if sd_txt else ''
        rows.append((i18n.t('portal.measured.style_drift_label'), _badge(i18n.t('portal.measured.style_drift_badge'), 'warn') + sd_tail))

    # 13. Abused SaaS hosting novelty (Phase 1 / Phase 4 packs)
    saas_hosts = evidence.get('abused_saas_hosts')
    if isinstance(saas_hosts, list) and saas_hosts:
        rows.append((
            i18n.t('portal.measured.saas_label'),
            _badge(i18n.t('portal.measured.saas_badge'), 'warn')
            + ' — ' + escape(', '.join(str(h) for h in saas_hosts[:4])),
        ))

    # 14. Deep offline attachment sandbox (Phase 4: active content hard floor + external links)
    att_active = evidence.get('attachment_active_content')
    if isinstance(att_active, list) and att_active:
        parts = []
        for item in att_active[:3]:
            if isinstance(item, dict):
                kind_s = str(item.get('kind') or 'attachment')
                rs = [str(x) for x in (item.get('reasons') or ())[:2] if x]
                parts.append(f'{kind_s}: {", ".join(rs)}' if rs else kind_s)
        rows.append((
            i18n.t('portal.measured.sandbox_label'),
            _badge(i18n.t('portal.measured.sandbox_active_badge'), 'risk')
            + (' — ' + escape('; '.join(parts)) if parts else ''),
        ))
    att_links = evidence.get('attachment_link_hosts')
    if isinstance(att_links, list) and att_links:
        rows.append((
            i18n.t('portal.measured.sandbox_label'),
            _badge(i18n.t('portal.measured.sandbox_links_badge'), 'warn')
            + ' — ' + escape(', '.join(str(h) for h in att_links[:4])),
        ))

    # 15. Community detection packs (Phase 4 declarative EN/NL rules)
    pack_hits = evidence.get('community_tactic_hits')
    if isinstance(pack_hits, list) and pack_hits:
        p_txt = ', '.join(
            f"{m.get('id')} ({m.get('category')})" if m.get('category') else str(m.get('id'))
            for m in pack_hits[:4] if isinstance(m, dict) and m.get('id')
        )
        rows.append((
            i18n.t('portal.measured.packs_label'),
            _badge(i18n.t('portal.measured.packs_badge'), 'warn')
            + (' — ' + escape(p_txt) if p_txt else ''),
        ))

    # 16. Doubt / Pivot gate (Phase 2 Investigator routing)
    gate = evidence.get('investigator_gate')
    if isinstance(gate, dict) and gate.get('investigate'):
        g_badge = (
            i18n.t('portal.measured.gate_held_badge')
            if gate.get('hold_active') else i18n.t('portal.measured.gate_enrichment_badge')
        )
        g_reasons = [str(r) for r in (gate.get('reasons') or ())[:4] if r]
        g_tail = ' — ' + ' '.join(f'<span class="chip">{escape(r)}</span>' for r in g_reasons) if g_reasons else ''
        rows.append((i18n.t('portal.measured.gate_label'), _badge(g_badge, 'info') + g_tail))

    if not rows:
        return ''
    measured_title = i18n.t('decisions.measured_heading')
    items = ''.join(f'<dt>{escape(k)}</dt><dd>{v}</dd>' for k, v in rows)
    return (
        f'<section class="panel measured" aria-label="{escape(measured_title)}">'
        f'<h2>{escape(measured_title)}</h2>'
        f'<dl class="measured-list">{items}</dl></section>'
    )


def detail(d, *, may_answer, confirm=None, token=None, conflict=False, context=None, inv_notice=''):
    from . import i18n
    context = context or {}
    ident, kind = d['id'], d['kind']
    name = i18n.lookup('KINDS', kind, KINDS.get(kind, kind))
    choices = actions_for(d)
    bases = d.get('choice_bases', {})
    path = f'/decisions/{ident}'
    if d['status'] == 'answered':
        # The unchanged POST redirects to the canonical URL, without GET context.
        return _receipt(d, context, confirm=confirm, token=token)
    fallback = bool(token and confirm in bases)
    enhanced = bool(token and confirm is None and may_answer and not d['expired'] and d['source_current'])
    title = i18n.t('decisions.confirm_title') if fallback else ((d['subject'] or '').strip() or i18n.t('subject.empty'))
    if d['subject'] is None and not fallback:
        title = i18n.t('subject.unavailable')
    content = [f'<dl><dt>{escape(i18n.t("decisions.case"))}</dt>'
               f'<dd>{escape(name)} {ident} · {escape(i18n.t("decisions.version", v=d["source_version"]))}</dd>'
               f'<dt>{escape(i18n.t("decisions.mailbox"))}</dt><dd>{label(d["mailbox"])}</dd>']
    for key, heading in [('subject', i18n.t('decisions.subject')), ('sender', i18n.t('decisions.sender'))]:
        if key == 'subject' or d[key]:
            value = _subject(d[key]) if key == 'subject' else escape(d[key])
            content.append(f'<dt>{escape(heading)}</dt><dd><bdi>{value}</bdi></dd>')
    content.append('</dl>')
    content.append(f'<p>{i18n.t("decisions.respond_before", deadline=stamp(d["deadline"]))}</p>')
    if inv_notice == 'queued':
        content.append(f'<section class="panel outcome"><p>{escape(i18n.t("decisions.deep_inv.queued_banner"))}</p></section>')
    elif inv_notice == 'exists':
        content.append(f'<section class="panel"><p>{escape(i18n.t("decisions.deep_inv.pending_note"))}</p></section>')
    content.append(_decision_context(d))
    content.append(_measured_summary(d))
    if d.get('investigator'):
        from . import portal_pages as _portal_pages
        inv_html = _portal_pages._investigator_detail_panel(d['investigator'])
        if inv_html:
            content.append(inv_html)
    elif enhanced and kind == 'mail':
        if d.get('deep_investigate_pending'):
            content.append(
                f'<section class="panel"><h2>{escape(i18n.t("decisions.deep_inv.heading"))}</h2>'
                f'<p>{escape(i18n.t("decisions.deep_inv.pending_note"))}</p></section>'
            )
        else:
            content.append(
                f'<section class="panel"><h2>{escape(i18n.t("decisions.deep_inv.heading"))}</h2>'
                f'<p class="muted">{escape(i18n.t("decisions.deep_inv.help"))}</p>'
                f'<form action="{path}/investigate" method="post">'
                f'<input type="hidden" name="csrf" value="{escape(token)}">'
                f'<button class="btn-sm" type="submit">{escape(i18n.t("decisions.deep_inv.button"))}</button>'
                f'</form></section>'
            )
    mc_banner, recommended_choice = _mailclient_banner(d)
    if mc_banner:
        content.append(mc_banner)
    if d.get('manual_unavailable'):
        content.append(f'<p>{escape(i18n.t("decisions.manual_junk_unavailable"))}</p>')
    subject = (d['subject'] or '').strip() or i18n.t('decisions.not_recorded')
    if d.get('answer_contract') == 'review_v4' and d.get('sender'):
        heading = i18n.t('decisions.confirm_heading_sender', subject=subject, mailbox=d['mailbox'], sender=d['sender'])
    else:
        heading = i18n.t('decisions.confirm_heading', subject=subject, mailbox=d['mailbox'])
    if d['expired'] or not d['source_current']:
        reason = i18n.t('decisions.expired_reason') if d['expired'] else i18n.t('decisions.unavailable_reason')
        content.append(f'<h2>{escape(i18n.t("decisions.not_executed"))}</h2>'
                       f'<p>{escape(reason)} {escape(i18n.t("decisions.new_question_needs_new_answer"))}</p>')
    elif fallback:
        content.append(_confirm_form(path, d['source_version'], token, bases[confirm], confirm,
                                     choices[confirm], heading, context))
    else:
        if conflict:
            content.append(f'<p>{escape(i18n.t("decisions.conflict_note"))}</p>')
        if enhanced:
            content.append(f'<h2>{escape(i18n.t("decisions.your_choice"))}</h2>'
                           f'<p class="choice-guide">{escape(i18n.t("decisions.choice_guide"))}</p>')
            for action, effect in choices.items():
                button, text = effect['label'], effect['text']
                attrs = f' data-choice="{action}" data-basis="{bases[action]}" data-summary="{escape(button + " — " + text)}"'
                control = f'<a class="action" href="{_url(path, confirm=action, **context)}"{attrs}>{escape(button)}</a>'
                is_rec = action == recommended_choice
                panel_cls = 'panel recommended' if is_rec else 'panel'
                rec_pill = '<p>' + _badge(i18n.t('decisions.recommended_mailapp'), 'info') + '</p>' if is_rec else ''
                content.append(f'<section class="{panel_cls}" aria-label="{escape(button)}">'
                               f'{rec_pill}{control}{explanation(text)}</section>')
            content.append(_confirmation_dialog(path, d['source_version'], token, heading))
        else:
            content.append(f'<p>{escape(i18n.t("decisions.read_only_note"))}</p>')
            if (d.get('review_source') or {}).get('binding_incomplete'):
                content.append(f'<p>{escape(i18n.t("decisions.binding_incomplete"))}</p>')
            elif not d.get('review_ready') and not d.get('advice'):
                content.append(f'<p>{escape(i18n.t("decisions.research_unavailable_note"))}</p>')
    crumb = i18n.t('decisions.confirm_title') if fallback else i18n.t('decisions.decision_crumb')
    return _decision_page(title, ''.join(content), context, crumb, confirm_script=enhanced)
