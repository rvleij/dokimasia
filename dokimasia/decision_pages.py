"""Server-rendered Dutch inbox, choice confirmation and durable receipt."""
from base64 import b64encode
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from pathlib import Path
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

import dokimasia as _dokimasia
from . import diagnostics_pages
from .card_intents import MAX_ATTEMPTS
from .decision_read import ACTIVE_RESEARCH
from .review_feedback import receipt_is_self, receipt_label
from .relation_projection import NAMES as RELATION_LABELS
from .signals import credible_vt_count

_SHOW_STATUS: ContextVar[bool] = ContextVar('dokimasia_portal_show_status', default=False)
_PORTAL_LABELS: ContextVar[tuple[str, ...]] = ContextVar('dokimasia_portal_labels', default=())


@contextmanager
def use_portal_context(*, show_status: bool = False, labels=()):
    tok_status = _SHOW_STATUS.set(bool(show_status))
    tok_labels = _PORTAL_LABELS.set(tuple(sorted(labels)) if labels else ())
    try:
        yield
    finally:
        _PORTAL_LABELS.reset(tok_labels)
        _SHOW_STATUS.reset(tok_status)


KINDS = {'mail': 'Mailbeslissing', 'research': 'Afgerond onderzoek'}
WHY = {'mail': 'Dokimasia heeft deze mail gemarkeerd voor je beoordeling.',
       'research': 'Het onderzoek is klaar en wacht op jouw oordeel.'}


PORTAL_CSS_PATH = '/portal.css'
STYLE_LINK = f'<link rel="stylesheet" href="{PORTAL_CSS_PATH}">'

STYLE = '''\
:root{color-scheme:light dark;--bg:#f4f7fb;--surface:#ffffff;--surface-2:#f7f9fc;--surface-elev:#ffffff;--border:#d6e0eb;--border-strong:#aebdd0;--text:#132032;--muted:#4d5f78;--accent:#165293;--accent-hover:#0f3e73;--accent-soft:#e8f1fc;--ok-bg:#e3f5ea;--ok-fg:#12562f;--warn-bg:#fff4d6;--warn-fg:#7c4d00;--risk-bg:#fde8e8;--risk-fg:#961a1a;--info-bg:#e7f0fb;--info-fg:#144985;--shadow:0 1px 2px #0f1b2d0a,0 4px 16px #0f1b2d0a;--shadow-lg:0 8px 28px #0f1b2d1f,0 2px 6px #0f1b2d10}
@media(prefers-color-scheme:dark){:root{--bg:#0d141f;--surface:#141f2f;--surface-2:#1a273a;--surface-elev:#182538;--border:#293950;--border-strong:#435875;--text:#ebf1f9;--muted:#9cb0c9;--accent:#5ca3f0;--accent-hover:#7bb6f5;--accent-soft:#19314e;--ok-bg:#143625;--ok-fg:#8be3ae;--warn-bg:#3b2d0e;--warn-fg:#f6cb6a;--risk-bg:#3f181c;--risk-fg:#f79a9a;--info-bg:#162f4d;--info-fg:#8fc2ff;--shadow:0 1px 3px #00000038,0 6px 18px #00000030;--shadow-lg:0 12px 32px #00000066,0 2px 8px #00000040}}
*{box-sizing:border-box}
html{scroll-padding-top:calc(5.5rem + env(safe-area-inset-top))}
[id]{scroll-margin-top:calc(5.5rem + env(safe-area-inset-top))}
body{font:15.5px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);margin:0;-webkit-font-smoothing:antialiased}
main{max-width:48rem;margin:auto;padding:1.35rem max(1rem,env(safe-area-inset-right)) calc(3.5rem + env(safe-area-inset-bottom)) max(1rem,env(safe-area-inset-left));overflow-wrap:anywhere}
main.wide{max-width:78rem}
h1{font-size:1.7rem;font-weight:780;line-height:1.2;margin:.3rem 0 1.05rem;letter-spacing:-.02em}
h2{font-size:1.14rem;font-weight:730;line-height:1.3;margin:0 0 .65rem;letter-spacing:-.01em}
h3{font-size:1rem;font-weight:700;margin:1rem 0 .45rem}
nav ul,ol{padding-left:1.4rem}
a,button,summary,input,select{touch-action:manipulation}
a{color:var(--accent);text-underline-offset:.16em}
a:hover{color:var(--accent-hover)}
:focus-visible{outline:3px solid #d97706;outline-offset:2px}
.portal-nav{background:color-mix(in srgb,var(--surface) 92%,transparent);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:10;padding-top:env(safe-area-inset-top);box-shadow:0 1px 4px #0f1b2d08}
.portal-nav nav{max-width:82rem;margin:auto;padding:.45rem max(1rem,env(safe-area-inset-right)) .45rem max(1rem,env(safe-area-inset-left));display:flex;flex-direction:column;gap:.35rem}
.nav-bar{display:flex;align-items:center;justify-content:space-between;gap:.45rem .7rem;flex-wrap:wrap}
.brand{font-weight:800;font-size:1rem;letter-spacing:-.025em;color:var(--text);text-decoration:none;display:inline-flex;align-items:center;gap:.4rem;flex-shrink:0}
.brand-dot{width:.58rem;height:.58rem;border-radius:999px;background:var(--accent);display:inline-block}
.tabs,nav.mail-filter,.filters,.trail,.filter-bar,.pill-group{display:flex;align-items:center;gap:.24rem .35rem;flex-wrap:wrap}
.tabs{flex:1 1 auto;justify-content:flex-start}
.tabs a{display:inline-flex;align-items:center;min-height:36px;padding:.24rem .58rem;border-radius:.55rem;text-decoration:none;color:var(--muted);font-weight:600;font-size:.89rem;white-space:nowrap;transition:background-color .14s ease,color .14s ease}
.tabs a:hover{background:var(--surface-2);color:var(--text)}
.tabs a[aria-current]{background:var(--accent-soft);color:var(--accent);font-weight:700}
.nav-divider{width:1px;height:1.2rem;background:var(--border);margin:0 .08rem;align-self:center;flex-shrink:0}
.nav-tools{display:inline-flex;align-items:center;gap:.4rem;flex-shrink:0}
.nav-picker{position:relative;display:inline-flex;align-items:center}
.nav-picker-btn{display:inline-flex;align-items:center;gap:.34rem;min-height:35px;padding:.2rem .55rem;border:1px solid var(--border);border-radius:.55rem;background:var(--surface-2);color:var(--text);font:inherit;font-size:.82rem;font-weight:650;cursor:pointer;white-space:nowrap;transition:background-color .14s ease,border-color .14s ease,color .14s ease}
.nav-picker-btn:hover{border-color:var(--border-strong);background:var(--surface)}
.nav-picker-btn.is-filtered{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
.picker-ico{width:1rem;height:1rem;flex-shrink:0;opacity:.82}
.picker-caret{font-size:.72rem;opacity:.7;margin-inline-start:.05rem}
.nav-popover{padding:.35rem;border:1px solid var(--border);border-radius:.75rem;background:var(--surface-elev);color:var(--text);box-shadow:var(--shadow-lg);min-width:11.5rem;max-width:min(18rem,calc(100dvw - 2rem));max-height:min(22rem,calc(100dvh - 5rem));overflow:auto}
.nav-popover:popover-open{display:flex;flex-direction:column;gap:.12rem}
.nav-popover form{margin:0}
.nav-popover a,.nav-popover button{display:flex;align-items:center;justify-content:space-between;gap:.75rem;width:100%;min-height:38px;padding:.38rem .68rem;border:0;border-radius:.48rem;background:transparent;text-decoration:none;color:var(--text);font:inherit;font-size:.89rem;font-weight:550;text-align:left;cursor:pointer;transition:background-color .12s ease,color .12s ease}
.nav-popover a:hover,.nav-popover button:hover{background:var(--surface-2);color:var(--text)}
.nav-popover a[aria-current],.nav-popover button[aria-current]{background:var(--accent-soft);color:var(--accent);font-weight:700}
.nav-popover a[aria-current] .picker-label::before,.nav-popover button[aria-current] .picker-label::before{content:"✓ ";font-weight:800}
.picker-code{font-size:.74rem;font-weight:700;letter-spacing:.03em;color:var(--muted);padding:.05rem .32rem;border-radius:.3rem;background:var(--surface-2)}
.nav-popover a[aria-current] .picker-code,.nav-popover button[aria-current] .picker-code{background:var(--accent);color:#fff}
@supports(position-area:block-end){.nav-popover{inset:auto;margin:0;margin-block-start:.35rem;position-area:block-end span-inline-start;position-try-fallbacks:flip-block,flip-inline,flip-block flip-inline}}
@supports not (position-area:block-end){.nav-popover{position:fixed;inset-block-start:calc(3.6rem + env(safe-area-inset-top));inset-inline-end:max(1rem,env(safe-area-inset-right));inset-inline-start:auto;inset-block-end:auto;margin:0}}
.jump-nav{display:flex;align-items:center;flex-wrap:wrap;gap:.35rem .45rem;margin:.25rem 0 1rem}
.jump-nav a{display:inline-flex;align-items:center;min-height:34px;padding:.2rem .72rem;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--muted);text-decoration:none;font-size:.85rem;font-weight:600;transition:background-color .14s ease,border-color .14s ease,color .14s ease}
.jump-nav a:hover{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
.section-group-head{font-size:.8rem;font-weight:760;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:1.5rem 0 .5rem .15rem;display:flex;align-items:center;gap:.5rem}
nav.mail-filter{margin:0 0 1rem;padding:.3rem;background:var(--surface);border:1px solid var(--border);border-radius:.65rem;width:fit-content;max-width:100%}
nav.mail-filter a{display:inline-flex;align-items:center;min-height:36px;padding:.25rem .75rem;border-radius:.45rem;text-decoration:none;color:var(--muted);font-weight:600;font-size:.9rem;transition:background-color .14s ease,color .14s ease}
nav.mail-filter a[aria-current]{background:var(--accent);color:#fff}
.trail{gap:0 .4rem;margin:0;font-size:.86rem;color:var(--muted)}
.trail a{padding:0;min-height:auto;min-width:auto}
.page-back-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem .75rem;margin:0 0 .9rem}
.page-back-bar.is-bottom{margin:1.25rem 0 0;padding-top:.85rem;border-top:1px solid var(--border)}
.back-btn{display:inline-flex;align-items:center;gap:.35rem;min-height:38px;padding:.32rem .8rem;border-radius:.55rem;border:1px solid var(--border-strong);background:var(--surface);color:var(--text);text-decoration:none;font-size:.89rem;font-weight:650;transition:background-color .14s ease,border-color .14s ease,color .14s ease}
.back-btn:hover{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
.step-nav{display:inline-flex;align-items:center;gap:.4rem;flex-wrap:wrap}
.step-btn{display:inline-flex;align-items:center;gap:.3rem;min-height:38px;padding:.32rem .72rem;border-radius:.55rem;border:1px solid var(--border);background:var(--surface);color:var(--text);text-decoration:none;font-size:.86rem;font-weight:600;transition:background-color .14s ease,border-color .14s ease,color .14s ease}
.step-btn:hover{background:var(--surface-2);border-color:var(--accent);color:var(--accent)}
.step-btn.is-disabled{opacity:.45;pointer-events:none}
.outcome-actions{display:flex;flex-wrap:wrap;align-items:center;gap:.55rem;margin:-.2rem 0 1rem}
.outcome-done-note{font-size:.88rem;font-weight:650;color:var(--ok-fg);display:inline-flex;align-items:center;gap:.35rem}
.chart-scroll{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
.period-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.6rem 1rem;margin:0 0 .85rem}
.period-bar .jump-nav{margin:0}
.period-toggle{display:inline-flex;align-items:center;gap:.2rem;padding:.24rem;background:var(--surface);border:1px solid var(--border);border-radius:.65rem}
.period-toggle a{display:inline-flex;align-items:center;min-height:34px;padding:.2rem .75rem;border-radius:.45rem;text-decoration:none;color:var(--muted);font-size:.87rem;font-weight:650;transition:background-color .14s ease,color .14s ease}
.period-toggle a:hover{background:var(--surface-2);color:var(--text)}
.period-toggle a[aria-current]{background:var(--accent);color:#fff}
.tap,summary,select,.filters button,.filter-bar button,.filter-bar input[type=search]{display:inline-flex;align-items:center;min-height:40px;padding:.35rem .7rem;font:inherit;border-radius:.45rem}
summary{display:list-item;cursor:pointer;font-weight:600}
.filter-bar{margin:0 0 1rem;padding:.75rem;background:var(--surface);border:1px solid var(--border);border-radius:.8rem;gap:.6rem;box-shadow:var(--shadow)}
.filter-bar input[type=search],.filter-bar select,.filters select{border:1px solid var(--border-strong);background:var(--surface-2);color:var(--text);min-width:10rem;max-width:100%}
.filter-bar input[type=search]{flex:1 1 16.5rem;min-width:15.5rem}
.filter-bar button,.filters button{border:1px solid var(--accent);background:var(--accent);color:#fff;font-weight:650;cursor:pointer}
.pill-group a{display:inline-flex;align-items:center;min-height:34px;padding:.2rem .68rem;border-radius:999px;border:1px solid var(--border);background:var(--surface-2);color:var(--muted);text-decoration:none;font-size:.86rem;font-weight:600;transition:background-color .14s ease,border-color .14s ease,color .14s ease}
.pill-group a:hover{border-color:var(--accent);color:var(--text)}
.pill-group a[aria-current]{background:var(--accent);border-color:var(--accent);color:#fff}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:.9rem;padding:1.1rem 1.2rem;margin:.85rem 0;box-shadow:var(--shadow)}
.panel.recommended{border-color:var(--accent);border-width:2px;background:var(--accent-soft)}
.action{display:block;width:100%;padding:.7rem .95rem;text-align:left;background:var(--accent);color:#fff;border:2px solid transparent;border-radius:.55rem;font:inherit;font-weight:650;cursor:pointer;text-decoration:none;transition:background-color .14s ease}
.action:hover{background:var(--accent-hover);color:#fff}
dt{font-weight:650;color:var(--muted)} dd{margin:0 0 .55rem} .evidence{white-space:pre-wrap}
dialog{width:min(27rem,calc(100% - 2rem));max-height:calc(100% - 2rem);padding:1.25rem;border:1px solid var(--border-strong);border-radius:.9rem;background:var(--surface);color:var(--text);overflow:auto;overflow-wrap:anywhere;box-shadow:0 16px 40px #00000040}
dialog::backdrop{background:#0b1320a6}
dialog h2,.outcome h2{margin:0}
.dialog-actions{display:flex;gap:.75rem;flex-wrap:wrap;margin-top:1rem}
.dialog-actions button{flex:1 1 8rem;min-height:44px;text-align:center}
.dialog-cancel{background:var(--surface);color:var(--accent);border-color:var(--accent)}
.outcome{background:var(--accent-soft);border:1px solid var(--accent);border-inline-start:.4rem solid var(--accent)}
.outcome p{margin:.35rem 0 0}
.status-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.8rem;margin:.75rem 0 1.05rem}
.status-tile{display:flex;flex-direction:column;gap:.22rem;margin:0;text-decoration:none;color:var(--text);transition:border-color .14s ease,background-color .14s ease,transform .14s ease}
.status-tile strong{font-size:.86rem;color:var(--muted);font-weight:650}
a.status-tile:hover{border-color:var(--accent);transform:translateY(-1px)}
.status-tile.is-alert{border-color:#d97706;border-inline-start:.4rem solid #d97706;background:var(--warn-bg)}
.status-tile.is-alert .metric{color:var(--warn-fg)}
.norm-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(8.5rem,1fr));gap:.45rem;margin:.55rem 0}
.norm-stat{background:var(--surface-2);border:1px solid var(--border);border-radius:.55rem;padding:.45rem .65rem;display:flex;flex-direction:column;gap:.1rem;min-width:0}
.norm-stat-lbl{font-size:.76rem;font-weight:650;color:var(--muted);text-transform:uppercase;letter-spacing:.02em}
.norm-stat-val{font-size:1.02rem;font-weight:750;font-variant-numeric:tabular-nums;color:var(--text)}
.norm-stat-sub{font-size:.78rem;color:var(--muted)}
details.card-details{margin-top:.6rem;border-top:1px solid var(--border);padding-top:.4rem}
details.card-details>summary{display:inline-flex;align-items:center;gap:.35rem;min-height:34px;padding:.2rem 0;font-size:.88rem;color:var(--accent)}
details.panel-drawer{background:var(--surface);border:1px solid var(--border);border-radius:.85rem;margin:.7rem 0;box-shadow:var(--shadow)}
details.panel-drawer>summary{display:flex;align-items:center;gap:.55rem;width:100%;padding:.85rem 1.15rem;min-height:46px;cursor:pointer;font-weight:700;font-size:1rem;list-style:none;border-radius:.85rem;transition:background-color .14s ease}
details.panel-drawer>summary:hover{background:var(--surface-2)}
details.panel-drawer>summary::-webkit-details-marker{display:none}
details.panel-drawer>summary::before{content:"▸";color:var(--muted);font-size:.88rem;flex-shrink:0;display:inline-block}
details.panel-drawer[open]>summary::before{rotate:90deg}
details.panel-drawer>summary .drawer-meta{margin-inline-start:auto;font-size:.82rem;font-weight:600;color:var(--muted);display:inline-flex;align-items:center;gap:.35rem}
details.panel-drawer::details-content{interpolate-size:allow-keywords;overflow:clip;contain:layout}
details.panel-drawer:not([open])::details-content{block-size:0}
@media(prefers-reduced-motion:no-preference){details.panel-drawer>summary::before{transition:rotate .18s ease}details.panel-drawer::details-content{transition:block-size .24s ease,content-visibility .24s ease;transition-behavior:allow-discrete}}
.panel-drawer-body{padding:.85rem 1.15rem 1.1rem;border-top:1px solid var(--border);content-visibility:auto;contain-intrinsic-size:auto 160px}
.flow-svg,.trend-svg{display:block;width:100%;height:auto;max-width:100%}
.chart-legend{display:flex;flex-wrap:wrap;align-items:center;gap:.45rem 1rem;margin:.55rem 0 .25rem;font-size:.83rem;color:var(--muted)}
.legend-item{display:inline-flex;align-items:center;gap:.35rem}
.legend-dot{width:.68rem;height:.68rem;border-radius:3px;display:inline-block;flex-shrink:0}
.legend-dot.is-safe{background:var(--ok-fg)}
.legend-dot.is-review{background:var(--warn-fg)}
.legend-dot.is-risk{background:var(--risk-fg)}
.legend-dot.is-accent{background:var(--accent)}
.legend-dot.is-muted{background:var(--border-strong)}
.chart-table-details{margin-top:.65rem;border-top:1px solid var(--border);padding-top:.45rem}
.chart-table-details>summary{display:inline-flex;align-items:center;gap:.35rem;min-height:34px;padding:.15rem 0;font-size:.86rem;color:var(--accent);font-weight:650}
.diagnostics-runs,.diagnostics-stages{padding-inline-start:1.55rem}
.diagnostics-runs>li+li{margin-top:.7rem}
.diagnostics-stages{margin:.35rem 0}
.diagnostics-stages li{margin:.2rem 0}
.diagnostics-report label{display:block;font-weight:650;margin-bottom:.3rem}
.diagnostics-report textarea{display:block;width:100%;margin-bottom:.55rem;padding:.65rem;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:.5rem;font:inherit;font-family:monospace;resize:vertical}
.diagnostics-report [hidden]{display:none}
.diagnostics-event-facts{display:block}
details.row-details{flex-basis:100%;margin-top:.2rem}
details.row-details>summary{display:inline-flex;align-items:center;gap:.35rem;min-height:32px;padding:.15rem 0;font-size:.85rem;color:var(--accent);font-weight:600}
.metric{font-size:1.85rem;font-weight:800;line-height:1.15;font-variant-numeric:tabular-nums;color:var(--text);letter-spacing:-.02em}
.dashboard-grid{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:0 1rem}
.two-col{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 1rem}
.rows{padding:0;list-style:none;margin:.2rem 0}.rows li+li,.rows article+article{border-top:1px solid var(--border)}
.rows li:nth-child(n+11),.rows article:nth-child(n+11){content-visibility:auto;contain-intrinsic-size:auto 4.5rem}
.row{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:.2rem .8rem;min-height:44px;padding:.6rem .25rem;text-decoration:none;color:var(--text)}
a.row:hover{background:var(--surface-2);border-radius:.45rem}
a.row bdi{color:var(--accent)}
.row bdi{flex:1 1 13rem;min-width:0;font-weight:650}
.row-sub{flex-basis:100%;font-size:.87rem;color:var(--muted);display:flex;flex-wrap:wrap;gap:.25rem .65rem;align-items:center}
.row-meta,small,.muted{font-size:.86rem;color:var(--muted)}.trend{display:block;width:100%;height:auto}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
table{width:100%;border-collapse:collapse;font-size:.92rem}
th{text-align:left;color:var(--muted);font-weight:650;border-bottom:2px solid var(--border);padding:.48rem .55rem;white-space:nowrap}
td{padding:.52rem .55rem;border-bottom:1px solid var(--border);vertical-align:top;font-variant-numeric:tabular-nums}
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
.catchup-notice{border-inline-start:.4rem solid var(--accent);background:var(--accent-soft);margin:.7rem 0}
.catchup-card{border:1px solid var(--border);border-radius:.7rem;padding:.8rem .95rem;margin:.55rem 0;background:var(--surface-2)}
.catchup-card.is-prompt{border-color:#d97706;border-inline-start:.4rem solid #d97706;background:var(--warn-bg)}
.catchup-head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.45rem .8rem;margin-bottom:.35rem}
.catchup-progress{margin:.45rem 0}
.catchup-bar{width:100%;height:.5rem;border-radius:999px;background:var(--border);overflow:hidden}
.catchup-bar-fill{height:100%;background:var(--accent)}
.catchup-form{display:flex;flex-wrap:wrap;gap:.55rem .8rem;align-items:flex-end;margin-top:.65rem}
.catchup-field{display:flex;flex-direction:column;gap:.2rem;font-size:.84rem;color:var(--muted);min-width:11rem}
.catchup-field select{padding:.42rem .55rem;border:1px solid var(--border-strong);border-radius:.45rem;background:var(--surface);color:var(--text);font:inherit;min-height:38px}
.catchup-check{display:flex;align-items:center;gap:.45rem;font-size:.86rem;flex-basis:100%;margin:.15rem 0;color:var(--text)}
.catchup-check input{width:1.1rem;height:1.1rem}
.catchup-actions{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.55rem;align-items:center}
.catchup-btn{display:inline-flex;align-items:center;justify-content:center;gap:.35rem;min-height:38px;padding:.45rem .9rem;border-radius:.52rem;border:1px solid var(--accent);background:var(--accent);color:#fff;font:inherit;font-size:.9rem;font-weight:650;cursor:pointer;text-decoration:none;transition:background-color .14s ease,border-color .14s ease,color .14s ease}
.catchup-btn:hover{background:var(--accent-hover);color:#fff}
.catchup-btn.secondary{background:var(--surface);color:var(--text);border-color:var(--border-strong)}
.catchup-btn.secondary:hover{background:var(--surface-2);border-color:var(--accent);color:var(--accent)}
.bar-track{height:.55rem;background:var(--border);border-radius:999px;overflow:hidden;min-width:5rem}
.bar-fill{height:100%;background:var(--accent);border-radius:999px}
.bar-fill.ok{background:#1d8348}.bar-fill.warn{background:#d97706}.bar-fill.risk{background:#c0392b}
.choice-guide{margin:.35rem 0 .75rem;color:var(--muted)}
.pager{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem;margin-top:.85rem}
.pager-more{border:1px solid var(--border-strong);background:var(--surface);color:var(--accent);font-weight:650;text-decoration:none;transition:background-color .14s ease,border-color .14s ease}
.pager-more:hover{background:var(--accent-soft);border-color:var(--accent);color:var(--accent-hover)}
.receipt-actions{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:.45rem}
.receipt-actions form{margin:0}
.btn-sm{display:inline-flex;align-items:center;min-height:36px;padding:.25rem .7rem;border-radius:.45rem;font:inherit;font-size:.86rem;font-weight:650;cursor:pointer;border:1px solid var(--border-strong);background:var(--surface-2);color:var(--text)}
.btn-sm.btn-ok{background:var(--ok-bg);color:var(--ok-fg);border-color:var(--ok-fg)}
.btn-sm.btn-risk{background:var(--risk-bg);color:var(--risk-fg);border-color:var(--risk-fg)}
.urgent-banner{border-inline-start:.45rem solid #b91c1c;background:var(--risk-bg);color:var(--text)}
.urgent-banner h2{color:var(--risk-fg)}
.sent-watch-summary{flex:1 1 24rem;min-width:0;overflow-wrap:anywhere}
.sent-watch-actions{display:flex;align-items:center;gap:.45rem .8rem;flex-wrap:wrap}
.sent-watch-actions form,.inline-form{margin:0;display:inline-flex}
.alert-banner.is-warn{border-inline-start:.45rem solid #b45309;background:var(--warn-bg);color:var(--text)}
.alert-banner.is-warn h2{color:var(--warn-fg)}
.write-policy-item{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.6rem 1rem;padding:.35rem 0}
.write-policy-controls{display:inline-flex;align-items:center;gap:.45rem;flex-wrap:wrap}
.harness-strip{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem 1rem;border-inline-start:.4rem solid var(--accent);background:var(--surface-2)}
.harness-strip-items{display:flex;flex-wrap:wrap;align-items:center;gap:.45rem .85rem}
.brand-ver{font-size:.74rem;font-weight:700;padding:.08rem .42rem;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);color:var(--muted);letter-spacing:0}
.portal-footer{max-width:78rem;margin:0 auto;padding:.75rem max(1rem,env(safe-area-inset-right)) calc(2rem + env(safe-area-inset-bottom)) max(1rem,env(safe-area-inset-left));display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;font-size:.82rem;color:var(--muted);border-top:1px solid var(--border)}
.portal-footer a{color:var(--muted);text-decoration:none}
.portal-footer a:hover{color:var(--accent);text-decoration:underline}
.case-header{margin:-.25rem 0 .85rem;display:flex;flex-direction:column;gap:.4rem}
.case-top{display:flex;align-items:center;justify-content:space-between;gap:.5rem 1rem;flex-wrap:wrap}
.case-meta{display:flex;flex-wrap:wrap;align-items:baseline;gap:.2rem .55rem;font-size:.9rem;color:var(--muted);margin:0}
.case-meta strong{color:var(--text);font-weight:650}
.jump-link{font-size:.88rem;font-weight:650;text-decoration:none;white-space:nowrap}
.jump-link:hover{text-decoration:underline}
.hero{border-inline-start:.4rem solid var(--accent);display:flex;flex-direction:column;gap:.65rem}
.hero-risk{border-inline-start-color:#b91c1c}
.hero-warn{border-inline-start-color:#d97706}
.hero-ok{border-inline-start-color:#1d8348}
.hero-badges{display:flex;flex-wrap:wrap;align-items:center;gap:.35rem .45rem}
.hero-summary{margin:0;font-size:1rem;line-height:1.5;font-weight:500;color:var(--text)}
.hero-hold-reason{background:var(--surface-2);border:1px solid var(--border);border-inline-start:.3rem solid #d97706;border-radius:.55rem;padding:.55rem .75rem;display:flex;flex-direction:column;gap:.2rem}
.hero-hold-reason strong{font-size:.9rem;color:var(--text)}
.hero-hold-reason p{margin:0;font-size:.92rem;line-height:1.45;color:var(--text)}
.hero-hold-reason .hold-trigger{font-size:.84rem;color:var(--muted)}
.hero-reasons{border-top:1px solid var(--border);padding-top:.6rem}
.hero-reasons h2,.hero-reasons h3{font-size:.82rem;text-transform:uppercase;letter-spacing:.03em;color:var(--muted);margin:0 0 .4rem}
.hero-reasons ul{margin:0;padding-left:1.25rem;display:flex;flex-direction:column;gap:.3rem}
.asks-row{display:flex;flex-wrap:wrap;align-items:center;gap:.35rem .45rem;font-size:.88rem;color:var(--muted)}
.checks-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.55rem;margin-top:.4rem}
.check-tile{background:var(--surface-2);border:1px solid var(--border);border-radius:.6rem;padding:.55rem .7rem;display:flex;flex-direction:column;gap:.2rem;min-width:0}
.check-tile-lbl{font-size:.78rem;font-weight:650;color:var(--muted);text-transform:uppercase;letter-spacing:.02em}
.check-tile-val{font-size:.9rem;color:var(--text);overflow-wrap:anywhere}
.deep-inv-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.6rem 1rem;background:var(--surface-2)}
.deep-inv-bar p{margin:0;flex:1 1 16rem;font-size:.88rem;color:var(--muted)}
.deep-inv-bar form{margin:0}
.audit-section{margin-top:1.35rem}
.audit-heading{font-size:.8rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:0 0 .45rem .15rem}
details.audit-drawer{background:var(--surface);border:1px solid var(--border);border-radius:.75rem;margin:.55rem 0;box-shadow:var(--shadow)}
details.audit-drawer>summary{display:flex;align-items:center;gap:.55rem;width:100%;padding:.7rem 1rem;min-height:44px;cursor:pointer;font-weight:650;font-size:.94rem;list-style:none}
details.audit-drawer>summary::-webkit-details-marker{display:none}
details.audit-drawer>summary::before{content:"▸";color:var(--muted);font-size:.85rem;flex-shrink:0}
details.audit-drawer[open]>summary::before{rotate:90deg}
@media(prefers-reduced-motion:no-preference){details.audit-drawer>summary::before{transition:rotate .18s ease}}
.audit-body{padding:.75rem 1rem .95rem;border-top:1px solid var(--border);font-size:.9rem;display:flex;flex-direction:column;gap:.65rem}
.audit-body p,.audit-body ul{margin:0}
.audit-body ul{padding-left:1.25rem;display:flex;flex-direction:column;gap:.3rem}
.rel-empty{background:var(--surface-2);border:1px solid var(--border);border-radius:.55rem;padding:.7rem .85rem;display:flex;flex-direction:column;gap:.25rem}
.rel-list{margin:0;display:grid;grid-template-columns:minmax(11rem,auto) minmax(0,1fr);gap:.45rem .9rem}
.rel-list dt{margin:0;color:var(--muted);font-weight:650}.rel-list dd{margin:0}
.hub-controls{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.6rem 1rem;margin:0 0 .55rem}
.hub-controls nav.mail-filter{margin:0}
.sub-tabs{display:inline-flex;align-items:center;gap:.25rem;padding:.3rem;background:var(--surface);border:1px solid var(--border);border-radius:.65rem;flex-wrap:wrap;max-width:100%}
.sub-tabs a{display:inline-flex;align-items:center;gap:.4rem;min-height:36px;padding:.25rem .8rem;border-radius:.45rem;text-decoration:none;color:var(--muted);font-weight:650;font-size:.91rem;transition:background-color .14s ease,color .14s ease}
.sub-tabs a:hover{background:var(--surface-2);color:var(--text)}
.sub-tabs a[aria-current]{background:var(--accent);color:#fff}
.sub-tab-count{display:inline-flex;align-items:center;justify-content:center;min-width:1.25rem;height:1.25rem;padding:0 .38rem;border-radius:999px;font-size:.76rem;font-weight:750;font-variant-numeric:tabular-nums;background:var(--warn-bg);color:var(--warn-fg)}
.sub-tabs a[aria-current] .sub-tab-count{background:#ffffff30;color:#fff}
.hub-subtitle{margin:0 0 .95rem;font-size:.9rem;color:var(--muted)}
.section-head{display:flex;align-items:baseline;justify-content:space-between;gap:.5rem 1rem;flex-wrap:wrap;margin:0 0 .65rem}
.section-head h2,.section-head h3{margin:0}
.section-link{font-size:.86rem;font-weight:650;text-decoration:none;white-space:nowrap}
.section-link:hover{text-decoration:underline}
a.badge-link{text-decoration:none;transition:filter .14s ease}
a.badge-link:hover{filter:brightness(.94);text-decoration:underline}
.flag-detail-body{margin:.35rem 0 .45rem .15rem;padding:.6rem .8rem;background:var(--surface-2);border:1px solid var(--border);border-radius:.6rem}
.flag-detail-body .badge{white-space:normal;max-width:100%;margin-inline-end:.35rem}
#investigations details>summary{display:flex;align-items:center;gap:.45rem;list-style:none;padding:0 .25rem;min-height:44px;border-radius:.45rem;transition:background-color .14s ease}
#investigations details>summary::-webkit-details-marker{display:none}
#investigations details>summary::before{content:"▸";color:var(--muted);font-size:.82rem;flex-shrink:0;transition:transform .15s ease}
#investigations details[open]>summary::before{transform:rotate(90deg)}
#investigations details>summary:hover{background:var(--surface-2)}
#investigations details>summary .row{flex:1 1 auto;min-width:0;padding:.6rem 0}
.flag-filter-reset{display:inline-flex;align-items:center;min-height:40px;padding:.25rem .45rem;font-size:.88rem;font-weight:600;color:var(--muted);text-decoration:none}
.flag-filter-reset:hover{color:var(--accent);text-decoration:underline}
progress.bar-meter{-webkit-appearance:none;appearance:none;display:block;width:100%;height:.55rem;min-width:4rem;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);overflow:hidden}
progress.bar-meter::-webkit-progress-bar{background:var(--surface-2);border-radius:999px}
progress.bar-meter::-webkit-progress-value{background:var(--accent);border-radius:999px}
progress.bar-meter::-moz-progress-bar{background:var(--accent);border-radius:999px}
progress.bar-meter.ok::-webkit-progress-value,progress.bar-meter.ok::-moz-progress-bar{background:#1e8e4f}
progress.bar-meter.warn::-webkit-progress-value,progress.bar-meter.warn::-moz-progress-bar{background:#d97706}
progress.bar-meter.risk::-webkit-progress-value,progress.bar-meter.risk::-moz-progress-bar{background:#c82829}
progress.bar-meter.info::-webkit-progress-value,progress.bar-meter.info::-moz-progress-bar{background:var(--accent)}
progress.catchup-bar{-webkit-appearance:none;appearance:none;display:block;width:100%;height:.55rem;background:var(--surface-2);border:1px solid var(--border);border-radius:999px;overflow:hidden;margin:.35rem 0}
progress.catchup-bar::-webkit-progress-bar{background:var(--surface-2);border-radius:999px}
progress.catchup-bar::-webkit-progress-value{background:var(--accent);border-radius:999px}
progress.catchup-bar::-moz-progress-bar{background:var(--accent);border-radius:999px}
.write-policy-uncertain{margin:.25rem 0 0;font-size:.84rem;color:var(--muted)}
.recovery-table-wrap{overflow-x:auto;margin:.75rem 0}
.recovery-confirm{display:flex;align-items:flex-start;gap:.55rem;margin:.85rem 0;padding:.75rem;border:1px solid var(--border);border-radius:8px;background:var(--surface-2)}
.recovery-confirm input[type=checkbox]{margin-top:.2rem;flex:0 0 auto}
.recovery-cli{margin:.65rem 0;padding:.75rem;border-radius:8px;background:var(--surface-2);border:1px solid var(--border);overflow-x:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.84rem}
.flex-link{text-decoration:none;flex:1 1 16rem;min-width:0}
.chip-row{display:flex;flex-wrap:wrap;gap:.4rem .75rem;align-items:center}
.chip-row-sm{display:flex;flex-wrap:wrap;gap:.35rem .65rem;align-items:center;margin-top:.65rem}
.col-bar-45{width:45%}
.col-bar-42{width:42%}
.col-bar-40{width:40%}
.col-bar-32{width:32%}
.mt-sm{margin-top:.5rem}
.mt-md{margin-top:.6rem}
.compact-list{margin:.35rem 0 0 1.1rem}
.metric-badge{font-size:1.1rem;padding:.35rem 0}
.drawer-sub-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}
.drawer-sub-block h3{margin-top:0}
.approval-empty-list{display:flex;flex-wrap:wrap;gap:.45rem .75rem;margin:.35rem 0 0;padding:0;list-style:none}
.approval-empty-list li{font-size:.88rem;color:var(--muted)}
@media(pointer:coarse){.tabs a,nav.mail-filter a,.sub-tabs a,.pill-group a,.jump-nav a,.nav-picker-btn,.nav-popover a,.nav-popover button,.back-btn,.step-btn,.period-toggle a,.btn-sm,.tap,.filter-bar button,.filters button,.filter-bar select,.filter-bar input[type=search],.checks,.flag-filter-reset,.dialog-actions button{min-height:44px}}
@media(max-width:54rem){html{scroll-padding-top:calc(6.5rem + env(safe-area-inset-top))}[id]{scroll-margin-top:calc(6.5rem + env(safe-area-inset-top))}.nav-bar{gap:.45rem .75rem}.tabs{order:3;flex:1 0 100%;flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;scroll-snap-type:x proximity;padding:.1rem .25rem;margin:0 -.25rem}.tabs::-webkit-scrollbar{display:none}.tabs a{flex:0 0 auto;white-space:nowrap;scroll-snap-align:start}.filter-bar input[type=search],.filter-bar select,.filters select{font-size:16px}.dashboard-grid,.two-col,.drawer-sub-grid{grid-template-columns:minmax(0,1fr)}.status-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.measured-list,.rel-list{grid-template-columns:minmax(0,1fr)}.nav-divider{display:none}}
@media(max-width:44rem){.chart-scroll .flow-svg{min-width:600px}}
@media(max-width:36rem){.checks-grid,.norm-stats{grid-template-columns:minmax(0,1fr)}table{font-size:.86rem}th,td{padding:.42rem .45rem}}
@media(max-width:28rem){.nav-bar{gap:.35rem .45rem}.brand{font-size:.96rem;gap:.35rem}.status-tile{padding:.75rem}.row bdi{flex-basis:100%}.nav-picker-btn{padding:.2rem .5rem;font-size:.8rem}}
'''
TIMEZONE = ZoneInfo('Europe/Amsterdam')
CONFIRM_SCRIPT_PATH = '/decisions/confirm-choice.js'
CONFIRM_SCRIPT = Path(__file__).with_name('decision-confirm.js').read_text(encoding='utf-8')
CONFIRM_SCRIPT_HASH = 'sha256-' + b64encode(sha256(CONFIRM_SCRIPT.encode('utf-8')).digest()).decode('ascii')


def _version_string() -> str:
    raw = str(getattr(_dokimasia, '__version__', '') or '').strip()
    return raw if raw.startswith('v') else f'v{raw}'


def page(
    title,
    content,
    *,
    confirm_script=False,
    diagnostics_script=False,
    wide=False,
    selected='',
    research=False,
    active_tab='',
    trail=None,
    show_status=None,
    labels=None,
):
    from . import i18n, portal_assets
    lang = i18n.active_language()
    status_visible = _SHOW_STATUS.get() if show_status is None else bool(show_status)
    portal_labels = tuple(sorted(labels)) if labels is not None else _PORTAL_LABELS.get()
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
            f'{portal_assets.APP_HEAD_META}'
            f'<title>{escape(title)} — Dokimasia</title>{STYLE_LINK}{script}</head><body>'
            f'{_navigation(selected, active_tab=tab, trail=trail, show_status=status_visible, labels=portal_labels)}'
            f'<main{main_class}>'
            f'<h1>{escape(title)}</h1>{content}</main>{footer}'
            + (f'<script>{diagnostics_pages.COPY_SCRIPT}</script>' if diagnostics_script else '')
            + '</body></html>')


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


_LANG_NATIVE_NAMES = {
    'en': 'English',
    'nl': 'Nederlands',
    'de': 'Deutsch',
    'fr': 'Français',
}

_GLOBE_ICO = (
    '<svg class="picker-ico" viewBox="0 0 20 20" fill="none" stroke="currentColor" '
    'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<circle cx="10" cy="10" r="7.5"/>'
    '<path d="M2.8 10h14.4M10 2.5a11 11 0 0 1 0 15M10 2.5a11 11 0 0 0 0 15"/>'
    '</svg>'
)

_MAILBOX_ICO = (
    '<svg class="picker-ico" viewBox="0 0 20 20" fill="none" stroke="currentColor" '
    'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<rect x="2.5" y="4.5" width="15" height="11" rx="2"/>'
    '<path d="M3.2 5.5 10 10.5l6.8-5"/>'
    '</svg>'
)


def _lang_switcher():
    from . import i18n
    active = i18n.active_language()
    active_name = _LANG_NATIVE_NAMES.get(active, active.upper())
    aria_lbl = i18n.t('lang.switch_aria')
    items = []
    for code in i18n.SUPPORTED:
        cur = ' aria-current="true"' if code == active else ''
        href = _url('/language', lang=code)
        native = _LANG_NATIVE_NAMES.get(code, code.upper())
        items.append(
            f'<a href="{href}"{cur}>'
            f'<span class="picker-label">{escape(native)}</span>'
            f'<span class="picker-code">{code.upper()}</span></a>'
        )
    return (
        '<div class="nav-picker">'
        f'<button type="button" class="nav-picker-btn" popovertarget="lang-popover" '
        f'aria-label="{escape(aria_lbl)}: {escape(active_name)}">'
        f'{_GLOBE_ICO}<span>{active.upper()}</span>'
        '<span class="picker-caret" aria-hidden="true">▾</span></button>'
        f'<div id="lang-popover" popover="auto" class="nav-popover" aria-label="{escape(aria_lbl)}">'
        f'{"".join(items)}</div></div>'
    )


def _mailbox_picker(labels, selected: str) -> str:
    from . import i18n
    sorted_labels = tuple(sorted(labels)) if labels else ()
    if len(sorted_labels) <= 1:
        return ''
    aria_lbl = i18n.t('nav.filter_mailbox')
    all_lbl = i18n.t('nav.all_mailboxes')
    is_filtered = bool(selected and selected in sorted_labels)
    active_lbl = selected.capitalize() if is_filtered else all_lbl
    btn_cls = 'nav-picker-btn is-filtered' if is_filtered else 'nav-picker-btn'
    items = [
        f'<a href="/mailbox-scope?mailbox="{"" if is_filtered else " aria-current=\"true\""}>'
        f'<span class="picker-label">{escape(all_lbl)}</span></a>'
    ]
    for lbl in sorted_labels:
        cur = ' aria-current="true"' if lbl == selected else ''
        href = _url('/mailbox-scope', mailbox=lbl)
        items.append(
            f'<a href="{href}"{cur}><span class="picker-label">{escape(lbl.capitalize())}</span></a>'
        )
    return (
        '<div class="nav-picker">'
        f'<button type="button" class="{btn_cls}" popovertarget="mailbox-popover" '
        f'aria-label="{escape(aria_lbl)}: {escape(active_lbl)}">'
        f'{_MAILBOX_ICO}<span>{escape(active_lbl)}</span>'
        '<span class="picker-caret" aria-hidden="true">▾</span></button>'
        f'<div id="mailbox-popover" popover="auto" class="nav-popover" aria-label="{escape(aria_lbl)}">'
        f'{"".join(items)}</div></div>'
    )


def _navigation(selected, *, active_tab='overview', trail=None, show_status=False, labels=()):
    from . import i18n
    overview = _url(mailbox=selected)
    stream = _url(weergave='mailstroom', mailbox=selected)
    investigations = _url(weergave='onderzocht', mailbox=selected)
    learning = _url(weergave='leren', mailbox=selected)
    stats = _url(weergave='statistiek', mailbox=selected)
    status_href = _url(weergave='status', mailbox=selected)
    lbl_overview = i18n.t('nav.overview')
    lbl_stream = i18n.t('nav.mail_stream')
    lbl_inv = i18n.t('nav.investigations')
    lbl_learning = i18n.t('nav.learning')
    lbl_stats = i18n.t('nav.statistics')
    lbl_status = i18n.t('nav.status')
    crumb = ''
    if trail:
        parent, href, child = trail
        if parent in ('Overzicht', 'Overview', 'Übersicht', 'Vue d’ensemble', lbl_overview):
            overview = href
        elif parent in ('Onderzoeken', 'Investigations', 'Untersuchungen', 'Onderzocht', 'Investigated', 'Untersucht', 'Enquêtes', 'Messages analysés', lbl_inv):
            investigations = href
        elif parent in ('Mailstroom', 'Mail Stream', 'E-Mail-Stream', 'Flux de messages', 'Flux de courrier', lbl_stream):
            stream = href
        back_lbl = i18n.t('nav.back_to', parent=parent)
        crumb = (f'<p class="trail"><a href="{href}" aria-label="{escape(back_lbl)}">{escape(parent)}</a>'
                 f'<span aria-hidden="true">›</span><span>{escape(child)}</span></p>')
    cur = ' aria-current="page"'
    inv_active = active_tab in ('onderzocht', 'investigations')
    links = [
        f'<a href="{overview}"{cur if active_tab == "overview" else ""}>{escape(lbl_overview)}</a>',
        f'<a href="{stream}"{cur if active_tab == "mailstroom" else ""}>{escape(lbl_stream)}</a>',
        f'<a href="{investigations}"{cur if inv_active else ""}>{escape(lbl_inv)}</a>',
        '<span class="nav-divider" aria-hidden="true"></span>',
        f'<a href="{learning}"{cur if active_tab == "leren" else ""}>{escape(lbl_learning)}</a>',
        f'<a href="{stats}"{cur if active_tab == "statistiek" else ""}>{escape(lbl_stats)}</a>',
    ]
    if show_status:
        links.append(f'<a href="{status_href}"{cur if active_tab == "status" else ""}>{escape(lbl_status)}</a>')
    ver_pill = f'<span class="brand-ver">{escape(_version_string())}</span>'
    tools = f'<div class="nav-tools">{_mailbox_picker(labels, selected)}{_lang_switcher()}</div>'
    return (f'<header class="portal-nav"><nav aria-label="{escape(i18n.t("nav.aria"))}"><div class="nav-bar">'
            f'<a class="brand" href="{overview}"><span class="brand-dot" aria-hidden="true"></span>Dokimasia {ver_pill}</a>'
            f'<div class="tabs">{"".join(links)}</div>{tools}</div>{crumb}</nav></header>')


def investigations_header(
    labels,
    selected: str,
    *,
    active_subtab: str,
    pending_iban: int = 0,
    mailbox_href_fn=None,
) -> str:
    """Render shared segmented switcher and explainer for the Investigations hub."""
    from . import i18n
    ai_href = _url('/', weergave='onderzocht', mailbox=selected)
    iban_href = _url('/', weergave='onderzocht', tab='iban', mailbox=selected)
    flags_href = _url('/', onderzoek=1, mailbox=selected)
    count_html = (
        f'<span class="sub-tab-count">{int(pending_iban)}</span>'
        if int(pending_iban or 0) > 0 else ''
    )
    tabs = (
        ('ai', ai_href, i18n.t('portal.investigations.subtab.ai'), ''),
        ('iban', iban_href, i18n.t('portal.investigations.subtab.iban'), count_html),
        ('flags', flags_href, i18n.t('portal.investigations.subtab.flags'), ''),
    )
    sub_links = []
    for key, href, lbl, extra_html in tabs:
        cur = ' aria-current="true"' if key == active_subtab else ''
        sub_links.append(f'<a href="{href}"{cur}>{escape(lbl)}{extra_html}</a>')
    sub_nav = (
        f'<nav class="sub-tabs" aria-label="{escape(i18n.t("portal.investigations.subtabs_aria"))}">'
        f'{"".join(sub_links)}</nav>'
    )
    sub_key = f'portal.investigations.sub.{active_subtab}'
    subtitle = f'<p class="hub-subtitle">{escape(i18n.t(sub_key))}</p>'
    return f'<div class="hub-controls">{sub_nav}</div>{subtitle}'


def _trail(context, child, default):
    from . import i18n
    origin = context.get('from', default)
    mailbox = context.get('mailbox', '')
    if origin == 'investigations':
        return (i18n.t('nav.investigations'), _url(onderzoek=1, mailbox=mailbox, regel=context.get('regel', ''),
                                     onterecht=context.get('onterecht', ''), pagina=context.get('pagina', ''))
                + '#investigations', child)
    return i18n.t('nav.overview'), _url(mailbox=mailbox) + '#' + origin, child


def _decision_page(title, content, context, child, *, default='pending', confirm_script=False, diagnostics_script=False):
    return page(title, content, confirm_script=confirm_script, diagnostics_script=diagnostics_script, selected=context.get('mailbox', ''),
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


def _section(key, title, items, *, action_html=''):
    heading = (
        f'<div class="section-head"><h2 id="{key}">{title}</h2>{action_html}</div>'
        if action_html else f'<h2 id="{key}">{title}</h2>'
    )
    return f'<section class="panel" aria-labelledby="{key}">{heading}{items}</section>'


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
            color = 'var(--accent)' if i == 13 else 'var(--info-fg)'
            bars.append(f'<rect x="{x}" y="{98-h:.4f}" width="13" height="{h:.4f}" fill="{color}"' + ('' if i == 13 else ' fill-opacity=".65"') + '/>')
        if i == 13:
            bars.append(f'<path d="M{x} 103h13" stroke="var(--accent)" stroke-width="3"/>')
        value = '— / ' + i18n.t('decisions.tile.unavailable_note') if total is None else str(total)
        values.append(f'<tr><th scope="row"><time datetime="{day.isoformat()}">{day:%d-%m-%Y}</time>'
                      f'{f" ({today_lbl})" if i == 13 else ""}</th><td>{value}</td></tr>')
    diagram = ('<svg class="trend" viewBox="0 0 320 130" aria-hidden="true">'
               '<path d="M11 98h300" stroke="var(--border-strong)"/>' + ''.join(bars) +
               '<text x="0" y="102" font-size="10" fill="var(--muted)">0</text>'
               f'<text x="12" y="121" font-size="11" fill="var(--muted)">{days[0][0]:%d-%m}</text>'
               f'<text x="310" y="121" text-anchor="end" font-size="11" fill="var(--muted)">{days[-1][0]:%d-%m} · {escape(today_lbl)}</text></svg>')
    empty = '' if top else f'<p>{escape(i18n.t("decisions.trend.empty"))}</p>'
    return (f'<p>{escape(i18n.t("decisions.trend.intro"))}</p>' + diagram + empty
            + f'<details><summary>{escape(i18n.t("decisions.trend.daily_numbers"))}</summary>'
            f'<table><thead><tr><th scope="col">{escape(i18n.t("decisions.trend.date"))}</th>'
            f'<th scope="col">{escape(i18n.t("decisions.trend.count"))}</th></tr></thead><tbody>'
            + ''.join(values) + '</tbody></table></details>')


def _uncertain_action_ids(row: dict) -> list[int]:
    raw = row.get('uncertain_action_ids')
    if raw:
        return sorted({int(x) for x in raw if x is not None and int(x) > 0})
    actions = row.get('uncertain_actions') or ()
    if actions:
        return sorted({int(a['action_id']) for a in actions if a.get('action_id') is not None})
    latest = row.get('latest_uncertain_action_id')
    if latest is not None and int(latest) > 0:
        return [int(latest)]
    return []


def _format_uncertain_items(row: dict) -> str:
    actions = row.get('uncertain_actions') or ()
    if actions:
        parts = []
        for a in actions[:10]:
            aid = int(a['action_id'])
            eff = str(a.get('effective_action') or '').strip()
            rsn = str(a.get('receipt_reason') or '').strip()
            meta = ': '.join(x for x in (eff, rsn) if x)
            parts.append(f'#{aid} ({meta})' if meta else f'#{aid}')
        if len(actions) > 10:
            parts.append(f'+{len(actions) - 10}')
        return ', '.join(parts)
    ids = _uncertain_action_ids(row)
    return ', '.join(f'#{i}' for i in ids[:10]) + (f', +{len(ids) - 10}' if len(ids) > 10 else '')


def _activity(activity, complete, *, action_status=(), labels=(), selected='',
              writable_mailboxes=frozenset(), write_manageable_mailboxes=None, csrf_token=''):
    from . import i18n
    event_names = {
        'warning': i18n.t('decisions.activity.warning'),
        'question': i18n.t('decisions.activity.question'),
        'answer': i18n.t('decisions.activity.answer'),
    }
    status_by_mb = {
        str(r.get('mailbox') or ''): r for r in (action_status or ()) if isinstance(r, dict)
    }
    items = []
    for mailbox, row in sorted(activity.items()):
        events = [(row[key], priority, title) for priority, (key, title) in enumerate(event_names.items()) if row.get(key)]
        if events:
            at, _, title = max(events)
            text = f'{title} · {stamp(at)}'
        else:
            text = i18n.t('decisions.activity.none') if complete else i18n.t('decisions.activity.partial')
        wp = status_by_mb.get(mailbox)
        wp_html = (
            write_policy_controls(
                wp, labels, selected,
                writable_mailboxes=writable_mailboxes,
                write_manageable_mailboxes=write_manageable_mailboxes,
                csrf_token=csrf_token,
            )
            if wp is not None else ''
        )
        items.append(f'<li class="row"><strong>{label(mailbox)}</strong><span>{text}</span>{wp_html}</li>')
    note = '' if complete else f'<p>{escape(i18n.t("decisions.activity.partial_note"))}</p>'
    return note + '<ul class="rows">' + ''.join(items) + '</ul>'


def write_policy_badge(wp: dict | None) -> str:
    """Render effective write-policy mode badge (Quarantine Move / Flagging / Card Only / Paused)."""
    from . import i18n
    if not isinstance(wp, dict):
        return ''
    paused = bool(wp.get('paused'))
    uncertain_n = int(wp.get('uncertain_count') or 0)
    if paused or uncertain_n > 0:
        return _badge(i18n.t('portal.write_policy.status_paused'), 'warn')
    eff = str(wp.get('effective_mode') or wp.get('toml_mode') or '').strip().lower()
    if eff == 'move':
        return _badge(i18n.t('portal.write_policy.mode.move'), 'ok')
    if eff == 'flag_only':
        return _badge(i18n.t('portal.write_policy.mode.flag_only'), 'ok')
    if eff == 'card_only':
        return _badge(i18n.t('portal.write_policy.mode.card_only'), 'info')
    if eff == 'dark':
        return _badge(i18n.t('portal.write_policy.mode.dark'), 'info')
    return _badge(i18n.t('portal.write_policy.status_active'), 'ok')


def write_policy_controls(
    wp: dict | None,
    labels,
    selected: str = '',
    *,
    writable_mailboxes=frozenset(),
    write_manageable_mailboxes=None,
    csrf_token: str = '',
    return_to: str = '',
) -> str:
    """Render effective mode badge + optional Pause/Resume/Acknowledge button for one mailbox."""
    from . import i18n
    if not isinstance(wp, dict):
        return ''
    mailbox = str(wp.get('mailbox') or '')
    paused = bool(wp.get('paused'))
    uncertain_n = int(wp.get('uncertain_count') or 0)
    pill = write_policy_badge(wp)
    mb_label = mailbox_route_label(mailbox, labels)
    btn_html = ''
    writable_norm = {str(x).lower() for x in (writable_mailboxes or ())}
    manageable_src = writable_mailboxes if write_manageable_mailboxes is None else write_manageable_mailboxes
    manageable_norm = {str(x).lower() for x in (manageable_src or ())}
    if csrf_token and mb_label:
        if paused or uncertain_n > 0:
            if mailbox.lower() in manageable_norm:
                if uncertain_n > 0:
                    rec_params = []
                    if selected:
                        rec_params.append(f'mailbox={quote(selected, safe="")}')
                    if return_to in ('leren', 'status'):
                        rec_params.append(f'return_to={quote(return_to, safe="")}')
                    rec_href = f'/mailbox/{quote(mb_label, safe="")}/recovery' + (
                        '?' + '&'.join(rec_params) if rec_params else ''
                    )
                    btn_lbl = i18n.t('portal.write_policy.btn_review_uncertain', n=uncertain_n)
                    btn_html = f'<a class="tap primary" href="{rec_href}">{escape(btn_lbl)}</a>'
                else:
                    btn_lbl = i18n.t('portal.write_policy.btn_resume')
                    sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
                    ret_input = f'<input type="hidden" name="return_to" value="{escape(return_to)}">' if return_to else ''
                    btn_html = (
                        f'<form method="post" action="/mailbox/{quote(mb_label, safe="")}/write-policy" '
                        f'class="inline-form">'
                        f'<input type="hidden" name="csrf" value="{escape(csrf_token)}">'
                        f'<input type="hidden" name="command" value="resume">'
                        f'{sel_input}{ret_input}'
                        f'<button type="submit" class="tap">{escape(btn_lbl)}</button>'
                        f'</form>'
                    )
        elif mailbox.lower() in writable_norm:
            cmd = 'pause'
            btn_lbl = i18n.t('portal.write_policy.btn_pause')
            sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
            ret_input = f'<input type="hidden" name="return_to" value="{escape(return_to)}">' if return_to else ''
            btn_html = (
                f'<form method="post" action="/mailbox/{quote(mb_label, safe="")}/write-policy" '
                f'class="inline-form">'
                f'<input type="hidden" name="csrf" value="{escape(csrf_token)}">'
                f'<input type="hidden" name="command" value="{cmd}">'
                f'{sel_input}{ret_input}'
                f'<button type="submit" class="tap">{escape(btn_lbl)}</button>'
                f'</form>'
            )
    return f'<div class="write-policy-controls">{pill}{btn_html}</div>'


def _sent_watch_banner(alerts, labels, selected='', csrf_token='', writable_mailboxes=frozenset()):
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
        alert_id = int(a['alert_id'])
        dismiss = ''
        if csrf_token and a['mailbox'] in writable_mailboxes:
            dismiss = (
                f'<form method="post" action="/sent-watch/{alert_id}/dismiss">'
                f'<input type="hidden" name="csrf" value="{escape(csrf_token, quote=True)}">'
                f'<input type="hidden" name="mailbox" value="{escape(selected, quote=True)}">'
                f'<button type="submit" class="btn-sm" aria-describedby="sw-summary-{alert_id} sw-meta-{alert_id}">'
                f'{escape(i18n.t("portal.overview.dismiss_alert"))}</button>'
                '</form>'
            )
        items.append(
            f'<li><div class="row"><span class="sent-watch-summary" id="sw-summary-{alert_id}">{_badge(lbl, tone)} '
            f'<bdi>{summary}</bdi></span>'
            f'<div class="sent-watch-actions"><span class="row-meta" id="sw-meta-{alert_id}">{label(a["mailbox"])}'
            f'{when_html}{mail_link}</span>{dismiss}</div></div></li>'
        )
    return (
        f'<section class="panel urgent-banner" role="alert" aria-labelledby="sent-watch-urgent">'
        f'<h2 id="sent-watch-urgent">{escape(i18n.t("portal.overview.sent_watch_heading"))}</h2>'
        f'<p class="muted">{escape(i18n.t("portal.overview.sent_watch_note"))}</p>'
        f'<ul class="rows">{"".join(items)}</ul></section>'
    )


_CATCHUP_SCOPES = ('next_500', 'days_90', 'days_365', 'all_remaining')
_CATCHUP_BATCH_SIZES = (10, 25, 50, 100)
_CATCHUP_TOKENS_PER_MAIL = 2200
_CATCHUP_OVERVIEW_NOTICES = frozenset({
    'catchup_started', 'catchup_paused', 'catchup_resumed', 'catchup_cancelled',
    'catchup_dismissed', 'catchup_probed', 'catchup_already_running',
    'catchup_not_ready', 'catchup_not_running', 'catchup_not_paused',
    'catchup_not_active', 'catchup_not_dismissable',
})


def mailbox_route_label(mailbox: str, labels=()) -> str:
    """Resolve safe portal URL/POST route label for a mailbox address."""
    from . import instance as _instance
    raw = str(mailbox or '').strip()
    if not raw:
        return ''
    try:
        lbl = _instance.label_for_mailbox(raw)
        if not labels or lbl in labels:
            return lbl
    except KeyError:
        pass
    local = raw.split('@', 1)[0].strip().lower()
    if local and (not labels or local in labels):
        return local
    return ''


def _format_token_estimate(mail_count: int) -> str:
    tokens = max(0, int(mail_count)) * _CATCHUP_TOKENS_PER_MAIL
    if tokens >= 1_000_000:
        return f'{tokens / 1_000_000:.1f}M'
    if tokens >= 10_000:
        return f'{round(tokens / 1_000)}k'
    if tokens >= 1_000:
        return f'{tokens / 1_000:.1f}k'
    return str(tokens)


_WRITE_POLICY_OVERVIEW_NOTICES = frozenset({
    'write_policy_paused',
    'write_policy_resumed',
    'write_policy_blocked_uncertain',
    'write_policy_uncertain_set_changed',
    'write_policy_review_expired',
    'write_policy_confirm_required',
    'write_policy_busy',
})


def catchup_notice_html(notice: str) -> str:
    from . import i18n
    clean = str(notice or '').strip()
    if clean in _CATCHUP_OVERVIEW_NOTICES:
        return (
            f'<section class="panel catchup-notice" role="status">'
            f'<p>{escape(i18n.t(f"portal.catchup.notice.{clean}"))}</p>'
            f'</section>'
        )
    if clean in _WRITE_POLICY_OVERVIEW_NOTICES:
        return (
            f'<section class="panel catchup-notice" role="status">'
            f'<p>{escape(i18n.t(f"portal.write_policy.notice.{clean}"))}</p>'
            f'</section>'
        )
    return ''


def _write_policy_banner(
    harness,
    labels,
    selected,
    *,
    writable_mailboxes,
    write_manageable_mailboxes=None,
    csrf_token: str,
    return_to: str = '',
) -> str:
    """Amber circuit-breaker alert banner when automatic IMAP writes are paused or uncertain."""
    from . import i18n
    rows = harness.get('mailbox_action_status') or []
    if not rows:
        return ''
    manageable_src = writable_mailboxes if write_manageable_mailboxes is None else write_manageable_mailboxes
    manageable_norm = {str(x).lower() for x in (manageable_src or ())}
    items = []
    for row in rows:
        mb = str(row.get('mailbox') or '')
        paused = bool(row.get('paused'))
        uncertain_n = int(row.get('uncertain_count') or 0)
        if not paused and uncertain_n <= 0:
            continue
        mb_label = mailbox_route_label(mb, labels)
        display_mb = mb_label.capitalize() if mb_label else mb
        reason = str(row.get('policy_reason') or row.get('latest_uncertain_reason') or 'safety_hold')
        note = i18n.t('portal.write_policy.paused_note', mailbox=display_mb, reason=reason)
        unc_line = ''
        if uncertain_n > 0:
            unc_line = f'<p class="muted">{escape(i18n.t("portal.write_policy.uncertain_note", n=uncertain_n))}</p>'
            unc_items_txt = _format_uncertain_items(row)
            if unc_items_txt:
                unc_line += (
                    f'<p class="write-policy-uncertain">'
                    f'{escape(i18n.t("portal.write_policy.uncertain_list_label", items=unc_items_txt))}'
                    f'</p>'
                )
        form_html = ''
        if csrf_token and mb_label and mb.lower() in manageable_norm:
            if uncertain_n > 0:
                rec_params = []
                if selected:
                    rec_params.append(f'mailbox={quote(selected, safe="")}')
                if return_to in ('leren', 'status'):
                    rec_params.append(f'return_to={quote(return_to, safe="")}')
                rec_href = f'/mailbox/{quote(mb_label, safe="")}/recovery' + (
                    '?' + '&'.join(rec_params) if rec_params else ''
                )
                btn_lbl = i18n.t('portal.write_policy.btn_review_uncertain', n=uncertain_n)
                form_html = f'<a class="tap primary" href="{rec_href}">{escape(btn_lbl)}</a>'
            else:
                btn_lbl = i18n.t('portal.write_policy.btn_resume')
                sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
                ret_input = f'<input type="hidden" name="return_to" value="{escape(return_to)}">' if return_to else ''
                form_html = (
                    f'<form method="post" action="/mailbox/{quote(mb_label, safe="")}/write-policy" '
                    f'class="inline-form">'
                    f'<input type="hidden" name="csrf" value="{escape(csrf_token)}">'
                    f'<input type="hidden" name="command" value="resume">'
                    f'{sel_input}{ret_input}'
                    f'<button type="submit" class="tap primary">{escape(btn_lbl)}</button>'
                    f'</form>'
                )
        items.append(
            f'<div class="write-policy-item">'
            f'<div><p><strong>{escape(display_mb)}</strong> — {escape(note)}</p>{unc_line}</div>'
            f'{form_html}</div>'
        )
    if not items:
        return ''
    return (
        f'<section class="panel alert-banner is-warn" role="alert" aria-labelledby="write-policy-paused">'
        f'<h2 id="write-policy-paused">{escape(i18n.t("portal.write_policy.paused_heading"))}</h2>'
        f'{"".join(items)}</section>'
    )


def mailbox_recovery_page(
    recovery: dict,
    *,
    mb_label: str,
    csrf_token: str,
    review_token: str = '',
    notice: str = '',
    selected: str = '',
    return_to: str = '',
) -> str:
    """Dedicated mailbox-scoped recovery page displaying EVERY uncertain action (0..200) or CLI fallback (201+)."""
    from . import i18n, profile_actions as _pa

    mailbox = str(recovery.get('mailbox') or '')
    display_mb = mb_label.capitalize() if mb_label else mailbox
    policy_id = int(recovery.get('policy_id') or 0)
    uncertain_n = int(recovery.get('uncertain_count') or 0)
    paused = bool(recovery.get('paused'))
    exceeds = bool(recovery.get('exceeds_limit'))
    max_display = int(recovery.get('max_display') or _pa.MAX_PORTAL_RECOVERY_ACTIONS)
    actions = list(recovery.get('actions') or ())

    back_params = []
    if return_to in ('leren', 'status'):
        back_params.append(f'weergave={quote(return_to, safe="")}')
    if selected:
        back_params.append(f'mailbox={quote(selected, safe="")}')
    back_href = '/?' + '&'.join(back_params) if back_params else '/'

    parts = [catchup_notice_html(notice)]
    parts.append(
        f'<section class="panel" aria-labelledby="recovery-heading">'
        f'<h1 id="recovery-heading">{escape(i18n.t("portal.recovery.heading", mailbox=display_mb))}</h1>'
        f'<p class="muted">{escape(i18n.t("portal.recovery.policy_meta", policy_id=policy_id, n=uncertain_n))}</p>'
        f'<p>{escape(i18n.t("portal.recovery.intro"))}</p>'
    )

    if uncertain_n <= 0:
        parts.append(f'<p class="muted">{escape(i18n.t("portal.recovery.empty_note"))}</p>')
        if paused and csrf_token:
            sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
            ret_input = f'<input type="hidden" name="return_to" value="{escape(return_to)}">' if return_to else ''
            parts.append(
                f'<form method="post" action="/mailbox/{quote(mb_label, safe="")}/write-policy" class="inline-form">'
                f'<input type="hidden" name="csrf" value="{escape(csrf_token)}">'
                f'<input type="hidden" name="command" value="resume">'
                f'{sel_input}{ret_input}'
                f'<button type="submit" class="tap primary">{escape(i18n.t("portal.write_policy.btn_resume"))}</button>'
                f'</form>'
            )
        else:
            parts.append(f'<p>{escape(i18n.t("portal.recovery.already_active"))}</p>')
    else:
        rows_html = []
        for item in actions:
            aid = int(item['action_id'])
            eff = str(item.get('effective_action') or '')
            created = stamp(item.get('created_at')) if item.get('created_at') else '-'
            recorded = stamp(item.get('receipt_recorded_at')) if item.get('receipt_recorded_at') else created
            r_status = str(item.get('receipt_status') or 'uncertain')
            r_reason = str(item.get('receipt_reason') or '')
            unc_text = f'{r_status}: {r_reason}' if r_reason else r_status
            check_text = i18n.t(_pa.recovery_check_guidance_key(eff, r_reason))
            rows_html.append(
                f'<tr>'
                f'<td><code>#{aid}</code></td>'
                f'<td><code>{escape(eff)}</code></td>'
                f'<td>{created}<br><span class="muted">{recorded}</span></td>'
                f'<td>{escape(unc_text)}</td>'
                f'<td>{escape(check_text)}</td>'
                f'</tr>'
            )
        parts.append(
            f'<div class="recovery-table-wrap"><table>'
            f'<thead><tr>'
            f'<th>{escape(i18n.t("portal.recovery.col_id"))}</th>'
            f'<th>{escape(i18n.t("portal.recovery.col_operation"))}</th>'
            f'<th>{escape(i18n.t("portal.recovery.col_time"))}</th>'
            f'<th>{escape(i18n.t("portal.recovery.col_uncertainty"))}</th>'
            f'<th>{escape(i18n.t("portal.recovery.col_check"))}</th>'
            f'</tr></thead>'
            f'<tbody>{"".join(rows_html)}</tbody>'
            f'</table></div>'
        )
        if exceeds:
            cli_cmd = (
                f'python3 -m dokimasia.profile_actions recovery-review --mailbox {mailbox} '
                f'--out-manifest /tmp/recovery-review.json\n'
                f'printf "CONFIRM {mailbox} {uncertain_n}\\n" | '
                f'python3 -m dokimasia.profile_actions resume --mailbox {mailbox} '
                f'--review-manifest /tmp/recovery-review.json --confirm-stdin'
            )
            parts.append(
                f'<section class="panel alert-banner is-warn" role="alert">'
                f'<h2>{escape(i18n.t("portal.recovery.cli_limit_heading", n=uncertain_n))}</h2>'
                f'<p>{escape(i18n.t("portal.recovery.cli_limit_note", shown=min(len(actions), max_display), n=uncertain_n))}</p>'
                f'<pre class="recovery-cli">{escape(cli_cmd)}</pre>'
                f'</section>'
            )
        elif csrf_token and review_token:
            sel_input = f'<input type="hidden" name="selected" value="{escape(selected)}">' if selected else ''
            ret_input = f'<input type="hidden" name="return_to" value="{escape(return_to)}">' if return_to else ''
            parts.append(
                f'<form method="post" action="/mailbox/{quote(mb_label, safe="")}/recovery">'
                f'<input type="hidden" name="csrf" value="{escape(csrf_token)}">'
                f'<input type="hidden" name="review_token" value="{escape(review_token)}">'
                f'{sel_input}{ret_input}'
                f'<label class="recovery-confirm">'
                f'<input type="checkbox" name="confirm_reviewed" value="1" required>'
                f'<span>{escape(i18n.t("portal.recovery.confirm_label", n=uncertain_n))}</span>'
                f'</label>'
                f'<button type="submit" class="tap primary">{escape(i18n.t("portal.recovery.btn_confirm_resume"))}</button>'
                f'</form>'
            )

    parts.append(f'<p class="mt-md"><a href="{back_href}">{escape(i18n.t("portal.recovery.back_overview"))}</a></p></section>')
    return page(
        i18n.t('portal.recovery.title', mailbox=display_mb),
        ''.join(parts),
        wide=True,
        selected=selected,
        active_tab='overview',
    )


def render_catchup_card(
    row: dict,
    *,
    mb_label: str,
    selected: str,
    return_to: str,
    can_manage: bool,
    csrf_token: str,
    compact: bool = False,
) -> str:
    from . import i18n
    status = str(row.get('status') or 'idle').strip().lower()
    meta = i18n.lookup('CATCHUP_STATUS_META', status)
    st_lbl, st_tone = meta if meta is not None else (status, 'info')
    scope_key = str(row.get('target_scope') or 'initial_30d')
    scope_lbl = str(i18n.lookup('CATCHUP_SCOPE_LABELS', scope_key, scope_key))
    planned = max(0, int(row.get('planned_n') or 0))
    done_run = max(0, int(row.get('processed_run_n') or 0))
    skipped = max(0, int(row.get('skipped_total_n') or 0))
    batch_sz = int(row.get('batch_size') or 25)
    remaining = max(0, int(row.get('remaining_older_n') or 0))
    apply_actions = bool(row.get('apply_actions'))
    oldest = row.get('oldest_remaining_at')
    last_err = str(row.get('last_error') or '').strip()

    mb_name = label(str(row.get('mailbox') or mb_label))
    head = (
        f'<div class="catchup-head">'
        f'<div><strong>{mb_name}</strong> <span class="muted">· {escape(scope_lbl)}</span></div>'
        f'{_badge(st_lbl, st_tone)}'
        f'</div>'
    )

    body_parts: list[str] = []
    if planned > 0 and status in ('running', 'paused', 'complete', 'cancelled', 'error'):
        pct = min(100, int(round((min(done_run, planned) / planned) * 100)))
        mode_str = i18n.t('portal.catchup.mode_apply' if apply_actions else 'portal.catchup.mode_observe')
        prog_text = i18n.t(
            'portal.catchup.progress_line',
            done=done_run, planned=planned, pct=pct, skipped=skipped,
            batch=batch_sz, mode=mode_str,
        )
        body_parts.append(
            f'<div class="catchup-progress">'
            f'<progress class="catchup-bar" max="100" value="{pct}" aria-hidden="true"></progress>'
            f'<p class="muted">{escape(prog_text)}</p>'
            f'</div>'
        )

    if status == 'probe_requested':
        body_parts.append(f'<p class="muted">{escape(i18n.t("portal.catchup.probe_pending"))}</p>')
    elif remaining > 0:
        tokens_est = _format_token_estimate(remaining)
        if oldest is not None:
            oldest_str = stamp(oldest)
            rem_html = (
                escape(i18n.t('portal.catchup.remaining_summary', remaining=remaining, oldest='__OLDEST__', tokens=tokens_est))
                .replace('__OLDEST__', oldest_str)
            )
        else:
            rem_html = escape(i18n.t('portal.catchup.remaining_summary_no_date', remaining=remaining, tokens=tokens_est))
        body_parts.append(f'<p>{rem_html}</p>')
        if status == 'awaiting_choice' and not compact:
            body_parts.append(f'<p class="muted">{escape(i18n.t("portal.catchup.overview_prompt_note"))}</p>')

    if last_err:
        body_parts.append(f'<p class="muted">{escape(i18n.t("portal.catchup.error_detail", err=last_err))}</p>')

    controls_html = ''
    can_post = bool(can_manage and csrf_token and mb_label)
    if can_post:
        action_url = f'/catchup/{escape(mb_label, quote=True)}'
        hidden_common = (
            f'<input type="hidden" name="csrf" value="{escape(csrf_token, quote=True)}">'
            f'<input type="hidden" name="return_to" value="{escape(return_to, quote=True)}">'
            f'<input type="hidden" name="selected" value="{escape(selected, quote=True)}">'
        )
        if status in ('awaiting_choice', 'dismissed', 'cancelled', 'error') and (remaining > 0 or status == 'error'):
            scope_opts = []
            for sc in _CATCHUP_SCOPES:
                sc_lbl = str(i18n.lookup('CATCHUP_SCOPE_LABELS', sc, sc))
                if remaining > 0 and sc == 'next_500':
                    opt_txt = i18n.t('portal.catchup.scope_option', label=sc_lbl, tokens=_format_token_estimate(min(500, remaining)))
                elif remaining > 0 and sc == 'all_remaining':
                    opt_txt = i18n.t('portal.catchup.scope_option', label=sc_lbl, tokens=_format_token_estimate(remaining))
                elif remaining > 0:
                    opt_txt = i18n.t('portal.catchup.scope_option_up_to', label=sc_lbl, tokens=_format_token_estimate(remaining))
                else:
                    opt_txt = sc_lbl
                scope_opts.append(f'<option value="{sc}">{escape(opt_txt)}</option>')
            sel_batch = batch_sz if batch_sz in _CATCHUP_BATCH_SIZES else 25
            batch_opts = [
                f'<option value="{bs}"{" selected" if bs == sel_batch else ""}>{bs}</option>'
                for bs in _CATCHUP_BATCH_SIZES
            ]
            controls_html += (
                f'<form method="post" action="{action_url}" class="catchup-form">'
                f'{hidden_common}'
                f'<input type="hidden" name="command" value="start">'
                f'<label class="catchup-field"><span>{escape(i18n.t("portal.catchup.scope_label"))}</span>'
                f'<select name="scope">{"".join(scope_opts)}</select></label>'
                f'<label class="catchup-field"><span>{escape(i18n.t("portal.catchup.batch_label"))}</span>'
                f'<select name="batch_size">{"".join(batch_opts)}</select></label>'
                f'<label class="catchup-check"><input type="checkbox" name="apply_actions" value="1"> '
                f'<span>{escape(i18n.t("portal.catchup.apply_actions_checkbox"))}</span></label>'
                f'<button type="submit" class="catchup-btn">{escape(i18n.t("portal.catchup.btn_start"))}</button>'
                f'</form>'
            )
            if status == 'awaiting_choice':
                controls_html += (
                    f'<form method="post" action="{action_url}" class="catchup-actions">'
                    f'{hidden_common}<input type="hidden" name="command" value="dismiss">'
                    f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_skip"))}</button>'
                    f'</form>'
                )
        elif status == 'running':
            controls_html += (
                f'<div class="catchup-actions">'
                f'<form method="post" action="{action_url}">{hidden_common}'
                f'<input type="hidden" name="command" value="pause">'
                f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_pause"))}</button></form>'
                f'<form method="post" action="{action_url}">{hidden_common}'
                f'<input type="hidden" name="command" value="cancel">'
                f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_cancel"))}</button></form>'
                f'</div>'
            )
        elif status == 'paused':
            sel_batch = batch_sz if batch_sz in _CATCHUP_BATCH_SIZES else 25
            batch_opts = [
                f'<option value="{bs}"{" selected" if bs == sel_batch else ""}>{bs}</option>'
                for bs in _CATCHUP_BATCH_SIZES
            ]
            controls_html += (
                f'<div class="catchup-actions">'
                f'<form method="post" action="{action_url}" class="catchup-form">{hidden_common}'
                f'<input type="hidden" name="command" value="resume">'
                f'<label class="catchup-field"><span>{escape(i18n.t("portal.catchup.batch_label"))}</span>'
                f'<select name="batch_size">{"".join(batch_opts)}</select></label>'
                f'<button type="submit" class="catchup-btn">{escape(i18n.t("portal.catchup.btn_resume"))}</button></form>'
                f'<form method="post" action="{action_url}">{hidden_common}'
                f'<input type="hidden" name="command" value="cancel">'
                f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_cancel"))}</button></form>'
                f'</div>'
            )
        elif status == 'probe_requested':
            controls_html += (
                f'<div class="catchup-actions">'
                f'<form method="post" action="{action_url}">{hidden_common}'
                f'<input type="hidden" name="command" value="cancel">'
                f'<button type="submit" class="catchup-btn secondary">{escape(i18n.t("portal.catchup.btn_cancel"))}</button></form>'
                f'</div>'
            )
    elif status in ('running', 'paused'):
        controls_html = f'<p class="muted">{escape(i18n.t("portal.catchup.readonly_note"))}</p>'

    prompt_cls = ' is-prompt' if status == 'awaiting_choice' else ''
    return f'<article class="catchup-card{prompt_cls}">{head}{"".join(body_parts)}{controls_html}</article>'


def _inbox_catchup_callout(harness, labels, selected, *, can_manage: bool, csrf_token: str) -> str:
    from . import i18n
    if not isinstance(harness, dict):
        return ''
    rows = harness.get('inbox_catchup') or []
    visible: list[dict] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        st = str(row.get('status') or '').strip().lower()
        rem = int(row.get('remaining_older_n') or 0)
        prompt_ok = bool(row.get('prompt_eligible'))
        if can_manage:
            if st in ('running', 'paused', 'probe_requested') or (st == 'awaiting_choice' and prompt_ok and rem > 0):
                visible.append(row)
        else:
            if st in ('running', 'paused'):
                visible.append(row)
    if not visible:
        return ''
    cards = [
        render_catchup_card(
            row,
            mb_label=mailbox_route_label(row.get('mailbox') or '', labels),
            selected=selected,
            return_to='overview',
            can_manage=can_manage,
            csrf_token=csrf_token,
            compact=False,
        )
        for row in visible
    ]
    href = _url('/', weergave='leren', mailbox=selected)
    return (
        f'<section class="panel" aria-labelledby="inbox-catchup-heading">'
        f'<div class="catchup-head"><h2 id="inbox-catchup-heading">{escape(i18n.t("portal.catchup.overview_heading"))}</h2>'
        f'<a class="tap" href="{href}">{escape(i18n.t("portal.catchup.btn_open_learning"))}</a></div>'
        f'{"".join(cards)}</section>'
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
        iban_href = _url('/', weergave='onderzocht', tab='iban', mailbox=selected)
        bits.append(
            f'<a class="badge badge-warn badge-link" href="{iban_href}">'
            f'{escape(i18n.t("portal.overview.harness_iban_pending", n=pending_iban))}</a>'
        )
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


def _auto_update_callout(auto_update, selected):
    from . import i18n
    if not isinstance(auto_update, dict):
        return ''
    st = str(auto_update.get('status') or '').strip().lower()
    if st not in ('update_available', 'blocked', 'failed', 'misconfigured', 'action_required'):
        return ''
    if st == 'update_available':
        badge_html = _badge(i18n.t('portal.overview.auto_update_available'), 'info')
    elif st == 'action_required':
        badge_html = _badge(i18n.t('status.auto_update.state.action_required'), 'warn')
    elif st == 'misconfigured':
        badge_html = _badge(i18n.t('portal.overview.auto_update_misconfigured'), 'warn')
    else:
        badge_html = _badge(i18n.t('portal.overview.auto_update_failed'), 'risk')
    bits = [badge_html]
    ver = str(auto_update.get('available_version') or '').strip()
    sha = str(auto_update.get('available_sha') or auto_update.get('blocked_sha') or '').strip()[:7]
    ref_parts = []
    if ver:
        ref_parts.append(ver if ver.startswith('v') else f'v{ver}')
    if sha:
        ref_parts.append(sha)
    if ref_parts:
        bits.append(f'<span class="muted"><code>{escape(" · ".join(ref_parts))}</code></span>')
    href = _url('/', weergave='status', mailbox=selected)
    return (
        f'<section class="panel harness-strip" aria-label="{escape(i18n.t("portal.overview.auto_update_heading"))}">'
        f'<div class="harness-strip-items"><strong>{escape(i18n.t("portal.overview.auto_update_heading"))}</strong>'
        f'{"".join(bits)}</div>'
        f'<a class="tap" href="{href}">{escape(i18n.t("portal.overview.auto_update_open"))}</a></section>'
    )


def inbox(rows, recent, labels, selected, running, stats, *, auto_update=None,
          writable_mailboxes=frozenset(), write_manageable_mailboxes=None,
          can_manage_catchup: bool = False, csrf_token: str = '', notice: str = ''):
    from . import i18n
    content = []
    harness = stats.get('agent_harness') or {}
    from . import portal_pages as _portal_pages
    fl_banner = _portal_pages.flood_banner(harness.get('flood_status') or ())
    if fl_banner:
        content.append(fl_banner)
    wp_banner = _write_policy_banner(
        harness, labels, selected,
        writable_mailboxes=writable_mailboxes,
        write_manageable_mailboxes=write_manageable_mailboxes,
        csrf_token=csrf_token,
    )
    if wp_banner:
        content.append(wp_banner)
    sw_banner = _sent_watch_banner(
        harness.get('sent_watch_alerts') or (), labels, selected, csrf_token, writable_mailboxes,
    )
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
        tile_cls = 'panel status-tile is-alert' if (anchor == 'pending' and len(rows) > 0) else 'panel status-tile'
        tiles.append(f'<a class="{tile_cls}" href="#{anchor}">{tile}</a>' if anchor else
                     f'<div class="panel status-tile">{tile}</div>')
    notice_html = catchup_notice_html(notice)
    catchup_callout = _inbox_catchup_callout(
        harness, labels, selected, can_manage=can_manage_catchup, csrf_token=csrf_token,
    )
    callout = notice_html + catchup_callout + _harness_callout(harness, selected)
    au_callout = _auto_update_callout(auto_update, selected)
    pending = _decision_rows(rows, now, 'published_at', selected, 'pending') if rows else f'<p>{escape(i18n.t("decisions.empty.pending"))}</p>'
    active = _decision_rows(current, now, None, selected, 'running') if current else f'<p>{escape(i18n.t("decisions.empty.running"))}</p>'
    if incomplete:
        active += f'<h3>{escape(i18n.t("decisions.incomplete_heading"))}</h3>' + _decision_rows(incomplete, now, None, selected, 'running')
    receipts = (_decision_rows(recent, now, 'answered_at', selected, 'receipts') if recent else f'<p>{escape(i18n.t("decisions.empty.receipts"))}</p>')
    flags_action = (
        f'<a class="section-link" href="{_url(onderzoek=1, mailbox=selected)}">'
        f'{escape(i18n.t("portal.overview.flag_checks_link"))}</a>'
    )
    activity_html = _activity(
        stats['activity'], days is not None,
        action_status=harness.get('mailbox_action_status') or (),
        labels=labels, selected=selected,
        writable_mailboxes=writable_mailboxes,
        write_manageable_mailboxes=write_manageable_mailboxes,
        csrf_token=csrf_token,
    )
    content.extend(['<div class="status-grid">', *tiles, '</div>', au_callout, callout, '<div class="dashboard-grid"><div>',
                    _section('pending', escape(i18n.t('decisions.section.pending')), pending),
                    _section('running', escape(i18n.t('decisions.section.running')), active),
                    _section('receipts', escape(i18n.t('decisions.section.receipts')), receipts), '</div><div>',
                    _section('trend', escape(i18n.t('decisions.section.trend')), _trend(days), action_html=flags_action),
                    _section('mailboxes', escape(i18n.t('decisions.section.mailboxes')), activity_html), '</div></div>'])
    return page(i18n.t('decisions.overview_title'), ''.join(content), wide=True, selected=selected, labels=labels)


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
    proof = action['proof'] or {}
    status = action['status']
    if status == 'succeeded':
        title = i18n.t('decisions.restored_to_inbox') if restore else i18n.t('decisions.executed')
        if restore:
            block_txt = str(i18n.lookup('MANUAL_BLOCK_STATES', proof.get('block') or '', '')).strip()
            block_part = f' {block_txt}' if block_txt else ''
            text = i18n.t('decisions.manual.restore_succeeded', block=block_part)
        else:
            text = i18n.t('decisions.manual.spam_succeeded')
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
        source_default = str(i18n.lookup('MANUAL_SOURCE_STATES', '_default', 'Source state not confirmed.'))
        source = str(i18n.lookup('MANUAL_SOURCE_STATES', proof.get('source_state') or '', source_default))
        obs_default = str(i18n.lookup('MANUAL_TARGET_STATES', '_default', 'Target copy presence not confirmed.'))
        observed = str(i18n.lookup('MANUAL_TARGET_STATES', proof.get('target_state') or '', obs_default))
        target = (
            i18n.t('decisions.manual.target_verified', destination=destination, observed=observed)
            if verified else i18n.t('decisions.manual.target_unverified', destination=destination)
        )
        block = (
            i18n.t('decisions.manual.block_restore_pending')
            if restore else i18n.t('decisions.manual.block_spam_not_applied')
        )
        tail = i18n.t('decisions.manual.unconfirmed_tail')
        text = f'{source} {target} {block} {tail}'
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


def _receipt_actions_html(context, *, next_open_id=None, open_remaining=None) -> str:
    from . import i18n
    mb = (context or {}).get('mailbox', '')
    open_href = _url('/', mailbox=mb) + '#pending'
    buttons: list[str] = []
    if next_open_id:
        rem = max(1, int(open_remaining or 1))
        next_href = _url(f'/decisions/{int(next_open_id)}', mailbox=mb, **{'from': 'pending'})
        buttons.append(
            f'<a class="catchup-btn" href="{next_href}">'
            f'{escape(i18n.t("decisions.receipt.next_open", n=rem))} →</a>'
        )
        buttons.append(
            f'<a class="catchup-btn secondary" href="{open_href}">'
            f'← {escape(i18n.t("decisions.receipt.back_to_open"))}</a>'
        )
    else:
        if open_remaining == 0:
            buttons.append(
                f'<span class="outcome-done-note">✓ {escape(i18n.t("decisions.receipt.all_caught_up"))}</span>'
            )
        buttons.append(
            f'<a class="catchup-btn secondary" href="{open_href}">'
            f'← {escape(i18n.t("decisions.receipt.back_to_open"))}</a>'
        )
    return f'<div class="outcome-actions">{"".join(buttons)}</div>'


def _receipt(d, context, *, confirm=None, token=None, next_open_id=None, open_remaining=None):
    from . import i18n
    choice = d['choice']
    button = receipt_label(d)
    receipt = d.get('review_receipt')
    receipt_title = i18n.t('decisions.receipt_title')
    received_at = i18n.t('decisions.received_at')
    meta_bits = [f'<bdi><strong>{_subject(d["subject"])}</strong></bdi>']
    if d.get('sender'):
        meta_bits.append(f'{escape(i18n.t("decisions.from_label"))} <bdi><strong>{escape(d["sender"])}</strong></bdi>')
    meta_bits.append(f'{escape(i18n.t("decisions.to_label"))} <strong>{label(d["mailbox"])}</strong>')
    actions_bar = _receipt_actions_html(context, next_open_id=next_open_id, open_remaining=open_remaining)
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
        meta_bits.append(f'{escape(received_at)} {stamp(d["answered_at"])}')
        from .i18n.localize import localize_research_text
        effect_txt = receipt["effect_text"] if button else i18n.t("decisions.not_recorded")
        if button and i18n.active_language() != 'nl':
            from .review_feedback import NO_MAIL_EFFECT
            nl_cat = i18n.catalog('nl')
            effect_txt = (
                effect_txt
                .replace(str(nl_cat.get('review.self_text', '')), i18n.t('review.self_text'))
                .replace(str(nl_cat.get('review.spam_move', '')), i18n.t('review.spam_move'))
                .replace(str(nl_cat.get('review.valid_effect', '')), i18n.t('review.valid_effect'))
                .replace(str(nl_cat.get('review.restore_text', '')), i18n.t('review.restore_text'))
                .replace(NO_MAIL_EFFECT, i18n.t('review.no_mail_effect'))
            )
            effect_txt = localize_research_text(effect_txt)
        body = _render_decision_sections(d, is_receipt=True)
        return _decision_page(receipt_title,
            f'<section class="panel outcome"><h2>{escape(status)}</h2>'
            f'<p><strong>{escape(button or i18n.t("decisions.unknown_contract"))}</strong> — '
            f'{escape(effect_txt)}</p></section>{actions_bar}'
            f'<div class="case-header"><p class="case-meta">{" · ".join(meta_bits)}</p></div>'
            + extras + body['top'] + body['audit'], context, receipt_title, default='receipts',
            diagnostics_script=body['diagnostics_script'])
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
    meta_bits.insert(1, escape(kind_lbl))
    meta_bits.append(f'{escape(received_at)} {stamp(d["answered_at"])}')
    body = _render_decision_sections(d, is_receipt=True)
    return _decision_page(receipt_title,
                f'<section class="panel outcome"><h2>{escape(status)}</h2>'
                f'<p><strong>{escape(button)}</strong> — {message.strip()}</p>{archive}</section>{actions_bar}'
                f'<div class="case-header"><p class="case-meta">{" · ".join(meta_bits)}</p></div>'
                + body['top'] + body['audit'], context, receipt_title, default='receipts',
                diagnostics_script=body['diagnostics_script'])


def _flag_outcome_tone(outcome_key: str | None, verdict_key: str | None) -> str:
    if outcome_key == 'verlaagd':
        return 'ok'
    if verdict_key == 'schadelijk':
        return 'risk'
    if outcome_key == 'mens':
        return 'warn'
    return 'info'


def investigations(rows, rules, labels, selected, rule, lowered, number, *, pending_iban: int = 0):
    from . import i18n
    from .i18n.localize import localize_research_text, localize_signal_text

    def options(values, current, everything):
        return f'<option value="">{escape(everything)}</option>' + ''.join(
            f'<option value="{escape(v)}"{" selected" if v == current else ""}>{escape(localize_signal_text(v))}</option>'
            for v in values
        )

    lang = i18n.active_language()
    inv_title = i18n.t('decisions.investigations_title')
    header = investigations_header(
        labels,
        selected,
        active_subtab='flags',
        pending_iban=pending_iban,
        mailbox_href_fn=lambda k: _url(onderzoek=1, mailbox=k, regel=rule, onterecht=lowered),
    )
    if rows is None:
        return page(
            inv_title,
            header + f'<section class="panel"><p>{escape(i18n.t("decisions.investigations_unavailable"))}</p></section>',
            wide=True,
            selected=selected,
            research=True,
            labels=labels,
        )
    filters = '<form class="filter-bar" action="/" method="get"><input type="hidden" name="onderzoek" value="1">'
    if selected:
        filters += f'<input type="hidden" name="mailbox" value="{escape(selected)}">'
    filters += (
        f'<label>{escape(i18n.t("decisions.filter.rule"))} '
        f'<select name="regel">{options(rules, rule, i18n.t("decisions.filter.all_rules"))}</select></label>'
    )
    checked = ' checked' if lowered else ''
    filters += (
        f'<label class="checks"><input type="checkbox" name="onterecht" value="1"{checked}> '
        f'{escape(i18n.t("decisions.filter.only_lowered"))}</label>'
        f'<button type="submit">{escape(i18n.t("decisions.filter.submit"))}</button>'
    )
    if rule or lowered:
        filters += (
            f'<a class="flag-filter-reset" href="{_url(onderzoek=1, mailbox=selected)}">'
            f'{escape(i18n.t("portal.investigations.flags.reset"))}</a>'
        )
    filters += '</form>'
    content = [header, filters, '<section class="panel"><div class="rows" id="investigations">']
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
        tone = _flag_outcome_tone(row.get('outcome'), row.get('verdict'))
        outcome_badge = _badge(f'{verdict_lbl} · {outcome}', tone)
        content.append(
            f'<article><details><summary><span class="row">{text}</span></summary>'
            f'<div class="flag-detail-body"><dl class="measured-list">'
            f'<dt>{escape(i18n.t("decisions.inv.original_reason"))}</dt><dd>{escape(why)}</dd>'
            f'<dt>{escape(i18n.t("decisions.inv.result"))}</dt><dd>{outcome_badge} {escape(summary_txt)}</dd>'
            f'<dt>{escape(i18n.t("decisions.inv.human_verdict"))}</dt><dd>{escape(judgement)}</dd>'
            f'</dl></div></details></article>'
        )
    if not rows:
        content.append(f'<p class="muted">{escape(i18n.t("decisions.inv.empty"))}</p>')
    content.append('</div></section>')
    pager = []
    for n, title in ((number - 1, i18n.t('decisions.inv.newer')), (number + 1, i18n.t('decisions.inv.older'))):
        if n >= 0 and (n < number or len(rows) > 100):
            url = _url(onderzoek=1, mailbox=selected, regel=rule, onterecht=lowered, pagina=n)
            pager.append(f'<a class="tap" href="{url}">{escape(title)}</a>')
    if pager:
        content.append(
            f'<nav class="pager" aria-label="{escape(i18n.t("decisions.inv.pager_aria"))}">'
            + ''.join(pager) + '</nav>'
        )
    return page(inv_title, ''.join(content), wide=True, selected=selected, research=True, labels=labels)


def _report(report):
    from . import i18n
    from .i18n.localize import localize_research_text
    lang = i18n.active_language()
    summary = localize_research_text(report['summary'], lang)
    findings = [localize_research_text(f, lang) for f in report['findings']]
    return (f'<p class="evidence">{escape(summary)}</p>'
            f'<h3>{escape(i18n.t("decisions.findings_heading"))}</h3><ul>'
            + ''.join(f'<li class="evidence">{escape(finding)}</li>' for finding in findings) + '</ul>')


def _parse_evidence(d):
    source = d.get('review_source') or {}
    evidence = d.get('evidence') or source.get('phase_one')
    if isinstance(evidence, str):
        try:
            import json
            evidence = json.loads(evidence)
        except ValueError:
            evidence = None
    if not isinstance(evidence, dict):
        evidence = None
    # SQL 014 already exposes the exact frozen P1 dossier to the scoped reader.
    # Do not re-query the current contact or change any historical SQL projection.
    counts = ((d.get('profile_source') or {}).get('dossier') or {}).get('profile_relation')
    if counts:
        evidence = dict(evidence or {}, profile_relation=counts)
    return evidence


def _profile_handling(profile, lang):
    from . import i18n
    if not profile:
        return None
    status_map = i18n.catalog(lang).get('PROFILE_ACTION_STATUS') or {}
    action_status = profile.get('action_status')
    action_reason = profile.get('action_reason')
    if action_status == 'succeeded':
        if action_reason == 'moved_verified':
            state = status_map.get('succeeded_moved') or ''
            pill = (i18n.t('decisions.handling_pill.moved'), 'warn')
        else:
            state = status_map.get('succeeded_flagged') or ''
            pill = (i18n.t('decisions.handling_pill.flagged'), 'info')
    else:
        state = status_map.get(action_status, status_map.get('default', ''))
        if action_status in ('pending', 'applying', 'copy_verified'):
            pill = (i18n.t('decisions.handling_pill.pending'), 'info')
        elif action_status in ('uncertain', 'failed'):
            pill = (i18n.t('decisions.handling_pill.uncertain'), 'warn')
        else:
            pill = (i18n.t('decisions.handling_pill.none'), 'info')
    proof = profile.get('action_proof') or {}
    if proof.get('copy_verified') and action_status == 'uncertain':
        state += status_map.get('uncertain_copy_verified_suffix', '')
    reason_map = i18n.catalog(lang).get('PROFILE_REASON') or {}
    reason = reason_map.get(profile.get('reason'), reason_map.get('default', ''))
    return pill[0], pill[1], reason, state


def _relation_state_tone(status):
    return {
        'actueel': 'ok',
        'verouderd': 'warn',
        'onvolledige_dekking': 'warn',
        'onvoldoende_steekproef': 'info',
    }.get(status, 'info')


def _relation_context(claims, *, as_drawer=False):
    if not claims:
        return ''
    from . import i18n
    rel_labels = i18n.catalog().get('RELATION_LABELS') or RELATION_LABELS
    states = i18n.catalog().get('RELATION_STATES') or {}
    names = i18n.catalog().get('RELATION_SAMPLE_NAMES') or {}
    reasons_map = i18n.catalog().get('RELATION_REASONS') or {}
    unavail = states.get('niet_beschikbaar', i18n.t('decisions.inv.unavailable'))

    active_items = []
    for key in RELATION_LABELS:
        if key == 'shapes_top':  # same distribution; no duplicate count card
            continue
        data = claims.get(key) or {'status': 'niet_beschikbaar'}
        if data.get('status') == 'uitgeschakeld':
            continue
        active_items.append((key, data))
    if not active_items:
        return ''

    as_ofs = [d['as_of'] for _, d in active_items if d.get('as_of')]
    windows = [d['window_start'] for _, d in active_items if d.get('window_start')]
    shared_as_of = as_ofs[0] if as_ofs and len(set(as_ofs)) == 1 else (as_ofs[0] if as_ofs else None)
    shared_window = windows[0] if windows and len(set(windows)) == 1 else (windows[0] if windows else None)

    header_bits = [escape(i18n.t('decisions.relation.note'))]
    if shared_as_of:
        header_bits.append(i18n.t('decisions.relation.as_of', stamp=stamp(datetime.fromisoformat(shared_as_of))))
    else:
        header_bits.append(escape(i18n.t('decisions.relation.as_of_unavailable')))
    if shared_window:
        header_bits.append(i18n.t('decisions.relation.window_from', stamp=stamp(datetime.fromisoformat(shared_window))))
    header_html = f'<p class="muted">{" · ".join(header_bits)}</p>'

    def _is_zero_insufficient(data):
        if data.get('status') != 'onvoldoende_steekproef' or data.get('value') is not None:
            return False
        sample = data.get('sample') or {}
        return all(int(v or 0) == 0 for v in sample.values())

    if all(_is_zero_insufficient(data) for _, data in active_items):
        body_html = (
            header_html
            + '<div class="rel-empty">'
            + f'<strong>{escape(i18n.t("decisions.relation.no_history_title"))}</strong>'
            + f'<p class="muted">{escape(i18n.t("decisions.relation.no_history_body"))}</p>'
            + '</div>'
        )
    else:
        rows = []
        for key, data in active_items:
            title = rel_labels.get(key, RELATION_LABELS[key])
            status = data.get('status') or 'niet_beschikbaar'
            status_lbl = states.get(status, unavail)
            parts = [_badge(status_lbl, _relation_state_tone(status))]

            val = data.get('value') if status == 'actueel' else None
            if val is not None:
                from .i18n.localize import localize_shape
                if key == 'shape_seen':
                    shape_bits = []
                    for x in val:
                        first_s = stamp(datetime.fromisoformat(x['eerste']))
                        last_s = stamp(datetime.fromisoformat(x['laatste']))
                        shape_bits.append(
                            f'<strong>{escape(localize_shape(x["vorm"]))}</strong>: {escape(str(x["aantal"]))} '
                            f'({first_s} — {last_s})'
                        )
                    parts.append('; '.join(shape_bits))
                elif key == 'twin':
                    parts.append(f'<strong>{escape(localize_shape(val))}</strong>')
                elif key == 'reply_latency_h':
                    parts.append(f'<strong>{escape(i18n.t("decisions.relation.latency_val", hours=val["uren"], pairs=val["paren"]))}</strong>')
                else:
                    pct = f' ({val["percentage"]:g}%)' if key == 'reply_rate' else ''
                    parts.append(f'<strong>{escape(str(val["aantal"]))} / {escape(str(val["basis"]))}{escape(pct)}</strong>')

            if data.get('as_of') and data['as_of'] != shared_as_of:
                parts.append(i18n.t('decisions.relation.as_of', stamp=stamp(datetime.fromisoformat(data['as_of']))))
            if data.get('reason'):
                raw_reason = str(data['reason'])
                parts.append(f'<span class="muted">{escape(reasons_map.get(raw_reason, raw_reason.replace("_", " ")))}</span>')
            if data.get('sample'):
                nonzero = [f'{names[k]} {v}' for k, v in data['sample'].items() if k in names and int(v or 0) > 0]
                if not nonzero:
                    nonzero = [f'{names[k]} {v}' for k, v in data['sample'].items() if k in names][:2]
                if nonzero:
                    parts.append(f'<span class="muted">{escape(i18n.t("decisions.relation.coverage", items=", ".join(nonzero)))}</span>')
            rows.append(f'<dt>{escape(title)}</dt><dd>{" · ".join(parts)}</dd>')
        body_html = header_html + '<dl class="rel-list">' + ''.join(rows) + '</dl>'

    if as_drawer:
        return (
            f'<details class="audit-drawer">'
            f'<summary>{escape(i18n.t("decisions.drawer.relation"))}</summary>'
            f'<div class="audit-body">{body_html}</div></details>'
        )
    return (
        f'<section class="panel"><h2>{escape(i18n.t("decisions.relation.heading"))}</h2>'
        f'{body_html}</section>'
    )


AUTO_CLEAR_OUTCOMES = frozenset(('soft_clear', 'iban_verified_clear', 'iban_observed_clear'))


def _is_auto_cleared(inv):
    if not isinstance(inv, dict):
        return False
    outcome = str(inv.get('contract_outcome') or inv.get('outcome') or '').strip().lower()
    return outcome in AUTO_CLEAR_OUTCOMES


def _is_inline_lowered(evidence, verdict=None):
    if not isinstance(evidence, dict):
        return False
    fl = str(evidence.get('floor') or '').strip().lower()
    first_fl = str(evidence.get('first_floor') or '').strip().lower()
    v_ok = verdict is None or str(verdict or '').strip().lower() == 'safe'
    return v_ok and fl == 'safe' and bool(first_fl) and first_fl != 'safe'


def _final_verdict(row_verdict, inv):
    if _is_auto_cleared(inv) and inv.get('verdict'):
        return inv.get('verdict')
    return row_verdict


def _verdict_severity_tone(verdict, floor=None):
    rank = {'safe': 0, 'review': 1, 'suspicious': 2, 'phishing': 3}
    v = str(verdict or '').strip().lower()
    f = str(floor or '').strip().lower()
    worst = max(rank.get(v, -1), rank.get(f, -1))
    if worst >= 2:
        return 'risk'
    if worst == 1:
        return 'warn'
    if worst == 0:
        return 'ok'
    return 'info'


def _rule_floor_label(evidence, *, cleared=False):
    if not isinstance(evidence, dict):
        return ''
    fl = evidence.get('floor')
    if not fl:
        return ''
    from . import i18n
    first_fl = evidence.get('first_floor')
    if first_fl == fl:
        first_fl = None
    if not first_fl and cleared and str(fl).strip().lower() != 'safe':
        first_fl, fl = fl, 'safe'
    if i18n.active_language() == 'fr':
        fl = i18n.lookup('VERDICT_META', fl, (fl, 'info'))[0]
        if first_fl:
            first_fl = i18n.lookup('VERDICT_META', first_fl, (first_fl, 'info'))[0]
    if first_fl:
        return i18n.t('portal.measured.rule_floor_transition', first_fl=first_fl, fl=fl)
    return i18n.t('portal.measured.rule_floor', fl=fl)


def _asks_pills(evidence, lang):
    if not isinstance(evidence, dict):
        return ''
    from . import i18n
    from .decision_explanation import ASKS
    risk = evidence.get('display_risk') or {}
    asks = risk.get('asks_for') or (evidence.get('model_contact') or {}).get('asks_for') or {}
    cat = i18n.catalog(lang)
    asks_map = cat.get('EXPLAIN_ASKS') or ASKS
    extra_asks_map = cat.get('EXPLAIN_EXTRA_ASKS') or {}
    pills = []
    for key, lbl in (*asks_map.items(), *extra_asks_map.items()):
        if asks.get(key) is True:
            pills.append(_badge(lbl, 'warn'))
    if not pills:
        return ''
    return (
        f'<div class="asks-row"><span>{escape(i18n.t("decisions.email_asks_for"))}</span>'
        f'{"".join(pills)}</div>'
    )


def _contract_reason_label(reason, lang=None):
    from . import i18n
    raw = str(reason or '').strip()
    if not raw:
        return ''
    mapped = i18n.lookup('CONTRACT_REASONS', raw, lang=lang) if lang is not None else i18n.lookup('CONTRACT_REASONS', raw)
    return mapped if isinstance(mapped, str) and mapped else raw.replace('_', ' ')


def _investigator_reason(inv, lang):
    """Use a known deterministic blocker only for the final refused lowering."""
    from . import i18n
    reason = str(inv.get('contract_reason') or '').strip()
    if inv.get('contract_outcome') == 'keep_human' and reason == 'no_deterministic_lowering_contract':
        code = inv.get('blocked_reason')
        if isinstance(code, str):
            label = (
                i18n.lookup('LOWERING_BLOCKERS', code, lang=lang)
                or i18n.lookup('DIAGNOSTICS_EXTRA_BLOCKERS', code, lang=lang)
                or i18n.lookup('CONTRACT_REASONS', code, lang=lang)
            )
            if isinstance(label, str) and label:
                return code, label
    return reason, _contract_reason_label(reason, lang=lang)


def _investigator_reason_html(inv, lang):
    code, label = _investigator_reason(inv, lang)
    if not code:
        return ''
    if label == code.replace('_', ' '):
        return f' <span class="muted">({escape(code)})</span>'
    return f' <span class="muted">({escape(label)} · <code>{escape(code)}</code>)</span>'


def _held_reason_callout(inv, triggers, *, mv=None, lang='en'):
    """Render a prominent 2-line callout explaining why a keep_human case stayed flagged."""
    from . import i18n
    if not isinstance(inv, dict) or inv.get('contract_outcome') != 'keep_human':
        return '', False
    _, reason_txt = _investigator_reason(inv, lang)
    if not reason_txt:
        return '', False
    inv_verdict = str(inv.get('verdict') or '').strip().lower()
    mv_verdict = str(mv or '').strip().lower()
    ai_cleared = inv_verdict == 'safe' or (not inv_verdict and mv_verdict == 'safe')
    heading = i18n.t('decisions.held_ai_cleared_heading' if inv_verdict == 'safe' else 'decisions.held_heading', lang=lang)
    trigger_items = [str(t).strip() for t in (triggers or ()) if str(t).strip()]
    trigger_html = ''
    if trigger_items:
        trigger_html = (
            f'<p class="hold-trigger">{escape(i18n.t("decisions.held_rule_trigger", lang=lang))} '
            f'{escape("; ".join(trigger_items[:3]))}</p>'
        )
    html = (
        f'<div class="hero-hold-reason" role="note">'
        f'<strong>{escape(heading)}</strong>'
        f'<p>{escape(reason_txt)}</p>{trigger_html}</div>'
    )
    return html, ai_cleared


def _investigator_drawer_html(inv, *, local=None, local_verdict=None, report=None, advice=None, lang='en', cleared_triggers=None):
    from . import i18n, portal_pages as _portal_pages
    from .i18n.localize import localize_research_text
    parts = []
    if isinstance(inv, dict) and inv:
        outcome_key = inv.get('contract_outcome') or inv.get('job_status') or ''
        reason_tail = _investigator_reason_html(inv, lang)
        meta_bits = [_portal_pages._outcome_badge(outcome_key) + reason_tail]
        if inv.get('verdict'):
            conf = (i18n.t('portal.detail.confidence', pct=int(round(float(inv['confidence']) * 100)))
                    if inv.get('confidence') is not None else '')
            meta_bits.append(_portal_pages._verdict_badge(inv.get('verdict')) + escape(conf))
        parts.append('<p>' + ' · '.join(meta_bits) + '</p>')
        cleaned_triggers = [str(t).strip() for t in (cleared_triggers or ()) if str(t).strip()]
        if cleaned_triggers:
            parts.append(
                f'<p class="muted"><strong>{escape(i18n.t("decisions.cleared_initial_trigger", lang=lang))}</strong> '
                f'{escape("; ".join(cleaned_triggers[:6]))}</p>'
            )
        reasoning = [localize_research_text(str(r).strip(), lang) for r in (inv.get('reasoning') or ()) if str(r).strip()]
        if reasoning:
            parts.append(
                f'<div><strong>{escape(i18n.t("portal.detail.investigator_reasoning"))}</strong>'
                f'<ul>{"".join(f"<li>{escape(item)}</li>" for item in reasoning[:8])}</ul></div>'
            )
        ev_refs = [str(e).strip() for e in (inv.get('evidence_refs') or ()) if str(e).strip()]
        if ev_refs:
            chips = ' '.join(f'<span class="chip">{escape(ref)}</span>' for ref in ev_refs[:8])
            parts.append(f'<div><strong>{escape(i18n.t("portal.detail.investigator_evidence"))}</strong><p>{chips}</p></div>')
        gate_chips = ' '.join(f'<span class="chip">{escape(str(r))}</span>' for r in (inv.get('gate_reasons') or ())[:4])
        exec_meta = _portal_pages._investigator_exec_meta(inv)
        if exec_meta or gate_chips:
            tail = f' · {gate_chips}' if gate_chips else ''
            parts.append(f'<p class="muted"><strong>{escape(i18n.t("portal.detail.investigator_meta"))}:</strong> {exec_meta}{tail}</p>')
    else:
        cleaned_triggers = [str(t).strip() for t in (cleared_triggers or ()) if str(t).strip()]
        if cleaned_triggers:
            parts.append(
                f'<p class="muted"><strong>{escape(i18n.t("decisions.cleared_initial_trigger", lang=lang))}</strong> '
                f'{escape("; ".join(cleaned_triggers[:6]))}</p>'
            )
    if local:
        verdict_txt = (i18n.lookup('FLAG_VERDICTS', local_verdict, '') if local_verdict else '')
        v_tail = f' ({verdict_txt})' if verdict_txt else ''
        parts.append(
            f'<p class="muted"><strong>{escape(i18n.t("decisions.local_rule_pass_label"))}</strong> '
            f'{escape(localize_research_text(local, lang))}{escape(v_tail)}</p>'
        )
    if report:
        parts.append(f'<div><h3>{escape(i18n.t("decisions.dossier_review_heading"))}</h3>{_report(report)}</div>')
    if advice and advice.get('state') == 'queued':
        parts.append(f'<p class="muted">{escape(i18n.t("decisions.ai_running"))}</p>')
    elif advice and advice.get('state') != 'published' and not report and not inv:
        parts.append(f'<p class="muted">{escape(i18n.t("decisions.deepening_unavailable"))}</p>')
    if not parts:
        return ''
    return (
        f'<details class="audit-drawer">'
        f'<summary>{escape(i18n.t("decisions.drawer.investigator"))}</summary>'
        f'<div class="audit-body">{"".join(parts)}</div></details>'
    )


def _render_decision_sections(d, *, is_receipt=False):
    from . import i18n, portal_pages as _portal_pages
    from .decision_explanation import explain
    from .i18n.localize import localize_research_text, localize_signal_text

    lang = i18n.active_language()
    advice = d.get('advice')
    source = d.get('review_source') or {}
    flag = d.get('flag_investigation') or {}
    inv = d.get('investigator') if isinstance(d.get('investigator'), dict) and d.get('investigator') else None
    evidence = _parse_evidence(d)
    profile = d.get('profile_source')
    handling = _profile_handling(profile, lang) if profile else None

    reasons = list(dict.fromkeys(flag.get('initial_reasons') or source.get('initial_reasons') or []))
    raises, ctx_obs, risk_line = ([], [], '')
    bill_warning = None
    if evidence:
        w = evidence.get('bill_warning')
        if isinstance(w, str) and w:
            bill_warning = localize_signal_text(w[:500], lang)
        raises, ctx_obs, risk_line = explain(evidence, d.get('model_verdict'), d.get('category'), d.get('model_reasons'))
        if raises:
            raises_set = set(raises)
            reasons = [r for r in reasons if r not in raises_set and localize_signal_text(r, lang) not in raises_set]

    hard = [*(source.get('hard_hits') or []), *(source.get('covered_hard_hits') or [])]
    if source.get('stamp_dmarc') == 'fail':
        hard.append(i18n.t('decisions.stamped_dmarc_fail'))
    loc_hard = list(dict.fromkeys(localize_signal_text(r, lang) for r in hard))
    loc_extra = list(dict.fromkeys(localize_signal_text(r, lang) for r in reasons))

    local = source.get('local_summary') or flag.get('summary')
    local_verdict = (source.get('local_verdict') or flag.get('verdict')) if source.get('local_complete') else None
    report = d.get('report') or (advice or {}).get('report')

    top_parts = []
    if bill_warning:
        top_parts.append(
            f'<section class="panel urgent-banner" role="alert">'
            f'<h2>{escape(i18n.t("decisions.payment_warning_heading"))}</h2>'
            f'<p><bdi>{escape(bill_warning)}</bdi></p></section>'
        )

    # Unified Verdict & Assessment Hero Card
    mv = d.get('model_verdict') or (evidence.get('model_verdict') if evidence else None)
    fl = evidence.get('floor') if evidence else None
    auto_cleared = _is_auto_cleared(inv)
    hero_tone = _verdict_severity_tone(inv.get('verdict') if inv else mv, None if auto_cleared else fl)

    badges = []
    if inv:
        if inv.get('verdict'):
            conf = (i18n.t('portal.detail.confidence', pct=int(round(float(inv['confidence']) * 100)))
                    if inv.get('confidence') is not None else '')
            v_key = str(inv.get('verdict') or '').strip().lower()
            v_meta = i18n.lookup('VERDICT_META', v_key)
            v_lbl, v_tone = v_meta if v_meta is not None else (v_key or i18n.t('verdict.unknown'), 'info')
            badges.append(_badge(f'{v_lbl}{conf}', v_tone))
        outcome_key = inv.get('contract_outcome') or inv.get('job_status') or ''
        if outcome_key:
            badges.append(_portal_pages._outcome_badge(outcome_key))
        fl_lbl = _rule_floor_label(evidence, cleared=auto_cleared)
        if fl_lbl:
            badges.append(_badge(fl_lbl, 'info'))
        if inv.get('pivot_detected'):
            badges.append(_badge(i18n.t('portal.investigated.chip.pivot'), 'risk'))
        if inv.get('solicitation_verified'):
            badges.append(_badge(i18n.t('portal.investigated.chip.solicitation'), 'ok'))
        if inv.get('hold_alert') and not auto_cleared:
            badges.append(_badge(i18n.t('portal.investigated.chip.held'), 'info'))
    else:
        if mv or fl:
            bits = []
            if mv:
                bits.append(i18n.t('portal.measured.ai_verdict', mv=i18n.lookup('VERDICT_META', mv, (mv, 'info'))[0] if i18n.active_language() == 'fr' else mv))
            fl_lbl = _rule_floor_label(evidence)
            if fl_lbl:
                bits.append(fl_lbl)
            badges.append(_badge(' · '.join(bits), _verdict_severity_tone(mv, fl)))
        if (advice and advice.get('state') == 'queued') or d.get('deep_investigate_pending'):
            q_meta = i18n.lookup('INVESTIGATOR_OUTCOME_META', 'queued', ('Queued', 'info'))
            badges.append(_badge(q_meta[0], q_meta[1]))

    if inv and inv.get('summary'):
        summary_html = f'<p class="hero-summary"><bdi>{escape(localize_research_text(str(inv["summary"]), lang))}</bdi></p>'
    elif report and report.get('summary'):
        summary_html = f'<p class="hero-summary"><bdi>{escape(localize_research_text(str(report["summary"]), lang))}</bdi></p>'
    elif local:
        verdict_badge = ''
        if local_verdict:
            v_txt = i18n.lookup('FLAG_VERDICTS', local_verdict, '')
            if v_txt:
                verdict_badge = ' ' + _badge(v_txt, 'warn' if local_verdict == 'verdacht' else ('risk' if local_verdict == 'schadelijk' else 'ok'))
        summary_html = f'<p class="hero-summary">{escape(localize_research_text(local, lang))}{verdict_badge}</p>'
    else:
        why_map = i18n.catalog(lang).get('WHY') or WHY
        why_txt = why_map.get(d.get('kind'), WHY.get(d.get('kind'), ''))
        summary_html = f'<p class="hero-summary">{escape(why_txt)}</p>' if why_txt else ''

    # Prominent hold-reason callout when kept for human review (especially when AI cleared it)
    hold_triggers = list(dict.fromkeys([*raises, *loc_hard]))
    hold_html, hold_ai_cleared = _held_reason_callout(inv, hold_triggers, mv=mv, lang=lang)
    triggers_cleared = bool(hold_triggers) and not hold_html and (
        auto_cleared or (not inv and hero_tone == 'ok')
    )

    # Key reasons in Hero Card: skip redundant triggers/AI-safe prose when hold callout already explains why,
    # and skip stale Phase 1 triggers when the final result is cleared/safe.
    hero_bullets = []
    seen_bullets = set()
    if not hold_html and not triggers_cleared:
        for item in hold_triggers:
            if item and item not in seen_bullets:
                seen_bullets.add(item)
                hero_bullets.append(item)
    if not inv and report and report.get('findings'):
        for f_item in report['findings']:
            loc_f = localize_research_text(f_item, lang)
            if loc_f and loc_f not in seen_bullets:
                seen_bullets.add(loc_f)
                hero_bullets.append(loc_f)
    if inv and inv.get('reasoning') and not hold_ai_cleared:
        for r_item in inv['reasoning']:
            loc_r = localize_research_text(str(r_item).strip(), lang)
            if loc_r and loc_r not in seen_bullets and len(hero_bullets) < 6:
                seen_bullets.add(loc_r)
                hero_bullets.append(loc_r)
    if not hero_bullets and not hold_html and not triggers_cleared and loc_extra:
        hero_bullets.extend(loc_extra[:4])

    reasons_html = ''
    if hero_bullets:
        if auto_cleared:
            heading_txt = i18n.t('decisions.why_cleared_heading')
        elif raises and not hold_html:
            heading_txt = i18n.t('explain.raise_title')
        else:
            heading_txt = i18n.t('decisions.why_review_heading')
        reasons_html = (
            f'<div class="hero-reasons"><h2>{escape(heading_txt)}</h2>'
            f'<ul>{"".join(f"<li>{escape(b)}</li>" for b in hero_bullets)}</ul></div>'
        )
    elif not hold_html and not evidence and not inv and not local and not report:
        reasons_html = f'<p class="muted">{escape(i18n.t("decisions.not_recorded"))}</p>'

    asks_html = _asks_pills(evidence, lang)
    badges_html = f'<div class="hero-badges">{"".join(badges)}</div>' if badges else ''
    top_parts.append(
        f'<section class="panel hero hero-{hero_tone}">'
        f'{badges_html}{hold_html}{summary_html}{reasons_html}{asks_html}</section>'
    )

    # Quick-Scan Checks Grid (deduplicated: verdict is in Hero, gate is in Technical drawer)
    from . import portal_pages as _portal_pages
    measured_html = _portal_pages.measured_evidence_summary(d, include_verdict=False, include_gate=False)
    if measured_html:
        top_parts.append(measured_html)

    # Collapsed Audit Drawers (full reasoning, 90-day relationship baseline, technical & classifier details)
    drawers = []
    inv_drawer = _investigator_drawer_html(
        inv,
        local=local if (inv or local) else None,
        local_verdict=local_verdict,
        report=report,
        advice=advice,
        lang=lang,
        cleared_triggers=hold_triggers if triggers_cleared else None,
    )
    if inv_drawer:
        drawers.append(inv_drawer)

    rel_drawer = _relation_context(d.get('relation_context_v2'), as_drawer=True)
    if rel_drawer:
        drawers.append(rel_drawer)

    tech_bits = []
    if handling:
        _, _, h_reason, h_state = handling
        tech_bits.append(
            f'<p><strong>{escape(i18n.t("decisions.auto_handling_heading"))}:</strong> '
            f'{escape(h_reason)}. {escape(h_state)}.</p>'
        )
    if risk_line:
        tech_bits.append(f'<p class="muted">{escape(risk_line)}</p>')
    if ctx_obs:
        tech_bits.append(
            f'<details><summary>{escape(i18n.t("decisions.context_summary"))}</summary>'
            f'<ul>{"".join(f"<li>{escape(entry)}</li>" for entry in ctx_obs)}</ul></details>'
        )
    remaining_reasons = [r for r in loc_extra if r not in seen_bullets]
    if remaining_reasons:
        tech_bits.append(f'<ul>{"".join(f"<li>{escape(r)}</li>" for r in remaining_reasons)}</ul>')
    gate = evidence.get('investigator_gate') if evidence else None
    if isinstance(gate, dict) and gate.get('investigate'):
        g_badge = (
            i18n.t('portal.measured.gate_held_badge')
            if gate.get('hold_active') else i18n.t('portal.measured.gate_enrichment_badge')
        )
        g_reasons = [str(r) for r in (gate.get('reasons') or ())[:4] if r]
        g_tail = ' ' + ' '.join(f'<span class="chip">{escape(r)}</span>' for r in g_reasons) if g_reasons else ''
        tech_bits.append(
            f'<p><strong>{escape(i18n.t("portal.measured.gate_label"))}:</strong> '
            f'{_badge(g_badge, "info")}{g_tail}</p>'
        )
    tech_bits.append(
        f'<p class="muted"><strong>{escape(i18n.t("decisions.uncertainty_label"))}</strong> '
        f'{escape(i18n.t("decisions.uncertainty_body"))}</p>'
    )
    human = i18n.t('decisions.human_self_not_given') if receipt_is_self(d) else receipt_label(d)
    if is_receipt or human:
        tech_bits.append(
            f'<p><strong>{escape(i18n.t("decisions.human_verdict_label"))}</strong> '
            f'{escape(human or i18n.t("decisions.not_recorded"))}</p>'
        )
    drawers.append(
        f'<details class="audit-drawer">'
        f'<summary>{escape(i18n.t("decisions.drawer.technical"))}</summary>'
        f'<div class="audit-body">{"".join(tech_bits)}</div></details>'
    )

    is_mail = d.get('kind') == 'mail'
    analysis = d.get('analysis') if is_mail else None
    if is_mail:
        drawers.insert(0, diagnostics_pages.timeline(analysis, show_status=_SHOW_STATUS.get()))
    audit_html = (
        f'<section class="audit-section" aria-label="{escape(i18n.t("decisions.audit_heading"))}">'
        f'<p class="audit-heading">{escape(i18n.t("decisions.audit_heading"))}</p>'
        f'{"".join(drawers)}</section>'
    )
    handling_pill = _badge(handling[0], handling[1]) if handling else ''
    return {'top': ''.join(top_parts), 'audit': audit_html, 'handling_pill': handling_pill,
            'diagnostics_script': diagnostics_pages.has_report(analysis)}


def _decision_context(d):
    body = _render_decision_sections(d)
    return body['top'] + body['audit']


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


def _measured_summary(d, *, include_verdict=True, include_gate=True):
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
    if include_verdict:
        mv = d.get('model_verdict') or evidence.get('model_verdict')
        fl = evidence.get('floor')
        if mv or fl:
            tone = 'risk' if (mv in ('suspicious', 'phishing') or fl in ('suspicious', 'phishing')) else (
                'warn' if (mv == 'review' or fl == 'review') else 'ok')
            bits = []
            if mv:
                bits.append(i18n.t('portal.measured.ai_verdict', mv=i18n.lookup('VERDICT_META', mv, (mv, 'info'))[0] if i18n.active_language() == 'fr' else mv))
            fl_lbl = _rule_floor_label(evidence)
            if fl_lbl:
                bits.append(fl_lbl)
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
        exact_urls = pi.get('exact_url_matches') or []
        oph = pi.get('openphish_hosts') or []
        if disp or exact_urls or oph:
            alerts = []
            if disp:
                alerts.append(i18n.t('portal.measured.disposable', domain=disp))
            if exact_urls:
                ex_names = list(dict.fromkeys(
                    str(h.get('host') if isinstance(h, dict) else h)
                    for h in exact_urls[:3]
                    if (h.get('host') if isinstance(h, dict) else h)
                ))
                if ex_names:
                    alerts.append('OpenPhish URL (' + ', '.join(ex_names) + ')')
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
        entries = [v for v in vt if isinstance(v, dict)]
        credible = []
        below_threshold = []
        clean_hosts = []
        all_hosts = []
        for v in entries:
            host = str(v.get('host') or '').strip()
            if host and host not in all_hosts:
                all_hosts.append(host)
            status = v.get('status')
            if status is not None and status != 'ok':
                continue
            mal = int(v.get('malicious') or 0)
            susp = int(v.get('suspicious') or 0)
            total_raw = v.get('total')
            total = (
                int(total_raw)
                if isinstance(total_raw, int) and not isinstance(total_raw, bool) and total_raw > 0
                else 0
            )
            if mal > 0 or susp > 0:
                if total > 0 and not credible_vt_count(mal, total):
                    below_threshold.append((host, mal, susp, total))
                else:
                    credible.append((host, mal, susp, total))
            elif host and host not in clean_hosts:
                clean_hosts.append(host)

        if credible:
            cred_mal = sum(m for _, m, _, _ in credible)
            cred_susp = sum(s for _, _, s, _ in credible)
            cred_labels = [
                f'{h} {m}/{t}' if t > 0 else h
                for h, m, _, t in credible[:3] if h
            ]
            host_txt = f' ({escape(", ".join(cred_labels))})' if cred_labels else ''
            rows.append((
                i18n.t('portal.measured.link_check_label'),
                _badge(i18n.t('portal.measured.vt_counts', mal=cred_mal, susp=cred_susp), 'risk') + host_txt,
            ))
        elif below_threshold:
            flagged_parts = [
                f'{h} ({m + s}/{t})' if h else f'{m + s}/{t}'
                for h, m, s, t in below_threshold[:3]
            ]
            note = i18n.t('portal.measured.vt_below_threshold_note', flagged=', '.join(flagged_parts))
            if clean_hosts:
                note += '; ' + i18n.t('portal.measured.vt_clean_hosts', hosts=', '.join(clean_hosts[:3]))
            rows.append((
                i18n.t('portal.measured.link_check_label'),
                _badge(i18n.t('portal.measured.vt_below_threshold_badge'), 'info') + ' — ' + escape(note),
            ))
        else:
            host_txt = f' ({escape(", ".join(all_hosts[:3]))})' if all_hosts else ''
            rows.append((
                i18n.t('portal.measured.link_check_label'),
                _badge(i18n.t('portal.measured.vt_zero'), 'ok') + host_txt,
            ))

    # 6. Tactic memory (personal + shared public playbooks)
    from .i18n.localize import localize_signal_text
    tmatches = evidence.get('tactic_matches') or []
    if isinstance(tmatches, list) and tmatches:
        personal = [m for m in tmatches if isinstance(m, dict) and not m.get('public')]
        public = [m for m in tmatches if isinstance(m, dict) and m.get('public')]
        if personal:
            top = personal[0]
            pct = int(round(float(top.get('similarity') or 0) * 100))
            lbl = str(top.get('label') or 'pattern')
            loc_lbl = str(i18n.lookup('PORTAL_TACTIC_LABELS', lbl, lbl))
            tone = 'risk' if lbl == 'scam' else 'ok'
            summary = f' — {escape(localize_signal_text(str(top["summary"])))}' if top.get('summary') else ''
            rows.append((i18n.t('portal.measured.personal_memory_label'), _badge(i18n.t('portal.measured.tactic_match', pct=pct, label=loc_lbl), tone) + summary))
        if public:
            top = public[0]
            pct = int(round(float(top.get('similarity') or 0) * 100))
            key = str(top.get('tactic_key') or 'public pattern')
            loc_key = str(i18n.lookup('PORTAL_TACTIC_LABELS', key, key))
            summary = f' — {escape(localize_signal_text(str(top["summary"])))}' if top.get('summary') else ''
            rows.append((i18n.t('portal.measured.public_pattern_label'), _badge(i18n.t('portal.measured.tactic_match', pct=pct, label=loc_key), 'warn') + summary))

    # 7. Infrastructure / language drift (Rank 6)
    drift = evidence.get('infra_drift') or {}
    if isinstance(drift, dict) and drift.get('reasons'):
        drift_rs = [localize_signal_text(str(r)) for r in drift['reasons'][:3]]
        rows.append((i18n.t('portal.measured.sender_drift_label'), _badge(i18n.t('portal.measured.drift_measured_badge'), 'warn') + ' — ' + escape('; '.join(drift_rs))))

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
        hc_reasons = [localize_signal_text(str(r)) for r in (hc.get('reasons') or ()) if r][:3]
        hc_tail = ' — ' + escape('; '.join(hc_reasons)) if hc_reasons else ''
        rows.append((i18n.t('portal.measured.hidden_label'), _badge(hc_badge, 'risk') + hc_tail))

    # 11. Thread continuity pivot (Phase 1: Cc-drop, Reply-To shift, ask escalation)
    tp = evidence.get('thread_pivot')
    if isinstance(tp, dict) and (tp.get('cc_drop') or tp.get('participant_shift') or tp.get('ask_escalation')):
        tp_reasons = [localize_signal_text(str(r)) for r in (tp.get('reasons') or ()) if r][:3]
        tp_tail = ' — ' + escape('; '.join(tp_reasons)) if tp_reasons else ''
        rows.append((i18n.t('portal.measured.thread_pivot_label'), _badge(i18n.t('portal.measured.thread_pivot_badge'), 'warn') + tp_tail))

    # 12. Per-sender style drift (Phase 1)
    sd = evidence.get('style_drift')
    if isinstance(sd, dict) and (sd.get('reasons') or sd.get('summary')):
        sd_reasons = [localize_signal_text(str(r)) for r in (sd.get('reasons') or ())[:3] if r]
        sd_txt = '; '.join(sd_reasons) or localize_signal_text(str(sd.get('summary') or ''))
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

    # 15b. Passive DNS CNAME enrichment (informational context only — never exempts a hard floor)
    lh_enr = evidence.get('link_host_enrichment')
    if isinstance(lh_enr, list) and lh_enr:
        from .decision_explanation import format_link_host_enrichment
        dns_lines = format_link_host_enrichment(lh_enr, lang=i18n.active_language())
        if dns_lines:
            rows.append((
                i18n.t('portal.measured.link_host_dns_label'),
                _badge(i18n.t('portal.measured.context_only_badge'), 'info')
                + ' — ' + '<br>'.join(escape(line) for line in dns_lines),
            ))

    # 16. Doubt / Pivot gate (Phase 2 Investigator routing)
    if include_gate:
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
    tiles = ''.join(
        f'<div class="check-tile"><span class="check-tile-lbl">{escape(k)}</span>'
        f'<div class="check-tile-val">{v}</div></div>'
        for k, v in rows
    )
    return (
        f'<section class="panel measured" aria-label="{escape(measured_title)}">'
        f'<h2>{escape(measured_title)}</h2>'
        f'<div class="checks-grid">{tiles}</div></section>'
    )


def detail(
    d,
    *,
    may_answer,
    confirm=None,
    token=None,
    conflict=False,
    context=None,
    inv_notice='',
    next_open_id=None,
    open_remaining=None,
):
    from . import i18n
    context = context or {}
    ident, kind = d['id'], d['kind']
    choices = actions_for(d)
    bases = d.get('choice_bases', {})
    path = f'/decisions/{ident}'
    if d['status'] == 'answered':
        # The unchanged POST redirects to the canonical URL, without GET context.
        return _receipt(
            d,
            context,
            confirm=confirm,
            token=token,
            next_open_id=next_open_id,
            open_remaining=open_remaining,
        )
    fallback = bool(token and confirm in bases)
    enhanced = bool(token and confirm is None and may_answer and not d['expired'] and d['source_current'])
    title = i18n.t('decisions.confirm_title') if fallback else ((d['subject'] or '').strip() or i18n.t('subject.empty'))
    if d['subject'] is None and not fallback:
        title = i18n.t('subject.unavailable')

    body = _render_decision_sections(d, is_receipt=False)

    # Prominent back bar to open decisions / origin
    parent_lbl, back_href, _ = _trail(context, '', 'pending')
    back_text = (
        i18n.t('decisions.receipt.back_to_open')
        if context.get('from', 'pending') == 'pending'
        else i18n.t('nav.back_to', parent=parent_lbl)
    )
    back_bar = (
        f'<nav class="page-back-bar" aria-label="{escape(back_text)}">'
        f'<a class="back-btn" href="{back_href}">← {escape(back_text)}</a></nav>'
    )

    # Compact Header (subject is already in <h1> unless in confirm fallback mode)
    top_bar = []
    if body['handling_pill']:
        top_bar.append(body['handling_pill'])
    if enhanced:
        top_bar.append(f'<a class="jump-link" href="#your-choice">{escape(i18n.t("decisions.jump_to_choice"))}</a>')
    top_bar_html = f'<div class="case-top">{"".join(top_bar)}</div>' if top_bar else ''

    line1 = []
    if fallback:
        line1.append(f'{escape(i18n.t("decisions.subject"))} <bdi><strong>{_subject(d["subject"])}</strong></bdi>')
    if d.get('sender'):
        line1.append(f'{escape(i18n.t("decisions.from_label"))} <bdi><strong>{escape(d["sender"])}</strong></bdi>')
    line1.append(f'{escape(i18n.t("decisions.to_label"))} <strong>{label(d["mailbox"])}</strong>')

    case_short = escape(i18n.t('decisions.case_short', id=ident, v=d['source_version']))
    line2 = [
        i18n.t('decisions.respond_before', deadline=stamp(d['deadline'])),
        f'<span>{case_short}</span>',
    ]
    content = [
        back_bar,
        f'<div class="case-header">{top_bar_html}'
        f'<p class="case-meta">{" · ".join(line1)}</p>'
        f'<p class="case-meta">{" · ".join(line2)}</p></div>',
    ]

    if inv_notice == 'queued':
        content.append(f'<section class="panel outcome"><p>{escape(i18n.t("decisions.deep_inv.queued_banner"))}</p></section>')
    elif inv_notice == 'exists':
        content.append(f'<section class="panel"><p>{escape(i18n.t("decisions.deep_inv.pending_note"))}</p></section>')

    # 1. Urgent Payment Warning (if any) + Unified Verdict Hero Card + Quick Checks Grid
    content.append(body['top'])

    # 2. Compact Deep AI Investigation action bar between Quick Checks and Your choice (when no Investigator result yet)
    if not d.get('investigator') and enhanced and kind == 'mail':
        if d.get('deep_investigate_pending'):
            content.append(
                f'<section class="panel deep-inv-bar">'
                f'<p><strong>{escape(i18n.t("decisions.deep_inv.heading"))}:</strong> '
                f'{escape(i18n.t("decisions.deep_inv.pending_note"))}</p></section>'
            )
        else:
            content.append(
                f'<section class="panel deep-inv-bar">'
                f'<p><strong>{escape(i18n.t("decisions.deep_inv.heading"))}</strong> — '
                f'{escape(i18n.t("decisions.deep_inv.help"))}</p>'
                f'<form action="{path}/investigate" method="post">'
                f'<input type="hidden" name="csrf" value="{escape(token)}">'
                f'<button class="btn-sm" type="submit">{escape(i18n.t("decisions.deep_inv.button"))}</button>'
                f'</form></section>'
            )

    # 3. Mail-app status banner (if already moved to Junk or Archive)
    mc_banner, recommended_choice = _mailclient_banner(d)
    if mc_banner:
        content.append(mc_banner)
    if d.get('manual_unavailable'):
        content.append(f'<p>{escape(i18n.t("decisions.manual_junk_unavailable"))}</p>')

    # 4. Your Choice (promoted above audit drawers!)
    subject = (d['subject'] or '').strip() or i18n.t('decisions.not_recorded')
    if d.get('answer_contract') == 'review_v4' and d.get('sender'):
        heading = i18n.t('decisions.confirm_heading_sender', subject=subject, mailbox=d['mailbox'], sender=d['sender'])
    else:
        heading = i18n.t('decisions.confirm_heading', subject=subject, mailbox=d['mailbox'])
    if d['expired'] or not d['source_current']:
        reason = i18n.t('decisions.expired_reason') if d['expired'] else i18n.t('decisions.unavailable_reason')
        content.append(f'<section id="your-choice" class="panel"><h2>{escape(i18n.t("decisions.not_executed"))}</h2>'
                       f'<p>{escape(reason)} {escape(i18n.t("decisions.new_question_needs_new_answer"))}</p></section>')
    elif fallback:
        content.append(_confirm_form(path, d['source_version'], token, bases[confirm], confirm,
                                     choices[confirm], heading, context))
    else:
        if conflict:
            content.append(f'<p>{escape(i18n.t("decisions.conflict_note"))}</p>')
        if enhanced:
            choice_blocks = [
                f'<div id="your-choice"><h2>{escape(i18n.t("decisions.your_choice"))}</h2>'
                f'<p class="choice-guide">{escape(i18n.t("decisions.choice_guide"))}</p>'
            ]
            for action, effect in choices.items():
                button, text = effect['label'], effect['text']
                attrs = f' data-choice="{action}" data-basis="{bases[action]}" data-summary="{escape(button + " — " + text)}"'
                control = f'<a class="action" href="{_url(path, confirm=action, **context)}"{attrs}>{escape(button)}</a>'
                is_rec = action == recommended_choice
                panel_cls = 'panel recommended' if is_rec else 'panel'
                rec_pill = '<p>' + _badge(i18n.t('decisions.recommended_mailapp'), 'info') + '</p>' if is_rec else ''
                choice_blocks.append(f'<section class="{panel_cls}" aria-label="{escape(button)}">'
                                     f'{rec_pill}{control}{explanation(text)}</section>')
            choice_blocks.append('</div>')
            content.append(''.join(choice_blocks))
            content.append(_confirmation_dialog(path, d['source_version'], token, heading))
        else:
            content.append(f'<p id="your-choice">{escape(i18n.t("decisions.read_only_note"))}</p>')
            if (d.get('review_source') or {}).get('binding_incomplete'):
                content.append(f'<p>{escape(i18n.t("decisions.binding_incomplete"))}</p>')
            elif not d.get('review_ready') and not d.get('advice'):
                content.append(f'<p>{escape(i18n.t("decisions.research_unavailable_note"))}</p>')

    # 5. Full Investigation & Audit Details (collapsible drawers below Your choice)
    content.append(body['audit'])

    crumb = i18n.t('decisions.confirm_title') if fallback else i18n.t('decisions.decision_crumb')
    return _decision_page(title, ''.join(content), context, crumb, confirm_script=enhanced,
                          diagnostics_script=body['diagnostics_script'])
