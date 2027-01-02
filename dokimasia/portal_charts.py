"""Server-rendered, CSP-safe inline SVG visualizations for the Dokimasia portal.

All graphics use CSS custom properties via SVG presentation attributes (zero inline
``style=""`` attributes, zero external scripts/CDNs) and pair with accessible HTML
summary tables so keyboard and screen-reader users get full parity.
"""
from __future__ import annotations

from html import escape


def _fmt_int(value: int, lang: str) -> str:
    raw = f'{int(value):,}'
    if lang in ('nl', 'de'):
        return raw.replace(',', '.')
    if lang == 'fr':
        return raw.replace(',', '\u202f')
    return raw


def _bezier_band(x1: float, y1a: float, y1b: float, x2: float, y2a: float, y2b: float) -> str:
    mx = (x1 + x2) / 2.0
    return (
        f'M{x1:.1f} {y1a:.1f} '
        f'C{mx:.1f} {y1a:.1f} {mx:.1f} {y2a:.1f} {x2:.1f} {y2a:.1f} '
        f'L{x2:.1f} {y2b:.1f} '
        f'C{mx:.1f} {y2b:.1f} {mx:.1f} {y1b:.1f} {x1:.1f} {y1b:.1f} Z'
    )


def _layout_nodes(items: list[dict], *, y_top: float, y_bottom: float, gap: float, min_h: float) -> dict[str, dict]:
    """Stack non-zero nodes vertically within [y_top, y_bottom] with guaranteed readable height."""
    active = [it for it in items if int(it.get('value') or 0) > 0]
    if not active:
        return {}
    avail = max(40.0, (y_bottom - y_top) - gap * max(0, len(active) - 1))
    total = sum(int(it['value']) for it in active)
    # Allocate proportional heights with a readable floor so small threat counts stay visible.
    raw_heights = [max(min_h, avail * int(it['value']) / max(1, total)) for it in active]
    scale = avail / sum(raw_heights) if sum(raw_heights) > avail else 1.0
    heights = [h * scale for h in raw_heights]
    total_h = sum(heights) + gap * max(0, len(active) - 1)
    y = y_top + max(0.0, (y_bottom - y_top - total_h) / 2.0)
    out: dict[str, dict] = {}
    for it, h in zip(active, heights):
        out[it['id']] = {
            **it,
            'y': y,
            'h': h,
            'out_cursor': y,
            'in_cursor': y,
        }
        y += h + gap
    return out


def render_mail_flow_svg(flow: dict | None, *, period_days: int = 30) -> str:
    """Render a 4-stage Sankey-style mail & decision pipeline diagram plus accessible table."""
    from . import i18n

    lang = i18n.active_language()
    data = flow if isinstance(flow, dict) else {}
    total_mail = int(data.get('total') or 0)
    if total_mail <= 0:
        return f'<p class="muted">{escape(i18n.t("portal.stats.flow.empty"))}</p>'

    triage = data.get('triage') or {}
    inv = data.get('investigator') or {}
    dec = data.get('decisions') or {}

    t_safe = int(triage.get('safe') or 0)
    t_review = int(triage.get('review') or 0)
    t_susp = int(triage.get('suspicious') or 0)
    t_phish = int(triage.get('phishing') or 0)
    t_other = max(0, total_mail - (t_safe + t_review + t_susp + t_phish))
    t_flagged = t_review + t_susp + t_phish

    i_cleared = int(inv.get('cleared') or 0)
    i_held = int(inv.get('held') or 0)
    i_upgraded = int(inv.get('upgraded') or 0)
    i_other = int(inv.get('other') or 0)
    i_cleared_vis = min(i_cleared, t_flagged)
    i_total = i_cleared_vis + i_held + i_upgraded + i_other
    i_direct_safe = max(0, t_safe + t_other)
    i_direct_flag = max(0, t_flagged - i_total)

    d_scam = int(dec.get('scam') or 0)
    d_valid = int(dec.get('valid') or 0)
    d_self = int(dec.get('self') or 0)
    d_open = int(dec.get('open') or 0)
    d_human_total = d_scam + d_valid + d_self + d_open
    o_delivered_safe = min(total_mail, i_direct_safe + i_cleared_vis)

    col1_x, col1_w = 14.0, 146.0
    col2_x, col2_w = 232.0, 152.0
    col3_x, col3_w = 456.0, 158.0
    col4_x, col4_w = 686.0, 160.0
    y_top, y_bottom = 44.0, 294.0

    c1 = _layout_nodes(
        [{'id': 'incoming', 'label': i18n.t('portal.stats.flow.node.incoming'), 'value': total_mail, 'color': 'var(--accent)'}],
        y_top=y_top, y_bottom=y_bottom, gap=10.0, min_h=56.0,
    )
    c2 = _layout_nodes(
        [
            {'id': 'safe', 'label': i18n.t('portal.stats.flow.node.safe'), 'value': t_safe + t_other, 'color': 'var(--ok-fg)'},
            {'id': 'review', 'label': i18n.t('portal.stats.flow.node.review'), 'value': t_review, 'color': 'var(--warn-fg)'},
            {'id': 'suspicious', 'label': i18n.t('portal.stats.flow.node.suspicious'), 'value': t_susp, 'color': 'var(--risk-fg)'},
            {'id': 'phishing', 'label': i18n.t('portal.stats.flow.node.phishing'), 'value': t_phish, 'color': 'var(--risk-fg)'},
        ],
        y_top=y_top, y_bottom=y_bottom, gap=10.0, min_h=34.0,
    )
    c3 = _layout_nodes(
        [
            {'id': 'pass_safe', 'label': i18n.t('portal.stats.flow.node.pass_safe'), 'value': i_direct_safe, 'color': 'var(--ok-fg)'},
            {'id': 'ai_cleared', 'label': i18n.t('portal.stats.flow.node.ai_cleared'), 'value': i_cleared_vis, 'color': 'var(--ok-fg)'},
            {'id': 'ai_held', 'label': i18n.t('portal.stats.flow.node.ai_held'), 'value': i_held + i_other + i_direct_flag, 'color': 'var(--warn-fg)'},
            {'id': 'ai_upgraded', 'label': i18n.t('portal.stats.flow.node.ai_upgraded'), 'value': i_upgraded, 'color': 'var(--risk-fg)'},
        ],
        y_top=y_top, y_bottom=y_bottom, gap=10.0, min_h=34.0,
    )
    c4 = _layout_nodes(
        [
            {'id': 'out_safe', 'label': i18n.t('portal.stats.flow.node.delivered_safe'), 'value': o_delivered_safe, 'color': 'var(--ok-fg)'},
            {'id': 'out_valid', 'label': i18n.t('portal.stats.flow.node.human_valid'), 'value': d_valid, 'color': 'var(--accent)'},
            {'id': 'out_scam', 'label': i18n.t('portal.stats.flow.node.human_scam'), 'value': d_scam, 'color': 'var(--risk-fg)'},
            {'id': 'out_other', 'label': i18n.t('portal.stats.flow.node.human_other'), 'value': d_self + d_open, 'color': 'var(--warn-fg)'},
        ],
        y_top=y_top, y_bottom=y_bottom, gap=10.0, min_h=34.0,
    )

    ribbons: list[str] = []

    def _connect(src_col: dict, src_id: str, dst_col: dict, dst_id: str, weight: int, x1: float, x2: float, color: str) -> None:
        if weight <= 0 or src_id not in src_col or dst_id not in dst_col:
            return
        src = src_col[src_id]
        dst = dst_col[dst_id]
        sh = max(2.5, min(src['y'] + src['h'] - src['out_cursor'], src['h'] * weight / max(1, int(src['value']))))
        dh = max(2.5, min(dst['y'] + dst['h'] - dst['in_cursor'], dst['h'] * weight / max(1, int(dst['value']))))
        y1a = src['out_cursor']
        y1b = min(src['y'] + src['h'], y1a + sh)
        y2a = dst['in_cursor']
        y2b = min(dst['y'] + dst['h'], y2a + dh)
        src['out_cursor'] = y1b
        dst['in_cursor'] = y2b
        d_path = _bezier_band(x1, y1a, y1b, x2, y2a, y2b)
        ribbons.append(f'<path d="{d_path}" fill="{color}" fill-opacity="0.22"/>')

    # Stage 1 -> Stage 2
    for tid in ('safe', 'review', 'suspicious', 'phishing'):
        if tid in c2:
            _connect(c1, 'incoming', c2, tid, int(c2[tid]['value']), col1_x + col1_w, col2_x, c2[tid]['color'])

    # Stage 2 -> Stage 3
    if 'safe' in c2 and 'pass_safe' in c3:
        _connect(c2, 'safe', c3, 'pass_safe', int(c2['safe']['value']), col2_x + col2_w, col3_x, 'var(--ok-fg)')
    flagged_sources = [k for k in ('review', 'suspicious', 'phishing') if k in c2]
    flagged_targets = [k for k in ('ai_cleared', 'ai_held', 'ai_upgraded') if k in c3]
    if flagged_sources and flagged_targets:
        tot_dst = sum(int(c3[k]['value']) for k in flagged_targets)
        for src_id in flagged_sources:
            src_val = int(c2[src_id]['value'])
            for dst_id in flagged_targets:
                share = max(1, round(src_val * int(c3[dst_id]['value']) / max(1, tot_dst))) if int(c3[dst_id]['value']) else 0
                if share > 0:
                    _connect(c2, src_id, c3, dst_id, share, col2_x + col2_w, col3_x, c3[dst_id]['color'])

    # Stage 3 -> Stage 4
    if 'pass_safe' in c3 and 'out_safe' in c4:
        _connect(c3, 'pass_safe', c4, 'out_safe', int(c3['pass_safe']['value']), col3_x + col3_w, col4_x, 'var(--ok-fg)')
    if 'ai_cleared' in c3 and 'out_safe' in c4:
        _connect(c3, 'ai_cleared', c4, 'out_safe', int(c3['ai_cleared']['value']), col3_x + col3_w, col4_x, 'var(--ok-fg)')
    human_targets = [k for k in ('out_valid', 'out_scam', 'out_other') if k in c4]
    esc_sources = [k for k in ('ai_held', 'ai_upgraded') if k in c3]
    if esc_sources and human_targets and d_human_total > 0:
        for src_id in esc_sources:
            src_val = int(c3[src_id]['value'])
            for dst_id in human_targets:
                share = max(1, round(src_val * int(c4[dst_id]['value']) / max(1, d_human_total)))
                _connect(c3, src_id, c4, dst_id, share, col3_x + col3_w, col4_x, c4[dst_id]['color'])

    # Draw nodes
    node_els: list[str] = []

    def _draw_col(col: dict, x: float, w: float) -> None:
        for n in col.values():
            y, h = n['y'], n['h']
            val_str = _fmt_int(int(n['value']), lang)
            pct = 100.0 * int(n['value']) / max(1, total_mail)
            mid_y = y + h / 2.0
            node_els.append(
                f'<g>'
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="8" '
                f'fill="var(--surface-2)" stroke="var(--border)" stroke-width="1"/>'
                f'<rect x="{x:.1f}" y="{y:.1f}" width="5" height="{h:.1f}" rx="2.5" fill="{n["color"]}"/>'
                f'<text x="{x + 12:.1f}" y="{mid_y - 3:.1f}" font-size="11.5" font-weight="650" fill="var(--text)">{escape(n["label"])}</text>'
                f'<text x="{x + 12:.1f}" y="{mid_y + 12:.1f}" font-size="11" fill="var(--muted)">{escape(val_str)} ({pct:.0f}%)</text>'
                f'</g>'
            )

    _draw_col(c1, col1_x, col1_w)
    _draw_col(c2, col2_x, col2_w)
    _draw_col(c3, col3_x, col3_w)
    _draw_col(c4, col4_x, col4_w)

    stage_headers = (
        (col1_x, i18n.t('portal.stats.flow.stage.incoming')),
        (col2_x, i18n.t('portal.stats.flow.stage.triage')),
        (col3_x, i18n.t('portal.stats.flow.stage.investigator')),
        (col4_x, i18n.t('portal.stats.flow.stage.outcomes')),
    )
    head_els = ''.join(
        f'<text x="{x:.1f}" y="22" font-size="11" font-weight="700" fill="var(--muted)">{escape(lbl.upper())}</text>'
        for x, lbl in stage_headers
    )

    aria = i18n.t(
        'portal.stats.flow.aria',
        days=period_days,
        total=total_mail,
        safe=t_safe,
        flagged=t_flagged,
        cleared=i_cleared,
        decisions=d_human_total,
    )
    svg = (
        '<div class="chart-scroll">'
        f'<svg class="flow-svg" viewBox="0 0 860 310" role="img" aria-label="{escape(aria)}">'
        f'{head_els}{"".join(ribbons)}{"".join(node_els)}</svg></div>'
    )

    # Accessible breakdown table inside collapsible <details>
    table_rows = [
        (i18n.t('portal.stats.flow.stage.incoming'), i18n.t('portal.stats.flow.node.incoming'), total_mail),
        (i18n.t('portal.stats.flow.stage.triage'), i18n.t('portal.stats.flow.node.safe'), t_safe),
        (i18n.t('portal.stats.flow.stage.triage'), i18n.t('portal.stats.flow.node.review'), t_review),
        (i18n.t('portal.stats.flow.stage.triage'), i18n.t('portal.stats.flow.node.suspicious'), t_susp),
        (i18n.t('portal.stats.flow.stage.triage'), i18n.t('portal.stats.flow.node.phishing'), t_phish),
        (i18n.t('portal.stats.flow.stage.investigator'), i18n.t('portal.stats.flow.node.ai_cleared'), i_cleared_vis),
        (i18n.t('portal.stats.flow.stage.investigator'), i18n.t('portal.stats.flow.node.ai_held'), i_held),
        (i18n.t('portal.stats.flow.stage.investigator'), i18n.t('portal.stats.flow.node.ai_upgraded'), i_upgraded),
        (i18n.t('portal.stats.flow.stage.outcomes'), i18n.t('portal.stats.flow.node.human_valid'), d_valid),
        (i18n.t('portal.stats.flow.stage.outcomes'), i18n.t('portal.stats.flow.node.human_scam'), d_scam),
        (i18n.t('portal.stats.flow.stage.outcomes'), i18n.t('portal.stats.flow.node.human_other'), d_self + d_open),
    ]
    rows_html = ''.join(
        f'<tr><td>{escape(stage)}</td><td>{escape(lbl)}</td>'
        f'<td><strong>{escape(_fmt_int(val, lang))}</strong></td></tr>'
        for stage, lbl, val in table_rows
    )
    table_details = (
        f'<details class="chart-table-details">'
        f'<summary>{escape(i18n.t("portal.stats.flow.table_toggle"))}</summary>'
        '<div class="table-wrap"><table><thead><tr>'
        f'<th>{escape(i18n.t("portal.stats.flow.col.stage"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.flow.col.bucket"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.col.count"))}</th>'
        f'</tr></thead><tbody>{rows_html}</tbody></table></div></details>'
    )
    return svg + table_details


def render_daily_trend_svg(daily_series: list[dict] | None, *, period_days: int = 30) -> str:
    """Render a stacked daily mail-volume bar chart (Safe / Review / Suspicious+Phishing)."""
    from . import i18n

    lang = i18n.active_language()
    series = [d for d in (daily_series or ()) if isinstance(d, dict)]
    if not series or not any(int(d.get('total') or 0) > 0 for d in series):
        return f'<p class="muted">{escape(i18n.t("portal.stats.trend.empty"))}</p>'

    top = max(1, max(int(d.get('total') or 0) for d in series))
    n = len(series)
    left_pad, right_pad = 36.0, 22.0
    top_pad, bot_pad = 16.0, 32.0
    svg_w, svg_h = 560.0, 212.0
    plot_w = svg_w - left_pad - right_pad
    plot_h = svg_h - top_pad - bot_pad
    base_y = top_pad + plot_h
    slot_w = plot_w / max(1, n)
    bar_w = max(4.0, min(28.0, slot_w * 0.68))

    grid_els = []
    for frac in (0.0, 0.5, 1.0):
        gy = base_y - plot_h * frac
        gv = int(round(top * frac))
        dash = '' if frac == 0.0 else ' stroke-dasharray="3 3"'
        grid_els.append(
            f'<line x1="{left_pad:.1f}" y1="{gy:.1f}" x2="{svg_w - right_pad:.1f}" y2="{gy:.1f}" '
            f'stroke="var(--border)" stroke-width="1"{dash}/>'
            f'<text x="{left_pad - 6:.1f}" y="{gy + 3.5:.1f}" text-anchor="end" font-size="10" fill="var(--muted)">{gv}</text>'
        )

    bar_els = []
    tick_els = []
    step = 1 if n <= 10 else max(1, round(n / 6))
    for i, day in enumerate(series):
        cx = left_pad + slot_w * (i + 0.5)
        bx = cx - bar_w / 2.0
        safe_n = int(day.get('safe') or 0)
        rev_n = int(day.get('review') or 0)
        high_n = int(day.get('high') or 0)
        cur_y = base_y
        for cnt, color, opacity, cls in (
            (safe_n, 'var(--ok-fg)', '0.72', 'trend-bar-safe'),
            (rev_n, 'var(--warn-fg)', '0.88', 'trend-bar-review'),
            (high_n, 'var(--risk-fg)', '0.92', 'trend-bar-high'),
        ):
            if cnt <= 0:
                continue
            h = max(2.0, plot_h * cnt / top)
            h = min(h, cur_y - top_pad)
            if h <= 0:
                continue
            cur_y -= h
            bar_els.append(
                f'<rect class="{cls}" x="{bx:.1f}" y="{cur_y:.1f}" width="{bar_w:.1f}" height="{h:.1f}" '
                f'rx="2" fill="{color}" fill-opacity="{opacity}"/>'
            )
        if i == 0 or i == n - 1 or (i % step == 0 and (n - 1 - i) >= step):
            lbl = str(day.get('label') or day.get('day') or '')
            if i == 0:
                tx, anchor = left_pad, 'start'
            elif i == n - 1:
                tx, anchor = svg_w - right_pad, 'end'
            else:
                tx, anchor = cx, 'middle'
            tick_els.append(
                f'<text x="{tx:.1f}" y="{base_y + 18:.1f}" text-anchor="{anchor}" font-size="10" fill="var(--muted)">{escape(lbl)}</text>'
            )

    total_sum = sum(int(d.get('total') or 0) for d in series)
    aria = i18n.t('portal.stats.trend.aria', days=period_days, total=total_sum)
    svg = (
        f'<svg class="trend-svg" viewBox="0 0 {int(svg_w)} {int(svg_h)}" role="img" aria-label="{escape(aria)}">'
        f'{"".join(grid_els)}{"".join(bar_els)}{"".join(tick_els)}</svg>'
    )
    legend = (
        '<div class="chart-legend" aria-hidden="true">'
        f'<span class="legend-item"><span class="legend-dot is-safe"></span>{escape(i18n.t("portal.stats.flow.node.safe"))}</span>'
        f'<span class="legend-item"><span class="legend-dot is-review"></span>{escape(i18n.t("portal.stats.flow.node.review"))}</span>'
        f'<span class="legend-item"><span class="legend-dot is-risk"></span>{escape(i18n.t("portal.stats.trend.high_label"))}</span>'
        '</div>'
    )
    rows_html = ''.join(
        f'<tr><td>{escape(str(d.get("day") or ""))}</td>'
        f'<td>{escape(_fmt_int(int(d.get("safe") or 0), lang))}</td>'
        f'<td>{escape(_fmt_int(int(d.get("review") or 0), lang))}</td>'
        f'<td>{escape(_fmt_int(int(d.get("high") or 0), lang))}</td>'
        f'<td><strong>{escape(_fmt_int(int(d.get("total") or 0), lang))}</strong></td></tr>'
        for d in reversed(series)
    )
    details = (
        f'<details class="chart-table-details">'
        f'<summary>{escape(i18n.t("portal.stats.trend.table_toggle"))}</summary>'
        '<div class="table-wrap"><table><thead><tr>'
        f'<th>{escape(i18n.t("decisions.trend.date"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.flow.node.safe"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.flow.node.review"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.trend.high_label"))}</th>'
        f'<th>{escape(i18n.t("portal.stats.col.count"))}</th>'
        f'</tr></thead><tbody>{rows_html}</tbody></table></div></details>'
    )
    return svg + legend + details
