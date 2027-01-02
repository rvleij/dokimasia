"""Offline & disposable-PG tests for the Dashboard Refresh (popovers, persistence, navigation flows, SVG charts & layout)."""
from __future__ import annotations

from datetime import datetime, timezone
import http.client as http_client
from pathlib import Path
import re
import threading
import time
import unittest
from unittest.mock import patch

from dokimasia import cards, decision_pages as dp, i18n, portal_charts, portal_pages
from tests import test_decision_http as thttp
from tests.test_decisions_pg import ACL, PARTNER, ROBIN, ROOT, SECRET, SOCKET, db


class DashboardRefreshOfflineTests(unittest.TestCase):
    def test_header_popovers_and_css_anchor_fallback(self):
        with i18n.use_language('en'):
            multi_nav = dp._navigation('child1', active_tab='statistiek', labels=('robin', 'child1', 'child2'))
            single_nav = dp._navigation('', active_tab='overview', labels=('partner',))

        # Language popover: native names, native popover attributes, zero menu ARIA anti-patterns
        self.assertIn('popovertarget="lang-popover"', multi_nav)
        self.assertIn('id="lang-popover" popover="auto"', multi_nav)
        for native in ('English', 'Nederlands', 'Deutsch', 'Français'):
            self.assertIn(native, multi_nav)
        for forbidden in ('role="menu"', 'role="menuitem"', 'aria-haspopup'):
            self.assertNotIn(forbidden, multi_nav)

        # Operator mailbox picker shown for multi-mailbox, hidden for single-mailbox (zero <form> in header)
        self.assertIn('popovertarget="mailbox-popover"', multi_nav)
        self.assertIn('class="nav-picker-btn is-filtered"', multi_nav)
        self.assertIn('/mailbox-scope?mailbox=', multi_nav)
        self.assertIn('/mailbox-scope?mailbox=child1', multi_nav)
        self.assertIn('/language?lang=fr', multi_nav)
        self.assertNotIn('<form', multi_nav)
        self.assertNotIn('popovertarget="mailbox-popover"', single_nav)

        # Anchor positioning is gated with @supports and has an explicit @supports not fallback
        self.assertIn('@supports(position-area:block-end)', dp.STYLE)
        self.assertIn('@supports not (position-area:block-end)', dp.STYLE)

    def test_statistics_svg_charts_and_strict_csp(self):
        flow = {
            'total': 120,
            'triage': {'safe': 90, 'review': 20, 'suspicious': 7, 'phishing': 3},
            'investigator': {'cleared': 15, 'held': 12, 'upgraded': 3, 'other': 0},
            'decisions': {'valid': 6, 'scam': 5, 'self': 3, 'open': 1},
        }
        daily = [
            {'day': '2026-12-28', 'safe': 18, 'review': 3, 'high': 1, 'total': 22},
            {'day': '2026-12-29', 'safe': 25, 'review': 4, 'high': 2, 'total': 31},
            {'day': '2026-12-30', 'safe': 22, 'review': 2, 'high': 0, 'total': 24},
        ]
        with i18n.use_language('en'):
            flow_html = portal_charts.render_mail_flow_svg(flow, period_days=30)
            trend_html = portal_charts.render_daily_trend_svg(daily, period_days=30)
            empty_flow = portal_charts.render_mail_flow_svg({'total': 0}, period_days=7)
            empty_trend = portal_charts.render_daily_trend_svg([], period_days=7)

        self.assertIn('class="chart-scroll"', flow_html)
        self.assertIn('<svg class="flow-svg"', flow_html)
        self.assertIn('role="img"', flow_html)
        self.assertIn('<path d="M', flow_html)
        self.assertIn('<details class="chart-table-details">', flow_html)
        self.assertIn('<svg class="trend-svg"', trend_html)
        self.assertIn('class="trend-bar-safe"', trend_html)
        self.assertIn('class="trend-bar-high"', trend_html)
        self.assertIn('No processed mail in this period yet.', empty_flow)
        self.assertIn('No daily activity recorded in this period.', empty_trend)

        # Strict CSP: zero inline style="" attributes and zero <script> tags
        for html in (flow_html, trend_html, empty_flow, empty_trend):
            self.assertNotIn('style="', html)
            self.assertNotIn('<script', html.lower())

    def test_statistics_layout_order_and_smart_auto_unfold(self):
        base_data = {
            'available': True,
            'period_days': 30,
            'verdicts_7d': {'total': 10, 'safe': 8, 'review': 1, 'suspicious': 1, 'phishing': 0},
            'verdicts_30d': {'total': 40, 'safe': 30, 'review': 6, 'suspicious': 3, 'phishing': 1},
            'daily_series': [
                {'day': '2026-12-29', 'safe': 15, 'review': 3, 'high': 2, 'total': 20},
                {'day': '2026-12-30', 'safe': 15, 'review': 3, 'high': 2, 'total': 20},
            ],
            'flow': {
                'total': 40,
                'triage': {'safe': 30, 'review': 6, 'suspicious': 3, 'phishing': 1},
                'investigator': {'cleared': 4, 'held': 5, 'upgraded': 1, 'other': 0},
                'decisions': {'valid': 2, 'scam': 2, 'self': 1, 'open': 1},
            },
            'decisions_30d': {'total': 6, 'valid': 2, 'scam': 2, 'other': 2},
            'investigator': {
                'by_outcome_7d': {},
                'by_outcome_30d': {'soft_clear': 4, 'keep_human': 5, 'upgrade': 1},
                'total_7d': 0, 'cleared_7d': 0, 'upgraded_7d': 0, 'rate_7d_pct': 0.0,
                'total_30d': 10, 'cleared_30d': 4, 'upgraded_30d': 1, 'rate_30d_pct': 40,
            },
            'sent_watch': {'totals_30d': {'total': 0}, 'status': [], 'recent_alerts': []},
            'behavior': [],
            'flood_history': [],
            'signals_all_30d': {},
            'signals_30d': {},
            'feeds': [{'feed': 'openphish', 'status': 'ok', 'item_count': 500, 'synced_at': datetime(2026, 12, 30, tzinfo=timezone.utc)}],
        }
        with i18n.use_language('en'):
            healthy_html = portal_pages.statistics(base_data, ['robin', 'child1'], '')
            degraded = dict(base_data, feeds=[{'feed': 'openphish', 'status': 'error', 'item_count': 0, 'synced_at': None}])
            degraded_html = portal_pages.statistics(degraded, ['robin', 'child1'], '')
            # Regression check: 7d view with empty by_outcome_7d MUST NOT leak 30d outcomes!
            html_7d = portal_pages.statistics(dict(base_data, period_days=7, flow={}), ['robin', 'child1'], '', period_days=7)

        self.assertNotIn('style="', healthy_html)
        # Flow and daily activity come before secondary operational drawers
        self.assertLess(healthy_html.index('id="flow"'), healthy_html.index('id="activity"'))
        self.assertLess(healthy_html.index('id="activity"'), healthy_html.index('id="details"'))
        # Period toggle present with 30d active
        self.assertIn('periode=7d', healthy_html)
        self.assertIn('periode=30d', healthy_html)
        # Healthy feeds drawer is closed; degraded feeds drawer auto-opens
        self.assertIn('<details class="panel-drawer" id="feeds">', healthy_html)
        self.assertIn('<details class="panel-drawer" open id="feeds">', degraded_html)
        # 7d view with zero 7d runs must show empty investigator state, not 30d's outcome table rows
        self.assertIn('No investigator runs recorded', html_7d)
        self.assertNotIn('badge-ok">Auto-cleared', html_7d)
        self.assertNotIn('Human review', html_7d)

    def test_learning_layout_order_and_smart_folding(self):
        base_data = {
            'available': True,
            'senders': [{'from_addr': 'alice@vendor.example', 'mailbox': 'robin@example.com', 'received_count': 12, 'sent_count': 3, 'last_received': time.time() - 60}],
            'payment_anchors': [],
            'trusted_link_hosts': [
                {'id': 1, 'mailbox': 'robin@example.com', 'sender_domain': 'vendor.example', 'href_host': 'portal.vendor.example', 'created_by': 'human', 'created_at': datetime(2026, 12, 20, tzinfo=timezone.utc)},
            ],
            'trusted_sister_domains': [],
            'approved_brand_domains': [],
            'profiles': [{'mailbox': 'robin@example.com', 'window_days': 90, 'total_mails': 120, 'cold_rate': 0.1, 'primary_langs': {'en': 0.9}, 'top_link_domains': ['vendor.example']}],
            'context_folders': [{'mailbox': 'robin@example.com', 'folder': 'Receipts', 'role': 'archive', 'status': 'confirmed'}],
            'mailbox_action_status': [{'mailbox': 'robin@example.com', 'state': 'active', 'mode': 'live', 'allowed_actions': ['flag'], 'pending_count': 0, 'uncertain_count': 0}],
            'catchup': [],
            'backfill': [],
            'floods': [],
            'infra': [],
            'domain_styles': [],
            'personal_tactics': [],
            'public_tactics': [],
            'packs': None,
        }
        with i18n.use_language('en'):
            html = portal_pages.learning(base_data, ['robin', 'child1'], '')
            with_suggested = dict(
                base_data,
                context_folders=[{'mailbox': 'robin@example.com', 'folder': 'Invoices', 'role': 'archive', 'status': 'suggested'}],
            )
            html_suggested = portal_pages.learning(with_suggested, ['robin', 'child1'], '')

        self.assertNotIn('style="', html)
        # Logical order: Senders -> Approvals -> Norms -> Secondary drawers
        self.assertLess(html.index('id="senders"'), html.index('id="approvals"'))
        self.assertLess(html.index('id="approvals"'), html.index('id="norms"'))
        self.assertLess(html.index('id="norms"'), html.index('id="secondary"'))
        # Populated approval table unfolded; empty approval lists collapsed into one drawer
        self.assertIn('portal.vendor.example', html)
        self.assertIn('Other approval lists (3 empty)', html)
        # Context folders folded when all confirmed; auto-open when a suggestion exists
        self.assertIn('<details class="panel-drawer" id="context-folders">', html)
        self.assertIn('<details class="panel-drawer" open id="context-folders">', html_suggested)
        # Write policy folded by default
        self.assertIn('<details class="panel-drawer" id="leren-write-policy">', html)


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class DashboardRefreshPgTests(thttp.DecisionFixture, unittest.TestCase):
    def setUp(self):
        from dokimasia import card_server
        super().setUp()
        self.enterContext(patch.object(card_server, 'P0_ORIGIN', thttp.P0_ORIGIN))
        self.enterContext(i18n.use_language('nl'))
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = thttp._ProxyFixture(
            ('127.0.0.1', 0),
            ensure_schema=False,
            decision_access=ACL,
            decision_writes=True,
            store_factory=lambda: db('dokimasia_cards'),
        )
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.addCleanup(self.server.server_close)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)
        with self.admin.cursor() as cur:
            cur.execute('TRUNCATE dokimasia.portal_user_prefs')
        self.admin.commit()

    def raw_request(self, path, *, method='GET', body='', headers=None, principal=ROBIN):
        conn = http_client.HTTPConnection(*self.server.server_address, timeout=5)
        self.addCleanup(conn.close)
        hdrs = {'Host': 'cards.example'}
        hdrs.update(headers or {})
        if principal is not None:
            hdrs.setdefault('X-Authentik-Uid', principal.subject)
        conn.request(method, path, body=body.encode('utf-8') if isinstance(body, str) else body, headers=hdrs)
        res = conn.getresponse()
        return res.status, res.getheaders(), res.read().decode('utf-8')

    def post_form(self, path, body, *, origin=thttp.P0_ORIGIN, referer=None, principal=ROBIN):
        hdrs = {'Content-Type': 'application/x-www-form-urlencoded'}
        if origin is not None:
            hdrs['Origin'] = origin
        if referer is not None:
            hdrs['Referer'] = referer
        return self.raw_request(path, method='POST', body=body, headers=hdrs, principal=principal)

    request = thttp.DecisionHTTP.request
    add_mail = thttp.DecisionHTTP.add_mail
    form = thttp.DecisionHTTP.form
    submit = thttp.DecisionHTTP.submit

    def test_migration_038_idempotent_and_least_privilege(self):
        sql_path = Path(ROOT) / 'deploy' / 'sql' / '038-portal-user-prefs.sql'
        with self.admin.cursor() as cur:
            cur.execute(sql_path.read_text(encoding='utf-8'))
            cur.execute(sql_path.read_text(encoding='utf-8'))
            for priv, expected in (('SELECT', True), ('INSERT', True), ('UPDATE', True), ('DELETE', False)):
                cur.execute(
                    "SELECT has_table_privilege('dokimasia_cards', 'dokimasia.portal_user_prefs', %s)",
                    (priv,),
                )
                self.assertEqual(cur.fetchone(), (expected,), f'dokimasia_cards {priv}')
            cur.execute("SELECT has_table_privilege('public', 'dokimasia.portal_user_prefs', 'SELECT')")
            self.assertEqual(cur.fetchone(), (False,))
            for role, want in (
                ('dokimasia_backup', True),
                ('dokimasia_worker', False),
                ('dokimasia_ops', False),
                ('dokimasia_monitor', False),
            ):
                cur.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = %s)", (role,))
                if cur.fetchone()[0]:
                    cur.execute(
                        "SELECT has_table_privilege(%s, 'dokimasia.portal_user_prefs', 'SELECT')",
                        (role,),
                    )
                    self.assertEqual(cur.fetchone(), (want,), f'{role} SELECT')
        self.admin.commit()

    def test_language_persists_in_db_across_cookieless_sessions(self):
        # Cross-site / missing Origin POST is rejected (403); invalid lang POST rejected (400)
        self.assertEqual(self.post_form('/language', 'lang=fr', origin=None)[0], 403)
        self.assertEqual(self.post_form('/language', 'lang=fr', origin='https://evil.example')[0], 403)
        self.assertEqual(self.post_form('/language', 'lang=zz')[0], 400)

        # Cross-site / missing-Referer GET /language does NOT mutate DB
        self.assertEqual(self.raw_request('/language?lang=fr')[0], 303)
        self.assertEqual(
            self.raw_request(
                '/language?lang=fr',
                headers={'Sec-Fetch-Site': 'cross-site', 'Referer': 'https://cards.example/'},
            )[0],
            303,
        )
        _, _, body_after_xsite = self.raw_request('/')
        self.assertNotIn('<html lang="fr">', body_after_xsite)

        # Valid same-origin GET click from inside portal persists to PostgreSQL + sets cookie
        status, headers, _ = self.raw_request(
            '/language?lang=fr',
            headers={'Sec-Fetch-Site': 'same-origin', 'Referer': 'https://cards.example/?weergave=statistiek'},
        )
        self.assertEqual(status, 303)
        hdr_dict = dict(headers)
        self.assertEqual(hdr_dict['Location'], '/?weergave=statistiek')
        self.assertIn('mg_lang=fr', hdr_dict['Set-Cookie'])

        # Brand-new session WITHOUT cookies still loads French from DB!
        status2, _, body2 = self.raw_request('/?weergave=statistiek')
        self.assertEqual(status2, 200)
        self.assertIn('<html lang="fr">', body2)
        self.assertIn('Statistiques', body2)

        # Invalid lang on same-origin GET does NOT overwrite persisted French in DB
        self.raw_request(
            '/language?lang=bogus',
            headers={'Sec-Fetch-Site': 'same-origin', 'Referer': 'https://cards.example/'},
        )
        self.assertIn('<html lang="fr">', self.raw_request('/')[2])

        # Different user (PARTNER) is unaffected by ROBIN's language preference
        status_p, _, body_p = self.raw_request('/', principal=PARTNER)
        self.assertEqual(status_p, 200)
        self.assertNotIn('<html lang="fr">', body_p)

        # Switching to German via Origin-verified POST also updates DB
        status3, _, _ = self.post_form('/language', 'lang=de')
        self.assertEqual(status3, 303)
        status4, _, body4 = self.raw_request('/')
        self.assertEqual(status4, 200)
        self.assertIn('<html lang="de">', body4)

    def test_operator_mailbox_scope_persists_across_all_views_and_clears_cleanly(self):
        now = time.time()
        with self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, verdict, status, decision_evidence)
                VALUES ('child1@example.com', 17, 701, %s, 'a@one.example', 'one.example', 'Child1 only mail', 'safe', 'classified', '{"floor":"safe"}'),
                       ('child2@example.com', 17, 702, %s, 'b@two.example', 'two.example', 'Child2 only mail', 'safe', 'classified', '{"floor":"safe"}')
                ON CONFLICT DO NOTHING""",
                (now - 60, now - 30),
            )
        self.admin.commit()

        # CSRF guards: missing Referer, cross-site/none Sec-Fetch-Site GET, and cross-origin POST ALL rejected (403)
        self.assertEqual(self.raw_request('/mailbox-scope?mailbox=child1')[0], 403)
        self.assertEqual(
            self.raw_request(
                '/mailbox-scope?mailbox=child1',
                headers={'Sec-Fetch-Site': 'cross-site', 'Referer': 'https://cards.example/'},
            )[0],
            403,
        )
        self.assertEqual(
            self.raw_request(
                '/mailbox-scope?mailbox=child1',
                headers={'Sec-Fetch-Site': 'none', 'Referer': 'https://cards.example/'},
            )[0],
            403,
        )
        self.assertEqual(self.post_form('/mailbox-scope', 'mailbox=child1', origin=None)[0], 403)
        self.assertEqual(self.post_form('/mailbox-scope', 'mailbox=child1', origin='https://evil.example')[0], 403)

        # Select child1 via same-origin GET click from Statistics view
        status, headers, _ = self.raw_request(
            '/mailbox-scope?mailbox=child1',
            headers={'Sec-Fetch-Site': 'same-origin', 'Referer': 'https://cards.example/?weergave=statistiek&periode=7d'},
        )
        self.assertEqual(status, 303)
        hdr_dict = dict(headers)
        self.assertEqual(hdr_dict['Location'], '/?weergave=statistiek&periode=7d')
        self.assertIn('mg_mailbox=child1', hdr_dict['Set-Cookie'])

        # Without ?mailbox= AND without cookies, every portal view respects persisted child1 scope!
        for route in (
            '/',
            '/?weergave=mailstroom',
            '/?weergave=onderzocht',
            '/?weergave=leren',
            '/?weergave=statistiek',
            '/?weergave=status',
        ):
            with self.subTest(route=route):
                code, _, html = self.raw_request(route)
                self.assertEqual(code, 200)
                self.assertIn('class="nav-picker-btn is-filtered"', html)
                self.assertIn('<span>Child1</span>', html)

        # Mail Stream only shows child1 mail, not child2
        _, _, stream_html = self.raw_request('/?weergave=mailstroom')
        self.assertIn('Child1 only mail', stream_html)
        self.assertNotIn('Child2 only mail', stream_html)

        # Unauthorized mailbox is rejected with 404
        bad_code, _, _ = self.raw_request(
            '/mailbox-scope?mailbox=partner',
            headers={'Sec-Fetch-Site': 'same-origin', 'Referer': 'https://cards.example/'},
        )
        self.assertEqual(bad_code, 404)

        # Clearing back to "All mailboxes" (mailbox=) overrides even a stale mg_mailbox=child1 cookie
        clr_code, clr_headers, _ = self.raw_request(
            '/mailbox-scope?mailbox=',
            headers={'Sec-Fetch-Site': 'same-origin', 'Referer': 'https://cards.example/?weergave=mailstroom&mailbox=child1'},
        )
        self.assertEqual(clr_code, 303)
        self.assertEqual(dict(clr_headers)['Location'], '/?weergave=mailstroom')

        code_all, _, stream_all = self.raw_request(
            '/?weergave=mailstroom',
            headers={'Cookie': 'mg_mailbox=child1'},
        )
        self.assertEqual(code_all, 200)
        self.assertNotIn('is-filtered', stream_all)
        self.assertIn('Child1 only mail', stream_all)
        self.assertIn('Child2 only mail', stream_all)

        # Single-mailbox user sees no mailbox picker
        p_code, _, p_html = self.raw_request('/', principal=PARTNER)
        self.assertEqual(p_code, 200)
        self.assertNotIn('popovertarget="mailbox-popover"', p_html)

    def test_post_decision_receipt_next_open_and_all_caught_up(self):
        d1 = self.add_mail('child1@example.com', uid=801, subject='TEST First decision', mid='<d1@example.test>')
        d2 = self.add_mail('child1@example.com', uid=802, subject='TEST Second decision', mid='<d2@example.test>')
        d_other = self.add_mail('child2@example.com', uid=803, subject='TEST Other mailbox', mid='<d3@example.test>')

        # Persist scope to child1 via Origin-verified POST so next-open stays inside child1
        self.assertEqual(self.post_form('/mailbox-scope', 'mailbox=child1')[0], 303)

        # Answer d1 -> receipt points to d2 (1 left) and Back to open decisions
        status, headers, _ = self.submit(d1, *self.form(d1, 'review_self')[:2])
        self.assertEqual(status, 303)
        r1_code, _, r1_html = self.raw_request(headers['Location'])
        self.assertEqual(r1_code, 200)
        self.assertIn('class="outcome-actions"', r1_html)
        self.assertIn(f'href="/decisions/{d2}', r1_html)
        self.assertIn('Next open decision (1 left)', r1_html)
        self.assertIn('Back to open decisions', r1_html)
        self.assertNotIn(f'/decisions/{d_other}', r1_html)

        # Answer d2 -> receipt shows "All caught up" (child2's d_other is outside child1 scope)
        status2, headers2, _ = self.submit(d2, *self.form(d2, 'review_self')[:2])
        self.assertEqual(status2, 303)
        r2_code, _, r2_html = self.raw_request(headers2['Location'])
        self.assertEqual(r2_code, 200)
        self.assertIn('All caught up', r2_html)
        self.assertIn('Back to open decisions', r2_html)
        self.assertNotIn(f'/decisions/{d_other}', r2_html)

    def test_mail_stream_to_detail_preserves_filters_and_steps_neighbors(self):
        now = time.time()
        with self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, verdict, status, decision_evidence)
                VALUES ('child1@example.com', 17, 901, %s, 'billing@acme.example', 'acme.example', 'Factuur januari', 'safe', 'classified', '{"floor":"safe"}'),
                       ('child1@example.com', 17, 902, %s, 'billing@acme.example', 'acme.example', 'Factuur februari', 'safe', 'classified', '{"floor":"safe"}'),
                       ('child1@example.com', 17, 903, %s, 'billing@acme.example', 'acme.example', 'Factuur maart', 'safe', 'classified', '{"floor":"safe"}'),
                       ('child1@example.com', 17, 904, %s, 'news@other.example', 'other.example', 'Nieuwsbrief', 'safe', 'classified', '{"floor":"safe"}')
                ON CONFLICT DO NOTHING""",
                (now - 300, now - 200, now - 100, now - 50),
            )
        self.admin.commit()

        # Filtered Mail Stream forwards filter params onto mail detail hrefs
        code, _, stream_html = self.raw_request('/?weergave=mailstroom&mailbox=child1&oordeel=safe&q=Factuur')
        self.assertEqual(code, 200)
        m = re.search(r'href="(/\?weergave=mail&amp;[^"]*uid=902[^"]*)"', stream_html)
        self.assertIsNotNone(m, 'Expected filtered detail link for uid=902')
        detail_href = m.group(1).replace('&amp;', '&')
        self.assertIn('oordeel=safe', detail_href)
        self.assertIn('q=Factuur', detail_href)

        # Open middle mail (uid=902): top & bottom back bars + Newer (uid=903) & Older (uid=901) preserving filters
        d_code, _, detail_html = self.raw_request(detail_href)
        self.assertEqual(d_code, 200)
        self.assertEqual(detail_html.count('class="back-btn"'), 2)
        self.assertIn('← Back to Mail Stream', detail_html)
        self.assertIn('weergave=mailstroom&amp;mailbox=child1&amp;oordeel=safe&amp;q=Factuur', detail_html)
        # Newer neighbor is 903 (not 904 which didn't match q=Factuur!)
        self.assertIn('uid=903&amp;oordeel=safe&amp;q=Factuur&amp;scope=child1', detail_html)
        self.assertIn('uid=901&amp;oordeel=safe&amp;q=Factuur&amp;scope=child1', detail_html)
        self.assertNotIn('uid=904', detail_html)

        # Clicking a child1 mail from unfiltered (All mailboxes) Mail Stream keeps header & Back link on All mailboxes!
        code_all, _, stream_all = self.raw_request('/?weergave=mailstroom')
        self.assertEqual(code_all, 200)
        m_all = re.search(r'href="(/\?weergave=mail&amp;[^"]*uid=902[^"]*)"', stream_all)
        self.assertIsNotNone(m_all)
        href_all = m_all.group(1).replace('&amp;', '&')
        self.assertIn('scope=all', href_all)
        d_all_code, _, d_all_html = self.raw_request(href_all)
        self.assertEqual(d_all_code, 200)
        self.assertNotIn('is-filtered', d_all_html)
        self.assertIn('href="/?weergave=mailstroom"', d_all_html)

    def test_statistics_period_toggle_7d_and_30d_and_svg_rendering(self):
        now = time.time()
        with self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, verdict, status, decision_evidence)
                VALUES ('child1@example.com', 17, 951, %s, 'ok@one.example', 'one.example', 'Recent mail', 'safe', 'classified', '{"floor":"safe"}'),
                       ('child1@example.com', 17, 952, %s, 'old@two.example', 'two.example', 'Older 15d mail', 'review', 'classified', '{"floor":"review"}')
                ON CONFLICT DO NOTHING""",
                (now - 2 * 86400, now - 15 * 86400),
            )
        self.admin.commit()

        # Default is 30d: includes both messages
        c30, _, h30 = self.raw_request('/?weergave=statistiek&mailbox=child1')
        self.assertEqual(c30, 200)
        self.assertIn('<svg class="flow-svg"', h30)
        self.assertIn('<svg class="trend-svg"', h30)
        self.assertIn('last 30 days', h30)
        self.assertNotIn('style="', h30)

        # 7d period: only includes the 2-day-old message
        c7, _, h7 = self.raw_request('/?weergave=statistiek&mailbox=child1&periode=7d')
        self.assertEqual(c7, 200)
        self.assertIn('last 7 days', h7)
        self.assertIn('aria-current="true">Last 7 days</a>', h7)

        # Invalid periode returns 404
        self.assertEqual(self.raw_request('/?weergave=statistiek&periode=99d')[0], 404)


if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
