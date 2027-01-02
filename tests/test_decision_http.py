"""Real loopback HTTP and disposable PostgreSQL; no live proxy or mail transports."""
from base64 import b64encode
from contextlib import closing
from hashlib import sha256
from html import unescape
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urldefrag, urlencode

from dokimasia.decision_access import DecisionAccess
from dokimasia import card_intents, card_server, cards, decision_pages, decisions, i18n, review_feedback
from dokimasia.card_server import CardHTTPServer
from dokimasia.decision_access import ForwardAuthProvider
from tests.test_card_intents import _Box
from tests.test_decisions_pg import ACL, ADDR, MB, MID, PARTNER, ROBIN, ROOT, SECRET, SOCKET, DecisionFixture, db, LOCAL, NO_LEARN, SPAM

P0_ORIGIN = 'https://dokimasia.example.com'


class _ProxyFixture(CardHTTPServer):
    def __init__(self, *args, **kwargs):
        acl = kwargs.get('decision_access')
        if acl is not None and kwargs.get('identity_provider') is None:
            kwargs['identity_provider'] = ForwardAuthProvider(
                issuer=acl.issuer,
                provider=acl.provider,
                trusted_proxy_ips=('198.51.100.24',),
                uid_header='X-Authentik-Uid',
            )
        super().__init__(*args, **kwargs)

    # Loopback only. Supply the documented peer independently of HTTP headers.
    def finish_request(self, request, client_address):
        super().finish_request(request, ('198.51.100.24', client_address[1]))


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class DecisionHTTP(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(card_server, 'P0_ORIGIN', P0_ORIGIN))
        self.enterContext(i18n.use_language('nl'))
        self.query('UPDATE mail SET decision_evidence=%s', (LOCAL,))
        self.secret = self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = _ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                                    decision_writes=True, store_factory=lambda: db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def request(self, path, principal=ROBIN, method='GET', data=None, *, lang_cookie='nl', **headers):
        if principal:
            headers['X-Authentik-Uid'] = principal.subject if hasattr(principal, 'subject') else principal
        if lang_cookie:
            existing_cookie = headers.get('Cookie') or ''
            if 'mg_lang=' not in existing_cookie:
                headers['Cookie'] = (f'{existing_cookie}; mg_lang={lang_cookie}' if existing_cookie else f'mg_lang={lang_cookie}')
        with closing(HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)) as http:
            http.request(method, path, data, headers)
            res = http.getresponse()
            self.assertEqual(res.getheader('Cache-Control'), 'no-store')
            self.assertIn("default-src 'none'", res.getheader('Content-Security-Policy'))
            self.assertEqual(res.getheader('Referrer-Policy'), 'same-origin')
            return res.status, dict(res.getheaders()), res.read().decode()

    def form(self, ident, action, principal=ROBIN):
        status, headers, html = self.request(f'/decisions/{ident}?confirm={action}', principal)
        self.assertEqual(status, 200)
        cookie = headers['Set-Cookie']
        for flag in ('__Host-dokimasia-csrf=', 'Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'):
            self.assertIn(flag, cookie)
        self.assertNotIn('Domain=', cookie)
        d = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]+)"', html), action=action)
        self.assertEqual(set(d), {'version', 'csrf', 'action', 'review_basis'})
        return d, cookie.split(';')[0], html

    def submit(self, ident, form, cookie, *, principal=ROBIN, origin: str | None = P0_ORIGIN):
        headers = {'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': cookie}
        if origin is not None:
            headers['Origin'] = origin
        return self.request(f'/decisions/{ident}/answer', principal, 'POST', urlencode(form),
                            **headers)

    def add_mail(self, mailbox, uid=1, subject='TEST Onderwerp', mid=MID):
        self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject,decision_evidence) "
                   "VALUES(%s,17,%s,%s,%s,1,'classified',%s,%s)", (mailbox, uid, ADDR, mid, subject, LOCAL))
        return self.mail(mailbox=mailbox, uid=uid, mid=mid)

    def historical_effect(self, ident, action, result):
        # Fixture snapshot import of a receipt already committed before 011.
        ((box, uid),) = self.query("SELECT mailbox,split_part(source_id,':',2)::int FROM decision WHERE id=%s", (ident,))
        nonce = f'TEST-history-{ident}'
        self.query('ALTER TABLE card_action DISABLE TRIGGER card_rejects_legacy_claim')
        try:
            self.query("""INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,result,source_folder)
                SELECT %s,%s,mailbox,from_addr,message_id,now(),now(),%s,'AI Reviewed'
                FROM mail WHERE mailbox=%s AND uidvalidity=17 AND uid=%s""", (nonce, action, result, box, uid))
        finally:
            self.query('ALTER TABLE card_action ENABLE TRIGGER card_rejects_legacy_claim')
        self.query('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
        try:
            self.query("UPDATE decision SET status='answered', answered_at=clock_timestamp(), choice=%s, effect_ref=%s WHERE id=%s",
                       (action, nonce, ident))
        finally:
            self.query('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
        if action == 'investigate':
            self.query("""INSERT INTO escalations(created_at,mailbox,message_id,from_addr,status)
                          SELECT extract(epoch FROM now()),mailbox,message_id,from_addr,'queued'
                          FROM mail WHERE mailbox=%s AND uidvalidity=17 AND uid=%s""", (box, uid))

    def assert_portal_nav(self, body, overview, investigations=None, *, research=False, active_tab=None,
                          selected='', crumb=None, labels=('child1', 'child2', 'robin')):
        tab = active_tab or ('investigations' if research else 'overview')
        mb_q = f'&amp;mailbox={selected}' if selected else ''
        stream = f'/?weergave=mailstroom{mb_q}'
        learning = f'/?weergave=leren{mb_q}'
        stats = f'/?weergave=statistiek{mb_q}'
        inv_href = investigations if investigations is not None else f'/?weergave=onderzocht{mb_q}'
        trail = ''
        if crumb:
            parent, href, child = crumb
            trail = (f'<p class="trail"><a href="{href}" aria-label="Terug naar {parent}">{parent}</a>'
                     f'<span aria-hidden="true">›</span><span>{child}</span></p>')
        current = ' aria-current="page"'
        inv_active = tab in ('onderzocht', 'investigations')
        from dokimasia import decision_pages as _dp
        mb_picker = ''
        if len(labels) > 1:
            is_filt = bool(selected and selected in labels)
            active_lbl = selected.capitalize() if is_filt else 'Alle mailboxen'
            btn_cls = 'nav-picker-btn is-filtered' if is_filt else 'nav-picker-btn'
            mb_items = [
                f'<a href="/mailbox-scope?mailbox=all"{"" if is_filt else " aria-current=\"true\""}>'
                f'<span class="picker-label">Alle mailboxen</span></a>'
            ]
            for lbl in sorted(labels):
                cur_a = ' aria-current="true"' if lbl == selected else ''
                mb_items.append(
                    f'<a href="/mailbox-scope?mailbox={lbl}"{cur_a}>'
                    f'<span class="picker-label">{lbl.capitalize()}</span></a>'
                )
            mb_picker = (
                '<div class="nav-picker">'
                f'<button type="button" class="{btn_cls}" popovertarget="mailbox-popover" '
                f'aria-label="Filter op mailbox: {active_lbl}">'
                f'{_dp._MAILBOX_ICO}<span>{active_lbl}</span>'
                '<span class="picker-caret" aria-hidden="true">▾</span></button>'
                '<div id="mailbox-popover" popover="auto" class="nav-popover" aria-label="Filter op mailbox">'
                f'{"".join(mb_items)}</div></div>'
            )
        lang_switch = (
            '<div class="nav-picker">'
            '<button type="button" class="nav-picker-btn" popovertarget="lang-popover" aria-label="Taal: Nederlands">'
            f'{_dp._GLOBE_ICO}<span>NL</span><span class="picker-caret" aria-hidden="true">▾</span></button>'
            '<div id="lang-popover" popover="auto" class="nav-popover" aria-label="Taal">'
            '<a href="/language?lang=en"><span class="picker-label">English</span><span class="picker-code">EN</span></a>'
            '<a href="/language?lang=nl" aria-current="true"><span class="picker-label">Nederlands</span><span class="picker-code">NL</span></a>'
            '<a href="/language?lang=de"><span class="picker-label">Deutsch</span><span class="picker-code">DE</span></a>'
            '<a href="/language?lang=fr"><span class="picker-label">Français</span><span class="picker-code">FR</span></a>'
            '</div></div>'
        )
        tools_html = f'<div class="nav-tools">{mb_picker}{lang_switch}</div>'
        import dokimasia as _mg
        ver_str = f'v{_mg.__version__}'
        status_href = f'/?weergave=status{mb_q}'
        expected = (
            f'<header class="portal-nav"><nav aria-label="Portaal"><div class="nav-bar">'
            f'<a class="brand" href="{overview}"><span class="brand-dot" aria-hidden="true"></span>Dokimasia <span class="brand-ver">{ver_str}</span></a>'
            f'<div class="tabs">'
            f'<a href="{overview}"{current if tab == "overview" else ""}>Overzicht</a>'
            f'<a href="{stream}"{current if tab == "mailstroom" else ""}>Mailstroom</a>'
            f'<a href="{inv_href}"{current if inv_active else ""}>Onderzoeken</a>'
            f'<span class="nav-divider" aria-hidden="true"></span>'
            f'<a href="{learning}"{current if tab == "leren" else ""}>Afzenders &amp; Leren</a>'
            f'<a href="{stats}"{current if tab == "statistiek" else ""}>Statistiek</a>'
            f'<a href="{status_href}"{current if tab == "status" else ""}>Status</a>'
            f'</div>{tools_html}</div>{trail}</nav></header>'
        )
        header, _, main = body.split('<body>', 1)[1].partition('<main')
        self.assertEqual(header, expected)
        self.assertIn('<h1>', main)
        self.assertEqual(body.count('aria-label="Portaal"'), 1)
        self.assertEqual(body.count(current), 1)

    def test_shared_portal_navigation_on_every_route(self):
        ident = self.mail()
        path = f'/decisions/{ident}'
        for route, overview, inv_href, sel, crumb in (
            ('/', '/', '/?weergave=onderzocht', '', None),
            ('/?mailbox=child1', '/?mailbox=child1', '/?weergave=onderzocht&amp;mailbox=child1', 'child1', None),
            (path, '/#pending', '/?weergave=onderzocht', '', ('Overzicht', '/#pending', 'Beslissing')),
            (f'{path}?confirm=review_self', '/#pending', '/?weergave=onderzocht', '', ('Overzicht', '/#pending', 'Keuze bevestigen')),
        ):
            with self.subTest(route=route):
                status, _, body = self.request(route)
                self.assertEqual(status, 200)
                self.assert_portal_nav(body, overview, inv_href, selected=sel, crumb=crumb)
        for route, tab in (
            ('/?weergave=mailstroom', 'mailstroom'),
            ('/?weergave=onderzocht', 'onderzocht'),
            ('/?weergave=onderzocht&tab=iban', 'onderzocht'),
            ('/?weergave=leren', 'leren'),
            ('/?weergave=statistiek', 'statistiek'),
            ('/?weergave=status', 'status'),
        ):
            with self.subTest(route=route):
                status, _, body = self.request(route)
                self.assertEqual(status, 200)
                self.assert_portal_nav(body, '/', '/?weergave=onderzocht', active_tab=tab)
        for bad_route in ('/?weergave=onderzocht&tab=bogus', '/?weergave=onderzocht&tab=iban&uitkomst=upgrade'):
            with self.subTest(bad_route=bad_route):
                self.assertEqual(self.request(bad_route)[0], 404)
        with self.subTest(route='/?onderzoek=1'):
            pass  # schema already installed by 001-baseline.sql
            status, _, body = self.request('/?onderzoek=1')
            self.assertEqual(status, 200)
            self.assert_portal_nav(body, '/', '/?weergave=onderzocht', research=True)
        with self.subTest(route='receipt via POST redirect'):
            status, headers, _ = self.submit(ident, *self.form(ident, NO_LEARN)[:2])
            self.assertEqual((status, headers['Location']), (303, path))
            status, _, body = self.request(headers['Location'])
            self.assertEqual(status, 200)
            self.assert_portal_nav(body, '/#receipts', '/?weergave=onderzocht',
                                   crumb=('Overzicht', '/#receipts', 'Ontvangstbewijs'))

    def test_navigation_roundtrip_to_filtered_partner_overview(self):
        # The production ACL grants Partner only one mailbox; exercise the
        # multi-mailbox UI with synthetic grants, not a production ACL change.
        self.enterContext(patch.object(self.server, 'decision_access', DecisionAccess(issuer=ACL.issuer, provider=ACL.provider, principals={ROBIN.subject: frozenset({'child1', 'partner'})})))
        nat = self.add_mail('partner@example.com', subject='TEST Partner')
        self.add_mail(MB, uid=2, subject='TEST Child1')
        original = '/?mailbox=partner'
        status, _, body = self.request(original)
        self.assertEqual(status, 200)
        path = self.find_href(body, fr'href="(/decisions/{nat}(?:\?[^" ]+)?)"')
        status, _, detail = self.request(path)
        self.assertEqual(status, 200)
        fallback = self.find_href(detail, r'class="action" href="([^"]+\?confirm=review_self[^"]*)"')
        result, _, confirm = self.request(fallback)
        self.assertEqual(result, 200)
        self.assertIn('<h1>Keuze bevestigen</h1>', confirm)
        for html in (detail, confirm):
            back = self.find_href(html, r'<p class="trail"><a href="([^"]+)"')
            url, anchor = urldefrag(back)
            status, _, returned = self.request(url)
            self.assertEqual((status, url, anchor), (200, original, 'pending'))
            self.assertIn(f'id="{anchor}"', returned)
            self.assertIn('TEST Partner', returned)
            self.assertNotIn('TEST Child1', returned)

    def find_href(self, body, pattern):
        matches = re.findall(pattern, body)
        self.assertEqual(len(matches), 1, pattern)
        return unescape(matches[0])

    def test_pausing_portal_preserves_existing_receipts_and_never_reopens_legacy(self):
        self.server.retire_legacy = True
        applied = self.mail()
        pending = self.add_mail('partner@example.com')
        self.assertEqual(self.submit(applied, *self.form(applied, NO_LEARN)[:2])[0], 303)
        draft, cookie, _ = self.form(pending, NO_LEARN, PARTNER)
        snapshot = lambda: [self.query(f'SELECT count(*) FROM {table}')
                            for table in ('decision', 'card_action', 'decision_audit', 'ledger_novelty_ok')]
        before = snapshot()
        self.server.decision_writes = False
        self.assertNotEqual(self.submit(pending, draft, cookie, principal=PARTNER)[0], 303)
        self.assertEqual(self.request(f'/decisions/{pending}', PARTNER)[0], 200)
        self.assertEqual(self.request(f'/decisions/{applied}')[0], 200)
        for route in ('c', 't3', 'review'):
            self.assertEqual(self.request(f'/{route}/TEST-retired', method='POST')[0], 410)
        self.assertEqual(snapshot(), before)

    def test_inbox_scopes_filter_order_empty_and_receipts(self):
        self.assertIn('Niets te beslissen. Je bent bij.', self.request('/')[2])
        ben = self.mail()
        nat = self.add_mail('partner@example.com', subject='TEST uitsluitend Partner')
        child2 = self.add_mail('child2@example.com')
        robin = self.add_mail('robin@example.com')
        research = self.ready()
        self.query("UPDATE decision SET published_at=now()-interval '2 days' WHERE id=%s", (robin,))
        inbox = self.request('/')[2]
        self.assertIn('Te beslissen</strong><span class="metric">4</span>', inbox)
        self.assertIn(f'/decisions/{research}?from=pending"', inbox)
        self.assertLess(inbox.index(f'/decisions/{robin}?from=pending"'), inbox.index(f'/decisions/{ben}?from=pending"'))
        self.assertNotRegex(inbox, fr'/decisions/{nat}[?\"]')
        mine = self.request('/', PARTNER)[2]
        self.assertIn('Te beslissen</strong><span class="metric">1</span>', mine)
        self.assertNotIn('Filter op mailbox', mine)
        for ident in (ben, child2, robin, research):
            self.assertNotRegex(mine, fr'/decisions/{ident}[?\"]')
        self.assertIn('Te beslissen</strong><span class="metric">2</span>', self.request('/?mailbox=child1')[2])
        self.assertEqual(self.request('/?mailbox=partner')[0], 404)
        self.assertEqual(self.request('/?mailbox=child1', PARTNER)[0], 404)
        self.assertIn('TEST uitsluitend Partner', self.request(f'/decisions/{nat}', PARTNER)[2])
        self.assertEqual(self.request(f'/decisions/{nat}')[::2], self.request('/decisions/99999')[::2])
        self.assertEqual(self.request(f'/decisions/{ben}', PARTNER)[::2], (404, ''))
        self.assertEqual(self.request(f'/decisions/{ben}', None)[::2], (401, ''))
        self.assertEqual(self.request('/', 'TEST-unassigned')[::2], (404, ''))
        for ident, owner, other in ((nat, PARTNER, ROBIN), (ben, ROBIN, PARTNER)):
            form, cookie, _ = self.form(ident, NO_LEARN, owner)
            status, headers, body = self.submit(ident, form, cookie, principal=owner)
            self.assertEqual((status, body), (303, ''))
            receipt = self.request(headers['Location'], owner)[2]
            self.assertIn('Keuze opgeslagen', receipt)
            self.assertIn('eerdere leerregels blijven ongewijzigd.', receipt)
            self.assertEqual(self.request(headers['Location'], other)[::2], (404, ''))
            self.assertNotRegex(self.request('/', other)[2], re.escape(headers['Location']) + r'[?\"]')
        self.assertIn('Te beslissen</strong><span class="metric">0</span>', self.request('/', PARTNER)[2])
        self.assertEqual(self.query('SELECT count(*) FROM ledger_novelty_ok'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM contact'), [(0,)])
        if directory := os.environ.get('DOKIMASIA_DECISION_HTML_DIR'):
            fixture = Path(directory).resolve()
            self.assertTrue(fixture.is_relative_to(Path(SOCKET).parent.resolve()))
            (fixture / 'inbox-test.html').write_text(inbox)
            (fixture / 'detail-test.html').write_text(self.request(f'/decisions/{research}')[2])

    def test_running_research_is_scoped_and_moves_to_published(self):
        self.assertIn('Er lopen geen onderzoeken.', self.request('/')[2])
        robin = self.add_mail('robin@example.com', subject='<b>TEST Robin</b>')
        nat = self.add_mail('partner@example.com', subject='TEST Partner')
        plain = self.mail()
        self.assertEqual(self.submit(plain, *self.form(plain, NO_LEARN)[:2])[0], 303)
        for ident, owner in ((robin, ROBIN), (nat, PARTNER)):
            self.historical_effect(ident, 'investigate', 'queued')
        scoped = lambda html: html.split('aria-labelledby="running">', 1)[1].split('</section>', 1)[0]
        inbox = self.request('/')[2]
        self.assertIn('Loopt nog</strong><span class="metric">1</span>', inbox)
        self.assertIn('<bdi>&lt;b&gt;TEST Robin&lt;/b&gt;</bdi>', scoped(inbox))
        self.assertNotRegex(scoped(inbox), fr'/decisions/{plain}[?\"]')
        self.assertNotRegex(inbox, fr'/decisions/{nat}[?\"]')
        mine = self.request('/', PARTNER)[2]
        self.assertIn(f'/decisions/{nat}?from=running"', scoped(mine))
        self.assertIn('TEST Partner', scoped(mine))
        self.assertNotRegex(mine, fr'/decisions/{robin}[?\"]')
        self.assertNotIn('TEST Robin', mine)
        self.assertEqual(self.request(f'/decisions/{robin}', PARTNER)[0], 404)
        self.assertEqual(self.request('/?mailbox=robin', PARTNER)[0], 404)
        self.assertIn('Er lopen geen onderzoeken.', self.request('/?mailbox=child1')[2])

        self.query("UPDATE decision SET answered_at=now()-interval '2 hours 10 minutes' WHERE id=%s", (robin,))
        self.query("UPDATE escalations SET status='investigating' WHERE mailbox='robin@example.com'")
        self.assertIn('Robin · 2 uur geleden', scoped(self.request('/')[2]))
        self.assertIn('Onderzoek: in onderzoek', self.request(f'/decisions/{robin}')[2])
        self.query("UPDATE escalations SET status='investigated' WHERE mailbox='robin@example.com'")
        self.assertIn('Robin · 2 uur geleden', scoped(self.request('/')[2]))
        self.assertIn('Onderzoek: afronden', self.request(f'/decisions/{robin}')[2])
        case, = self.query("SELECT id FROM escalations WHERE mailbox='robin@example.com'")[0]
        with closing(db('dokimasia_research_ready')) as conn:
            result = decisions.publish_research(conn, mailbox='robin@example.com', case=case, version=1,
                                                report={'summary': 'TEST resultaat', 'findings': ['TEST bevinding']})
        inbox = self.request('/')[2]
        self.assertNotRegex(scoped(inbox), fr'/decisions/{robin}[?\"]')
        self.assertIn(f'/decisions/{result}?from=pending"', inbox)
        self.assertIn('Onderzoek: resultaat gepubliceerd', self.request(f'/decisions/{robin}')[2])
        self.assertIn('Onderzoek: in wachtrij', self.request(f'/decisions/{nat}', PARTNER)[2])

    def test_running_failure_timeout_and_retained_receipt(self):
        ident = self.add_mail('robin@example.com')
        self.historical_effect(ident, 'investigate', 'queued')
        self.query("UPDATE escalations SET status='failed' WHERE mailbox='robin@example.com'")
        self.assertIn('mislukt — het onderzoek stopte met een fout', self.request(f'/decisions/{ident}')[2])
        self.assertIn('Onderzoek niet afgerond', self.request('/')[2])
        self.assertIn('Loopt nog</strong><span class="metric">0</span>', self.request('/')[2])
        self.query("UPDATE escalations SET status='queued' WHERE mailbox='robin@example.com'")
        self.query("UPDATE decision SET answered_at=now()-interval '49 hours' WHERE id=%s", (ident,))
        self.assertIn('mislukt — na 48 uur nog geen onderzoeksuitkomst', self.request(f'/decisions/{ident}')[2])
        self.assertIn('Onderzoek niet afgerond', self.request('/')[2])
        self.assertIn('Loopt nog</strong><span class="metric">0</span>', self.request('/')[2])
        self.query("UPDATE escalations SET status='investigated' WHERE mailbox='robin@example.com'")
        self.assertIn('mislukt — na 48 uur nog geen dossier gepubliceerd', self.request(f'/decisions/{ident}')[2])
        self.assertIn('Onderzoek niet afgerond', self.request('/')[2])
        self.assertIn('Loopt nog</strong><span class="metric">0</span>', self.request('/')[2])
        self.query("UPDATE decision SET answered_at=now()-interval '336 hours' WHERE id=%s", (ident,))
        self.assertIn('Er lopen geen onderzoeken.', self.request('/')[2])
        self.assertNotIn('Onderzoek niet afgerond', self.request('/')[2])
        receipt = self.request(f'/decisions/{ident}')[2]
        self.assertIn('Na 14 dagen niet meer in Loopt nog', receipt)
        self.assertIn('mislukt — na 48 uur nog geen dossier gepubliceerd', receipt)
        self.assertEqual(self.query("SELECT status FROM escalations WHERE mailbox='robin@example.com'"), [('investigated',)])
        self.assertEqual(self.query('SELECT count(*) FROM research_ready'), [(0,)])

    def test_confirm_copy_safe_render_and_no_get_mutations(self):
        host = 'https://example.test'
        marker = '<em>TEST Tekst</em>'
        self.query('UPDATE mail SET subject=%s WHERE mailbox=%s', (marker, MB))
        mail = self.mail()
        research = self.ready(report={'summary': marker, 'findings': [host, 'TEST Bevinding']})
        tables = 'SELECT (SELECT count(*) FROM decision_audit),(SELECT count(*) FROM card_action),(SELECT count(*) FROM decision WHERE status=\'open\')'
        snapshot = self.query(tables)
        for ident, kind in ((mail, 'mail'), (research, 'research')):
            detail = self.request(f'/decisions/{ident}')[2]
            self.assertIn('&lt;em&gt;TEST Tekst&lt;/em&gt;', detail)
            self.assertNotIn(marker, detail)
            self.assertNotIn(f'href="{host}', detail)
            self.assertNotIn('<img', detail)
            self.assertEqual(detail.count('Wat gebeurt er als ik dit klik'), 2)
            self.assertNotRegex(detail, r'\b(?:aria-)?disabled\b')
            links = re.findall(r'<a class="action" href="([^"]+)" data-choice="([^"]+)" data-basis="([0-9a-f]{64})"', detail)
            choices = ['review_valid', NO_LEARN]
            self.assertEqual([(href, action) for href, action, _ in links],
                             [(f'/decisions/{ident}?confirm={a}', a) for a in choices])
            self.assertEqual(len({basis for _, _, basis in links}), 2)
            for href, action, basis in links:
                with self.subTest(kind=kind, action=action):
                    form, _, confirmation = self.form(ident, action)
                    self.assertEqual(form['review_basis'], basis, href)
                    copy = re.search(r'<p><strong>Wat gebeurt er als ik dit klik</strong></p><p>([^<]+)</p>', confirmation)[1]
                    for html in (detail, confirmation):
                        self.assertIn(copy, html)
                        self.assertNotRegex(html.lower(), 'vergelijkbare afzender|andere bekende afzender|lijkt op een bekende')
                    self.assertIn('Bevestig keuze', confirmation)
        valid = self.form(research, 'review_valid')[2]
        for point in ('Oordeel “legitiem” opslaan', 'menselijke vlaggen blijven ongemoeid'):
            self.assertIn(point, valid)
        self_html = self.form(research, NO_LEARN)[2]
        for point in ('geen rspamd-training', 'bestaande vlag blijven ongewijzigd'):
            self.assertIn(point, self_html)
        self.assertEqual(self.query(tables), snapshot)
        self.server.decision_writes = False
        self.assertNotIn('<form', self.request(f'/decisions/{mail}?confirm=junk')[2])
        self.assertEqual(self.request(f'/decisions/{mail}/answer', method='POST')[0], 404)

    def test_no_profile_each_judgement_and_self_match_receipt_and_db(self):
        from html import escape
        from dokimasia import decision_read
        for uid, action, outcome, reason, label in (
            (3, 'review_valid', 'not_eligible', 'profile_missing', 'Dit is een legitieme mail'),
            (4, NO_LEARN, 'no_learning', '', 'Doe niets, ik handel het zelf af'),
        ):
            with self.subTest(action=action):
                ident = self.add_mail(MB, uid=uid, mid=f'<test-{uid}@example.test>')
                path = f'/decisions/{ident}'
                with closing(db('dokimasia_cards')) as conn:
                    d = decision_read.detail(conn, ACL, ROBIN, ident)
                assert d is not None
                self.assertIsNone(d['review_profile'])
                effect = d['choices'][action]
                self.assertEqual((effect['outcome'], effect['reason'], effect['label']), (outcome, reason, label))
                form, cookie, confirmation = self.form(ident, action)
                self.assertIn(escape(effect['text']), confirmation)
                self.assertIn(f'data-summary="{escape(label + " — " + effect["text"])}"', self.request(path)[2])
                self.assertEqual(self.submit(ident, form, cookie)[1]['Location'], path)
                receipt = self.request(path)[2]
                self.assertIn(escape(effect['text']), receipt)
                self.assertIn(f'<strong>{escape(label)}</strong>', receipt)
                if action == NO_LEARN:
                    self.assertIn('Menselijk oordeel:</strong> Niet gegeven (zelf afhandelen)', receipt)
                    self.assertIn('Keuze opgeslagen', receipt)
                    self.assertNotIn('Oordeel opgeslagen', receipt)
                else:
                    self.assertIn('Oordeel opgeslagen', receipt)
                self.assertEqual(self.query('''SELECT d.status,d.choice,r.choice,c.action,a.choice,r.answer_contract,
                    c.result,c.addr,c.mid,c.used_at=c.applied_at,r.outcome,a.result,r.reason,r.label,r.effect_text,
                    r.sender,r.profile_v,r.pattern_key,r.comparison
                    FROM decision d JOIN decision_review_result r ON (r.decision_id,r.mailbox,r.effect_ref)=(d.id,d.mailbox,d.effect_ref)
                    JOIN card_action c ON (c.nonce,c.mailbox)=(d.effect_ref,d.mailbox)
                    JOIN decision_audit a ON (a.decision_id,a.mailbox)=(d.id,d.mailbox) WHERE d.id=%s''', (ident,)),
                    [('answered', action, action, action, action, 'review_v4', 'review_saved', ADDR,
                      f'<test-{uid}@example.test>', True, outcome, outcome, reason, label, effect['text'], *(None,)*4)])
        self.assertEqual(self.query('SELECT count(*) FROM contact'), [(0,)])

    def test_incomplete_preview_fails_the_whole_answerable_page(self):
        ident = self.mail()
        preview = review_feedback.preview

        def incomplete(*args):
            return {}

        with patch.object(review_feedback, 'preview', side_effect=incomplete):
            status, headers, html = self.request(f'/decisions/{ident}')
        self.assertEqual(status, 503)
        self.assertNotIn('data-choice=', html)
        self.assertNotIn('Set-Cookie', headers)

    def test_dialog_and_fallback_share_portal_post_and_receipt(self):
        ident = self.mail()
        path = f'/decisions/{ident}'
        status, headers, page = self.request(path)
        self.assertEqual(status, 200)
        self.assertIn('role="dialog" aria-modal="true"', page)
        self.assertIn('href="' + path + '?confirm=review_valid"', page)
        self.assertNotIn('Keuze bevestigen', page)
        asset = re.search(r'<script src="(/[^"]+)" integrity="(sha256-[^"]+)" defer>', page)
        if not asset:
            self.fail('writable decision has no integrity-pinned confirmation script')
        asset_path, actual_hash = asset.groups()
        asset_status, asset_headers, script = self.request(asset_path)
        self.assertEqual(asset_status, 200)
        self.assertEqual(asset_headers['Content-Type'], 'text/javascript; charset=utf-8')
        self.assertEqual(actual_hash, 'sha256-' + b64encode(sha256(script.encode()).digest()).decode())
        self.assertIn(f"script-src '{actual_hash}'", headers['Content-Security-Policy'])
        cookie = headers['Set-Cookie'].split(';')[0]
        form = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]+)"', page), action='review_valid', review_basis=re.search('data-choice="review_valid" data-basis="([0-9a-f]{64})"', page)[1])
        self.assertIn(f'action="{path}/answer" method="post"', page)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        status, redirect, _ = self.submit(ident, form, cookie)
        self.assertEqual((status, redirect['Location']), (303, path))
        _, receipt_headers, receipt = self.request(path)
        self.assertNotIn('script-src', receipt_headers['Content-Security-Policy'])
        self.assertIn('class="panel outcome"', receipt)
        self.assertIn('Geen patroon onthouden', receipt)
        self.assertNotIn('Jouw keuze', receipt)
        self.assertNotIn(f'{path}"', self.request('/')[2].split('Recente ontvangstbewijzen')[0])

        fallback = self.add_mail(MB, uid=2)
        form, cookie, confirmation = self.form(fallback, NO_LEARN)
        self.assertIn('Keuze bevestigen', confirmation)
        self.assertNotIn('<script', confirmation)
        status, redirect, _ = self.submit(fallback, form, cookie)
        self.assertEqual(status, 303)
        self.assertIn('<h2>Keuze opgeslagen</h2>', self.request(redirect['Location'])[2])

    def test_origin_expiry_and_worker_status(self):
        ident = self.mail()
        d, cookie, _ = self.form(ident, 'review_valid')
        self.assertEqual(self.submit(ident, d, cookie, origin='https://example.test')[0], 403)
        self.assertEqual(self.submit(ident, d, '')[0], 403)
        self.assertEqual(self.submit(ident, dict(d, mailbox='partner'), cookie)[0], 400)
        self.assertEqual(self.submit(ident, d, cookie, principal=PARTNER)[0], 403)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        self.assertEqual(self.submit(ident, dict(d, action='junk'), cookie)[0], 400)
        self.historical_effect(ident, 'junk', 'wacht')
        path = f'/decisions/{ident}'
        self.assertIn('In de wachtrij', self.request(path)[2])
        self.query("UPDATE card_action SET result='junked', applied_at=now()")
        self.assertIn('<h2>Uitgevoerd</h2>', self.request(path)[2])
        self.query("UPDATE card_action SET result='skipped', applied_at=NULL, skip_reason='gone'")
        self.assertIn('<h2>Niet uitgevoerd</h2>', self.request(path)[2])
        self.query("UPDATE card_action SET result='wacht', skip_reason=NULL, attempts=%s", (card_intents.MAX_ATTEMPTS,))
        self.assertIn('<h2>Niet uitgevoerd</h2>', self.request(path)[2])
        self.assertEqual(self.submit(ident, d, cookie)[0], 303)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(1,)])
        research = self.ready()
        d, cookie, _ = self.form(research, 'review_valid')
        self.query("UPDATE decision SET published_at=now()-interval '4 days',deadline=now()-interval '1 day' WHERE id=%s", (research,))
        self.assertEqual(self.submit(research, d, cookie)[0], 303)
        status, _, body = self.request(f'/decisions/{research}?confirm=review_valid')
        self.assertEqual(status, 410)
        self.assertIn('Een nieuwe vraag vereist een nieuw antwoord', body)
        self.assertNotIn('<form', body)
        self.assertIn('Te beslissen</strong><span class="metric">0</span>', self.request('/')[2])
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(1,)])

    def test_portal_origin_fallback_still_requires_signed_cookie_and_form(self):
        for uid, origin in enumerate((None, 'null'), start=2):
            with self.subTest(origin=origin):
                ident = self.add_mail(MB, uid=uid, mid=f'<TEST-origin-{uid}@example.test>')
                form, cookie, _ = self.form(ident, NO_LEARN)
                for supplied_origin, supplied_form, supplied_cookie, reason in (
                    ('https://kwaad.example', form, cookie, 'origin'),
                    ('null, ' + P0_ORIGIN, form, cookie, 'origin'),
                    ('', form, cookie, 'origin'),
                    (origin, dict(form, csrf='TEST-invalid-csrf'), cookie, 'csrf'),
                    (origin, form, '', 'csrf'),
                    (origin, form, cookie + '; ' + cookie, 'csrf'),
                ):
                    with self.subTest(supplied_origin=supplied_origin, reason=reason):
                        status, headers, body = self.submit(ident, supplied_form, supplied_cookie,
                                                             origin=supplied_origin)
                        self.assertEqual(status, 403)
                        expected_msg = i18n.t(f'decisions.denied_{reason}', lang='nl')
                        other_reason = 'csrf' if reason == 'origin' else 'origin'
                        other_msg = i18n.t(f'decisions.denied_{other_reason}', lang='nl')
                        self.assertIn(expected_msg, body)
                        self.assertNotIn(other_msg, body)
                        self.assertNotIn('Set-Cookie', headers)
                        for value in (form['csrf'], 'TEST-invalid-csrf', 'https://kwaad.example'):
                            self.assertNotIn(value, body)
                self.assertEqual(self.query('SELECT status, choice FROM decision WHERE id=%s', (ident,)),
                                 [('open', None)])
                status, headers, _ = self.submit(ident, form, cookie, origin=origin)
                self.assertEqual((status, headers.get('Location')), (303, f'/decisions/{ident}'))
                self.assertEqual(self.query('SELECT status, choice FROM decision WHERE id=%s', (ident,)),
                                 [('answered', NO_LEARN)])

    def test_unknown_confirmation_returns_explanation_without_echo_or_cookie(self):
        ident = self.mail()
        for query in ('confirm=onzin', 'confirm=Start%20onderzoek', 'confirm=', 'confirm',
                      'confirm=verdict_spam'):
            with self.subTest(query=query):
                status, headers, body = self.request(f'/decisions/{ident}?{query}')
                self.assertEqual(status, 400)
                self.assertIn('Onbekende keuze', body)
                self.assertIn(f'href="/decisions/{ident}"', body)
                self.assertNotIn('Set-Cookie', headers)
                self.assertNotIn(query, body)
                self.assertNotIn('<form', body)
        self.assertEqual(self.request(f'/decisions/{ident}?confirm=onzin', PARTNER)[::2], (404, ''))

    def test_existing_worker_effects_through_portal(self):
        for uid, action in enumerate(('hold', 'junk'), 2):
            with self.subTest(action=action):
                mid = f'<TEST-message-{uid}@example.test>'
                ident = self.add_mail('robin@example.com', uid=uid, mid=mid)
                form, cookie, _ = self.form(ident, NO_LEARN)
                self.assertEqual(self.submit(ident, dict(form, action=action), cookie)[0], 400)
                self.assertEqual(self.query('SELECT count(*) FROM card_action WHERE mid=%s', (mid,)), [(0,)])
                self.historical_effect(ident, action, 'wacht')
                receipt = f'/decisions/{ident}'
                self.assertIn('In de wachtrij', self.request(receipt)[2])
                box = _Box()
                box.folders = {'AI Reviewed': {mid: [7]}, 'Junk': {}}
                box.uid_mid = {('AI Reviewed', 7): mid}
                with closing(db()) as conn:
                    conn.autocommit = True  # daemon PgStore connection mode
                    self.assertEqual(card_intents.apply_pending(conn, box, mailbox='robin@example.com')['applied'], 1)
                self.assertIn('<h2>Uitgevoerd</h2>', self.request(receipt)[2])
                if action == 'hold':
                    self.assertIn('\\Flagged', box.flags[7])
                    self.assertIn(mid, box.folders['AI Reviewed'])
                    self.assertNotIn('COPY', [call[0] for call in box.calls])
                    self.assertEqual(self.query('SELECT count(*) FROM contact'), [(0,)])
                else:
                    self.assertIn('COPY', [call[0] for call in box.calls])
                    self.assertNotIn(mid, box.folders['AI Reviewed'])
                    self.assertIn(mid, box.folders['Junk'])
                    self.assertEqual(self.query('SELECT mailbox,kind FROM contact'), [('robin@example.com', 'geblokkeerd')])

    def test_trust_investigation_and_research_feedback_effects(self):
        mail, research = self.mail(), self.ready()
        for ident, old_codes, choice in ((mail, ('trust','investigate','dismiss'), NO_LEARN),
                                          (research, ('discuss','verdict_spam','trust'), 'review_valid')):
            form, cookie, _ = self.form(ident, choice)
            for old in old_codes:
                self.assertEqual(self.submit(ident, dict(form, action=old), cookie)[0], 400)
            self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        self.assertEqual(self.query('SELECT choice,outcome FROM decision_review_result ORDER BY decision_id'),
                         [(NO_LEARN, 'no_learning'), ('review_valid', 'not_eligible')])
        self.assertEqual(self.query('SELECT status,tier3_verdict FROM escalations'), [('investigated', None)])
        for table in ('contact', 'ledger_reputation', 'ledger_novelty_ok'):
            self.assertEqual(self.query(f'SELECT count(*) FROM {table}'), [(0,)])

    def test_english_default_german_cookie_deep_investigate_and_unflag_restore(self):
        ident = self.mail()
        # 1. No mg_lang cookie -> renders English default (<html lang="en">) + deep investigation button
        status, headers, en_html = self.request(f'/decisions/{ident}', lang_cookie=None)
        self.assertEqual(status, 200)
        self.assertIn('<html lang="en">', en_html)
        self.assertIn('Run deep AI investigation', en_html)
        self.assertIn('Overview', en_html)
        csrf_match = re.search(r'action="/decisions/' + str(ident) + r'/investigate"[^>]*>.*?name="csrf" value="([^"]+)"', en_html, re.S)
        self.assertIsNotNone(csrf_match)
        csrf_token = csrf_match.group(1)
        csrf_cookie = headers['Set-Cookie'].split(';')[0]

        # 2. mg_lang=de cookie -> renders German portal (<html lang="de">)
        status_de, _, de_html = self.request(f'/decisions/{ident}', lang_cookie='de')
        self.assertEqual(status_de, 200)
        self.assertIn('<html lang="de">', de_html)
        self.assertIn('Tiefe KI-Untersuchung starten', de_html)
        self.assertIn('Übersicht', de_html)

        # 3. POST /decisions/<id>/investigate enqueues deep_investigate in card_action under dokimasia_cards role
        inv_status, inv_headers, _ = self.request(
            f'/decisions/{ident}/investigate', ROBIN, 'POST',
            urlencode({'csrf': csrf_token}),
            lang_cookie=None,
            **{'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': csrf_cookie, 'Origin': P0_ORIGIN},
        )
        self.assertEqual(inv_status, 303)
        self.assertEqual(inv_headers['Location'], f'/decisions/{ident}?inv=queued')
        self.assertEqual(
            self.query("SELECT action, result FROM card_action WHERE action='deep_investigate'"),
            [('deep_investigate', 'wacht')],
        )

        # 4. Submitting review_valid enqueues companion unflag_restore; daemon restores AI Quarantine -> INBOX & unflags
        form, cookie, _ = self.form(ident, 'review_valid')
        self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        self.assertEqual(
            self.query("SELECT action, result FROM card_action WHERE action='unflag_restore'"),
            [('unflag_restore', 'wacht')],
        )
        box = _Box()
        box.folders = {'AI Quarantine': {MID: [1]}, 'INBOX': {}}
        box.uid_mid = {('AI Quarantine', 1): MID}
        box.flags = {1: [r'\Flagged', '$DokimasiaPhishing']}
        box.copy_to = lambda uid, dest, mid: (
            box.folders.setdefault(dest, {}).setdefault(mid, []).append(uid + 100) or True
        )
        with closing(db()) as conn:
            conn.autocommit = True
            res = card_intents.apply_pending(conn, box, mailbox=MB, review_folder='AI Quarantine')
        self.assertEqual(res['applied'], 1)
        self.assertIn(MID, box.folders['INBOX'])
        self.assertNotIn(MID, box.folders['AI Quarantine'])
        self.assertNotIn(r'\Flagged', box.flags[1])
        self.assertNotIn('$DokimasiaPhishing', box.flags[1])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
