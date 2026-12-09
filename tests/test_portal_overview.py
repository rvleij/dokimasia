"""Overview acceptance, against restricted roles and synthetic data only."""
from contextlib import closing
from datetime import datetime, timedelta
import json
import threading
import unittest
from unittest.mock import patch

from psycopg2.extras import RealDictCursor

from dokimasia import cards, decision_read
from tests import test_decision_http as http
from tests.test_decisions_pg import ACL, MB, ROOT, SECRET, SOCKET, db


class AmsterdamCalendar(unittest.TestCase):
    def test_midnight_and_week_boundaries_on_both_clock_changes(self):
        for before, after, sunday, monday in (
            ('2026-03-29T21:59:59+00:00', '2026-03-29T22:00:00+00:00', '2026-03-29', '2026-03-30T00:00:00+02:00'),
            ('2026-10-25T22:59:59+00:00', '2026-10-25T23:00:00+00:00', '2026-10-25', '2026-10-26T00:00:00+01:00'),
        ):
            self.assertEqual(str(decision_read._calendar(datetime.fromisoformat(before))[0]), sunday)
            today, start = decision_read._calendar(datetime.fromisoformat(after))
            self.assertEqual(today, start.date())
            self.assertEqual(start.isoformat(), monday)


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class Overview(http.DecisionFixture, unittest.TestCase):
    def setUp(self):
        from dokimasia import i18n
        super().setUp()
        self.enterContext(i18n.use_language('nl'))
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = http._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                                        decision_writes=True, store_factory=lambda: db('dokimasia_cards'))
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.addCleanup(self.server.server_close)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    request = http.DecisionHTTP.request
    add_mail = http.DecisionHTTP.add_mail

    def flags(self, mailbox, start, count, epoch, rule):
        report = json.dumps({'investigation': {'summary': 'TEST resultaat', 'outcome': 'verlaagd',
                                              'verdict': 'legitiem', 'rule': rule,
                                              'first': {'reasons': ['TEST eerste reden']}}})
        self.query('''INSERT INTO mail(mailbox,uidvalidity,uid,first_seen,status,subject,decision_evidence)
                      SELECT %s,17,n,%s,'classified','TEST '||%s||' '||n,%s
                      FROM generate_series(%s,%s) n''', (mailbox, epoch, rule, report, start, start+count-1))

    def test_totals_and_activity_are_scoped_and_before_limits(self):
        pass  # schema already installed by 001-baseline.sql
        now, week = self.query("SELECT now(), date_trunc('week', now(), 'Europe/Amsterdam')")[0]
        epoch = int(now.timestamp())
        self.flags(MB, 1000, 105, epoch, 'test_eigen')
        self.flags('partner@example.com', 1000, 5, epoch, 'test_andere')
        self.flags(MB, 2000, 1, epoch + 86400, 'test_toekomst')
        self.query('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
        try:
            for uid in range(2, 30):
                ident = self.add_mail(MB, uid=uid, subject=f'TEST receipt {uid}', mid=f'<TEST-{uid}@example.test>')
                self.query("UPDATE decision SET status='answered',choice='hold',effect_ref='TEST-'||id,answered_at=%s,published_at=%s WHERE id=%s",
                           (week, week, ident))
            before = self.add_mail(MB, uid=45, mid='<TEST-prior@example.test>')
            self.query("UPDATE decision SET status='answered',choice='hold',effect_ref='TEST-'||id,answered_at=%s - interval '1 second',published_at=%s - interval '2 seconds' WHERE id=%s",
                       (week, week, before))
            future = self.add_mail(MB, uid=46, mid='<TEST-future@example.test>')
            self.query("UPDATE decision SET status='answered',choice='hold',effect_ref='TEST-'||id,answered_at=now()+interval '1 day',published_at=now()+interval '1 day',deadline=now()+interval '2 days' WHERE id=%s", (future,))
        finally:
            self.query('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
        self.query("INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result) "
                   "SELECT 'test',mailbox,kind,source_id,source_version,id,choice,'already_answered' FROM decision WHERE id=%s", (before,))
        self.assertEqual(self.query("SELECT has_table_privilege('dokimasia_cards','decision_audit','SELECT')"), [(False,)])

        code, _, html = self.request('/?mailbox=child1')
        self.assertEqual(code, 200)
        for name, total in (('Vandaag verwerkt', 105), ('Afgehandeld deze week', 28)):
            self.assertIn(f'{name}</strong><span class="metric">{total}</span>', html)
        self.assertEqual(html.count('class="row" href="/decisions/'), 25)
        self.assertEqual(html.count('<tr><th scope="row">'), 14)
        self.assertIn('Waarschuwing gezien', html)
        self.assertIn('/?onderzoek=1&amp;mailbox=child1', html)
        self.assertNotIn('Partner', html)
        self.assertNotIn('test_toekomst', html)
        code, _, html = self.request('/?onderzoek=1&mailbox=child1&regel=test_eigen')
        self.assertEqual(code, 200)
        self.assertEqual(html.count('<article>'), 100)
        self.assertIn('TEST eerste reden', html)
        self.assertNotIn('test_andere', html)
        self.assertNotIn('test_toekomst', html)
        self.assertIn('mailbox=child1&amp;regel=test_eigen&amp;pagina=1', html)
        code, _, second = self.request('/?onderzoek=1&mailbox=child1&regel=test_eigen&pagina=1')
        self.assertEqual(code, 200)
        self.assertEqual(second.count('<article>'), 5)
        self.assertIn('Geen onderzoeken voor deze selectie.', self.request('/?onderzoek=1&onterecht=1')[2])
        self.assertIn('Nog geen activiteit', self.request('/?mailbox=child2')[2])
        # At a tie, a received choice beats both publication and warning.
        self.query('UPDATE mail SET first_seen=%s WHERE mailbox=%s AND uid>=1000 AND uid<2000', (int(week.timestamp()), MB))
        self.assertIn('Keuze ontvangen', self.request('/?mailbox=child1')[2])

    def test_source_binding_and_missing_view(self):
        ident = self.add_mail(MB, uid=2, subject='<b>TEST oorspronkelijke mail</b>')
        code, _, html = self.request('/')
        self.assertEqual(code, 200)
        self.assertIn('<bdi>&lt;b&gt;TEST oorspronkelijke mail&lt;/b&gt;</bdi>', html)
        self.query("UPDATE mail SET message_id='<TEST-replaced@example.test>',subject='TEST verborgen inhoud' WHERE mailbox=%s AND uid=2", (MB,))
        self.assertIn('Onderwerp niet beschikbaar', self.request('/')[2])
        self.assertNotIn('TEST verborgen inhoud', self.request('/')[2])
        self.query('ALTER VIEW IF EXISTS flag_dashboard RENAME TO fixture_hidden_flags')
        exists = self.query("SELECT to_regclass('fixture_hidden_flags') IS NOT NULL")[0][0]
        if exists:
            self.addCleanup(self.query, 'ALTER VIEW fixture_hidden_flags RENAME TO flag_dashboard')
        code, _, page = self.request('/')
        self.assertEqual(code, 200)
        self.assertIn('— / Tijdelijk niet beschikbaar', page)
        self.assertIn('Activiteit is onvolledig', page)
        self.assertIn(f'/decisions/{ident}?from=', page)
        self.assertEqual(self.request('/?onderzoek=1')[0], 503)

    def test_counts_on_the_short_sunday_use_local_midnight(self):
        pass  # schema already installed by 001-baseline.sql
        for i, start in enumerate(('2024-03-31', '2024-10-27')):
            day = datetime.fromisoformat(start).date()
            local = datetime.fromisoformat(start).replace(tzinfo=decision_read.LOCAL_TIME)
            next_day = local + timedelta(days=1)
            for j, epoch in enumerate((local.timestamp()-1, local.timestamp(), next_day.timestamp()-1, next_day.timestamp())):
                self.flags(MB, 300 + i*10+j, 1, int(epoch), 'test_dst')
            with closing(db('dokimasia_cards')) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
                days, _ = decision_read._flag_stats(cur, [MB], day)
            self.assertEqual([total for _, total in days[-2:]], [1, 2])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
