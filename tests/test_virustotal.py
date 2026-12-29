"""Offline VT fixtures, actual request builder and scoped persistent accounting."""
import contextlib
import io
import json
from email.message import EmailMessage
import pathlib
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
from dokimasia import actions, classify, features, policy, signals, virustotal as vt
from tests._fake_store import Store

FIX = pathlib.Path(__file__).parent / 'fixtures' / 'virustotal.json'


def mail(text='https://bad.example/path?RESET_SECRET=token#fragment'):
    msg = EmailMessage()
    msg['From'] = 'Supplier <vendor@ordinary.example>'
    msg['Subject'] = 'Document'
    msg['Authentication-Results'] = 'mail.example.com; spf=pass; dkim=pass; dmarc=pass'
    msg.set_content(text)
    return msg


class VTTest(unittest.TestCase):
    def setUp(self):
        self.s = Store(':memory:')
        self.s.mailbox = 'robin@example.com'
        self.fixtures = json.loads(FIX.read_text())
        self.now = 1794900001

    def tearDown(self):
        self.s.close()

    def lookup(self, msg=None, result='two', **kw):
        def fake(host, key):
            self.assertEqual(key, 'TEST_KEY')
            return dict(self.fixtures[result], host=host)
        with patch.object(vt, 'fetch', side_effect=fake) as fetch:
            rows = vt.lookup(msg or mail(), self.s, api_key='TEST_KEY', now=self.now, **kw)
        return rows, fetch

    def sig(self, rows, **kwargs):
        return signals.rule_signals(mail(), history_hits=10, personal_contact=False,
                                    virustotal=rows, **kwargs)

    def test_counts_need_both_thresholds(self):
        for malicious, total, raises in [(0, 92, False), (1, 92, False), (2, 92, False),
                                         (4, 20, False), (5, 92, False), (5, 51, False),
                                         (5, 50, True), (9, 92, False), (10, 92, True),
                                         (20, 90, True), (50, 90, True), (5, 0, False)]:
            with self.subTest(count=(malicious, total)):
                rows = [dict(status='ok', host='bad.example', malicious=malicious, total=total,
                             suspicious=2)]
                sig = self.sig(rows)
                self.assertEqual((sig['floor'], sig['hard']), ('suspicious' if raises else 'safe', raises))
                decision = policy.decide(classify.Verdict(verdict='safe'), sig)
                self.assertEqual((decision.level, decision.action), (3, 'flag_and_move') if raises else (0, 'none'))
                if not raises:
                    self.assertFalse(any(h.startswith('virustotal:') for h in sig['hits']))
                    self.assertIn(f'VT-telling onder drempel ({malicious}/{total}), geen bewijs', sig['vt_context'][0])

    def test_explicit_human_trust_remains_context_only(self):
        rows = [dict(status='ok', host='bad.example', malicious=20, total=90)]
        human = self.sig(rows, relation={'kind': 'vertrouwd', 'kind_source': 'human'})
        self.assertEqual((human['floor'], human['hard']), ('safe', False))
        self.assertIn('expliciet vertrouwde relatie', human['vt_context'][0])
        auto = self.sig(rows,
                        relation={'kind': 'vertrouwd', 'kind_source': 'model', 'in_n': 100})
        self.assertEqual((auto['floor'], auto['hard']), ('suspicious', True))

    def test_production_incidents_and_sender_scoped_brand_infrastructure(self):
        for sender, host, count, raises in [
            ('sc-noreply@google.com', 'c.gle', 2, False),
            ('notificaties@huispedia.nl', 'play.google.com', 1, False),
            # Wave 2 capability split: shared_service_domains (google.com) and shortener_domains
            # (c.gle, g.co) NEVER grant same_vt_brand suppression on credible VT detections.
            ('sc-noreply@google.com', 'c.gle', 80, True),
            ('sc-noreply@google.com', 'play.google.com', 80, True),
            ('sc-noreply@google.com', 'g.co', 80, True),
            ('alerts@welcome.americanexpress.com', 'go.amex', 80, False),
            ('alerts@welcome.americanexpress.com', 'mail.amex.com', 80, False),
            ('user@gmail.com', 'c.gle', 80, True),
            ('notificaties@huispedia.nl', 'play.google.com', 80, True),
            ('a@tenant-one.github.io', 'tenant-two.github.io', 80, True),
            ('a@example.nl', 'track.example.com', 80, False),
        ]:
            with self.subTest(sender=sender, host=host, count=count):
                msg = mail('Meer informatie')
                msg.replace_header('From', f'Test <{sender}>')
                msg.add_alternative(f'<a href="https://{host}/example">Meer informatie</a>', subtype='html')
                sig = signals.rule_signals(msg, history_hits=19, personal_contact=False,
                    brand_domains={'Example': ('example.nl', 'example.com'), 'Hosting': ('github.io',)},
                    virustotal=[dict(status='ok', host=host, malicious=count, total=92)])
                decision = policy.decide(classify.Verdict(verdict='safe', confidence=.9, category='notification'), sig)
                self.assertEqual((sig['floor'], sig['hard'], decision.action),
                                 ('suspicious', True, 'flag_and_move') if raises else ('safe', False, 'none'))
                if count == 80 and not raises:
                    self.assertIn('eigen merk-/infradomein, geen bewijs', sig['vt_context'][0])

    def test_never_lowers_existing_floor_or_hard_hit(self):
        sig = signals.rule_signals(mail(), own_senders=('vendor@ordinary.example',),
                                   personal_contact=False, virustotal=[dict(self.fixtures['zero'], host='bad.example')])
        self.assertEqual(sig['floor'], 'suspicious')
        self.assertIn('claimt een eigen adres', sig['hard_hits'])

    def test_cache_ttl_scope_and_decision_not_cached(self):
        rows, fetch = self.lookup()
        self.assertEqual(fetch.call_count, 1)
        again, fetch = self.lookup()
        self.assertFalse(fetch.called)
        self.assertTrue(again[0]['cached'])
        self.assertEqual(self.sig(again, relation={'kind': 'vertrouwd', 'kind_source': 'human'})['floor'], 'safe')
        self.s.mailbox = 'other@example.org'
        self.assertIsNone(self.s.vt_cached('bad.example', now=self.now))
        self.s.mailbox = 'robin@example.com'
        self.assertIsNotNone(self.s.vt_cached('bad.example', now=self.now + vt.HOST_TTL - 1))
        self.assertIsNone(self.s.vt_cached('bad.example', now=self.now + vt.HOST_TTL))

    def test_three_hosts_own_domain_and_private_hosts(self):
        msg = mail('https://example.com/x https://a.example.com https://127.0.0.1/x https://a.local/x ' +
                   ' '.join('https://'+h for h in ['a.example', 'a.example', 'b.example', 'c.example', 'd.example']))
        rows, fetch = self.lookup(msg, own_domain='example.com')
        self.assertEqual(fetch.call_count, 3)
        by_host = {r['host']: r for r in rows}
        self.assertEqual({h for h, r in by_host.items() if r['status'] == 'ok'},
                         {'a.example', 'b.example', 'c.example'})
        self.assertEqual(by_host['d.example']['status'], 'unknown')
        self.assertEqual(by_host['d.example']['reason'], 'live_budget')
        self.assertNotIn('example.com', by_host)
        self.assertNotIn('a.example.com', by_host)
        self.assertNotIn('a.local', by_host)

    def test_plain_html_shared_parser_no_attachment(self):
        msg = mail()
        msg.add_alternative('<a href="https://html.example/a?secret=secret">open</a>', subtype='html')
        msg.add_attachment(b'https://attachment.example/x', maintype='text', subtype='plain', filename='a.txt')
        links = features.extract_links(msg, include_plain=True)
        self.assertEqual(len(links), 2)
        self.assertEqual(len(features.extract_links(msg)), 1)  # existing default unchanged

    def test_built_request_never_contains_query_tokens_path_or_credentials(self):
        value = 'https://user:password@bad.example/reset/abc?RESET_SECRET=token#frag'
        domain = vt.request_url(vt.public_host(value))
        url_id = vt.request_url(value, kind='url')
        self.assertEqual(domain, vt.BASE+'domains/bad.example')
        self.assertRegex(url_id, r'/urls/[0-9a-f]{64}$')
        self.assertEqual(url_id, vt.request_url('https://bad.example/reset/abc?different=secret', kind='url'))
        for request in (domain, url_id):
            for private in ('?', 'RESET_SECRET', 'token', 'password', 'user', 'reset', 'abc', 'frag'):
                self.assertNotIn(private, request)
        self.assertEqual(vt.normalized_url(value), 'https://bad.example/reset/abc')

    def test_actual_get_transport_pinned_timeout_no_redirects(self):
        payload = {'data': {'attributes': {'last_analysis_stats': {'malicious': 2, 'harmless': 70}}}}
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(payload).encode()
        with patch('urllib.request.OpenerDirector.open', return_value=response) as op:
            row = vt._fetch_http('bad.example', 'TEST_KEY')
        request = op.call_args.args[0]
        self.assertEqual(request.full_url, vt.BASE+'domains/bad.example')
        self.assertEqual(request.get_method(), 'GET')
        self.assertIsNone(request.data)
        self.assertEqual(op.call_args.kwargs['timeout'], 2)
        self.assertEqual(row['malicious'], 2)
        self.assertIsNone(vt.NoRedirect().redirect_request(None, None, None, None, None))

    def test_failure_fixtures_fail_open_count_and_quota_brief_429_silent(self):
        for label in ('unknown', 'timeout', 'quota'):
            with self.subTest(label=label):
                host = label+'.example'
                rows, _ = self.lookup(mail('https://'+host), result=label)
                self.assertEqual(rows[0]['status'], self.fixtures[label]['status'])
                self.assertEqual(self.sig(rows)['floor'], 'safe')
        # Single brief 429 pauses silently for 120s without paging operator.
        self.assertEqual(self.s._rows('SELECT * FROM alerts'), [])
        self.assertEqual(self.s.vt_reserve(now=self.now), 'disabled')
        # Explicit hard disable still triggers one deduplicated ops alert.
        self.s.vt_disable(self.now+3600, 'api_429', now=self.now)
        alerts = self.s._rows('SELECT * FROM alerts')
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['mailbox'], 'robin@example.com')
        self.s.vt_disable(self.now+7200, 'api_429', now=self.now)
        self.assertEqual(len(self.s._rows('SELECT * FROM alerts')), 1)
        self.assertEqual(len(self.s._rows('SELECT * FROM vt_metrics')), 3)

    def test_transport_errors(self):
        for exc, expected in [(TimeoutError(), 'timeout'),
                              (urllib.error.HTTPError(vt.BASE, 404, '', {}, None), 'unknown'),
                              (urllib.error.HTTPError(vt.BASE, 429, '', {}, None), 'quota'),
                              (urllib.error.HTTPError(vt.BASE, 503, '', {}, None), 'api_error')]:
            with patch('urllib.request.OpenerDirector.open', side_effect=exc):
                self.assertEqual(vt._fetch_http('bad.example', 'TEST')['status'], expected)

    def test_quota_windows_persist_no_wait_and_minute_limit_is_silent(self):
        for _ in range(4):
            self.assertEqual(self.s.vt_reserve(now=self.now), 'ok')
        self.assertEqual(self.s.vt_reserve(now=self.now), 'quota')
        self.assertEqual(self.s.vt_reserve(now=self.now), 'disabled')
        # Minute rate pacing pauses silently until the sliding window clears.
        self.assertEqual(self.s._rows('SELECT * FROM alerts'), [])
        self.assertEqual(self.s.vt_reserve(now=self.now + 59), 'disabled')
        self.assertEqual(self.s.vt_reserve(now=self.now + 60), 'ok')
        self.assertEqual(sorted(r['n'] for r in self.s._rows('SELECT n FROM vt_counts')), [1, 4, 5, 5])

    def test_day_and_month_limit_alert_even_after_minute_limit(self):
        for prefix, limit in [('day:', 500), ('month:', 15500)]:
            with self.subTest(prefix=prefix):
                s = Store(':memory:'); s.mailbox = 'robin@example.com'
                # Trigger silent minute_limit first; it must not suppress a real day/month alert.
                for _ in range(4):
                    self.assertEqual(s.vt_reserve(now=self.now), 'ok')
                self.assertEqual(s.vt_reserve(now=self.now), 'quota')
                self.assertEqual(s._rows('SELECT * FROM alerts'), [])

                later = self.now + 61
                bucket = next(w[0] for w in vt.windows(later) if w[0].startswith(prefix))
                s._write('INSERT INTO vt_counts(bucket,n) VALUES(?,?) ON CONFLICT(bucket) DO UPDATE SET n=excluded.n',
                         (bucket, limit))
                self.assertEqual(s.vt_reserve(now=later), 'quota')
                self.assertEqual(s._rows('SELECT n FROM vt_counts WHERE bucket=?', (bucket,))[0]['n'], limit)
                alerts = s._rows('SELECT * FROM alerts')
                self.assertEqual(len(alerts), 1)
                self.assertIn(prefix[:-1] + '_limit', alerts[0]['text'])
                # Second call during same window does not duplicate the alert.
                self.assertEqual(s.vt_reserve(now=later + 1), 'disabled')
                self.assertEqual(len(s._rows('SELECT * FROM alerts')), 1)
                s.close()

    def test_durable_quota_under_concurrent_mailboxes(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as directory:
            path = str(pathlib.Path(directory) / 'vt.db')
            seed = Store(path); seed.close()
            def reserve(i):
                s = Store(path); s.mailbox = f'box{i}@example.org'
                try:
                    return s.vt_reserve(now=self.now)
                finally:
                    s.close()
            with ThreadPoolExecutor(max_workers=8) as pool:
                statuses = list(pool.map(reserve, range(8)))
            self.assertEqual(statuses.count('ok'), 4)
            reopened = Store(path); reopened.mailbox = 'new@example.org'
            self.assertEqual(reopened.vt_reserve(now=self.now), 'disabled')
            # Minute limit under concurrent bursts is silent (no operator page).
            self.assertEqual(reopened._rows('SELECT * FROM alerts'), [])
            reopened.vt_cache_put('bad.example', dict(self.fixtures['two'], host='bad.example'), now=self.now, ttl=vt.HOST_TTL)
            reopened.close()
            reopened = Store(path); reopened.mailbox = 'new@example.org'
            self.assertEqual(reopened.vt_cached('bad.example', now=self.now)['malicious'], 2)
            reopened.close()

    def test_real_process_uid_unknown_and_human_trusted_same_malicious_link(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        from gap_fixtures import config, Box, FrozenBaseline
        from dokimasia import main
        model = classify.Verdict(verdict='safe', confidence=.9, category='notification', reasons=['TEST model safe'])
        for trusted in (False, True):
            s = Store(':memory:'); cfg = config(); s.mailbox = cfg.imap.mailbox
            s.set_uidvalidity(cfg.imap.mailbox, 1)
            box = Box(mail().as_bytes(), history=40)
            rel = {'kind': 'vertrouwd', 'kind_source': 'human'} if trusted else {}
            base = FrozenBaseline(rel)
            with patch.dict('os.environ', {'VIRUSTOTAL_API_KEY': 'TEST_KEY'}), patch.object(vt, 'fetch', side_effect=lambda h, k: dict(status='ok', host=h, malicious=20, total=90)), patch.object(classify, 'call', return_value=model), patch.object(classify, 'api_key_from_env', return_value='TEST'), contextlib.redirect_stdout(io.StringIO()):
                main.process_uid(cfg, s, box, 1, dry_run=False, baseline=base)
            evidence = json.loads(s._rows('SELECT decision_evidence FROM mail')[0]['decision_evidence'])
            self.assertEqual(evidence['floor'], 'safe' if trusted else 'suspicious')
            self.assertEqual(evidence['hard'], not trusted)
            self.assertTrue(any(h.startswith('virustotal:') for h in evidence['vt_context' if trusted else 'hard_hits']))
            self.assertFalse(any(c[0] in ('COPY', 'GUARDED_EXPUNGE') for c in box.calls))
            s.close()

    def test_disabled_without_key_no_network_no_store(self):
        with patch.object(vt, 'fetch') as fetch:
            self.assertEqual(vt.lookup(mail(), None, api_key=''), [])
        fetch.assert_not_called()

    def test_alert_has_explicit_vt_line_even_model_agrees(self):
        sig = self.sig([dict(status='ok', host='bad.example', malicious=20, total=90)])
        verdict = classify.Verdict(verdict='suspicious', reasons=['model says suspicious'])
        decision = policy.decide(verdict, sig)
        text = actions.alert_text(decision=decision, facts=dict(sig['facts'], subject='Doc'),
                                  verdict=verdict, done={}, folder='AI Reviewed', signals=sig)
        self.assertIn('🦠 virustotal: bad.example 20/90 malicious', text)

    def test_low_count_is_visible_in_alert_but_not_in_model_prompt(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        from gap_fixtures import config, Box, FrozenBaseline
        from dokimasia import main
        cfg = config()
        self.s.mailbox = cfg.imap.mailbox
        self.s.set_uidvalidity(cfg.imap.mailbox, 1)
        box = Box(mail().as_bytes(), history=40)
        result = dict(status='ok', host='bad.example', malicious=2, total=92)
        verdict = classify.Verdict(verdict='suspicious', reasons=['TEST independent reason'])
        with patch.object(vt, 'lookup', return_value=[result]), patch.object(classify, 'call', return_value=verdict) as model, patch.object(classify, 'api_key_from_env', return_value='TEST'), contextlib.redirect_stdout(io.StringIO()):
            main.process_uid(cfg, self.s, box, 1, dry_run=False, baseline=FrozenBaseline({}))
        self.assertNotIn('virustotal:', model.call_args.args[1])
        text, = self.s._rows('SELECT text FROM alerts')
        self.assertIn('VT count below threshold (2/92), not proof', text['text'])

    def test_hard_process_deadline_reaps_stalled_transport(self):
        import subprocess
        import sys
        real_run = subprocess.run
        observed = {}
        def stall(args, **kwargs):
            self.assertNotIn('TEST_SECRET_KEY', repr(args))
            self.assertNotIn('TEST_SECRET_KEY', repr(kwargs['env']))
            observed['timeout'] = kwargs['timeout']
            # Exercise real subprocess timeout/kill/reap, no actual HTTP/DNS.
            return real_run([sys.executable, '-I', '-c', 'import time; time.sleep(20)'], **kwargs)
        with patch.object(vt.subprocess, 'run', side_effect=stall):
            started = time.monotonic()
            result = vt.fetch('bad.example', 'TEST_SECRET_KEY')
            elapsed = time.monotonic() - started
        self.assertEqual(result['status'], 'timeout')
        self.assertEqual(observed['timeout'], 1.8)
        self.assertLess(elapsed, 2.4)

    def test_busy_transport_does_not_consume_quota(self):
        with patch.object(vt, '_SLOTS') as slots, patch.object(self.s, 'vt_reserve') as reserve:
            slots.acquire.return_value = False
            rows = vt.lookup(mail(), self.s, api_key='TEST_KEY', now=self.now)
        self.assertEqual(rows[0]['status'], 'busy')
        reserve.assert_not_called()
        self.assertEqual(self.s._rows('SELECT * FROM vt_counts'), [])

    def test_late_quota_disables_before_next_host_lookup(self):
        with patch.object(vt, 'fetch', side_effect=lambda h, k: (time.sleep(.06) or {'host': h, 'status': 'quota'})), patch.object(vt, 'TIMEOUT', .01):
            first = vt.lookup(mail(), self.s, api_key='TEST', now=self.now)
            self.assertEqual(first[0]['status'], 'timeout')
            time.sleep(.1)
        with patch.object(vt, 'fetch') as fetch:
            next_rows = vt.lookup(mail('https://other.example'), self.s, api_key='TEST', now=self.now+1)
        fetch.assert_not_called()
        self.assertEqual(next_rows[0]['status'], 'disabled')
        self.assertEqual(self.s._rows('SELECT * FROM alerts'), [])

    def test_sustained_outage_circuit_breaker_and_recovery(self):
        # 3 consecutive failures activate 5-min cooldown without alerting yet.
        with patch.object(vt, 'fetch', side_effect=lambda h, k: {'host': h, 'status': 'timeout'}) as fetch:
            vt.lookup(mail('https://f1.example https://f2.example https://f3.example'),
                      self.s, api_key='TEST', now=self.now)
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(self.s._rows('SELECT * FROM alerts'), [])
            # Inside 5-min cooldown: zero outbound fetches.
            rows = vt.lookup(mail('https://f4.example'), self.s, api_key='TEST', now=self.now + 120)
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(rows[0]['status'], 'disabled')
            # After 5m (< 15m): probes once, still < 15m so still no alert.
            vt.lookup(mail('https://f5.example'), self.s, api_key='TEST', now=self.now + 301)
            self.assertEqual(fetch.call_count, 4)
            self.assertEqual(self.s._rows('SELECT * FROM alerts'), [])
            # After >= 15m and >= 5 failures: emits exactly one sustained-outage alert.
            vt.lookup(mail('https://f6.example'), self.s, api_key='TEST', now=self.now + 901)
            self.assertEqual(fetch.call_count, 5)
            alerts = self.s._rows('SELECT * FROM alerts')
            self.assertEqual(len(alerts), 1)
            self.assertIn('sustained outage', alerts[0]['text'])
            # Repeated failures within 6h do not spam additional alerts.
            vt.lookup(mail('https://f7.example'), self.s, api_key='TEST', now=self.now + 1202)
            self.assertEqual(len(self.s._rows('SELECT * FROM alerts')), 1)

        # First successful lookup resets failure streak.
        with patch.object(vt, 'fetch', side_effect=lambda h, k: {'host': h, 'status': 'ok', 'malicious': 0, 'total': 90}):
            ok_rows = vt.lookup(mail('https://recover.example'), self.s, api_key='TEST', now=self.now + 1503)
        self.assertEqual(ok_rows[0]['status'], 'ok')
        self.s.vt_record_outcome('timeout', now=self.now + 1600)
        self.s.vt_record_outcome('timeout', now=self.now + 1601)
        self.assertEqual(self.s.vt_reserve(now=self.now + 1602), 'ok')

    def test_sustained_429_escalates_only_after_window(self):
        self.s.vt_record_outcome('quota', now=self.now)
        self.assertEqual(self.s._rows('SELECT * FROM alerts'), [])
        self.assertEqual(self.s.vt_reserve(now=self.now + 60), 'disabled')
        self.assertEqual(self.s.vt_reserve(now=self.now + 121), 'ok')
        # Second 429 after >= 10 min escalates to 1h pause + 1 ops alert.
        self.s.vt_record_outcome('quota', now=self.now + 601)
        alerts = self.s._rows('SELECT * FROM alerts')
        self.assertEqual(len(alerts), 1)
        self.assertIn('api_429', alerts[0]['text'])
        self.assertEqual(self.s.vt_reserve(now=self.now + 1800), 'disabled')

        # Isolated 429 more than 1h later resets window rather than escalating immediately.
        s2 = Store(':memory:'); s2.mailbox = 'robin@example.com'
        s2.vt_record_outcome('quota', now=self.now)
        s2.vt_record_outcome('quota', now=self.now + 3700)
        self.assertEqual(s2._rows('SELECT * FROM alerts'), [])
        s2.close()

    def test_mailflow_unaffected_during_vt_outage_and_disabled(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        from gap_fixtures import config, Box, FrozenBaseline
        from dokimasia import main
        safe_model = classify.Verdict(verdict='safe', confidence=.95, category='notification', reasons=['TEST safe'])
        phish_model = classify.Verdict(verdict='phishing', confidence=.95, category='bank', reasons=['TEST phish'])

        # 1. Safe mail during live VT timeout outage -> stays safe / none.
        s = Store(':memory:'); cfg = config(); s.mailbox = cfg.imap.mailbox
        s.set_uidvalidity(cfg.imap.mailbox, 1)
        box = Box(mail('https://ordinary.example/doc').as_bytes(), history=40)
        with patch.dict('os.environ', {'VIRUSTOTAL_API_KEY': 'TEST_KEY'}), \
             patch.object(vt, 'fetch', return_value={'host': 'ordinary.example', 'status': 'timeout'}), \
             patch.object(classify, 'call', return_value=safe_model), \
             patch.object(classify, 'api_key_from_env', return_value='TEST'), \
             contextlib.redirect_stdout(io.StringIO()):
            main.process_uid(cfg, s, box, 1, dry_run=False, baseline=FrozenBaseline({}))
        row = s._rows("SELECT verdict, decision_evidence FROM mail WHERE uid=1")[0]
        ev1 = json.loads(row['decision_evidence'])
        self.assertEqual((row['verdict'], ev1['action']), ('safe', 'none'))
        self.assertFalse(any(c[0] in ('COPY', 'GUARDED_EXPUNGE') for c in box.calls))

        # 2. Phishing mail while VT is circuit-broken/disabled -> still quarantined by non-VT rules/LLM.
        s.vt_disable(time.time() + 300, 'outage_cooldown', now=time.time(), notify=False)
        phish_msg = mail('https://evil-login.example/login Please verify your credentials')
        phish_msg['Message-ID'] = '<phish-vt-outage@test.invalid>'
        box2 = Box(phish_msg.as_bytes(), history=10)
        with patch.dict('os.environ', {'VIRUSTOTAL_API_KEY': 'TEST_KEY'}), \
             patch.object(vt, 'fetch') as fetch_mock, \
             patch.object(classify, 'call', return_value=phish_model), \
             patch.object(classify, 'api_key_from_env', return_value='TEST'), \
             contextlib.redirect_stdout(io.StringIO()):
            main.process_uid(cfg, s, box2, 2, dry_run=False, baseline=FrozenBaseline({}))
        fetch_mock.assert_not_called()
        row2 = s._rows("SELECT verdict, decision_evidence FROM mail WHERE uid=2")[0]
        ev2 = json.loads(row2['decision_evidence'])
        self.assertEqual(row2['verdict'], 'phishing')
        self.assertNotEqual(ev2['action'], 'none')
        s.close()

    def test_poll_bound_when_transport_stalls(self):
        release = threading.Event()
        def slow_fetch(h, k):
            release.wait(timeout=1.0)
            return dict(self.fixtures['two'], host=h)
        try:
            with patch.object(vt, 'fetch', side_effect=slow_fetch), patch.object(vt, 'TIMEOUT', .02):
                start = time.monotonic()
                rows = vt.lookup(mail(), self.s, api_key='TEST', now=self.now)
                elapsed = time.monotonic() - start
            self.assertLess(elapsed, .15)
            self.assertEqual(rows[0]['status'], 'timeout')
        finally:
            release.set()
            acquired = 0
            try:
                for _ in range(vt.MAX_HOSTS):
                    if not vt._SLOTS.acquire(timeout=1.0):
                        break
                    acquired += 1
            finally:
                for _ in range(acquired):
                    vt._SLOTS.release()

    def test_a6_twelve_warm_mixed_and_cold_candidates_respect_bounds(self):
        hosts = [f'h{i}.example' for i in range(1, 16)]
        # Warm 12 hosts -> all 12 served from cache with zero live fetches and zero quota spend.
        for h in hosts[:12]:
            self.s.vt_cache_put(h, dict(self.fixtures['zero'], host=h), now=self.now, ttl=vt.HOST_TTL)
        msg12 = mail(' '.join(f'https://{h}/p?secret=tok' for h in hosts[:12]))
        rows, fetch = self.lookup(msg12, result='zero')
        self.assertEqual(fetch.call_count, 0)
        self.assertEqual(len(rows), 12)
        self.assertTrue(all(r.get('cached') and r['status'] == 'ok' for r in rows))
        self.assertEqual(self.s._rows('SELECT * FROM vt_counts'), [])

        # Mixed 15 hosts: 3 warm + 12 cold -> bounded to 12 candidates, 3 warm + 3 live + 6 live_budget.
        s2 = Store(':memory:')
        s2.mailbox = 'robin@example.com'
        try:
            for h in hosts[:3]:
                s2.vt_cache_put(h, dict(self.fixtures['zero'], host=h), now=self.now, ttl=vt.HOST_TTL)
            msg15 = mail(' '.join(f'https://{h}/x' for h in hosts) + f' https://{hosts[0]}/dup')
            with patch.object(vt, 'fetch', side_effect=lambda h, k: dict(self.fixtures['zero'], host=h)) as fetch2:
                rows2 = vt.lookup(msg15, s2, api_key='TEST_KEY', now=self.now)
            self.assertEqual(len(rows2), 12)
            self.assertEqual(fetch2.call_count, 3)
            self.assertEqual(sum(bool(r.get('cached')) for r in rows2), 3)
            self.assertEqual(sum(r['status'] == 'ok' and not r.get('cached') for r in rows2), 3)
            deferred = [r for r in rows2 if r['status'] == 'unknown' and r.get('reason') == 'live_budget']
            self.assertEqual(len(deferred), 6)
        finally:
            s2.close()

    def test_a6_late_qr_host_not_crowded_out_by_twelve_footer_links(self):
        footers = [f'footer{i}.ordinary.example' for i in range(1, 13)]
        # Warm the first footer so 1 live slot is freed even under follow_up_enabled=False.
        self.s.vt_cache_put(footers[0], dict(self.fixtures['zero'], host=footers[0]),
                            now=self.now, ttl=vt.HOST_TTL)
        msg = mail(' '.join(f'https://{h}/info' for h in footers))
        fetched = []

        def fake(host, key):
            fetched.append(host)
            mal = 20 if host == 'qr-drop.evil.example' else 0
            return {'host': host, 'status': 'ok', 'malicious': mal, 'suspicious': 0, 'total': 90}

        with patch.object(vt, 'fetch', side_effect=fake):
            rows = vt.lookup(
                msg, self.s, api_key='TEST_KEY', now=self.now,
                sender_domain='ordinary.example',
                qr_ocr_att_hosts=('qr-drop.evil.example',),
            )
        by_host = {r['host']: r for r in rows}
        self.assertEqual(len(rows), 12)
        self.assertIn('qr-drop.evil.example', by_host)
        self.assertEqual(by_host['qr-drop.evil.example']['priority'], vt.PRIORITY_QR_OCR_ATT)
        self.assertEqual(by_host['qr-drop.evil.example']['status'], 'ok')
        self.assertEqual(by_host['qr-drop.evil.example']['malicious'], 20)
        self.assertEqual(len(fetched), 3)
        self.assertIn('qr-drop.evil.example', fetched)

    def test_a6_priority_ranking_and_compromised_familiar_first_party_still_caught(self):
        msg = EmailMessage()
        msg['From'] = 'Acme <news@acme.example>'
        msg['Subject'] = 'Notice'
        msg['Authentication-Results'] = 'mail.example.com; dmarc=pass header.from=acme.example'
        msg.set_content(
            '<a href="https://news.r.af.d.sendibt2.com/tr/cl/AAA">https://www.acme.example/home</a> '
            '<a href="https://portal.acme.example/account">Account</a> '
            '<a href="https://novel-saas.example/form">Form</a> '
            '<a href="https://bit.ly/short1">Short</a> '
            '<a href="https://phish-mismatch.example/login">https://www.paypal.com/signin</a>',
            subtype='html',
        )
        # 1. With follow_up_enabled=True, Priority 0 (mismatch), 1 (shortener), 2 (QR) win the 3 live slots,
        #    while sender-own tracker stays Priority 5 (never misclassified as Priority 0 mismatch).
        fetched = []

        def fake(host, key):
            fetched.append(host)
            return dict(self.fixtures['zero'], host=host)

        with patch.object(vt, 'fetch', side_effect=fake):
            rows = vt.lookup(
                msg, self.s, api_key='TEST_KEY', now=self.now,
                sender_domain='acme.example',
                qr_ocr_att_hosts=('qr-only.example',),
                follow_up_enabled=True,
            )
        by_host = {r['host']: r for r in rows}
        self.assertEqual(by_host['phish-mismatch.example']['priority'], vt.PRIORITY_MISMATCH)
        self.assertEqual(by_host['bit.ly']['priority'], vt.PRIORITY_SHORTENER)
        self.assertEqual(by_host['qr-only.example']['priority'], vt.PRIORITY_QR_OCR_ATT)
        self.assertEqual(by_host['novel-saas.example']['priority'], vt.PRIORITY_NOVEL)
        self.assertEqual(by_host['portal.acme.example']['priority'], vt.PRIORITY_FAMILIAR)
        self.assertEqual(by_host['news.r.af.d.sendibt2.com']['priority'], vt.PRIORITY_TRACKER)
        self.assertEqual(set(fetched), {'phish-mismatch.example', 'bit.ly', 'qr-only.example'})
        for deferred_h in ('novel-saas.example', 'portal.acme.example', 'news.r.af.d.sendibt2.com'):
            self.assertEqual(by_host[deferred_h]['status'], 'unknown')
            self.assertEqual(by_host[deferred_h]['reason'], 'live_budget')

        # 2. Compromised familiar first-party site in positions 1..3 is STILL caught under default mode.
        s2 = Store(':memory:')
        s2.mailbox = 'robin@example.com'
        try:
            msg_comp = mail('https://portal.ordinary.example/login https://novel1.example/a '
                            'https://novel2.example/b https://bit.ly/c')
            with patch.object(vt, 'fetch', side_effect=lambda h, k: {
                'host': h, 'status': 'ok',
                'malicious': 25 if h == 'portal.ordinary.example' else 0,
                'suspicious': 0, 'total': 90,
            }) as f2:
                rows_comp = vt.lookup(msg_comp, s2, api_key='TEST_KEY', now=self.now,
                                      sender_domain='ordinary.example')
            self.assertEqual(f2.call_count, 3)
            comp_map = {r['host']: r for r in rows_comp}
            self.assertEqual(comp_map['portal.ordinary.example']['status'], 'ok')
            self.assertEqual(comp_map['portal.ordinary.example']['malicious'], 25)
            self.assertEqual(comp_map['bit.ly']['status'], 'unknown')
            self.assertEqual(comp_map['bit.ly']['reason'], 'live_budget')
        finally:
            s2.close()

    def test_a6_deferred_unknown_never_in_checked_and_enabled_empty_vt_fails_closed(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        from gap_fixtures import config, Box, FrozenBaseline
        from dokimasia import main

        brevo = 'https://news.r.af.d.sendibt2.com/tr/cl/XYZ-123'
        msg = EmailMessage()
        msg['From'] = 'Desk <news@acme-news.org>'
        msg['Subject'] = 'Weekly digest'
        msg['Authentication-Results'] = 'mail.example.com; dmarc=pass header.from=acme-news.org'
        msg['Message-ID'] = '<a6-tracker-mode@acme-news.org>'
        msg.set_content(
            f'<a href="{brevo}">https://www.acme-news.org/home</a> '
            '<a href="https://footer-deferred.example/about">About</a>',
            subtype='html',
        )

        # Deferred host must NEVER enter shape_link_evidence['checked'].
        ev = signals.shape_link_evidence(
            msg,
            [
                {'host': 'news.r.af.d.sendibt2.com', 'status': 'ok', 'malicious': 0, 'suspicious': 0, 'total': 90},
                {'host': 'footer-deferred.example', 'status': 'unknown', 'reason': 'live_budget', 'priority': 3},
            ],
        )
        self.assertIn('news.r.af.d.sendibt2.com', ev['checked'])
        self.assertNotIn('footer-deferred.example', ev['checked'])
        self.assertFalse(ev['incomplete'])

        # Via main.process_uid: enabled VT returning [] (e.g. failed lookup) fails closed on tracker;
        # keyless and dry_run keep v23 non-VT provider suppression.
        safe_model = classify.Verdict(verdict='safe', confidence=0.9, category='notification', reasons=['TEST safe'])
        for label, env_patch, dry_run, expect_floor in (
            ('enabled_empty_fails_closed', {'VIRUSTOTAL_API_KEY': 'TEST_KEY'}, False, 'suspicious'),
            ('keyless_retains_v23', {'VIRUSTOTAL_API_KEY': ''}, False, 'safe'),
            ('dry_run_retains_v23', {'VIRUSTOTAL_API_KEY': 'TEST_KEY'}, True, 'safe'),
        ):
            with self.subTest(label=label):
                s = Store(':memory:')
                cfg = config()
                s.mailbox = cfg.imap.mailbox
                s.set_uidvalidity(cfg.imap.mailbox, 1)
                box = Box(msg.as_bytes(), history=40)
                with patch.dict('os.environ', env_patch), \
                     patch.object(vt, 'lookup', return_value=[]), \
                     patch.object(classify, 'call', return_value=safe_model), \
                     patch.object(classify, 'api_key_from_env', return_value='TEST'), \
                     contextlib.redirect_stdout(io.StringIO()):
                    main.process_uid(cfg, s, box, 1, dry_run=dry_run, baseline=FrozenBaseline({}))
                if not dry_run:
                    row = s._rows('SELECT decision_evidence FROM mail WHERE uid=1')[0]
                    dec_ev = json.loads(row['decision_evidence'])
                    self.assertEqual(dec_ev['floor'], expect_floor)
                s.close()

    def test_pr3_polish_canonical_host_shared_domain_abused_saas_and_key_strip(self):
        # 1. _canonical_host trims whitespace and handles scheme-relative URLs.
        self.assertEqual(vt._canonical_host('  //Sub.Bad.Example/a?b=1  '), 'sub.bad.example')
        self.assertEqual(vt._canonical_host('  HTTPS://Clean.Example.Org/path '), 'clean.example.org')

        # 2. Shared hosting siblings are NOT demoted to familiar, and abused SaaS is NOT demoted to familiar.
        self.assertEqual(
            vt._candidate_priority(
                'tenant-b.github.io',
                mismatch_exact=set(),
                qr_ocr_att_exact=set(),
                sender_reg='github.io',
                familiar_exact={'tenant-a.github.io'},
                familiar_regs={'github.io'},
                tracker_exact=set(),
                tracker_regs=set(),
                from_extra_only=False,
            ),
            vt.PRIORITY_NOVEL,
        )
        self.assertEqual(
            vt._candidate_priority(
                'forms.gle',
                mismatch_exact=set(),
                qr_ocr_att_exact=set(),
                sender_reg='ordinary.example',
                familiar_exact={'forms.gle'},
                familiar_regs={'forms.gle'},
                tracker_exact=set(),
                tracker_regs=set(),
                from_extra_only=False,
            ),
            vt.PRIORITY_NOVEL,
        )

        # 3. Whitespace-only api_key is treated as missing; padded api_key is stripped; warm cache preserves priority.
        self.assertEqual(vt.lookup(mail('https://alpha.example'), self.s, api_key='   \t\n ', now=self.now), [])
        self.s.vt_cache_put(
            'bit.ly',
            {'host': 'bit.ly', 'status': 'ok', 'malicious': 0, 'suspicious': 0, 'total': 90},
            now=self.now,
            ttl=vt.HOST_TTL,
        )
        seen_keys = []

        def fake(host, key):
            seen_keys.append((host, key))
            return dict(self.fixtures['zero'], host=host)

        with patch.object(vt, 'fetch', side_effect=fake):
            rows = vt.lookup(
                mail('https://bit.ly/abc https://fresh.example/x'),
                self.s,
                api_key='  TEST_KEY  ',
                now=self.now,
            )
        self.assertEqual(seen_keys, [('fresh.example', 'TEST_KEY')])
        by_host = {r['host']: r for r in rows}
        self.assertTrue(by_host['bit.ly']['cached'])
        self.assertEqual(by_host['bit.ly']['priority'], vt.PRIORITY_SHORTENER)

    def test_pr3_vt_reserve_background_pacing_foreground_reserve_and_delivery_cap(self):
        t = self.now
        dk = ('robin@example.com', 101, 55)
        # Background call 1 succeeds and starts the 16s pacing timer.
        self.assertEqual(self.s.vt_reserve(now=t, background=True, delivery_key=dk), 'ok')
        # Within 16s, a second background call is paced, while foreground intake is STILL allowed!
        self.assertEqual(self.s.vt_reserve(now=t + 5, background=True, delivery_key=dk), 'paced')
        self.assertEqual(self.s.vt_reserve(now=t + 5, background=False, delivery_key=dk), 'ok')
        # After 16s, background succeeds (now 3 of 4 minute slots used).
        self.assertEqual(self.s.vt_reserve(now=t + 16, background=True, delivery_key=dk), 'ok')
        # At 3/4 used, background MUST preserve >=1 slot for foreground (`reserved`), while foreground takes slot 4!
        self.assertEqual(self.s.vt_reserve(now=t + 33, background=True, delivery_key=dk), 'reserved')
        self.assertEqual(self.s.vt_reserve(now=t + 33, background=False, delivery_key=dk), 'ok')

        # Hard 10-live-request per-delivery cap across immediate + background requests.
        s2 = Store(':memory:')
        s2.mailbox = 'robin@example.com'
        try:
            dk_cap = ('robin@example.com', 101, 77)
            for i in range(10):
                # Space by 61s so rolling minute window never blocks.
                res = s2.vt_reserve(now=t + i * 61, background=(i >= 3), delivery_key=dk_cap)
                self.assertEqual(res, 'ok', f'call {i} should succeed')
            # 11th request for the same delivery hits hard delivery_cap (both background and foreground).
            self.assertEqual(s2.vt_reserve(now=t + 1000, background=True, delivery_key=dk_cap), 'delivery_cap')
            self.assertEqual(s2.vt_reserve(now=t + 1000, background=False, delivery_key=dk_cap), 'delivery_cap')
            # A different delivery still succeeds!
            self.assertEqual(
                s2.vt_reserve(now=t + 1000, background=True, delivery_key=('robin@example.com', 101, 78)),
                'ok',
            )
        finally:
            s2.close()


from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
