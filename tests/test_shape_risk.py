import json
import pathlib
import sys
import tempfile
import unittest
from email.message import EmailMessage
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gap_fixtures import FrozenBaseline, config, run
from dokimasia import classify, virustotal
from tests._fake_store import Store


def vt(host, **kwargs):
    return dict(dict(host=host, status='ok', malicious=0, suspicious=0, total=92), **kwargs)


def model(**kwargs):
    asks = dict(payment=False, credentials=False, personal_data=False, attachment_open=False)
    return classify.parse_response(json.dumps(dict(verdict='safe', confidence=.97,
                                                  category='newsletter', asks_for=dict(asks, **kwargs))))


def message(uid, body='', sender='newsletter@example.org', attachment=False, html=False):
    msg = EmailMessage()
    msg['From'] = sender
    msg['Subject'] = 'November newsletter'
    msg['List-Id'] = '<news.example.org>'
    msg['Message-ID'] = f'<shape-{uid}@example.org>'
    msg['Authentication-Results'] = 'mail.example.com; dmarc=pass; dkim=pass; spf=pass'
    msg.set_content(body, subtype='html' if html else 'plain')
    if attachment:
        msg.add_attachment(b'test', maintype='application', subtype='pdf', filename='test.pdf')
    return msg.as_bytes()


class ShapeRisk(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(str(pathlib.Path(tmp.name) / 'shape.db'))
        self.addCleanup(self.store.close)
        self.rel: dict = dict(in_n=2, out_n=0, kind='nieuwsbrief', dev_kinds=['nieuwe_vorm'],
                        shapes_top=[('nieuwsbrief/marketing|a0l0|txt|in', 2)])

    def project(self, body='', checks=(), uid=1, verdict=None, mailbox='partner@example.com', **kw) -> dict:
        with patch.object(virustotal, 'lookup', return_value=list(checks)):
            out = run(self.store, config(mailbox), message(uid, body, **kw), uid=uid,
                      baseline=FrozenBaseline(self.rel), verdict=verdict or model())
        ev = self.store.db.execute('SELECT decision_evidence FROM mail WHERE mailbox=? AND uid=?',
                                   (mailbox, uid)).fetchone()[0]
        out['evidence'] = json.loads(ev)
        out['cards'] = self.store.db.execute('SELECT count(*) FROM alerts').fetchone()[0]
        return out

    def assert_mark(self, out):
        ev = out['evidence']
        self.assertEqual((ev['effective_level'], ev['floor'], ev['action'], out['cards']),
                         (0, 'safe', 'flag_only', 0))
        self.assertIn(('FLAG', 1, '$MailFlagBit2'), out['imap'])
        self.assertTrue(ev['result']['in_place'])
        self.assertFalse(ev['result']['copied'] or ev['result']['moved'])

    def assert_review(self, out):
        self.assertEqual((out['evidence']['floor'], out['evidence']['effective_level'], out['cards']),
                         ('review', 1, 1))

    def test_first_party(self):
        self.assert_mark(self.project('See https://news.example.org/story', [vt('news.example.org')]))

    def test_template_only(self):
        self.assert_mark(self.project('<h1>November</h1><p>New template</p>', html=True))

    def test_new_external_domain_even_if_vt_clean(self):
        self.assert_review(self.project('See https://other.example.net/news', [vt('other.example.net')]))

    def test_new_attachment(self):
        self.assert_review(self.project('See below', attachment=True))

    def test_payment_request(self):
        self.assert_review(self.project('Please pay now.', verdict=model(payment=True)))

    def test_login_request(self):
        self.assert_review(self.project('Please log in.', verdict=model(credentials=True)))

    def test_data_request(self):
        self.assert_review(self.project('Please supply your address.', verdict=model(personal_data=True)))

    def test_vt_missing(self):
        self.assert_review(self.project('See https://news.example.org/story'))

    def test_vt_timeout(self):
        self.assert_review(self.project('See https://news.example.org/story', [vt('news.example.org', status='timeout')]))

    def test_vt_hit_below_hard_threshold(self):
        self.assert_review(self.project('See https://news.example.org/story', [vt('news.example.org', malicious=1)]))

    def test_shortener(self):
        self.assert_review(self.project('See https://bit.ly/story', [vt('bit.ly')]))

    def test_non_legacy_html_link_is_not_invisible(self):
        self.assert_review(self.project('<a href=//other.example.net/foo>News</a>', html=True))

    def test_old_clean_link_same_sender(self):
        self.rel['dev_kinds'] = []
        self.project('https://cdn.example.net/one', [vt('cdn.example.net')], uid=2)
        self.rel['dev_kinds'] = ['nieuwe_vorm']
        self.assert_mark(self.project('https://info.example.net/two', [vt('info.example.net')]))

    def test_known_third_party_redirect_stays_review(self):
        self.rel['dev_kinds'] = []
        self.project('https://cdn.example.net/one', [vt('cdn.example.net')], uid=2)
        self.rel['dev_kinds'] = ['nieuwe_vorm']
        self.assert_review(self.project('https://cdn.example.net/?next=https://example.org/news',
                                        [vt('cdn.example.net'), vt('example.org')]))

    def test_history_not_shared_with_other_mailbox_or_sender(self):
        self.rel['dev_kinds'] = []
        self.project('https://cdn.example.net/one', [vt('cdn.example.net')], uid=3, mailbox='other@example.com')
        self.project('https://cdn.example.net/one', [vt('cdn.example.net')], uid=2, sender='other@example.org')
        self.rel['dev_kinds'] = ['nieuwe_vorm']
        self.assert_review(self.project('https://cdn.example.net/two', [vt('cdn.example.net')]))

    def test_private_psl_does_not_merge_unrelated_tenants(self):
        self.assert_review(self.project('https://other.github.io/one', [vt('other.github.io')],
                                        sender='news@ours.github.io'))

    def test_hard_never_changes(self):
        out = self.project('<a href="https://evil.example.net/login">https://other-site.example</a>', html=True)
        self.assertEqual((out['evidence']['effective_level'], out['cards']), (2, 1))
        self.assertTrue(out['evidence']['hard'])
        self.assertEqual(out['evidence']['hard_hits'], ['linktekst other-site.example -> evil.example.net'])

    def test_other_dev_keeps_floor(self):
        self.rel['dev_kinds'].append('intentie_verschuiving')
        out = self.project()
        self.assert_review(out)
        self.assertEqual(out['evidence']['raises'][0]['hits'], ['intentie nieuw voor deze afzender'])

    def test_missing_model_request_field_retains_review(self):
        missing = classify.parse_response('{"verdict":"safe","category":"newsletter","confidence":0.97}')
        self.assert_review(self.project(verdict=missing))
