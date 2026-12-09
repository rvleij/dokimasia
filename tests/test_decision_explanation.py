import unittest
from datetime import datetime, timezone
from email.message import EmailMessage
from html import escape
from types import SimpleNamespace

from dokimasia import actions, decision_notices, decision_pages, i18n, policy, signals

TITLE = 'Rule raised the verdict'


class Explanation(unittest.TestCase):
    def render(self, sig):
        verdict = SimpleNamespace(verdict='safe', category='newsletter', confidence=.97, reasons=[],
                                  asks_for=dict(payment=False, credentials=False, personal_data=False,
                                                attachment_open=False))
        d = dict(id=1, kind='mail', status='open', source_version=1, mailbox='robin@example.com',
                 sender='test@example.net', subject='Test', expired=False, source_current=True,
                 deadline=datetime.now(timezone.utc), report=None, evidence=sig, model_verdict='safe',
                 category='newsletter', decision_evidence=sig, notice_sender='Test')
        alert = actions.alert_text(decision=policy.decide(verdict, sig), facts=dict(sig['facts'], subject='Test'),
                                   verdict=verdict, done={}, folder='review', signals=sig)
        return alert, decision_pages.detail(d, may_answer=True), decision_notices.render('mail', [d], 1)

    def mail(self):
        msg = EmailMessage()
        msg['From'] = 'newsletter@example.net'
        msg['To'] = 'recipient@example.org'
        msg['Subject'] = 'Example newsletter'
        msg['List-Id'] = '<list.example.net>'
        msg.set_content('Example')
        msg.add_alternative('<a href="https://info.example.net/">lees verder</a>', subtype='html')
        return msg

    def test_two_raising_devs_render_all_reasons(self):
        sig = signals.rule_signals(self.mail(), history_hits=2, authserv='mail.example.org',
                                   dev=('nieuwe_vorm', 'intentie_verschuiving'),
                                   relation=dict(kind='nieuwsbrief', in_n=2, out_n=0, reply_rate=0,
                                                 shapes_top=[('kennisgeving|a0l0|txt|in', 2)]))
        reasons = [reason for event in sig['raises'] for reason in event['reasons']]
        self.assertEqual(len(reasons), 2)
        self.assertIn('info.example.net', reasons[0])
        self.assertIn('2×', reasons[0])
        self.assertIn('eerder onder meer: kennisgeving', reasons[1])
        alert, page, dm = self.render(sig)
        for output in (alert, page, dm):
            self.assertIn(TITLE, output)
            self.assertNotIn('antwoordt 0%', output)
            self.assertIn('first time this message format was seen from this sender', output)
            self.assertIn('message intent is new for this sender', output)
        self.assertIn('info.example.net', page.split('</section>')[0])
        self.assertIn('info[.]example[.]net', dm)
        self.assertNotIn('bekend: 2 in', alert.split('Risk check')[0])
        self.assertIn('Context:\n', alert)
        self.assertIn('<summary>Context</summary>', page)
        with i18n.use_language('nl'):
            alert_nl, page_nl, dm_nl = self.render(sig)
            for output in (alert_nl, page_nl, dm_nl):
                self.assertIn('Regel tilde het oordeel op', output)
            for reason in reasons:
                self.assertIn('• ' + reason, alert_nl.split('Risicocheck')[0])
                self.assertIn('<li>' + escape(reason) + '</li>', page_nl.split('</section>')[0])
                self.assertIn(reason.replace('info.example.net', 'info[.]example[.]net'), dm_nl)
        with i18n.use_language('de'):
            alert_de, page_de, dm_de = self.render(sig)
            for output in (alert_de, page_de, dm_de):
                self.assertIn('Regel hat das Urteil erhöht', output)
                self.assertIn('erstmals bei diesem Absender gesehen', output)
            self.assertIn('<summary>Kontext</summary>', page_de)

    def test_two_sequential_transitions_and_nonraising_hit(self):
        msg = self.mail()
        msg['Reply-To'] = 'reply@gmail.com'
        sig = signals.rule_signals(msg, authserv='mail.example.org',
                                   thread_level=3, payment={'changed': True, 'explanation': 'ander rekeningnummer'})
        self.assertEqual([(e['before'], e['floor']) for e in sig['raises']],
                         [('safe', 'review'), ('review', 'suspicious')])
        alert, page, dm = self.render(sig)
        for output in (alert, page, dm):
            self.assertIn('Reply-To uses a freemail address, different from From', output)
            self.assertIn('an earlier email in this thread was already flagged', output)
            self.assertNotIn('ander rekeningnummer', output.split('Risk check')[0])
        with i18n.use_language('nl'):
            alert_nl, page_nl, dm_nl = self.render(sig)
            for output in (alert_nl, page_nl, dm_nl):
                for event in sig['raises']:
                    self.assertIn(event['reasons'][0], output)
                self.assertNotIn('ander rekeningnummer', output.split('Risicocheck')[0])

    def test_no_raise_does_not_invent_one(self):
        sig = signals.rule_signals(self.mail(), authserv='mail.example.org')
        self.assertEqual(sig['raises'], [])
        for output in self.render(sig):
            self.assertNotIn(TITLE, output)

    def test_legacy_list_header_is_not_link_history(self):
        e = dict(floor='review', hits=['bekend: 2 in / 0 uit, antwoordt 0% van de tijd',
                 'vormen eerder van deze afzender: nieuwsbrief/marketing|a0l0|txt|in (2x)',
                 'eerste keer deze vorm bij deze afzender'],
                 campaign_metadata={'shape': 'v1:a0:l1:r0'}, virustotal=[{'host': 'info.example.net'}])
        row = dict(mailbox='robin@example.com', notice_sender='Test',
                   subject='Nieuwe nieuwsbrief', model_verdict='safe', category='newsletter', decision_evidence=e)
        dm = decision_notices.render('mail', [row], 1)
        self.assertIn('mailing-list header', dm)
        self.assertIn('info[.]example[.]net', dm)
        self.assertIn('prior link domains not recorded', dm)
        self.assertNotIn('replies 0%', dm)
        with i18n.use_language('nl'):
            dm_nl = decision_notices.render('mail', [row], 1)
            self.assertIn('mailinglijstkenmerk', dm_nl)
            self.assertIn('info[.]example[.]net', dm_nl)
            self.assertIn('eerdere linkdomeinen niet vastgelegd', dm_nl)
            self.assertNotIn('antwoordt 0%', dm_nl)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
