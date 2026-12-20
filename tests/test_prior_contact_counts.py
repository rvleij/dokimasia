"""Direction and availability of prior-contact counts in user-facing views."""
import unittest

from dokimasia import actions, i18n, portal_pages
from dokimasia.classify import Verdict
from dokimasia.policy import Decision
from tests.instance_fixture import module_hooks

setUpModule, tearDownModule = module_hooks()


def _alert(signals, *, language='en', **legacy):
    return actions.alert_text(
        decision=Decision('flag_only', kind='review', colour='yellow', level=1),
        facts=dict(subject='Synthetic message', from_addr='sender@example.org',
                   registrable_domain='example.org', **legacy),
        verdict=Verdict('review'), done={}, folder='INBOX', signals=signals, lang=language,
    )


class PriorContactCountsTest(unittest.TestCase):
    def test_outbound_only_counts_are_visible_in_alert_and_contact_views(self):
        cases = {
            'en': '0 received · 1 sent',
            'nl': '0 ontvangen · 1 verstuurd',
            'de': '0 empfangen · 1 gesendet',
        }
        mail = {
            'mailbox': 'robin@example.com', 'first_seen': 1796810000,
            'identity_profile': {'in_n': 0, 'out_n': 1, 'maturity_tier': 'outbound_only'},
        }
        learning = {'contacts': [
            {'mailbox': 'robin@example.com', 'addr': 'sender@example.org', 'maturity_tier': 'outbound_only',
             'cig_in_n': 0, 'cig_out_n': 1},
        ]}
        for language, counts in cases.items():
            with self.subTest(language=language), i18n.use_language(language):
                notice = _alert({'history_hits': 0, 'sent_to': 1}, language=language)
                self.assertIn(counts, notice)
                self.assertIn(counts, portal_pages.mail_detail(mail, ['robin'], ''))
                self.assertIn(counts, portal_pages.learning(learning, ['robin'], ''))

    def test_legacy_or_missing_counts_do_not_imply_zero(self):
        incoming_only = _alert({'history_hits': 4})
        self.assertIn('prior contact: 4 received', incoming_only)
        self.assertNotIn('0 sent', incoming_only)

        partial = _alert({}, sent_to=1)
        self.assertIn('prior contact: 1 sent', partial)
        self.assertNotIn('0 received', partial)

        missing = _alert({})
        self.assertIn('domain `example.org`', missing)
        self.assertNotIn('prior contact', missing)

    def test_live_signal_counts_take_precedence_and_zero_is_visible(self):
        notice = _alert({'history_hits': 0, 'sent_to': 0}, history_hits=4, sent_to=5)
        self.assertIn('prior contact: 0 received · 0 sent', notice)
