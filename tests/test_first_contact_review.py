import dataclasses
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gap_fixtures import FrozenBaseline, NEW_IBAN, config, invoice, run
from dokimasia import escalation, features, signals
from dokimasia.classify import Verdict
from tests._fake_store import Store


def parcel(body='Robin, uw pakket is onderweg. Volg het via https://parcel.example/track.'):
    return ('From: Parcels <noreply@parcel.example>\nTo: Robin <robin@example.com>\n'
            'Subject: Pakket onderweg\nMessage-ID: <parcel@test>\n'
            'Authentication-Results: mail.example.com; spf=pass; dkim=pass; dmarc=pass\n'
            'X-Spamd-Result: default: False [-0.64 / 8.00]; DMARC_POLICY_ALLOW(-0.5)\n\n'
            + body).encode()


class FirstContactReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(str(pathlib.Path(tmp.name) / 'first-contact.db'))
        self.addCleanup(self.store.close)
        self.cfg = config()

    def safe(self, **changes):
        return dataclasses.replace(Verdict('safe', .92, 'notification'), **changes)

    def test_first_contact_parcel_is_not_flagged(self):
        out = run(self.store, self.cfg, parcel(), history=0, verdict=self.safe())
        self.assertEqual(out['action'], 'none')
        self.assertEqual(out['signals']['floor'], 'safe')
        self.assertTrue(out['signals']['first_contact'])
        self.assertIn('eerste contact, geen verder signaal', out['journal'])
        self.assertFalse(any(call[0] in ('FLAG', 'COPY', 'GUARDED_EXPUNGE') for call in out['imap']))
        self.assertFalse(self.store.pending_escalations())

    def test_first_contact_generic_question_cannot_flag_via_tier3(self):
        out = run(self.store, self.cfg, parcel('Robin, hoe gaat het?'), history=0,
                  verdict=self.safe(category='personal'))
        self.assertEqual(out['action'], 'none')
        self.assertEqual((out['contact']['kind'], out['contact']['weight']), ('C', 'review'))
        self.assertFalse(self.store.pending_escalations())

    def test_payment_intent_preserves_floor_at_high_confidence(self):
        out = run(self.store, self.cfg, parcel('Robin, betaal via https://parcel.example/pay.'),
                  history=0, verdict=self.safe(asks_for={'payment': True}))
        self.assertEqual(out['action'], 'flag_only')
        self.assertIn('vraagt om: betaling', out['signals']['hits'])
        self.assertNotIn('eerste contact vanaf dit adres', out['signals']['hits'])

    def test_model_review_explicitly_based_only_on_novelty_cannot_flag(self):
        out = run(self.store, self.cfg, parcel(), history=0,
                  verdict=self.safe(verdict='review', novelty_only=True))
        self.assertEqual(out['action'], 'none')

    def test_model_review_with_independent_evidence_retains_route(self):
        out = run(self.store, self.cfg, parcel(), history=0, verdict=self.safe(verdict='review'))
        self.assertEqual(out['action'], 'flag_only')
        out_phish = run(
            self.store, self.cfg,
            parcel().replace(b'<parcel@test>', b'<parcel-phish@test>'),
            uid=2, history=0, verdict=self.safe(verdict='phishing'),
        )
        self.assertEqual(out_phish['action'], 'flag_and_move')

    def test_low_confidence_and_unknown_category_each_keep_review(self):
        for uid, verdict in enumerate((self.safe(confidence=.59), self.safe(category='other')), 1):
            with self.subTest(verdict=verdict):
                raw = parcel().replace(b'<parcel@test>', f'<uncertain-{uid}@test>'.encode())
                out = run(self.store, self.cfg, raw, uid=uid, history=0, verdict=verdict)
                self.assertEqual(out['action'], 'flag_only')
                self.assertTrue(any(h.startswith('te weinig data:') for h in out['signals']['hits']))

    def test_hard_link_keeps_full_severity(self):
        raw = parcel().replace(b'\n\n', b'\nContent-Type: text/html\n\n', 1).replace(
            b'https://parcel.example/track.', b'<a href="https://unrelated.example/">https://parcel.example/</a>')
        out = run(self.store, self.cfg, raw, history=0, verdict=self.safe())
        self.assertEqual(out['action'], 'flag_only')
        self.assertEqual(out['signals']['floor'], 'suspicious')
        self.assertTrue(out['signals']['hard'])
        self.assertEqual((out['contact']['kind'], out['contact']['weight']), ('B', 'small'))

    def test_same_mail_with_five_prior_messages_keeps_level_route_and_flag_reason(self):
        hard_link = parcel().replace(b'\n\n', b'\nContent-Type: text/html\n\n', 1).replace(
            b'https://parcel.example/track.', b'<a href="https://unrelated.example/">https://parcel.example/</a>')
        text_only = parcel('Robin, open de bijlage.')
        attachment = text_only.replace(
            b'\n\n', b'\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=TEST\n'
            b'\n--TEST\nContent-Type: text/plain\n\n', 1) + (
            b'\n--TEST\nContent-Type: application/octet-stream\n'
            b'Content-Disposition: attachment; filename="dummy.exe"\n\n'
            b'Plain fixture text; not an executable.\n--TEST--\n')
        cases = (
            ('A', 'none', 0, parcel('Uw pakket is onderweg.'), self.safe(), {}),
            ('A', 'none', 0, parcel(), self.safe(verdict='review', novelty_only=True), {}),
            ('A', 'none', 0, parcel(), self.safe(), {'virustotal': [dict(
                host='parcel.example', status='ok', malicious=2, total=92)]}),
            ('B', 'small', 2, hard_link, self.safe(reasons=['Normale pakketmelding']), {}),
            ('B', 'small', 2, hard_link, self.safe(verdict='review', novelty_only=True), {}),
            ('C', 'review', 0, parcel('Robin, wil je kennismaken?'), self.safe(category='personal'), {}),
            ('C', 'review', 1, parcel('Robin, wil je kennismaken?'), self.safe(
                category='personal', verdict='review', reasons=['Verzoek om op ander kanaal te reageren']), {}),
            ('C', 'review', 1, attachment, self.safe(
                category='personal', asks_for={'attachment_open': True}), {}),
            ('C', 'review', 0, text_only, self.safe(
                category='personal', asks_for={'attachment_open': True}), {}),
            ('D', 'none', 1, parcel(), self.safe(asks_for={'credentials': True}), {}),
            ('D', 'none', 1, parcel(), self.safe(), {'payment': dict(changed=True, explanation='Nieuw IBAN')}),
            ('E', 'none', 1, parcel(), self.safe(confidence=.59), {}),
            ('E', 'none', 1, parcel(), self.safe(category='unknown'), {}),
            ('A', 'none', 1, parcel(), self.safe(), {'thread_level': 1}),
        )
        for kind, weight, level, raw, verdict, options in cases:
            with self.subTest(kind=kind, level=level, verdict=verdict):
                msg = features.parse_message(raw)
                body = features.body_text(msg, 2000)
                answers = []
                for history in (0, 5):
                    sig = signals.rule_signals(msg, history_hits=history,
                                               relation=dict(in_n=history, out_n=0), **options)
                    score, _ = escalation.personal_signals(facts=sig['facts'], body=body,
                                                            first_name='Robin', employers=())
                    contact = escalation.assess_contact(
                        signals=sig, verdict=verdict, body=body, links=features.extract_links(msg, 25),
                        attachments=features.attachments_summary(msg), personal_score=score)
                    self.assertEqual((contact['kind'], contact['weight'], contact['first_contact']),
                                     (kind, weight if history == 0 else 'none', history == 0))
                    if kind == 'E':
                        self.assertTrue(contact['research_candidate'])
                    _, decision = escalation.contact_decision(verdict, sig, contact)
                    self.assertEqual(decision.level, level)
                    if verdict.asks_for.get('attachment_open'):
                        self.assertEqual(verdict.asks_for, {'attachment_open': True})
                        if raw == attachment:
                            self.assertIn('risicobijlage dummy.exe', sig['hits'])
                            self.assertIn('risicobijlage dummy.exe', decision.reasons)
                        else:
                            self.assertFalse(any('risicobijlage' in h for h in sig['hits']))
                            self.assertEqual(decision.action, 'none')
                    answers.append(decision)
                new, known = answers
                self.assertEqual((new.level, new.action, new.route), (known.level, known.action, known.route))
                if level:
                    self.assertTrue(set(new.reasons) & set(known.reasons), (new.reasons, known.reasons))
                    self.assertFalse(any('eerste contact' in reason for reason in new.reasons))

    def test_known_supplier_changed_iban_escalates_even_when_model_safe(self):
        from gap_fixtures import OLD_IBAN, SENDER
        self.store.mailbox = self.cfg.imap.mailbox
        self.store.verify_payment_anchor(SENDER, OLD_IBAN, verified_by='TEST verified independently',
                                         source_message_id='<verified-fixture@test>')
        out = run(self.store, self.cfg, invoice(NEW_IBAN), history=40,
                  baseline=FrozenBaseline(dict(kind='leverancier', in_n=40, out_n=2)),
                  verdict=self.safe(category='bill'))
        self.assertEqual(out['action'], 'flag_only')
        self.assertTrue(out['signals']['payment']['changed'])
        self.assertEqual(len(self.store.pending_escalations()), 0)
        self.assertEqual(len(self.store.pending_alerts()), 1)
        self.assertIn('ESCALATE', out['journal'])
