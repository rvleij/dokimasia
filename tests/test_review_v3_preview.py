"""Contract matrix with synthetic, independently checked preview expectations."""
import unittest

from dokimasia import review_feedback as review

PROFILE = dict(version=1, pattern_key='a'*64, isolated=True, shape='shape', coarse='coarse',
               reply='', auth=['pass']*3, links=[], attachment=False, payment=False,
               asks=[], model='safe', category='benign', codes=[], veto=False)


class ReviewV3Preview(unittest.TestCase):
    def test_matrix(self):
        learned = ('learned', '')
        for profile, protected, expected in (
            (None, False, [('not_eligible', 'profile_missing')]*2),
            (None, True, [('not_eligible', 'protected_contact')]*2),
            (dict(PROFILE, version=True), False, [('not_eligible', 'profile_missing')]*2),
            (dict(PROFILE, version=1.0), False, [('not_eligible', 'profile_missing')]*2),
            (dict(PROFILE, links=None), False, [('not_eligible', 'profile_missing')]*2),
            (dict(PROFILE, veto=True), False, [('not_eligible', 'hard_veto')]*2),
            (dict(PROFILE, isolated=False), False, [learned, ('not_eligible', 'not_isolated')]),
            (PROFILE, False, [learned]*2),
        ):
            with self.subTest(profile=profile, protected=protected):
                effects = review.preview(dict(sender='fixture@example.test', mailbox='example'),
                                         dict(profile=profile, protected=protected))
                self.assertEqual(list(effects), ['review_spam', 'review_valid', 'review_self'])
                self.assertEqual([(e['outcome'], e['reason']) for e in effects.values()],
                                 expected + [('no_learning', '')])
                from dokimasia import i18n
                no_mail = 'This email and existing flags remain unchanged. No sender block, no Junk move, and no rspamd training.'
                valid_tail = i18n.t('review.valid_effect')
                for choice, effect in effects.items():
                    expected_tail = valid_tail if choice == 'review_valid' else no_mail
                    self.assertTrue(effect['text'].endswith(expected_tail), (choice, effect['text']))
                    self.assertEqual('— remember this pattern' in effect['label'], effect['outcome'] == 'learned')
        from dokimasia import i18n
        with i18n.use_language('nl'):
            nl_effects = review.preview(dict(sender='fixture@example.test', mailbox='example'),
                                        dict(profile=PROFILE, protected=False))
            self.assertIn('— onthoud dit patroon', nl_effects['review_spam']['label'])
            self.assertTrue(nl_effects['review_self']['text'].endswith(review.NO_MAIL_EFFECT))
            self.assertTrue(nl_effects['review_valid']['text'].endswith(i18n.t('review.valid_effect')))

    def test_v4_spam_effect_is_not_conditioned_on_learning(self):
        from dokimasia import i18n
        decision = dict(sender='fixture@example.test', mailbox='example', answer_contract=review.REVIEW_V4)
        no_mail = 'This email and existing flags remain unchanged. No sender block, no Junk move, and no rspamd training.'
        valid_tail = i18n.t('review.valid_effect')
        spam_move = i18n.t('review.spam_move')
        for profile, protected, outcome in ((PROFILE, False, 'learned'), (None, False, 'not_eligible'),
                (dict(PROFILE,veto=True), False, 'not_eligible'), (PROFILE, True, 'not_eligible')):
            effects = review.preview(dict(decision, manual_source={'labelled': protected}),
                                     dict(profile=profile, protected=protected))
            self.assertEqual(list(effects), ['review_spam','review_valid','review_self'])
            self.assertEqual(effects['review_spam']['outcome'], outcome)
            self.assertEqual(effects['review_spam']['label'], 'This is spam')
            self.assertTrue(effects['review_spam']['text'].startswith(spam_move))
            self.assertNotIn(no_mail, effects['review_spam']['text'])
            self.assertTrue(effects['review_self']['text'].endswith(no_mail))
            self.assertTrue(effects['review_valid']['text'].endswith(valid_tail))
        self.assertNotIn('review_spam', review.preview(decision, {'profile': PROFILE}))

    def test_intent_shift_hit_maps_to_intent_review_and_triggers_relation_delta(self):
        from email.message import EmailMessage
        from dokimasia import classify, features, i18n, signals
        msg = EmailMessage()
        msg['From'] = 'Leverancier <factuur@example.nl>'
        msg['Subject'] = 'Factuur maart'
        msg['Authentication-Results'] = 'mail.example.com; spf=pass; dkim=pass; dmarc=pass'
        msg.set_content('Uw factuur staat klaar.\n')
        facts = features.sender_facts(msg)
        verdict = classify.Verdict(verdict='safe', confidence=0.95, category='benign',
                                   asks_for={k: False for k in signals.SHAPE_REQUESTS},
                                   shape_requests_complete=True)
        base_sig = {'hits': [], 'covered': [], 'hard_hits': [], 'hard': False}
        shift_sig = {'hits': [signals.DEV_TEXTS['intentie_verschuiving']],
                     'covered': [], 'hard_hits': [], 'hard': False}
        base_profile = review.profile_for(msg, facts, base_sig, verdict, {}, [], [], 'mail.example.com', 25)
        shift_profile = review.profile_for(msg, facts, shift_sig, verdict, {}, [], [], 'mail.example.com', 25)
        self.assertIsNotNone(base_profile)
        self.assertIsNotNone(shift_profile)
        self.assertNotIn('intent:review', base_profile['codes'])
        self.assertIn('intent:review', shift_profile['codes'])
        rule = {'choice': 'review_valid_learn', 'comparison': review._comparison(base_profile)}
        matched, changes = review.relation_to(rule, shift_profile)
        self.assertIsNone(matched)
        self.assertIn('threat signal', changes)
        with i18n.use_language('nl'):
            _, nl_changes = review.relation_to(rule, shift_profile)
        self.assertIn('dreigingscode', nl_changes)
