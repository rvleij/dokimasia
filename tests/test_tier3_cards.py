"""Offline PG-boundary tests; no database, network or profile is accessed."""
import importlib
import json
import unittest
from unittest.mock import MagicMock, patch

from dokimasia import cards

SECRET = b'TEST-only-tier3-secret'
NOW = 1800000000
ROW = dict(id=17, mailbox='TEST@test', from_addr='sender@example.org',
           message_id='<TEST@msg>', subject='TEST subject', campaign='TEST campaign',
           status='investigated', dossier=None)


class Tier3CardsTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('dokimasia.tier3_cards')
        except ModuleNotFoundError:
            self.api = None
        self.assertTrue(callable(getattr(self.api, 'mint_question', None)),
                        'tier3 mint_question API missing')
        assert self.api is not None
        self.conn = MagicMock()
        self.conn.autocommit = False
        self.cur = self.conn.cursor.return_value.__enter__.return_value
        self.registry = None
        self.used = False
        self.calls = []
        self.protected = False
        self.fail_outbox = False
        self.cur.execute.side_effect = self.execute

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        value = None
        if sql.startswith('SELECT * FROM escalations'):
            value = dict(ROW)
        elif sql.startswith("SELECT to_regclass('decision')"):
            value = {'installed': False}
        elif sql.startswith('SELECT v FROM meta'):
            key = params[0]
            if key.startswith('tier3_question:') and self.registry:
                value = {'v': json.dumps(self.registry)}
        elif sql.startswith('INSERT INTO meta'):
            if params[0].startswith('tier3_question:'):
                self.registry = json.loads(params[1])
            elif self.fail_outbox:
                raise RuntimeError('TEST outbox failure')
        elif sql == cards._CLAIM_PG:
            value = None if self.used else {'nonce': params[0]}
            self.used = True
        elif sql.startswith('INSERT INTO contact'):
            value = None if self.protected else {'addr': ROW['from_addr']}
        self.cur.fetchone.return_value = value

    def mint(self, **kw):
        return self.api.mint_question(self.conn, mailbox=ROW['mailbox'], case=17,
                                      now=NOW, secret=SECRET, **kw)

    def verify(self, token, **kw):
        return self.api.verify_question(self.conn, token, now=kw.pop('now', NOW),
                                        secret=SECRET, **kw)

    def apply(self, token, action):
        return self.api.apply_question(self.conn, token, action, now=NOW, secret=SECRET)

    def test_roundtrip_72_hours_and_no_verify_writes(self):
        q = self.mint()
        self.assertEqual(q['exp'], NOW + 72 * 3600)
        self.calls.clear()
        v = self.verify(q['token'])
        self.assertTrue(v['ok'])
        for key in ('case', 'mailbox', 'addr', 'mid', 'nonce', 'exp', 'subject'):
            self.assertIn(key, v)
        self.assertEqual(v['case'], 17)
        self.assertTrue(all(sql.startswith('SELECT') for sql, _ in self.calls))

    def test_mint_reuses_original_even_after_expiry(self):
        q = self.mint()
        again = self.api.mint_question(self.conn, mailbox=ROW['mailbox'], case=17,
                                       now=NOW+999999, secret=SECRET)
        self.assertEqual(q, again)

    def test_expiry_at_exact_boundary(self):
        q = self.mint()
        self.assertEqual(self.verify(q['token'], now=q['exp'])['reason'], 'expired')

    def test_signed_unregistered_token_rejected(self):
        q = self.mint()
        self.registry = None
        self.assertFalse(self.verify(q['token'])['ok'])

    def test_bad_mac_and_malformed(self):
        q = self.mint()
        for token in (q['token'] + 'x', '☃.☃', '', None):
            result = self.verify(token)
            self.assertFalse(result['ok'])
            self.assertTrue({'ok', 'reason', 'case', 'mailbox', 'addr', 'mid',
                             'nonce', 'exp', 'subject'} <= result.keys())

    def test_identity_drift_rejected(self):
        q = self.mint()
        with patch.dict(ROW, from_addr='other@example.org'):
            self.assertFalse(self.verify(q['token'])['ok'])

    def test_spam_is_feedback_only(self):
        q = self.mint()
        self.calls.clear()
        r = self.apply(q['token'], 'verdict_spam')
        self.assertEqual(r['result'], 'verdict_spam')
        sql = '\n'.join(s for s, _ in self.calls)
        self.assertIn('INSERT INTO ledger_reputation', sql)
        self.assertIn('UPDATE escalations', sql)
        self.assertNotIn('INSERT INTO contact', sql)
        for forbidden in ('card_intents', 'card_effects', 'INSERT INTO alerts'):
            self.assertNotIn(forbidden, sql)
        outboxes = [json.loads(p[1]) for s,p in self.calls
                    if s.startswith('INSERT INTO meta') and p[0].startswith('tier3_receipt:')]
        self.assertEqual(len(outboxes), 1)
        out = outboxes[0]
        self.assertEqual(out['feedback']['verdict'], 'scam')
        self.assertEqual(out['feedback']['action'], 'do_not_reply')
        self.assertIsNone(out['delivered_at'])
        self.assertIsNone(out['event_id'])
        self.assertEqual(out['text'], r['receipt'])

    def test_discuss_only_claim_and_receipt(self):
        q = self.mint()
        self.calls.clear()
        self.assertEqual(self.apply(q['token'], 'discuss')['result'], 'discuss')
        sql = '\n'.join(s for s, _ in self.calls)
        self.assertNotIn('UPDATE escalations', sql)
        self.assertNotIn('INSERT INTO contact', sql)
        self.assertNotIn('ledger_reputation', sql)
        out = [json.loads(p[1]) for s,p in self.calls if s.startswith('INSERT INTO meta')][0]
        self.assertIsNone(out['feedback'])

    def test_trust_protects_human_labels_and_rolls_back(self):
        q = self.mint()
        self.protected = True
        with self.assertRaises(ValueError):
            self.apply(q['token'], 'trust')
        self.assertIsNotNone(self.conn.__exit__.call_args[0][0])
        sql = '\n'.join(s for s, _ in self.calls)
        self.assertIn("contact.approved_by='card'", sql)

    def test_trust_uses_existing_human_authority(self):
        q = self.mint()
        self.assertEqual(self.apply(q['token'], 'trust')['result'], 'trusted')
        self.assertTrue(any("'vertrouwd','human','card'" in s for s,_ in self.calls))

    def test_single_nonce_for_all_actions(self):
        q = self.mint()
        self.assertEqual(self.apply(q['token'], 'discuss')['result'], 'discuss')
        self.assertEqual(self.apply(q['token'], 'trust')['result'], 'already_used')
        self.assertEqual(self.apply(q['token'], 'verdict_spam')['result'], 'already_used')

    def test_outbox_failure_propagates_for_transaction_rollback(self):
        q = self.mint()
        self.fail_outbox = True
        with self.assertRaisesRegex(RuntimeError, 'outbox'):
            self.apply(q['token'], 'verdict_spam')
        self.assertIsNotNone(self.conn.__exit__.call_args[0][0])

    def test_rejects_all_legacy_actions_without_claim(self):
        q = self.mint()
        for action in ('junk', 'hold', 'investigate', 'view', '', None, []):
            self.calls.clear()
            self.assertEqual(self.apply(q['token'], action)['result'], 'invalid')
            self.assertFalse(any(s == cards._CLAIM_PG for s,_ in self.calls))

    def test_expired_application_cannot_claim(self):
        q = self.mint()
        self.calls.clear()
        result = self.api.apply_question(self.conn, q['token'], 'trust',
                                         now=q['exp'], secret=SECRET)
        self.assertEqual(result['result'], 'expired')
        self.assertFalse(self.calls)

    def test_locked_case_precedes_nonce_and_effects(self):
        q = self.mint()
        self.calls.clear()
        self.apply(q['token'], 'trust')
        lock = next(i for i,(s,_) in enumerate(self.calls) if s.endswith(' FOR UPDATE'))
        claim = next(i for i,(s,_) in enumerate(self.calls) if s == cards._CLAIM_PG)
        contact = next(i for i,(s,_) in enumerate(self.calls) if s.startswith('INSERT INTO contact'))
        outbox = next(i for i,(s,p) in enumerate(self.calls)
                      if s.startswith('INSERT INTO meta') and p[0].startswith('tier3_receipt:'))
        self.assertLess(lock, claim)
        self.assertLess(claim, contact)
        self.assertLess(contact, outbox)
        self.conn.__exit__.assert_called_with(None, None, None)

    def test_wrong_mailbox_case_and_mid_rejected(self):
        q = self.mint()
        for change in (dict(mailbox='other@test'), dict(id=18), dict(message_id='<other>')):
            with patch.dict(ROW, change):
                self.assertFalse(self.verify(q['token'])['ok'])

    def test_missing_mid_and_bad_case_refuse_mint(self):
        for case in (True, 0, -1, '17'):
            with self.assertRaises(ValueError):
                self.api.mint_question(self.conn, mailbox=ROW['mailbox'], case=case,
                                       now=NOW, secret=SECRET)
        with patch.dict(ROW, message_id=None):
            with self.assertRaises(ValueError):
                self.mint()

    def test_invalid_incident_binding_rolls_back(self):
        q = self.mint()
        with patch('dokimasia.feedback.matches_incident', return_value=False):
            with self.assertRaises(ValueError):
                self.apply(q['token'], 'trust')
        self.assertFalse(any(s.startswith('INSERT INTO contact') for s,_ in self.calls))

    def test_existing_typed_answer_blocks_claim(self):
        q = self.mint()
        original = self.execute
        def typed_answer(sql, params=()):
            original(sql, params)
            if sql.startswith('SELECT v FROM meta') and params[0].startswith('human_feedback:'):
                self.cur.fetchone.return_value = {'v': json.dumps({'choice': '1'})}
        self.cur.execute.side_effect = typed_answer
        self.calls.clear()
        self.assertEqual(self.apply(q['token'], 'trust')['result'], 'already_used')
        self.assertFalse(any(s == cards._CLAIM_PG for s,_ in self.calls))

    def test_typed_retry_can_publish_browser_receipt_without_path(self):
        from dokimasia import typed_feedback
        from datetime import datetime, timezone
        payload = dict(mailbox=ROW['mailbox'], escalation_id=17, sender=ROW['from_addr'],
                       message_id=ROW['message_id'], verdict='scam', action='do_not_reply',
                       dossier='TEST dossier', feedback_id='TEST feedback')
        saved = dict(choice='1', note='', time=datetime.now(timezone.utc).isoformat(),
                     payload=payload, path=None)
        self.cur.fetchall.return_value = [dict(ROW)]
        def receipt_query(sql, params=()):
            self.cur.fetchone.return_value = ({'installed': False}
                if sql.startswith("SELECT to_regclass('decision')") else {'v': json.dumps(saved)})
        self.cur.execute.side_effect = receipt_query
        with patch.object(typed_feedback.lane_source, 'open_feedback_ledger', return_value=self.conn), \
             patch.object(typed_feedback, 'publish') as publish:
            result = typed_feedback.apply(mailbox=ROW['mailbox'], case=17, choice='1',
                                           reputation_path='TEST reputation path')
        self.assertEqual(result['already'], saved['time'])
        publish.assert_called_once_with('TEST reputation path', payload)

    def test_validation_failure_rolls_back_before_effects(self):
        q = self.mint()
        with patch('dokimasia.feedback.valid_feedback', return_value=False):
            with self.assertRaises(ValueError):
                self.apply(q['token'], 'verdict_spam')
        self.assertFalse(any(s.startswith('UPDATE escalations') for s,_ in self.calls))


if __name__ == '__main__':
    unittest.main()
