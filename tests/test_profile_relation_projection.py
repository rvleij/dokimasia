"""P2: real mail intake/portal/notice and hourly harvest on disposable fixtures only."""
from contextlib import closing, redirect_stdout
from datetime import timedelta
import io
import json
import unittest
from unittest.mock import patch

import psycopg2
from dokimasia import (baseline, classify, decision_notices, decision_pages, decision_read,
                       flag_investigation, main, virustotal)
from dokimasia.store import Store, run_schema_startup
from tests import test_profile_observation_pg as pg
from tests import test_profile_action_outbox_pg as p1
from tests import test_tier3_dossier as tier3
from tests.test_decisions_pg import ACL, PARTNER, ROBIN, SOCKET, db
from tests.test_profile_learning_pg import LearningPg
from tests.test_shape_risk import message, model


RETIRED = ('antwoordt ', 'antwoordde eerder', 'antwoordpatroon_gebroken',
           'intentie_verschuiving', 'nieuwe_vorm', 'eerste keer deze vorm',
           'vormen eerder van', 'Gespreksvorm:', 'Laatste mails:', 'lijkt het meest op')
SENDER = 'newsletter@example.org'

# Import only fixture helpers, not the other module's TestCase into discovery.
_sent = LearningPg.sent
_bind = LearningPg.bind
del LearningPg


class ProjectionTest(unittest.TestCase):
    def test_two_cycles_and_future_cursor(self):
        at = pg.now()
        row = dict(as_of=at, in_n=7, out_n=3, last_seen=at - timedelta(days=1))
        at_boundary = baseline.counting_context(row, now=at + timedelta(hours=2))
        self.assertEqual(at_boundary['status'], 'actueel')
        self.assertEqual((at_boundary['in_n'], at_boundary['out_n']), (7, 3))
        self.assertIn('3 uitgaand (inclusief concepten)', baseline.counting_line(at_boundary))
        for at_read, fields in ((at + timedelta(hours=2, microseconds=1), {}),
                                (at, {'last_cursor': at + timedelta(seconds=1)}),
                                (at, {'as_of': None}), (at, {'as_of': at.replace(tzinfo=None)})):
            with self.subTest(fields=fields):
                counts = baseline.counting_context(dict(row, **fields), now=at_read)
                self.assertEqual(counts['status'], 'telling_verouderd')
                self.assertNotIn('out_n', counts)
                self.assertNotIn('last_seen', counts)

    def test_tier3_pg_failure_never_uses_legacy_renderer(self):
        with patch.object(baseline, 'relation_pilot', side_effect=lambda mb: (mb or '').strip().lower() == pg.BOX), \
                patch.object(baseline, 'resolve_dsn', return_value='TEST'), \
                patch.object(baseline.Baseline, '_connect', side_effect=psycopg2.OperationalError), \
                patch.object(baseline.Baseline, 'lookup', side_effect=AssertionError('legacy query')) as old:
            lines = tier3._load_script()._baseline_lines(pg.BOX, SENDER, 'example.org')
        old.assert_not_called()
        self.assertEqual(len(lines), 1)
        self.assertIn('telling_verouderd', lines[0])


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class RelationPg(pg.ProfileFixture, unittest.TestCase):
    sent = _sent
    bind = _bind

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        run_schema_startup(cls.admin, lambda cur: cur.execute(p1.SQL))

    def setUp(self):
        p1.OutboxPg.setUp(self)
        p = patch.object(baseline, 'relation_pilot', side_effect=lambda mb: (mb or '').strip().lower() == pg.BOX)
        p.start()
        self.addCleanup(p.stop)
        self.query('TRUNCATE cursor, shape_seen, rel_dev, campaign_observations, shared_campaigns CASCADE')
        self.query('UPDATE profile_scope SET delivery_namespace=%s,submission_namespace=%s WHERE mailbox=%s',
                   (pg.SOURCE, pg.SENT, pg.BOX))
        self.query("INSERT INTO profile_action_policy(mailbox,mode,actor,reason) VALUES(%s,'flag_only','TEST','TEST')", (pg.BOX,))
        self.cfg = p1.config(pg.BOX)
        self.reader = baseline.Baseline(self.dsn)
        self.addCleanup(self.reader.close)
        self.lookup = tier3._load_script()._baseline_lines

    def seed_old(self):
        self.query('''INSERT INTO contact(mailbox,addr,kind,kind_source,in_n,out_n,last_seen,
                      replied,reply_rate,reply_latency_h,initiations) VALUES(%s,%s,'nieuwsbrief',
                      'label',30,20,statement_timestamp(),true,.95,.15,7)''', (pg.BOX, SENDER))
        self.query("INSERT INTO shape_seen(mailbox,addr,shape,n) VALUES(%s,%s,'afspraak|a0l0|txt|in',7)", (pg.BOX, SENDER))
        for kind in baseline.RAISING_DEVS:
            self.query('INSERT INTO rel_dev(mailbox,addr,kind,at,detail) VALUES(%s,%s,%s,now(),%s)',
                       (pg.BOX, SENDER, kind, 'mid=' + baseline.mid_hash('<shape-1@example.org>')))
        self.query("INSERT INTO cursor(mailbox,folder,uidvalidity,last_uid) VALUES(%s,'INBOX',%s,9)", (pg.BOX, pg.UV))
        self.query("CREATE OR REPLACE VIEW rel_effective AS SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, (out_n > 0) AS replied, last_seen FROM contact")

    def intake(self, uid, raw, *, reader=None, card_guard=True):
        box = p1.Transport(raw)
        box.generation = pg.UV
        with closing(Store(self.dsn)) as store, patch.object(classify, 'call', return_value=model()) as call, \
                patch.object(classify, 'api_key_from_env', return_value='TEST'), \
                patch.object(virustotal, 'lookup', return_value=[]), \
                patch.object(flag_investigation, 'dns_address', return_value=False), redirect_stdout(io.StringIO()):
            store.set_uidvalidity(pg.BOX, pg.UV)
            action = main.process_uid(self.cfg, store, box, uid, dry_run=False, card_guard=card_guard, baseline=reader)
            call.assert_called_once()
            prompt = call.call_args.args[1]
        evidence = self.query('SELECT decision_evidence::jsonb FROM mail WHERE mailbox=%s AND uid=%s', (pg.BOX, uid))[0][0]
        return action, box, evidence, prompt

    def no_legacy(self, *outputs):
        for output in outputs:
            for token in RETIRED:
                self.assertNotIn(token, output)

    def test_seeded_legacy_only_is_silent_in_intake_prompt_dossier_and_notices(self):
        self.seed_old()
        old = self.reader.lookup(pg.BOX, SENDER, mid=baseline.mid_hash('<shape-1@example.org>'))
        self.assertEqual(set(old['dev_kinds']), set(baseline.RAISING_DEVS))
        self.assertTrue(old['replied'])
        action, box, evidence, prompt = self.intake(1, message(1, 'TEST plain'), reader=self.reader)
        self.assertEqual((action, evidence['floor'], evidence['raises']), ('none', 'safe', []))
        self.assertFalse(box.writes)
        for table in ('decision', 'alerts', 'profile_action_outbox', 'escalations', 'flag_deepening'):
            self.assertEqual(self.query(f'SELECT count(*) FROM {table}'), [(0,)], table)
        self.assertEqual(evidence['profile_relation']['status'], 'actueel')
        self.assertIn('peildatum', prompt)
        with patch.object(baseline, 'resolve_dsn', return_value=self.dsn):
            tier = '\n'.join(self.lookup(pg.BOX, SENDER, 'example.org'))
        self.assertIn('20 uitgaand (inclusief concepten)', tier)
        self.no_legacy(prompt, json.dumps(evidence), tier)
        # A Draft-only count increase is never an additional judgement or action input.
        self.query('UPDATE contact SET out_n=out_n+1 WHERE mailbox=%s AND addr=%s', (pg.BOX, SENDER))
        next_action, next_box, later, _ = self.intake(2, message(2, 'TEST plain'), reader=self.reader)
        self.assertEqual((next_action, later['floor'], later['raises']), ('none', 'safe', []))
        self.assertEqual(later['profile_relation']['out_n'], 21)
        self.assertFalse(next_box.writes)
        self.assertEqual(self.query('SELECT count(*) FROM decision'), [(0,)])

    def test_hard_hit_and_notices_survive_with_and_without_relation(self):
        self.seed_old()
        def hard(uid, sender=SENDER):
            return message(uid, '<a href="https://evil.example.net/x">https://example.org</a>', html=True, sender=sender)
        action, box, ev, prompt = self.intake(1, hard(1), reader=self.reader)
        control, _, before, _ = self.intake(2, hard(2), reader=None)
        self.assertTrue(ev['hard_hits'])
        self.assertEqual((action, ev['effective_level'], ev['hard_hits']),
                         (control, before['effective_level'], before['hard_hits']))
        self.assertEqual(self.query('SELECT reason FROM profile_decision_source ORDER BY uid'), [('ordinary',), ('ordinary',)])
        self.assertFalse(box.writes)
        raw_notice = self.query('SELECT text FROM alerts ORDER BY id LIMIT 1')[0][0]
        compact = decision_notices.render('mail', [dict(mailbox=pg.BOX, notice_sender='TEST', subject='TEST', decision_evidence=ev)], 1)
        self.no_legacy(prompt, raw_notice, compact)
        self.assertIn('as of', raw_notice)
        ident = self.query('SELECT min(id) FROM decision')[0][0]
        with closing(db('dokimasia_cards')) as conn:
            detail = decision_read.detail(conn, ACL, ROBIN, ident)
            self.assertIsNone(decision_read.detail(conn, ACL, PARTNER, ident))
        self.assertIn('as of', ''.join(decision_pages._decision_context(detail)))
        from dokimasia import i18n as _i18n
        with _i18n.use_language('nl'):
            self.assertIn('peildatum', ''.join(decision_pages._decision_context(detail)))

    def test_real_bound_sent_reference_keeps_p0_delta_as_card_without_notice_or_flag(self):
        self.ingest([self.event(1)])
        self.see(1)
        self.assertEqual(self.bind(*self.sent(1)), 'sent_reply')
        self.ingest([self.event(2)])
        action, box, ev, _ = self.intake(2, message(2, 'TEST https://example.org/new'), reader=self.reader)
        delta = self.query('SELECT result,reason,changed_fields,evidence_ids FROM profile_match_shadow WHERE observation_id=%s ORDER BY snapshot_id DESC LIMIT 1', (self.alias_for(2),))[0]
        self.assertEqual(delta[:2], ('different_from_confirmed', 'observed_shape_delta'), (delta, ev))
        self.assertIn('links', delta[2])
        self.assertTrue(delta[3])
        self.assertEqual(self.query('SELECT reason FROM profile_decision_source'), [('profile_delta',)])
        self.assertEqual(action, 'none')
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM alerts'), [(0,)])
        self.assertFalse(box.writes)
        self.no_legacy(json.dumps(ev))

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
