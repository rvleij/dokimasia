"""Offline & disposable-PG tests for Wave 4: Modern Portal, Mailstroom, Leren, Statistiek & Punt 4."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import time
import unittest

from dokimasia import decision_pages as dp, decision_read, portal_pages, portal_read
from dokimasia.store import migrate_schema, verify_migrations
from tests.test_decisions_pg import ACL, LOCAL, ROBIN, ROOT, SOCKET, DecisionFixture, db


class Wave4PortalOfflineTests(unittest.TestCase):
    def test_punt4_mailclient_badge_and_banner_highlight_recommended_action(self):
        now = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
        row = {
            'id': 11, 'mailbox': 'robin@example.com', 'subject': 'Test',
            'mailclient_state': {'kind': 'junk_transition', 'observed_at': now},
        }
        self.assertIn('Already in Junk (mail app)', dp._row_contents(row, 120))

        d = {
            'id': 11, 'kind': 'mail', 'status': 'open', 'mailbox': 'robin@example.com',
            'subject': 'Verdachte factuur', 'sender': 'bad@example.org', 'source_version': 1,
            'deadline': datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
            'expired': False, 'source_current': True, 'review_ready': True,
            'evidence': {'floor': 'review', 'hits': []},
            'mailclient_state': {'kind': 'junk_transition', 'observed_at': now},
            'choices': {
                'review_spam': {'label': 'This is spam', 'text': 'Mark as spam.'},
                'review_self': {'label': 'Do nothing, I will handle it myself', 'text': 'Close.'},
            },
            'choice_bases': {'review_spam': 'a' * 64, 'review_self': 'b' * 64},
            'answer_contract': 'review_v4',
        }
        html = dp.detail(d, may_answer=True, token='tok')
        self.assertIn('Already moved to Junk in your mail app', html)
        self.assertIn('Recommended based on your mail app', html)
        self.assertIn('class="panel recommended"', html)
        # Navigation contains all 5 tabs, language switcher, and sticky-header anchor scroll offset
        for tab in ('Overview', 'Mail Stream', 'Senders &amp; Learning', 'Statistics', 'Investigations'):
            self.assertIn(tab, html)
        self.assertIn('/language?lang=de', html)
        self.assertIn('scroll-padding-top:', dp.STYLE)
        self.assertIn('scroll-margin-top:', dp.STYLE)
        from dokimasia import i18n
        with i18n.use_language('nl'):
            self.assertIn('Al in Junk (mailapp)', dp._row_contents(row, 120))
            html_nl = dp.detail(d, may_answer=True, token='tok')
            self.assertIn('Al naar Junk verplaatst in je mailapp', html_nl)
            for tab in ('Overzicht', 'Mailstroom', 'Afzenders &amp; Leren', 'Statistiek', 'Onderzoeken'):
                self.assertIn(tab, html_nl)

    def test_portal_pages_escape_untrusted_subjects_and_render_cleanly(self):
        stream_html = portal_pages.mail_stream(
            {
                'available': True,
                'counts': {'safe': 12, 'review': 2},
                'has_more': False,
                'rows': [{
                    'mailbox': 'robin@example.com', 'uidvalidity': 1, 'uid': 99,
                    'first_seen': time.time() - 60, 'from_addr': 'ok@partner.nl',
                    'from_domain': 'partner.nl', 'subject': '<script>xss()</script>',
                    'verdict': 'safe', 'category': 'personal', 'measured': {
                        'display_risk': {'auth': {'spf': 'pass', 'dkim': 'pass', 'dmarc': 'pass'}, 'spam_score': -0.5},
                    },
                }],
            },
            ['robin', 'child1'], '',
        )
        self.assertIn('Passed safely', stream_html)
        self.assertIn('ok@partner.nl', stream_html)
        self.assertNotIn('<script>xss()</script>', stream_html)
        self.assertIn('&lt;script&gt;', stream_html)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave4PortalPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w4-023")

    def setUp(self):
        pass

    def test_sql_023_least_privilege_cards_role_and_strict_acl_isolation(self):
        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.mail")
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
            self.assertIn((1,), cur.fetchall())

            now = time.time()
            # Insert safe mail for robin@ and safe mail for partner@
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, verdict, confidence, category, status, decision_evidence)
                VALUES ('robin@example.com', 1, 501, %s, 'collega@bedrijf.nl', 'bedrijf.nl', 'Robin veilig bericht', 'safe', 0.98, 'personal', 'classified', '{"floor":"safe","hits":[]}'),
                       ('partner@example.com', 1, 601, %s, 'prive@vriendin.nl', 'vriendin.nl', 'Partner prive bericht', 'safe', 0.99, 'personal', 'classified', '{"floor":"safe","hits":[]}')
                ON CONFLICT DO NOTHING""",
                (now - 120, now - 60),
            )
            cur.execute(
                """INSERT INTO dokimasia.mailbox_profile (mailbox, window_days, total_mails, cold_rate, primary_langs, top_link_domains)
                VALUES ('robin@example.com', 90, 120, 0.08, '{"nl":0.8,"en":0.2}'::jsonb, ARRAY['bedrijf.nl']),
                       ('partner@example.com', 90, 95, 0.05, '{"nl":0.5,"en":0.5}'::jsonb, ARRAY['vriendin.nl'])
                ON CONFLICT (mailbox) DO UPDATE SET total_mails = EXCLUDED.total_mails"""
            )
            cur.execute(
                """INSERT INTO dokimasia.public_feed_sync (feed, status, item_count, sha256)
                VALUES ('disposable_email', 'ok', 10455, %s)
                ON CONFLICT (feed) DO UPDATE SET item_count = EXCLUDED.item_count""",
                ('a' * 64,),
            )
        self.admin.commit()

        # Execute ALL Wave 4 queries strictly as least-privilege role `dokimasia_cards`!
        cards_conn = db('dokimasia_cards')
        self.addCleanup(cards_conn.close)

        # 1. Mailstroom: robin sees ONLY robin's safe mail, NEVER partner's!
        rob_stream = portal_read.mail_stream(cards_conn, ['robin', 'child1', 'child2'])
        self.assertTrue(rob_stream['available'])
        self.assertEqual([r['subject'] for r in rob_stream['rows']], ['Robin veilig bericht'])
        self.assertEqual(rob_stream['counts'].get('safe'), 1)

        nat_stream = portal_read.mail_stream(cards_conn, ['partner'])
        self.assertEqual([r['subject'] for r in nat_stream['rows']], ['Partner prive bericht'])

        # 2. Mail detail ACL refuses cross-mailbox access
        self.assertIsNone(portal_read.mail_detail(cards_conn, ['robin'], 'partner', 1, 601))
        det = portal_read.mail_detail(cards_conn, ['robin'], 'robin', 1, 501)
        self.assertIsNotNone(det)
        self.assertEqual(det['subject'], 'Robin veilig bericht')
        det_html = portal_pages.mail_detail(det, ['robin'], 'robin')
        self.assertIn('Robin veilig bericht', det_html)
        self.assertIn('What Dokimasia measured', det_html)

        # 3. Learning & Statistics run cleanly as dokimasia_cards with strict ACL scope
        learn = portal_read.learning_overview(cards_conn, ['robin'])
        self.assertEqual([p['mailbox'] for p in learn['profiles']], ['robin@example.com'])
        learn_html = portal_pages.learning(learn, ['robin'], '')
        self.assertIn('Senders &amp; Learning', learn_html)

        stats = portal_read.statistics_overview(cards_conn, ['robin'])
        self.assertEqual(stats['verdicts_7d']['total'], 1)
        self.assertEqual(stats['feeds'][0]['item_count'], 10455)
        stats_html = portal_pages.statistics(stats, ['robin'], '')
        self.assertIn('Statistics', stats_html)
        self.assertIn('10,455', stats_html)

    def test_punt4_mailclient_state_view_and_acl_as_cards_role(self):
        with self.admin.cursor() as cur:
            cur.execute("INSERT INTO dokimasia.mailbox (addr) VALUES ('robin@example.com') ON CONFLICT DO NOTHING")
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, message_id, verdict, status, decision_evidence)
                VALUES ('robin@example.com', 17, 901, %s, 'spam@evil.test', 'evil.test', 'Al verplaatste spam', '<junk-901@evil.test>', 'review', 'classified', %s)
                ON CONFLICT DO NOTHING""",
                (time.time() - 30, LOCAL),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_scope (mailbox, cutoff, active)
                VALUES ('robin@example.com', now() - interval '1 day', true)
                ON CONFLICT (mailbox) DO NOTHING"""
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_delivery (mailbox)
                VALUES ('robin@example.com') RETURNING observation_id"""
            )
            obs_id = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.profile_delivery_alias (mailbox, folder, uidvalidity, uid, observation_id)
                VALUES ('robin@example.com', 'INBOX', 17, 901, %s)""",
                (obs_id,),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_behavior_poll (mailbox, started_at, ended_at, epoch_at, status, maps)
                VALUES ('robin@example.com', now() - interval '5 minutes', now() - interval '4 minutes',
                        now() - interval '5 minutes', 'complete', '{}'::jsonb)
                RETURNING poll_id"""
            )
            poll_id = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.profile_behavior_event
                   (mailbox, event_key, poll_id, observation_id, starts_at, ends_at, kind, reason, weight)
                VALUES ('robin@example.com', 'test-junk-901', %s, %s,
                        now() - interval '5 minutes', now() - interval '4 minutes',
                        'junk_transition', 'moved_to_junk', 0)""",
                (poll_id, obs_id),
            )
        self.admin.commit()
        dec_id = self.mail(uid=901, mailbox='robin@example.com', addr='spam@evil.test', mid='<junk-901@evil.test>')

        cards_conn = db('dokimasia_cards')
        self.addCleanup(cards_conn.close)
        from psycopg2.extras import RealDictCursor
        with cards_conn.cursor(cursor_factory=RealDictCursor) as rcur:
            rob_st = portal_read.mailclient_states(rcur, ['robin@example.com'], [dec_id])
            self.assertIn(dec_id, rob_st)
            self.assertEqual(rob_st[dec_id]['kind'], 'junk_transition')
            # Partner scope MUST NOT see robin's mailclient state
            nat_st = portal_read.mailclient_states(rcur, ['partner@example.com'], [dec_id])
            self.assertEqual(nat_st, {})
        cards_conn.rollback()

        # Verify end-to-end decision_read enrichment (inbox + detail) under dokimasia_cards
        pending, _, _, _ = decision_read.inbox(cards_conn, ['robin'])
        row = next(r for r in pending if r['id'] == dec_id)
        self.assertEqual(row['mailclient_state']['kind'], 'junk_transition')
        det = decision_read.detail(cards_conn, ACL, ROBIN, dec_id)
        self.assertEqual(det['mailclient_state']['kind'], 'junk_transition')

    def test_mail_stream_counts_and_filters_auto_cleared_as_cards_role(self):
        now = time.time()
        with self.admin.cursor() as cur:
            cur.execute("INSERT INTO dokimasia.mailbox (addr) VALUES ('robin@example.com'), ('partner@example.com') ON CONFLICT DO NOTHING")
            cur.execute(
                """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, message_id, verdict, confidence, category, status, decision_evidence)
                VALUES ('robin@example.com', 21, 911, %s, 'notice@service.test', 'service.test', 'Cleared update', '<clr-911@service.test>', 'review', 0.71, 'notification', 'classified', '{"floor":"review"}'::text),
                       ('robin@example.com', 21, 912, %s, 'billing@vendor.test', 'vendor.test', 'Held invoice', '<hld-912@vendor.test>', 'review', 0.65, 'bill', 'classified', '{"floor":"review"}'::text),
                       ('partner@example.com', 21, 913, %s, 'other@service.test', 'service.test', 'Partner cleared', '<clr-913@service.test>', 'review', 0.70, 'notification', 'classified', '{"floor":"review"}'::text)
                ON CONFLICT DO NOTHING""",
                (now - 20, now - 10, now - 5),
            )
            cur.execute(
                """INSERT INTO dokimasia.investigator_job (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict, phase1_confidence, hold_alert, status, finished_at)
                VALUES ('robin@example.com', 21, 911, '<clr-911@service.test>', 1, 'review', 0.71, true, 'completed', now())
                RETURNING job_id"""
            )
            job_clear = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.investigator_trace (job_id, mailbox, verdict, confidence, contract_outcome, contract_reason, summary, reasoning)
                VALUES (%s, 'robin@example.com', 'safe', 0.95, 'soft_clear', 'soft_warning_cleared', 'Harmless update.', ARRAY['Auth passed.'])""",
                (job_clear,),
            )
            cur.execute(
                """INSERT INTO dokimasia.investigator_job (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict, phase1_confidence, hold_alert, status, finished_at)
                VALUES ('robin@example.com', 21, 912, '<hld-912@vendor.test>', 1, 'review', 0.65, true, 'completed', now())
                RETURNING job_id"""
            )
            job_held = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.investigator_trace (job_id, mailbox, verdict, confidence, contract_outcome, contract_reason, summary, reasoning)
                VALUES (%s, 'robin@example.com', 'safe', 0.92, 'keep_human', 'unverified_or_changed_iban', 'Needs human check.', ARRAY['IBAN unverified.'])""",
                (job_held,),
            )
        self.admin.commit()

        cards_conn = db('dokimasia_cards')
        self.addCleanup(cards_conn.close)

        all_stream = portal_read.mail_stream(cards_conn, ['robin'])
        self.assertEqual(all_stream['counts'].get('safe'), 1)
        self.assertEqual(all_stream['counts'].get('review'), 1)
        self.assertEqual({r['subject'] for r in all_stream['rows']}, {'Cleared update', 'Held invoice'})

        safe_stream = portal_read.mail_stream(cards_conn, ['robin'], verdict='safe')
        self.assertEqual([r['subject'] for r in safe_stream['rows']], ['Cleared update'])

        review_stream = portal_read.mail_stream(cards_conn, ['robin'], verdict='review')
        self.assertEqual([r['subject'] for r in review_stream['rows']], ['Held invoice'])

        flagged_stream = portal_read.mail_stream(cards_conn, ['robin'], verdict='flagged')
        self.assertEqual([r['subject'] for r in flagged_stream['rows']], ['Held invoice'])

        stream_html = portal_pages.mail_stream(all_stream, ['robin'], '')
        cleared_li = stream_html.split('Cleared update', 1)[0].rsplit('<li>', 1)[1]
        held_li = stream_html.split('Held invoice', 1)[0].rsplit('<li>', 1)[1]
        self.assertIn('Safe</span>', cleared_li)
        self.assertNotIn('Review</span>', cleared_li)
        self.assertIn('Review</span>', held_li)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
