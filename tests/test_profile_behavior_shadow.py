"""Section 7 falsification. Only synthetic maps; every protocol operation is logged."""
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from dokimasia import profile_behavior as b

T = datetime(2026, 11, 20, tzinfo=timezone.utc)
H = timedelta(hours=1)
M = timedelta(minutes=1)
FOLDERS = dict(inbox='INBOX', trash='Trash', junk='Junk', archive='Archive', sent='Sent', review='AI Reviewed')
FORM = dict(shape='form', coarse='v1:a0:l0:r0', reply='', model='safe', model_reason_class='0'*64,
            attachment=False, payment=False, auth=['pass']*3, asks=[], links=[], risk=[])
CURRENT = dict(observation_id=99, quality='vergelijkbaar', veto=None, comparison=FORM,
               comparison_version='profile_match_v1', sender_digest='sender', subject_class='class')


class Imap:
    def __init__(self, contents, *, seen=False, generation=1, fault=False, deleted=False, placement=None):
        self.conn = self
        self.calls = []
        self.contents = {FOLDERS[k]: {uid: {r'\Seen'} if seen else set() for uid in v}
                         for k, v in contents.items()}
        self.generation, self.fault = generation, fault
        self.deleted = deleted
        if placement == 'server':
            self.contents.setdefault('Junk', {})[1] = {r'\Seen'} if seen else set()
        elif placement == 'client_filter':
            # The fixture knows that the delivery touched INBOX between polls;
            # neither the observer nor its protocol output knows that.
            inbox = self.contents.setdefault('INBOX', {})
            inbox[1] = {r'\Seen'} if seen else set()
            self.contents.setdefault('Junk', {})[1] = inbox.pop(1)
        elif placement is not None:
            raise AssertionError(placement)

    def capability(self):
        self.calls.append('CAPABILITY')
        return 'OK', [b'IMAP4rev1']

    def list(self):
        self.calls.append('LIST')
        return 'OK', [f'({chr(92)+k.title() if k in b.ROLE_FLAGS else ""}) "." "{v}"'.encode()
                      for k, v in FOLDERS.items()]

    def select(self, folder, *, readonly):
        assert readonly
        self.calls.append(('EXAMINE', folder))
        self.folder = folder
        return self.generation

    def uid(self, command, charset, *criteria):
        assert command == 'SEARCH' and charset is None
        self.calls.append(('UID SEARCH', self.folder, criteria))
        if self.fault:
            raise TimeoutError
        found = set(self.contents.get(self.folder, {}))
        if self.folder == 'Trash':
            assert criteria[0] == 'UID' and len(criteria) == 2
            found &= set(map(int, criteria[1].split(',')))
        elif criteria == ('DELETED',):
            assert self.folder in ('Junk','Archive')
            if not self.deleted:
                found.clear()
        else:
            assert criteria == ('ALL',)
        return 'OK', [' '.join(map(str, sorted(found))).encode()]


def poll(box, index=0, trash=(2,)):
    at = T + index * M
    s, e, maps = b.scan(box, FOLDERS, {('Trash', box.generation): trash}, clock=lambda: at)
    return dict(started_at=s, ended_at=e, maps=maps, status='complete')


def event(i, kind='junk_first_seen', at=None, poll_id=None, **changes):
    at = at or T + i * 13*H
    return dict(CURRENT, observation_id=i, event_id=i, poll_id=poll_id or i, kind=kind,
                weight=b.WEIGHTS[kind], starts_at=at, ends_at=at + M, delivered_at=at - M,
                available_at=at + 2*M, **changes)


class Shadow(unittest.TestCase):
    def trace(self, before, after, confirm, bindings, **opts):
        return list(b.trace(*(poll(Imap(contents, **opts), i) for i, contents in enumerate((before, after, confirm))),
                            bindings))

    def test_seen_only_variation_and_automatic_vs_filter(self):
        outcomes = []
        for method in ('server', 'client_filter'):
            for seen in (False, True):
                with self.subTest(method=method, seen=seen):
                    boxes = [Imap({}, seen=seen), Imap({}, seen=seen, placement=method), Imap({'junk': [1]}, seen=seen)]
                    polls = [poll(box, i) for i, box in enumerate(boxes)]
                    traced = list(b.trace(*polls, {('Junk', 1, 1): 1}))
                    self.assertEqual(traced, [('junk', ('Junk', 1, 1), None, 1, 'junk_first_seen')])
                    signal = event(1, traced[0][-1])
                    self.assertEqual(signal['weight'], -1)
                    advice = self.result([signal])
                    self.assertEqual(advice[0], 'no_match')
                    outcomes.append((polls, [box.calls for box in boxes], traced, advice))
        self.assertTrue(all(result == outcomes[0] for result in outcomes))
        transport = Imap({'trash': [1, 2], 'junk': [1]})
        observed = poll(transport)
        self.assertNotIn('trash', observed['maps'])
        self.assertNotIn(('EXAMINE', 'Trash'), transport.calls)
        self.assertFalse(any(c[0] == 'UID SEARCH' and c[1] == 'Trash' for c in transport.calls))
        self.assertEqual(b.WEIGHTS, {'junk_first_seen': -1, 'junk_transition': -3, 'review_spam': -5,
                                     'archive_kept': 3, 'sent_reply': 1, 'review_valid': 0})
        self.assertEqual((b.THRESHOLD, b.SEPARATION), (5, timedelta(hours=24)))

    def test_paths_trash_is_never_queried_and_stays_unknown(self):
        before, after = {'inbox': [2]}, {'junk': [1]}
        binding = {('INBOX', 1, 2): 1, ('Junk', 1, 1): 1}
        self.assertEqual(b.WEIGHTS[self.trace(before, after, after, binding)[0][-1]], -3)
        self.assertEqual(self.trace(before, after, after, {('Junk', 1, 1): 1})[0][-1], 'source_route_unproven')
        # Trash->Junk without an independent INBOX source stays unknown (source_route_unproven).
        trash_binding = {('Trash', 1, 2): 1, ('Junk', 1, 1): 1}
        self.assertEqual(self.trace({'trash': [2]}, {'junk': [1]}, {'junk': [1]}, trash_binding)[0][-1],
                         'source_route_unproven')
        self.assertFalse(self.trace({'inbox': [2]}, {'trash': [2]}, {'trash': [2]}, {}))

    def test_copies_revert_identity_ambiguity_and_gaps(self):
        binding = {('INBOX',1,2):1, ('Junk',1,1):1}
        start, end = {'inbox':[2]}, {'junk':[1]}
        copy = dict(start, **end)
        self.assertEqual(self.trace(start,copy,copy,binding)[0][-1], 'concurrent_copy')
        self.assertEqual(self.trace(start,end,end,binding,deleted=True)[0][-1], 'target_marked_deleted')
        self.assertEqual(self.trace(start,end,start,binding)[0][-1], 'returned_before_confirmation')
        self.assertEqual(self.trace(start,end,end,{('INBOX',1,2):1})[0][-1], 'target_identity_unbound')
        self.assertFalse(self.trace(start,start,start,binding))  # out and back invisible
        p = poll(Imap(start))
        self.assertFalse(b.contiguous(p,T+M,poll(Imap(end,generation=2))['maps']))
        self.assertFalse(b.contiguous(p,T+8*M,p['maps']))
        with self.assertRaises(TimeoutError):
            poll(Imap(start,fault=True))
        first = poll(Imap(end),1,trash=())
        known_transport = Imap({'trash':[2]})
        known = poll(known_transport)
        self.assertNotIn(('EXAMINE', 'Trash'), known_transport.calls)
        self.assertFalse(any(c[0] == 'UID SEARCH' and c[1] == 'Trash' for c in known_transport.calls))
        self.assertEqual(list(b.trace(known,first,first,{('Trash',1,2):1,('Junk',1,1):1}))[0][-1],
                         'source_route_unproven')

    def result(self, rows, *, current=CURRENT, at=T+100*H, inbox=True, stopped=False):
        return b.evaluate(current,rows,at,is_inbox=inbox,stopped=stopped)

    def test_exact_threshold_and_evidence(self):
        rows = [event(i) for i in range(1,6)]
        result, veto, projection, ids, detail = self.result(rows)
        self.assertEqual((result,veto,projection,ids), ('would_flag_spam',None,'sender',[1,2,3,4,5]))
        self.assertEqual(detail['projections']['sender']['N'],5)
        self.assertEqual(detail['projections']['campaign']['N'],5)
        self.assertEqual(self.result(rows[:4])[0], 'no_match')  # overlapping projections not added
        self.assertEqual(self.result([event(i,poll_id=1) for i in range(1,6)])[0],'no_match')
        # Delayed projection/confirmation must not turn five same-interval
        # observations into five independent votes.
        self.assertEqual(self.result([dict(row, interval_id=1) for row in rows])[0],'no_match')
        self.assertEqual(self.result([rows[0]]*5)[0], 'no_match')

    def test_spread_is_latest_end_to_earliest_start(self):
        rows = [event(1,'junk_transition',T), event(2,'junk_transition',T+24*H+M-timedelta(microseconds=1))]
        self.assertEqual(self.result(rows)[0], 'no_match')
        rows[1] = event(2,'junk_transition',T+24*H+M)
        self.assertEqual(self.result(rows)[0], 'would_flag_spam')

    def test_review_replaces_junk_and_one_review_is_not_pattern(self):
        a,b1 = event(1,'junk_transition'),event(2,'junk_transition',T+44*H)
        review = dict(event(3,'review_spam',T+15*H), observation_id=1)
        self.assertEqual(self.result([a,review])[0],'no_match')
        r = self.result([a,review,b1])
        self.assertEqual(r[3],[3,2])
        self.assertEqual(r[4]['projections']['sender']['N'],8)

    def test_archive_sent_conflict_stops_and_hard_floor(self):
        archives = [event(1,'archive_kept'),event(2,'archive_kept',T+45*H)]
        sent = event(3,'sent_reply',T+46*H)
        self.assertEqual(self.result(archives[:1])[4]['projections']['sender']['archive'],'provisional')
        self.assertFalse(self.result(archives)[4]['projections']['campaign']['positive_hint'])
        self.assertTrue(self.result(archives+[sent])[4]['projections']['campaign']['positive_hint'])
        bad = [event(5,'junk_transition',T+48*H),event(6,'junk_transition',T+75*H)]
        self.assertEqual(self.result(bad+[sent])[1],'conflicting_evidence')
        self.assertEqual(self.result(bad+[sent],at=T+365*24*H+100*H)[1],'conflicting_evidence')
        self.assertEqual(self.result(bad,stopped=True)[1],'shape_stopped')
        self.assertEqual(self.result([bad[0],dict(bad[1],withdrawn=True)])[0],'no_match')
        self.assertEqual(self.result(bad,inbox=False)[1],'not_current_inbox')
        self.assertEqual(self.result(bad,at=None)[1],'delivery_order_unproven')
        self.assertEqual(self.result(bad,current=dict(CURRENT,sender_digest='other'))[0],'no_match')
        self.assertEqual(self.result(bad,current=dict(CURRENT,veto='hard_or_covered_signal'))[1],'hard_or_covered_signal')
        self.assertEqual(self.result(bad,current=dict(CURRENT,comparison=dict(FORM,payment=True)))[1],'independent_risk')
        for risk in ('payment:changed', 'phishing:hard'):
            result = self.result(bad,current=dict(CURRENT,comparison=dict(FORM,risk=[risk])))
            self.assertEqual(result[:4],('veto','independent_risk',None,[]))
        self.assertEqual(self.result(bad,current=dict(CURRENT,comparison=dict(FORM,links=['different'])))[0],'no_match')
        self.assertEqual(self.result(bad,at=T+365*24*H+100*H)[4]['projections']['sender']['N'],0)

    def test_worker_never_runs_for_other_mailboxes(self):
        with patch.object(b.threading, 'Thread') as forbidden:
            self.assertIsNone(b.start('TEST',type('Cfg',(),{'mailbox':'test@example.test'})(),'AI Reviewed'))
            forbidden.assert_not_called()

    def test_live_sized_archive_is_bounded_and_losslessly_compacted(self):
        expected = list(range(1, 70001)) + list(range(75000,76620))
        box = Imap({'archive':expected})
        maps = poll(box)['maps']
        self.assertEqual(maps['archive'][2],[[1,70000],[75000,76619]])
        self.assertEqual(list(b.expand_uids(maps['archive'][2])),expected)
        self.assertEqual(maps['archive'][5],{'deleted':[]})
        self.assertIn(('UID SEARCH','Archive',('DELETED',)),box.calls)
        with patch.object(b,'MAX_UIDS',1000), self.assertRaises(b.Incomplete):
            poll(box)

    def test_trace_without_review_role_handles_archive_and_junk_moves(self):
        no_review = {k: v for k, v in FOLDERS.items() if k != 'review'}

        class ImapNoReview(Imap):
            def list(self):
                self.calls.append('LIST')
                return 'OK', [f'({chr(92)+k.title() if k in b.ROLE_FLAGS else ""}) "." "{v}"'.encode()
                              for k, v in no_review.items()]

        polls = [
            poll(ImapNoReview({'inbox': [10, 11]}), 0),
            poll(ImapNoReview({'archive': [20], 'junk': [30]}), 1),
            poll(ImapNoReview({'archive': [20], 'junk': [30]}), 2),
        ]
        for p in polls:
            self.assertNotIn('review', p['maps'])

        bindings = {
            ('INBOX', 1, 10): 1,
            ('Archive', 1, 20): 1,
            ('INBOX', 1, 11): 2,
            ('Junk', 1, 30): 2,
        }
        traced = list(b.trace(*polls, bindings))
        self.assertEqual(
            traced,
            [
                ('junk', ('Junk', 1, 30), ('INBOX', 1, 11), 2, 'junk_transition'),
                ('archive', ('Archive', 1, 20), ('INBOX', 1, 10), 1, 'archive_kept'),
            ],
        )

    def test_unavailable_warning_logs_safe_location_without_exception_args(self):
        secret_arg = 'SENSITIVE_USER_SUBJECT_DO_NOT_LOG'

        def boom(*_args, **_kwargs):
            raise TypeError(secret_arg)

        with (patch.object(b, '_enrolled', return_value=True),
              patch.object(b, 'run_round', side_effect=boom),
              patch.object(b.threading, 'Thread') as thread,
              patch.object(b.threading, 'Event') as stop,
              self.assertLogs(b.log, level='WARNING') as captured):
            stop.return_value.is_set.side_effect = [False, True]
            b.start('DSN', type('Cfg', (), {'mailbox': 'test@example.test'})(), 'AI Reviewed')
            thread.call_args.kwargs['target']()

        joined = '\n'.join(captured.output)
        self.assertIn('behavior_v1 unavailable (TypeError at ', joined)
        self.assertIn('profile_behavior.py:', joined)
        self.assertIn(' in loop), no advice committed', joined)
        self.assertNotIn(secret_arg, joined)

        # Direct traceback inside profile_behavior resolves to the deepest dokimasia frame.
        try:
            list(b.trace({'maps': None}, {'maps': {}}, {'maps': {}}, {}))
        except Exception as exc:
            loc = b._safe_exc_location(exc)
        else:
            self.fail('expected AttributeError')
        self.assertRegex(loc, r'^profile_behavior\.py:\d+ in (inventory|trace)$')

