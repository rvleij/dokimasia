"""Pure synthetic time-series fixtures; no live imports, database or transport."""
import unittest
from dokimasia.silence import evaluate

BOXES = ('robin@example.com', 'partner@example.com', 'child1@example.com', 'child2@example.com')


class SilenceTests(unittest.TestCase):
    def setUp(self):
        self.samples = {box: {'cursor': '10', 'mail_stamp': [1, 900]} for box in BOXES}
        self.initial, errors = evaluate(self.samples, [], {}, now=1000)
        self.assertEqual(errors, [])

    def test_artificial_silence_all_four_exact_boundary(self):
        _, errors = evaluate(self.samples, [], self.initial, now=2800)
        self.assertEqual({e['mailbox'] for e in errors}, set(BOXES))
        self.assertTrue(all(e['reason'] == 'no_mail_and_cursor_stalled' for e in errors))

    def test_successful_idle_polls_are_not_processing_failure(self):
        for sample in self.samples.values():
            sample['poll_at'] = 2795
        _, errors = evaluate(self.samples, [], self.initial, now=2800)
        self.assertEqual(errors, [])

    def test_stale_poll_still_red(self):
        for sample in self.samples.values():
            sample['poll_at'] = 1000
        _, errors = evaluate(self.samples, [], self.initial, now=2800)
        self.assertEqual(len(errors), 4)

    def test_before_threshold_green(self):
        _, errors = evaluate(self.samples, [], self.initial, now=2799)
        self.assertEqual(errors, [])

    def test_normal_intake_green(self):
        for sample in self.samples.values():
            sample.update(cursor='11', mail_stamp=[2, 2790])
        state, errors = evaluate(self.samples, [], self.initial, now=2800)
        self.assertEqual(errors, [])
        self.assertTrue(all(s['mail_changed_at'] == 2800 for s in state.values()))

    def test_cursor_only_progress_no_false_silence(self):
        for sample in self.samples.values():
            sample['cursor'] = '11'
        _, errors = evaluate(self.samples, [], self.initial, now=2800)
        self.assertEqual(errors, [])

    def test_mailbox_isolation(self):
        self.samples[BOXES[0]]['mail_stamp'] = [2, 2790]
        _, errors = evaluate(self.samples, [], self.initial, now=2800)
        self.assertEqual({e['mailbox'] for e in errors}, set(BOXES[1:]))

    def test_undelivered_row_red_after_grace(self):
        alert = dict(id=112, mailbox=BOXES[0], created_at=1000, printed_at=None)
        _, errors = evaluate(self.samples, [alert], self.initial, now=1120)
        self.assertEqual(errors, [dict(mailbox=BOXES[0], reason='undelivered_alert', alert_id=112)])

    def test_delivered_row_green(self):
        alert = dict(id=1, mailbox=BOXES[0], created_at=900, printed_at=999)
        _, errors = evaluate(self.samples, [alert], self.initial, now=1120)
        self.assertEqual(errors, [])

    def candidate_failures(self, now=1120, /, **fields):
        alert = dict(id=208, mailbox=BOXES[1], created_at=1000, printed_at=None,
                     decision_candidate=True, decision_id=7)
        alert.update(fields)
        return evaluate(self.samples, [alert], self.initial, now=now)[1]

    def test_confirmed_sent_decision_without_legacy_stamp_is_green(self):
        self.assertEqual(self.candidate_failures(batch_id='TEST-batch', batch_state='sent',
                         batch_event_id='$TEST', batch_confirmed_at=1100), [])

    def test_decision_without_outbox_member_is_red_at_legacy_deadline(self):
        self.assertEqual(self.candidate_failures(1119), [])
        expected = [dict(mailbox=BOXES[1], reason='undelivered_alert', alert_id=208)]
        self.assertEqual(self.candidate_failures(), expected)
        self.assertEqual(self.candidate_failures(printed_at=1100), expected)

    def test_incomplete_or_unsent_batch_is_red_even_with_legacy_stamp(self):
        for fields in (dict(batch_state='pending'), dict(batch_event_id=''),
                       dict(batch_event_id='  '), dict(batch_event_id=None),
                       dict(batch_confirmed_at=None)):
            with self.subTest(fields=fields):
                proof: dict[str, object] = dict(batch_id='TEST-batch', batch_state='sent',
                                               batch_event_id='$TEST', batch_confirmed_at=1100,
                                               printed_at=1100)
                proof.update(fields)
                self.assertEqual(self.candidate_failures(**proof), [dict(
                    mailbox=BOXES[1], reason='undelivered_alert', alert_id=208)])

    def test_empty_mailbox_never_hidden(self):
        alert = dict(id=112, mailbox='', created_at=900, printed_at=None)
        _, errors = evaluate(self.samples, [alert], self.initial, now=1120)
        self.assertEqual({e['reason'] for e in errors}, {'unroutable_alert', 'undelivered_alert'})

    def test_missing_cursor_red(self):
        self.samples[BOXES[0]]['cursor'] = None
        _, errors = evaluate(self.samples, [], {}, now=1000)
        self.assertEqual(errors[0]['reason'], 'missing_daemon_cursor')

    def test_backward_clock_red(self):
        _, errors = evaluate(self.samples, [], self.initial, now=999)
        self.assertTrue(all(e['reason'] == 'clock_regressed' for e in errors))

    def test_intervals_validated(self):
        with self.assertRaises(ValueError):
            evaluate({}, [], {}, now=0, silence_seconds=0)


if __name__ == '__main__':
    unittest.main()
