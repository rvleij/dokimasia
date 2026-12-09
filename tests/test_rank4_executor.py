"""Manual executor command/checkpoint ordering with two synthetic directions."""
import unittest
from types import SimpleNamespace

from dokimasia import profile_actions


class Crash(BaseException):
    pass


class Box:
    def __init__(self, source, dest, crash=None, digest='digest'):
        self.src, self.dest = source, dest
        self.digest = digest
        self.source_uid, self.target_uid = 11, 21
        self.source_gen, self.target_gen = 1, 2
        self.rows = {(source, 11): (), (source, 12): (r'\Deleted',)}
        self.ops = []
        self.crash = crash

    def reverse(self):
        self.src, self.dest = self.dest, self.src
        self.source_uid, self.target_uid = self.target_uid, 31
        self.source_gen, self.target_gen = self.target_gen, self.source_gen

    def select(self, folder, readonly=False):
        assert folder == 'INBOX'
        return 1

    def profile_manual_target(self, folder, mid):
        assert folder == self.dest
        return self.target_gen, True

    def profile_probe(self, folder, gen, uid, *, readonly):
        assert gen == (self.source_gen if folder == self.src else self.target_gen)
        self.selected = folder
        self.readonly = readonly
        if (folder, uid) in self.rows:
            flags = self.rows[folder, uid]
            return SimpleNamespace(digest=self.digest, flags=flags, writable_deleted=not readonly,
                                   modseq=8 if flags else 7)

    def profile_copy(self, uid, *, destination):
        assert (self.selected, self.readonly, uid, destination) == (self.src, False, self.source_uid, self.dest)
        self.ops.append('copy')
        self.rows[destination, self.target_uid] = ()
        if self.crash == 'copy':
            raise Crash
        return self.target_gen, self.target_uid

    def profile_flag(self, uid, modseq, flags):
        assert (self.selected, self.readonly, uid, modseq, flags) == (self.src, False, self.source_uid, 7, [r'\Deleted'])
        self.ops.append('store')
        self.rows[self.src, uid] = tuple(flags)
        if self.crash == 'cleanup':
            raise Crash
        return 'accepted'

    def profile_uid_expunge(self, uid):
        assert (self.selected, self.readonly, uid) == (self.src, False, self.source_uid)
        self.ops.append('expunge')
        del self.rows[self.src, uid]
        if self.crash == 'expunge':
            raise Crash
        return True


class Rank4Executor(unittest.TestCase):
    def run_case(self, source, dest, crash=None):
        box = Box(source, dest, crash)
        row = dict(uidvalidity=1, uid=11, source_folder=source, snapshot_digest='digest',
                   message_id='<fixture@example.invalid>', proof=None, action_status='pending', stage=None,
                   effective_action='restore_inbox' if dest == 'INBOX' else 'spam_to_junk')
        events = []

        def stage(status, step, proof):
            events.append((step, tuple(box.ops)))
            row.update(action_status=status, stage=step, proof=dict(proof))

        def finish(status, reason, proof):
            row.update(action_status=status, reason=reason, proof=dict(proof))

        def execute():
            profile_actions._manual_move(box, dict(row), gate=lambda: None, checkpoint=stage, finish=finish)

        if crash:
            with self.assertRaises(Crash):
                execute()
            count = len(box.ops)
            execute()
            self.assertEqual(len(box.ops), count)
        else:
            execute()
        self.assertEqual(box.ops.count('copy'), 1)
        self.assertEqual(box.rows[source, 12], (r'\Deleted',))
        self.assertEqual([uid for folder, uid in box.rows if folder == dest], [21])
        self.assertEqual(events[0], ('copy', ()))
        if crash != 'copy':
            self.assertEqual(events[1], ('copy', ('copy',)))
        if crash in ('copy', 'cleanup'):
            self.assertEqual(row['action_status'], 'uncertain')
            self.assertIn((source, 11), box.rows)
        else:
            self.assertEqual(row['action_status'], 'succeeded')
            self.assertNotIn((source, 11), box.rows)

    def test_both_directions_and_restart(self):
        for source, dest in [('INBOX', 'Junk'), ('AI Reviewed', 'Junk'), ('Junk', 'INBOX')]:
            for crash in (None, 'copy', 'cleanup', 'expunge'):
                with self.subTest(source=source, dest=dest, crash=crash):
                    self.run_case(source, dest, crash)
