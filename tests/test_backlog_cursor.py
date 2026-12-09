"""The backlog cursor must advance past mail that is deliberately NOT judged (Fase F5).

`uids_since(last)[:max_mails_per_cycle]` takes the LOWEST uids first. When the bottom of
the INBOX is a block of `\Deleted` (client deleted, server not yet expunged) or
already-judged uids, the old loop skipped them WITHOUT moving `last_uid`, so the same
dead window filled every cycle and the live mail behind it was never judged. Found live:
child1's first ten INBOX uids are exactly such a `\Deleted` block.

The rule under test: the cursor means "highest uid considered", not "highest uid judged"
— a skipped uid is a decision, and decisions move the cursor.
"""

import unittest
from unittest import mock

from dokimasia import main
from dokimasia.config import load_config


class _FakeBox:
    def __init__(self, deleted: set[int]):
        self._deleted = deleted

    def current_flags(self, uid: int) -> set[str]:
        return {"\\Deleted"} if uid in self._deleted else set()


class _FakeStore:
    def __init__(self, known: set[int]):
        self._known = known
        self.advanced: list[int] = []

    def is_new(self, mailbox: str, uid: int, message_id: str | None) -> bool:
        return uid not in self._known

    def set_last_uid(self, mailbox: str, uid: int) -> None:
        self.advanced.append((mailbox, uid))


class JudgeBacklogTest(unittest.TestCase):
    """Drives `_judge_backlog` with a fake store/box and a stubbed `process_uid`."""

    def setUp(self):
        import pathlib
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp())
        p = d / "mb.toml"
        p.write_text('[imap]\nmailbox = "test@example.com"\npassword_env = "MG_TEST_PW"\n')
        with mock.patch.dict("os.environ", {"MG_TEST_PW": "x"}, clear=False):
            self.cfg = load_config(p)
        self.box = _FakeBox(deleted={1, 2})
        self.store = _FakeStore(known={3})
        patcher = mock.patch.object(main, "process_uid")
        self.process_uid = patcher.start()
        self.addCleanup(patcher.stop)

    def test_skipped_uids_advance_the_cursor(self):
        main._judge_backlog(self.cfg, self.store, self.box,
                            [1, 2, 3, 4], baseline=None, dry_run=False)
        # uid 1, 2: \Deleted → skipped, cursor moves. uid 3: already judged → skipped,
        # cursor moves. uid 4: judged, cursor moves. Nothing stalls.
        self.assertEqual(self.store.advanced,
                         [("test@example.com", 1), ("test@example.com", 2),
                          ("test@example.com", 3), ("test@example.com", 4)])
        self.process_uid.assert_called_once()
        self.assertEqual(self.process_uid.call_args.kwargs.get("dry_run"), False)

    def test_a_dead_block_can_never_fill_the_window_twice(self):
        # child1's live shape: ten dead uids, then live mail.
        self.box = _FakeBox(deleted=set(range(1, 11)))
        self.store = _FakeStore(known=set())
        main._judge_backlog(self.cfg, self.store, self.box,
                            list(range(1, 11)), baseline=None, dry_run=False)
        self.assertEqual([u for _mb, u in self.store.advanced], list(range(1, 11)))
        self.process_uid.assert_not_called()
        # after this cycle last_uid == 10, so the NEXT window starts at the live mail —
        # with the old loop last_uid stayed 0 and this cycle repeated forever.

    def test_dry_run_moves_nothing(self):
        main._judge_backlog(self.cfg, self.store, self.box,
                            [1, 2, 3, 4], baseline=None, dry_run=True)
        self.assertEqual(self.store.advanced, [])
        self.process_uid.assert_called_once()
        self.assertEqual(self.process_uid.call_args.kwargs.get("dry_run"), True)


if __name__ == "__main__":
    unittest.main()
