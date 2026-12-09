"""The mailbox half of a card click, without a server and without a real mailbox."""
from __future__ import annotations

import ast
import inspect
import unittest

from dokimasia import card_effects


class _Conn:
    def __init__(self, caps=b"IMAP4rev1"):
        self.caps = caps
        self.calls = []

    def capability(self):
        return "OK", [self.caps]

    def uid(self, command, *args):
        self.calls.append((command, args))
        if command == "SEARCH":
            return "OK", [b"7"]
        return "OK", [b"ok"]


class _Box:
    def __init__(self, caps=b"IMAP4rev1"):
        self.conn = _Conn(caps)
        self.selected = []
        self.flags = {7: []}

    def select(self, folder, readonly=False):
        self.selected.append((folder, readonly))
        return 1

    def current_flags(self, uid):
        return list(self.flags.get(uid, []))

    def add_flag(self, uid, flag):
        self.flags.setdefault(uid, []).append(flag)
        return True

    def remove_flag(self, uid, flag):
        self.flags[uid] = [f for f in self.flags.get(uid, []) if f != flag]
        return True

    def safe_expunge(self, uid):
        self.conn.calls.append(("safe_expunge", (uid,)))
        return True


class MovePathTest(unittest.TestCase):
    def test_copy_even_when_move_is_advertised(self):
        """imapsieve learns on COPY into Junk. MOVE would skip that learn."""
        box = _Box(caps=b"IMAP4rev1 MOVE UIDPLUS")
        out = card_effects.move_to_junk(
            box, message_id="<proof@x>", source_folder="DokimasiaTest", junk_folder="Junk")
        self.assertEqual(out["how"], "COPY+EXPUNGE")
        self.assertNotIn("MOVE", [c[0] for c in box.conn.calls])
        self.assertIn("COPY", [c[0] for c in box.conn.calls])

    def test_no_move_capability_uses_copy_then_guarded_expunge(self):
        box = _Box()
        out = card_effects.move_to_junk(
            box, message_id="<proof@x>", source_folder="DokimasiaTest", junk_folder="Junk")
        self.assertTrue(out["moved"])
        self.assertEqual(out["how"], "COPY+EXPUNGE")
        self.assertEqual(out["folder"], "Junk")
        verbs = [c[0] for c in box.conn.calls]
        self.assertIn("COPY", verbs)
        self.assertNotIn("MOVE", verbs)
        self.assertIn("safe_expunge", verbs)
        folders = [f for f, _ro in box.selected]
        self.assertEqual(set(folders), {"DokimasiaTest", "Junk"})

    def test_trash_is_refused_and_nothing_is_selected(self):
        box = _Box()
        out = card_effects.move_to_junk(
            box, message_id="<proof@x>", source_folder="DokimasiaTest", junk_folder="Trash")
        self.assertFalse(out["moved"])
        self.assertEqual(out["reason"], "refused_trash")
        self.assertEqual(box.conn.calls, [])
        self.assertEqual(box.selected, [])

    def test_hold_flags_in_place_and_never_copies(self):
        box = _Box()
        out = card_effects.flag_hold(
            box, message_id="<proof@x>", source_folder="DokimasiaTest")
        self.assertTrue(out["flagged"])
        self.assertTrue(out["in_place"])
        self.assertFalse(out["moved"])
        self.assertEqual(out["how"], "FLAG")
        self.assertIn(r"\Flagged", box.flags[7])
        self.assertNotIn("COPY", [c[0] for c in box.conn.calls])
        self.assertNotIn("safe_expunge", [c[0] for c in box.conn.calls])
        self.assertEqual({f for f, _ro in box.selected}, {"DokimasiaTest"})

    def test_the_module_never_calls_rspamd_or_aims_at_trash(self):
        src = inspect.getsource(card_effects)
        tree = ast.parse(src)
        calls = [n.func.attr for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
        self.assertFalse(any("learn" in c.lower() or "rspamd" in c.lower() for c in calls))
        imports = [a.name for n in ast.walk(tree) if isinstance(n, ast.Import)
                   for a in n.names]
        self.assertFalse(any("rspamd" in i for i in imports))
