"""Offline TOML-to-action regression; no credentials, DB or network."""
import pathlib
import tempfile
import unittest

from dokimasia.config import load_config
from dokimasia.actions import apply_decision
from dokimasia.policy import Decision


class CommandLogBox:
    def __init__(self):
        self.commands = []

    def ensure_folder(self, folder):
        self.commands.append(("CREATE", folder))

    def copy_to(self, uid, folder, message_id):
        self.commands.append(("COPY", uid, folder, message_id))
        return True

    def safe_expunge(self, uid):
        self.commands.append(("SAFE_EXPUNGE", uid))
        return True


class SpamLoaderRegressionTest(unittest.TestCase):
    def load(self, folders):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "test.toml"
            path.write_text('[imap]\nmailbox="test@example.invalid"\n'
                            'password="TEST-NOT-A-SECRET"\n'
                            '[actions]\nmode="move"\nflag_review=false\n' + folders)
            return load_config(path)

    def test_empty_spam_survives_toml_loader(self):
        cfg = self.load('[folders]\nreview="AI Reviewed"\nspam=""\n')
        self.assertEqual(cfg.folders.spam, "")

    def test_nonempty_spam_is_not_silently_replaced(self):
        cfg = self.load('[folders]\nspam="Configured Spam"\n')
        self.assertEqual(cfg.folders.spam, "Configured Spam")

    def test_absent_spam_preserves_legacy_default(self):
        self.assertEqual(self.load("").folders.spam, "Junk")

    def test_named_junk_never_used_by_automatic_route(self):
        cfg = self.load('[folders]\nreview="AI Reviewed"\nspam="Junk"\n')
        for route in ('junk', 'review'):
            with self.subTest(route=route):
                box = CommandLogBox()
                done = apply_decision(cfg=cfg, uid=7, message_id='<TEST>',
                    decision=Decision('flag_and_move', True, 'high', 'red', route=route), box=box)
                self.assertEqual(done['folder'], 'AI Reviewed')
                self.assertEqual([c[2] for c in box.commands if c[0]=='COPY'], ['AI Reviewed'])

    def test_loaded_empty_spam_junk_route_only_copies_to_review(self):
        cfg = self.load('[folders]\nreview="AI Reviewed"\nspam=""\n')
        box = CommandLogBox()
        done = apply_decision(
            cfg=cfg, uid=7, message_id="<test@example.invalid>",
            decision=Decision("flag_and_move", True, "high", "red", route="junk"),
            box=box)
        self.assertEqual(box.commands, [
            ("CREATE", "AI Reviewed"),
            ("COPY", 7, "AI Reviewed", "<test@example.invalid>"),
            ("SAFE_EXPUNGE", 7)])
        self.assertEqual(done["folder"], "AI Reviewed")
        self.assertTrue(done["copied"] and done["moved"])
        self.assertFalse(any(c[0] == "COPY" and c[2] == "Junk" for c in box.commands))
        self.assertEqual(cfg.folders.spam, "")


if __name__ == "__main__":
    unittest.main()
