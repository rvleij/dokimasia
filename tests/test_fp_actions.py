"""The safe contract, the Checked marker and actual warning changes are independent."""
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from dokimasia import card_intents, investigator_worker as worker, telemetry
from scripts.replay_false_positives import Mailbox
from tests.fp_fixtures import CHECKED, FLAG, MAILBOX, MAILBOX_CASES, REVIEW


class WriterEffects(unittest.TestCase):
    def apply(self, name, *, box=None, block=None, outcome="soft_clear"):
        store = MagicMock()
        if box is None and name != "offline":
            box = Mailbox(name, MAILBOX_CASES[name][0])
        cfg = SimpleNamespace(imap=SimpleNamespace(mailbox=MAILBOX),
                              actions=SimpleNamespace(mode="dark" if name == "dark" else "flag_only",
                                                      mark_checked=name != "disabled"))
        row = dict(outbox_id=1, uidvalidity=7, uid=1, message_id="<test>", outcome=outcome,
                   target_level=0, target_action="none", phase1_level=1, hold_alert=name == "held",
                   payload=dict(catchup_observe_only=name == "observe"))
        with (telemetry.capture() as events,
              patch.object(card_intents, "_ledger_proves_dokimasia_flagged", return_value=name == "ledger"),
              patch.object(worker, "_profile_imap_blocked_reason", return_value=block),
              patch.object(worker, "_commit_deferred_thread_turn"),
              patch.object(worker, "_update_mail_evidence") as evidence):
            result = worker._apply_outbox_row(store, cfg, box, MAILBOX, row, "", None)
        self.assertEqual(result["status"], "applied")
        action, = [e["metrics"] for e in events if e["stage"] == "mailbox_action"]
        self.assertEqual(action["contract_outcome"], outcome)
        self.assertNotIn("PRIVATE", str(events))
        self.assertEqual(action["mailbox_effects"], evidence.call_args.args[-1]["mailbox_effects"])
        if box and name in MAILBOX_CASES and not block:
            self.assertCountEqual(box.flags, MAILBOX_CASES[name][1])
        return set(action["mailbox_effects"])

    def test_writer_effects(self):
        for name, effect in {
            "owned": "warning_removed", "read": "warning_removed", "legacy": "warning_removed",
            "held": "warning_held", "disabled": "warning_removed", "observe": "observe_only",
            "dark": "dark_mode", "offline": "mailbox_unavailable", "human": "human_flag_preserved",
            "human-checked": "ownership_unproven", "ledger": "warning_removed",
            "no-ledger": "ownership_unproven", "wrong-id": "identity_mismatch",
            "wrong-uidvalidity": "identity_mismatch", "missing": "message_missing",
        }.items():
            with self.subTest(name=name):
                effects = self.apply(name)
                self.assertIn(effect, effects)
                self.assertEqual("warning_removed" in effects, effect == "warning_removed")
                self.assertEqual("checked_applied" in effects, name in {"owned", "read", "legacy", "held"})
                if name == "disabled":
                    self.assertIn("checked_disabled", effects)
        self.assertIn("profile_restricted", self.apply("owned", block="profile_card_only"))
        self.assertEqual(self.apply("owned", outcome="iban_verified_clear"), {"warning_removed", "checked_applied"})

    def test_partial_and_failed_writes(self):
        box = Mailbox("partial", [FLAG, REVIEW])
        remove = box.remove_flag
        box.remove_flag = lambda uid, flag: flag != FLAG and remove(uid, flag)
        effects = self.apply("partial", box=box)
        self.assertIn("partial_clear", effects)
        self.assertIn(FLAG, box.flags)
        self.assertIn(CHECKED, box.flags)
        box.select = MagicMock(side_effect=OSError("PRIVATE"))
        self.assertEqual(self.apply("error", box=box), {"imap_error"})
        self.assertEqual(self.apply("empty", box=Mailbox("empty", [])), {"no_warning", "checked_applied"})
