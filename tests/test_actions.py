import unittest
from unittest import mock

from dokimasia.actions import (
    FLAG_COLOURS,
    alert_text,
    apply_decision,
    can_modify_existing_flag,
    clear_dokimasia_flag,
    guarded_quarantine_move,
    guarded_restore_and_unflag,
    set_flag_colour,
    stale_dokimasia_flags,
)
from dokimasia.policy import Decision


class ActionsTest(unittest.TestCase):
    def setUp(self):
        self.box = mock.MagicMock()
        self.box.copy_to.return_value = True
        self.box.safe_expunge.return_value = True
        self.box.current_flags.return_value = []
        self.cfg = mock.MagicMock(
            folders=mock.MagicMock(review="AI Quarantine", spam="Junk"),
            actions=mock.MagicMock(flag_review=True, mode="move", thunderbird_labels=False),
        )

    def run_with(self, decision):
        apply_decision(cfg=self.cfg, uid=7, message_id="<a@b>", decision=decision, box=self.box)
        return [c[0][1] for c in self.box.add_flag.call_args_list]

    def test_orange_sets_the_colour_bit_keyword_and_never_sets_seen(self):
        flags = self.run_with(Decision("flag_and_move", True, "high", "orange", level=2))
        self.assertIn(r"\Flagged", flags)
        self.assertIn("$MailFlagBit0", flags)
        self.assertIn("Dokimasia-Suspicious", flags)
        self.assertNotIn("$label2", flags)
        self.assertNotIn(r"\Seen", flags)

    def test_red_sets_no_colour_bits_and_sets_phishing_keyword(self):
        flags = self.run_with(Decision("flag_and_move", True, "high", "red", level=3))
        self.assertIn(r"\Flagged", flags)
        self.assertIn("Dokimasia-Phishing", flags)
        self.assertNotIn("$MailFlagBit0", flags)

    def test_thunderbird_labels_are_opt_in(self):
        self.cfg.actions.thunderbird_labels = True
        flags = self.run_with(Decision("flag_and_move", True, "high", "red", level=3))
        self.assertIn("Dokimasia-Phishing", flags)
        self.assertIn("$label1", flags)

    def test_a_flag_robin_set_himself_is_never_touched(self):
        self.box.current_flags.return_value = [r"\Flagged", "$MailFlagBit2"]
        self.run_with(Decision("flag_and_move", True, "high", "orange", level=2))
        self.assertFalse(self.box.add_flag.called)
        self.assertFalse(self.box.copy_to.called)

    def test_already_seen_mail_falls_back_to_flag_only_in_inbox(self):
        self.box.current_flags.return_value = [r"\Seen"]
        done = apply_decision(
            cfg=self.cfg, uid=7, message_id="<a@b>",
            decision=Decision("flag_and_move", True, "high", "red", level=3),
            box=self.box,
        )
        self.assertTrue(done["flagged"])
        self.assertTrue(done["in_place"])
        self.assertFalse(done["moved"])
        self.assertFalse(self.box.copy_to.called)

    def test_dark_mode_writes_nothing(self):
        self.cfg.actions.mode = "dark"
        self.run_with(Decision("flag_and_move", True, "high", "orange", level=2))
        self.assertFalse(self.box.copy_to.called)
        self.assertFalse(self.box.add_flag.called)

    def test_flag_only_mode_does_not_move(self):
        self.cfg.actions.mode = "flag_only"
        self.run_with(Decision("flag_and_move", True, "high", "orange", level=2))
        self.assertIn("$MailFlagBit0", [c[0][1] for c in self.box.add_flag.call_args_list])
        self.assertFalse(self.box.copy_to.called)

    def test_move_mode_moves_unread_into_AI_Quarantine(self):
        self.cfg.actions.mode = "move"
        self.run_with(Decision("flag_and_move", True, "high", "red", level=3))
        self.box.copy_to.assert_called_once_with(7, "AI Quarantine", "<a@b>")
        self.box.safe_expunge.assert_called_once_with(7)

    def test_an_automatic_junk_route_is_redirected_to_quarantine(self):
        self.cfg.actions.mode = "move"
        self.run_with(Decision("flag_and_move", True, "high", "red", level=3, route="junk"))
        self.box.copy_to.assert_called_once_with(7, "AI Quarantine", "<a@b>")
        self.assertNotIn(mock.call("Junk"), self.box.ensure_folder.call_args_list)

    def test_no_spam_folder_configured_falls_back_to_quarantine(self):
        self.cfg.folders.spam = ""
        self.cfg.actions.mode = "move"
        self.run_with(Decision("flag_and_move", True, "high", "red", level=3, route="junk"))
        self.box.copy_to.assert_called_once_with(7, "AI Quarantine", "<a@b>")

    def test_no_verified_copy_means_no_expunge(self):
        self.cfg.actions.mode = "move"
        self.box.copy_to.return_value = False
        self.run_with(Decision("flag_and_move", True, "high", "red", level=3))
        self.assertFalse(self.box.safe_expunge.called)

    def test_safe_mail_touches_nothing(self):
        self.run_with(Decision("none"))
        self.assertFalse(self.box.copy_to.called)
        self.assertFalse(self.box.add_flag.called)

    def test_a_rule_only_lift_flags_in_place_and_never_moves(self):
        """move mode still must not move a non-high-confidence rule lift."""
        self.cfg.actions.mode = "move"
        done = apply_decision(cfg=self.cfg, uid=7, message_id="<a@b>",
                              decision=Decision("flag_only", True, "high", "orange", level=2),
                              box=self.box)
        self.assertTrue(done["flagged"])
        self.assertTrue(done["in_place"])
        self.assertFalse(done["copied"] or done["moved"])
        self.assertFalse(self.box.copy_to.called)
        self.assertFalse(self.box.safe_expunge.called)
        self.assertIn("$MailFlagBit0", [c[0][1] for c in self.box.add_flag.call_args_list])

    def test_clear_dokimasia_flag_refuses_human_flag_and_clears_owned_flag(self):
        self.box.current_flags.return_value = [r"\Flagged", "$MailFlagBit2"]
        res_human = clear_dokimasia_flag(self.box, 7)
        self.assertFalse(res_human["cleared"])
        self.assertEqual(res_human["reason"], "not_dokimasia_owned")
        self.assertFalse(self.box.remove_flag.called)

        self.box.current_flags.return_value = [r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious", "$label2"]
        self.box.remove_flag.return_value = True
        res_mg = clear_dokimasia_flag(self.box, 7, thunderbird_labels=True)
        self.assertTrue(res_mg["cleared"])
        removed = [c[0][1] for c in self.box.remove_flag.call_args_list]
        self.assertIn(r"\Flagged", removed)
        self.assertIn("$DokimasiaSuspicious", removed)
        self.assertIn("$label2", removed)

    def test_ledger_owned_unflag_respects_custom_keywords_and_gmail_gate(self):
        # On custom-keyword server (supports_custom_keywords=True), ledger_owned never bypasses missing keyword.
        self.box.supports_custom_keywords = True
        self.box.current_flags.return_value = [r"\Flagged"]
        res_strict = clear_dokimasia_flag(self.box, 7, ledger_owned=True)
        self.assertFalse(res_strict["cleared"])
        self.assertEqual(res_strict["reason"], "not_dokimasia_owned")
        self.assertFalse(self.box.remove_flag.called)

        # On Gmail (supports_custom_keywords=False), ledger_owned=False still refuses (human star).
        self.box.supports_custom_keywords = False
        res_human_gmail = clear_dokimasia_flag(self.box, 7, ledger_owned=False)
        self.assertFalse(res_human_gmail["cleared"])
        self.assertEqual(res_human_gmail["reason"], "not_dokimasia_owned")
        self.assertFalse(self.box.remove_flag.called)

        # On Gmail (supports_custom_keywords=False), ledger_owned=True clears \Flagged cleanly.
        self.box.remove_flag.return_value = True
        res_owned_gmail = clear_dokimasia_flag(self.box, 7, thunderbird_labels=True, ledger_owned=True)
        self.assertTrue(res_owned_gmail["cleared"])
        self.box.remove_flag.assert_called_once_with(7, r"\Flagged")

    def test_guarded_quarantine_move_refuses_localized_gmail_forbidden_targets(self):
        from dokimasia.actions import guarded_quarantine_move
        for bad_target in (
            "[Gmail]/Spam",
            "[Gmail]/Trash",
            "[Gmail]/Bin",
            "[Gmail]/Prullenbak",
            "[Gmail]/Papierkorb",
            "[Google Mail]/Spam",
        ):
            with self.subTest(target=bad_target):
                box = mock.MagicMock()
                res = guarded_quarantine_move(box, 5, "<mid@example.org>", bad_target)
                self.assertFalse(res["copied"])
                self.assertEqual(res["reason"], "forbidden_target")
                box.copy_to.assert_not_called()

    def test_guarded_restore_and_unflag_from_quarantine(self):
        self.box.current_flags.return_value = [r"\Flagged", "$DokimasiaPhishing"]
        self.box.remove_flag.return_value = True
        res = guarded_restore_and_unflag(self.box, 7, "<a@b>", "AI Quarantine")
        self.assertTrue(res["restored"])
        self.assertTrue(res["unflagged"])
        self.box.copy_to.assert_called_once_with(7, "INBOX", "<a@b>")
        self.box.safe_expunge.assert_called_once_with(7)

    def test_restore_with_real_mailbox_never_expunges_inbox(self):
        from dokimasia.imap_client import Mailbox

        class _FakeConn:
            def __init__(self):
                self.current = None
                self.untagged_responses = {"UIDVALIDITY": [b"1"], "PERMANENTFLAGS": [rb"(\Seen \Flagged \*)"]}
                self.expunged_folders = []
                self.deleted_folders = []

            def select(self, folder, readonly=False):
                self.current = folder.strip('"')
                return "OK", [b"1"]

            def uid(self, cmd, *args):
                c = cmd.upper()
                if c == "FETCH":
                    return "OK", [(b"1 (UID 7 FLAGS (\\Flagged $MailFlagBit0 $DokimasiaPhishing))", b"")]
                if c == "STORE":
                    if len(args) >= 3 and "\\Deleted" in args[2]:
                        self.deleted_folders.append(self.current)
                    return "OK", [b""]
                if c == "COPY":
                    return "OK", [b""]
                if c == "SEARCH":
                    if "DELETED" in args:
                        return "OK", [b"7"]
                    return "OK", [b"99"]
                return "OK", [b""]

            def expunge(self):
                self.expunged_folders.append(self.current)
                return "OK", [b"1"]

        box = Mailbox("mail.example", 993, "u", "p")
        fake = _FakeConn()
        box.conn = fake
        box.select("AI Quarantine", readonly=False)

        res = guarded_restore_and_unflag(box, 7, "<restore@example>", "AI Quarantine")
        self.assertTrue(res["restored"])
        self.assertEqual(fake.deleted_folders, ["AI Quarantine"])
        self.assertEqual(fake.expunged_folders, ["AI Quarantine"])
        self.assertEqual(box.selected, "AI Quarantine")


class AlertTextTest(unittest.TestCase):
    """The DM must never say SAFE and "moved" in the same breath."""

    @staticmethod
    def verdict(v="safe", conf=0.95, cat="newsletter"):
        return mock.MagicMock(verdict=v, confidence=conf, category=cat,
                              reasons=["modelreason"], asks_for={})

    @staticmethod
    def facts():
        return {"subject": "Anthropic IPO", "display_name": "Trade Republic",
                "from_addr": "email@news.traderepublic.com",
                "registrable_domain": "traderepublic.com", "freemail": False}

    def test_a_rule_lift_names_the_effective_level_not_the_model_verdict(self):
        decision = Decision("flag_only", True, "high", "orange", level=2)
        text = alert_text(decision=decision, facts=self.facts(), verdict=self.verdict(),
                          done={"mode": "move", "moved": False, "flagged": True,
                                "in_place": True, "folder": ""},
                          folder="AI Reviewed",
                          signals={"history_hits": 33, "floor": "suspicious",
                                   "raises": [{"before": "safe", "floor": "suspicious",
                                               "reasons": ["linktekst www.sec.gov wijst naar x.example"],
                                               "hits": ["linktekst www.sec.gov wijst naar x.example"]}],
                                   "hits": ["linktekst www.sec.gov wijst naar x.example"]})
        self.assertNotIn("**SAFE**", text)
        self.assertIn("**SUSPICIOUS**", text)
        self.assertIn("model said safe", text)
        self.assertIn("prior contact: 33", text)
        self.assertIn("Rule raised the verdict", text)
        self.assertIn("stays in **INBOX**", text)
        from dokimasia import i18n
        with i18n.use_language("nl"):
            text_nl = alert_text(
                decision=decision, facts=self.facts(), verdict=self.verdict("safe", 0.95, "newsletter"),
                done={"mode": "flag_only", "flagged": True, "in_place": True}, folder="AI Quarantine",
                signals={"history_hits": 33, "floor": "suspicious", "hard": True,
                         "raises": [{"before": "safe", "floor": "suspicious",
                                     "reasons": ["linktekst www.sec.gov wijst naar x.example"],
                                     "hits": ["linktekst www.sec.gov wijst naar x.example"]}],
                         "hits": ["linktekst www.sec.gov wijst naar x.example"]},
            )
            self.assertIn("model zei safe", text_nl)
            self.assertIn("Regel tilde het oordeel op", text_nl)
            self.assertIn("blijft in **INBOX**", text_nl)

    def test_the_icon_matches_the_flag_colour(self):
        """A yellow review flag must not arrive under an orange icon."""
        d = Decision("flag_only", True, "review", "yellow", level=1)
        text = alert_text(decision=d, facts=self.facts(), verdict=self.verdict(),
                          done={"mode": "move", "flagged": True, "in_place": True},
                          folder="AI Reviewed", signals={"history_hits": 0, "hits": ["x"]})
        self.assertTrue(text.startswith("🟡 "))

    def test_an_agreeing_model_keeps_the_plain_header(self):
        decision = Decision("flag_and_move", True, "high", "red", level=3, route="junk")
        text = alert_text(decision=decision, facts=self.facts(),
                          verdict=self.verdict("phishing", 0.99, "bank"),
                          done={"mode": "move", "moved": True}, folder="Junk")
        self.assertTrue(text.startswith("🔴 **PHISHING** (99%)"))
        self.assertNotIn("regel tilde", text)


class ColourMapTest(unittest.TestCase):
    def test_all_seven_colours_are_defined(self):
        self.assertEqual(len(FLAG_COLOURS), 7)
        for name, bits in FLAG_COLOURS.items():
            self.assertLessEqual(len(bits), 3, name)

    def test_stale_bit_is_cleared_before_a_new_colour(self):
        box = mock.MagicMock()
        box.current_flags.return_value = [r"\Seen", "$MailFlagBit2"]
        set_flag_colour(box, 9, "yellow")
        removed = [c[0][1] for c in box.remove_flag.call_args_list]
        self.assertIn("$MailFlagBit2", removed)

    def test_quarantine_move_aborts_cleanly_when_folder_creation_fails(self):
        box = mock.MagicMock()
        box.current_flags.return_value = []
        box.add_flag.return_value = True
        box.ensure_folder.return_value = False
        res = guarded_quarantine_move(box, 5, "<mid@example.org>", "AI Quarantine")
        self.assertFalse(res["copied"])
        self.assertFalse(res["moved"])
        self.assertTrue(res["in_place"])
        self.assertEqual(res["reason"], "folder_create_failed")
        box.copy_to.assert_not_called()
        box.safe_expunge.assert_not_called()

    def test_stale_dokimasia_flags_covers_colours_keywords_labels_and_preserves_custom(self):
        # Orange -> Red: removes $MailFlagBit0 + $DokimasiaSuspicious, keeps \Flagged & unknown custom tags
        self.assertEqual(
            stale_dokimasia_flags(
                [r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious", "MGInv9", "CustomUserTag"],
                "red",
                level=3,
            ),
            ["$MailFlagBit0", "$DokimasiaSuspicious"],
        )
        # Yellow -> Orange: removes $MailFlagBit1 + $DokimasiaReview
        self.assertEqual(
            stale_dokimasia_flags(
                [r"\Flagged", "$MailFlagBit1", "$DokimasiaReview"],
                "orange",
                level=2,
            ),
            ["$MailFlagBit1", "$DokimasiaReview"],
        )
        # Yellow -> Red with Thunderbird labels enabled vs disabled
        self.assertEqual(
            stale_dokimasia_flags(
                [r"\Flagged", "$mailflagbit1", "$DokimasiaReview", "$label4", "MGAction3"],
                "red",
                level=3,
                thunderbird_labels=False,
            ),
            ["$mailflagbit1", "$DokimasiaReview"],
        )
        self.assertEqual(
            stale_dokimasia_flags(
                [r"\Flagged", "$mailflagbit1", "$DokimasiaReview", "$label4", "MGAction3"],
                "red",
                level=3,
                thunderbird_labels=True,
            ),
            ["$mailflagbit1", "$DokimasiaReview", "$label4"],
        )

    def test_can_modify_existing_flag_distinguishes_keyword_vs_gmail_servers(self):
        # Keyword-capable server ignores ledger_owned and demands IMAP keyword proof
        self.assertFalse(can_modify_existing_flag([r"\Flagged"], supports_custom_keywords=True, ledger_owned=True))
        self.assertTrue(can_modify_existing_flag([r"\Flagged", "$DokimasiaSuspicious"], supports_custom_keywords=True, ledger_owned=False))
        # Gmail / non-keyword server requires ledger_owned=True
        self.assertFalse(can_modify_existing_flag([r"\Flagged"], supports_custom_keywords=False, ledger_owned=False))
        self.assertTrue(can_modify_existing_flag([r"\Flagged"], supports_custom_keywords=False, ledger_owned=True))

    def test_set_flag_colour_upgrades_dokimasia_owned_and_blocks_human_flags(self):
        # Default (allow_dokimasia_upgrade=False) refuses even Dokimasia-owned \Flagged
        box_refuse = mock.MagicMock()
        box_refuse.supports_custom_keywords = True
        box_refuse.current_flags.return_value = [r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"]
        self.assertFalse(set_flag_colour(box_refuse, 9, "red", level=3))
        box_refuse.add_flag.assert_not_called()

        # allow_dokimasia_upgrade=True upgrades orange -> red and clears stale bits & keywords
        box_up = mock.MagicMock()
        box_up.supports_custom_keywords = True
        box_up.current_flags.return_value = [r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious", "$label2"]
        box_up.add_flag.return_value = True
        self.assertTrue(
            set_flag_colour(
                box_up, 9, "red", level=3, thunderbird_labels=True, allow_dokimasia_upgrade=True,
            )
        )
        removed = [c[0][1] for c in box_up.remove_flag.call_args_list]
        added = [c[0][1] for c in box_up.add_flag.call_args_list]
        self.assertIn("$MailFlagBit0", removed)
        self.assertIn("$DokimasiaSuspicious", removed)
        self.assertIn("$label2", removed)
        self.assertIn("Dokimasia-Phishing", added)
        self.assertIn("$label1", added)
        self.assertIn(r"\Flagged", added)

        # Human flag is still strictly refused even when allow_dokimasia_upgrade=True
        box_human = mock.MagicMock()
        box_human.supports_custom_keywords = True
        box_human.current_flags.return_value = [r"\Flagged", "$MailFlagBit2"]
        self.assertFalse(set_flag_colour(box_human, 9, "red", level=3, allow_dokimasia_upgrade=True))
        box_human.add_flag.assert_not_called()

        # Gmail server (supports_custom_keywords=False) permits upgrade iff ledger_owned=True
        box_gmail = mock.MagicMock()
        box_gmail.supports_custom_keywords = False
        box_gmail.current_flags.return_value = [r"\Flagged"]
        box_gmail.add_flag.return_value = True
        self.assertFalse(set_flag_colour(box_gmail, 9, "red", level=3, allow_dokimasia_upgrade=True, ledger_owned=False))
        self.assertTrue(set_flag_colour(box_gmail, 9, "red", level=3, allow_dokimasia_upgrade=True, ledger_owned=True))
        box_gmail.add_flag.assert_called_once_with(9, r"\Flagged")

    def test_guarded_quarantine_move_upgrades_and_moves_dokimasia_owned_orange_mail(self):
        # Unread Dokimasia-owned orange mail -> upgraded to red and moved to AI Quarantine
        box = mock.MagicMock()
        box.supports_custom_keywords = True
        box.current_flags.return_value = [r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"]
        box.add_flag.return_value = True
        box.ensure_folder.return_value = True
        box.copy_to.return_value = True
        box.safe_expunge.return_value = True
        res = guarded_quarantine_move(box, 5, "<mid@example.org>", "AI Quarantine", colour="red", level=3)
        self.assertTrue(res["flagged"])
        self.assertTrue(res["moved"])
        self.assertEqual(res["reason"], "moved")
        removed = [c[0][1] for c in box.remove_flag.call_args_list]
        self.assertIn("$MailFlagBit0", removed)
        self.assertIn("$DokimasiaSuspicious", removed)
        box.copy_to.assert_called_once_with(5, "AI Quarantine", "<mid@example.org>")
        box.safe_expunge.assert_called_once_with(5)

        # Already \Seen Dokimasia-owned orange mail -> upgraded to red in INBOX, not moved
        box_seen = mock.MagicMock()
        box_seen.supports_custom_keywords = True
        box_seen.current_flags.return_value = [r"\Seen", r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"]
        box_seen.add_flag.return_value = True
        res_seen = guarded_quarantine_move(box_seen, 6, "<seen@example.org>", "AI Quarantine", colour="red", level=3)
        self.assertTrue(res_seen["flagged"])
        self.assertTrue(res_seen["in_place"])
        self.assertFalse(res_seen["moved"])
        self.assertEqual(res_seen["reason"], "already_seen_flagged_only")
        box_seen.copy_to.assert_not_called()

        # Human flag still preserved
        box_human = mock.MagicMock()
        box_human.supports_custom_keywords = True
        box_human.current_flags.return_value = [r"\Flagged", "$MailFlagBit2"]
        res_human = guarded_quarantine_move(box_human, 7, "<hum@example.org>", "AI Quarantine", colour="red", level=3)
        self.assertFalse(res_human["moved"])
        self.assertEqual(res_human["reason"], "human_flag_preserved")
        box_human.copy_to.assert_not_called()


if __name__ == "__main__":
    unittest.main()
