"""#106 / #112: unified Dokimasia state keywords, Gmail labels and the opt-in Checked marker."""
import importlib.util
import pathlib
import tempfile
import textwrap
import unittest
from types import SimpleNamespace
from unittest import mock

from dokimasia import actions
from dokimasia.actions import (
    CHECKED_KEYWORD,
    LabelOpts,
    can_modify_existing_flag,
    clear_dokimasia_flag,
    is_dokimasia_owned,
    label_opts,
    mark_checked,
    remove_checked,
    set_flag_colour,
    stale_dokimasia_flags,
)
from dokimasia.imap_client import (
    _imap_utf7_decode,
    _imap_utf7_encode,
    _parse_gmail_labels,
    encode_gmail_label,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent


class FakeBox:
    """In-memory IMAP double: one message's FLAGS and (optionally) Gmail labels."""

    def __init__(self, flags=(), *, keywords=True, gmail=False, labels=()):
        self.flags = list(flags)
        self.labels = list(labels)
        self.supports_custom_keywords = keywords
        self.supports_gmail_labels = gmail
        self.ops = []

    def _has(self, flag):
        return any(f.lower() == flag.lower() for f in self.flags)

    def current_flags(self, uid):
        return list(self.flags)

    def add_flag(self, uid, flag):
        self.ops.append(("+", flag))
        if not self._has(flag):
            self.flags.append(flag)
        return True

    def remove_flag(self, uid, flag):
        self.ops.append(("-", flag))
        self.flags = [f for f in self.flags if f.lower() != flag.lower()]
        return True

    def current_gmail_labels(self, uid):
        return list(self.labels) if self.supports_gmail_labels else []

    def add_gmail_labels(self, uid, labels):
        if not self.supports_gmail_labels:
            return False
        for lbl in labels:
            self.ops.append(("+L", lbl))
            if lbl not in self.labels:
                self.labels.append(lbl)
        return True

    def remove_gmail_labels(self, uid, labels):
        if not self.supports_gmail_labels:
            return False
        for lbl in labels:
            self.ops.append(("-L", lbl))
        self.labels = [x for x in self.labels if x not in labels]
        return True


def acts(**kw):
    base = dict(mode="flag_only", flag_review=True, thunderbird_labels=False, apple_mail_colours=True,
                mark_checked=True, gmail_labels=True, gmail_star_warnings=True)
    base.update(kw)
    return SimpleNamespace(**base)


class OwnershipTest(unittest.TestCase):
    def test_checked_is_never_flag_ownership(self):
        flags = [r"\Flagged", CHECKED_KEYWORD]
        self.assertFalse(is_dokimasia_owned(flags))
        self.assertFalse(can_modify_existing_flag(flags))
        box = FakeBox(flags)
        self.assertFalse(set_flag_colour(box, 1, "orange", level=2, allow_dokimasia_upgrade=True))
        self.assertEqual(clear_dokimasia_flag(box, 1)["reason"], "not_dokimasia_owned")
        self.assertIn(r"\Flagged", box.flags)

    def test_new_and_legacy_keywords_prove_ownership(self):
        for kw in ("Dokimasia-Review", "Dokimasia-Suspicious", "Dokimasia-Phishing", "$DokimasiaSuspicious",
                   "MGAction112", "MGInv42", "MGClawback7"):
            with self.subTest(kw=kw):
                self.assertTrue(is_dokimasia_owned([r"\Flagged", kw]))

    def test_clear_removes_owned_warning_and_legacy_markers_only(self):
        box = FakeBox([r"\Flagged", "$MailFlagBit0", "Dokimasia-Suspicious", "MGInv42", "$DokimasiaReview",
                       "Work", r"\Seen"])
        res = clear_dokimasia_flag(box, 1)
        self.assertTrue(res["cleared"])
        self.assertEqual(sorted(box.flags), sorted(["Work", r"\Seen"]))


class KeywordWritesTest(unittest.TestCase):
    def test_warning_writes_single_new_keyword_and_strips_checked(self):
        box = FakeBox([CHECKED_KEYWORD])
        self.assertTrue(set_flag_colour(box, 1, "orange", level=2))
        self.assertIn("Dokimasia-Suspicious", box.flags)
        self.assertIn(r"\Flagged", box.flags)
        self.assertIn("$MailFlagBit0", box.flags)
        self.assertNotIn(CHECKED_KEYWORD, box.flags)
        self.assertFalse(any(f.startswith(("$Dokimasia", "MG")) for f in box.flags))

    def test_apple_mail_colours_off_writes_no_bits(self):
        box = FakeBox()
        set_flag_colour(box, 1, "orange", level=2, opts=LabelOpts(apple_mail_colours=False))
        self.assertFalse(any(f.startswith("$MailFlagBit") for f in box.flags))
        self.assertIn("Dokimasia-Suspicious", box.flags)

    def test_apple_mail_colours_off_keeps_foreign_bits_when_absent(self):
        box = FakeBox()
        set_flag_colour(box, 1, "red", level=3, opts=LabelOpts(apple_mail_colours=False))
        self.assertNotIn(("-", "$MailFlagBit0"), box.ops)

    def test_upgrade_swaps_state_keyword(self):
        box = FakeBox([r"\Flagged", "$MailFlagBit1", "Dokimasia-Review"])
        self.assertTrue(set_flag_colour(box, 1, "red", level=3, allow_dokimasia_upgrade=True))
        self.assertIn("Dokimasia-Phishing", box.flags)
        self.assertNotIn("Dokimasia-Review", box.flags)
        self.assertNotIn("$MailFlagBit1", box.flags)

    def test_stale_flags_include_checked_and_legacy(self):
        stale = stale_dokimasia_flags([CHECKED_KEYWORD, "$DokimasiaReview", "Dokimasia-Phishing", "Work"],
                                      "red", level=3)
        self.assertEqual(sorted(stale), sorted([CHECKED_KEYWORD, "$DokimasiaReview"]))


class GmailLabelTest(unittest.TestCase):
    def test_utf7_round_trip(self):
        for text in ("Dokimasia/Checked", "Dokimasia/Vérifié", "Dokimasia ✓", "A&B"):
            with self.subTest(text=text):
                self.assertEqual(_imap_utf7_decode(_imap_utf7_encode(text)), text)
        self.assertEqual(_imap_utf7_encode("A&B"), "A&-B")
        self.assertEqual(encode_gmail_label('a"b'), '"a\\"b"')

    def test_parse_gmail_labels(self):
        raw = b'1 (X-GM-LABELS ("\\\\Inbox" "Dokimasia/Review" Work "Dokimasia/V&AOk-rifi&AOk-") UID 5)'
        self.assertEqual(_parse_gmail_labels(raw), ["\\Inbox", "Dokimasia/Review", "Work", "Dokimasia/Vérifié"])
        self.assertEqual(_parse_gmail_labels(b"1 (UID 5)"), [])

    def test_gmail_warning_label_is_mutually_exclusive_and_stars(self):
        box = FakeBox(keywords=False, gmail=True, labels=["Dokimasia/Checked", "Work"])
        self.assertTrue(set_flag_colour(box, 1, "orange", level=2))
        self.assertEqual(sorted(box.labels), ["Dokimasia/Suspicious", "Work"])
        self.assertIn(r"\Flagged", box.flags)

    def test_gmail_labels_only_skips_star(self):
        box = FakeBox(keywords=False, gmail=True)
        self.assertTrue(set_flag_colour(box, 1, "red", level=3, opts=LabelOpts(gmail_star_warnings=False)))
        self.assertEqual(box.labels, ["Dokimasia/Phishing"])
        self.assertNotIn(r"\Flagged", box.flags)

    def test_no_x_gm_ext_falls_back_to_plain_flag(self):
        box = FakeBox(keywords=False, gmail=False)
        self.assertTrue(set_flag_colour(box, 1, "red", level=3, opts=LabelOpts(gmail_star_warnings=False)))
        self.assertEqual(box.flags, [r"\Flagged"])
        self.assertEqual(box.labels, [])

    def test_clear_removes_only_dokimasia_labels(self):
        box = FakeBox(keywords=False, gmail=True, labels=["Dokimasia/Review", "Family"])
        res = clear_dokimasia_flag(box, 1, opts=LabelOpts(gmail_star_warnings=False))
        self.assertTrue(res["cleared"])
        self.assertEqual(box.labels, ["Family"])

    def test_custom_label_map(self):
        cfg = SimpleNamespace(actions=SimpleNamespace(
            gmail_label_map=lambda: {0: "D/Gecontroleerd", 2: "D/Verdacht"}))
        opts = label_opts(cfg)
        self.assertEqual(opts.gmail_label(0), "D/Gecontroleerd")
        self.assertEqual(opts.gmail_label(2), "D/Verdacht")
        self.assertEqual(opts.gmail_label(1), "Dokimasia/Review")

    def test_label_opts_is_magicmock_safe(self):
        opts = label_opts(mock.MagicMock())
        self.assertEqual(opts, LabelOpts())


class MarkCheckedTest(unittest.TestCase):
    def test_off_by_default_and_dark_mode(self):
        box = FakeBox()
        self.assertFalse(mark_checked(box, 1, acts(mark_checked=False)))
        self.assertFalse(mark_checked(box, 1, acts(mode="dark")))
        self.assertFalse(mark_checked(box, 1, SimpleNamespace(mode="flag_only")))
        self.assertEqual(box.ops, [])

    def test_marks_without_touching_flagged_or_seen(self):
        box = FakeBox([r"\Flagged", r"\Seen"])
        self.assertTrue(mark_checked(box, 1, acts()))
        self.assertEqual(box.ops, [("+", CHECKED_KEYWORD)])
        self.assertIn(r"\Flagged", box.flags)

    def test_refuses_while_warning_present(self):
        for kw in ("Dokimasia-Review", "$DokimasiaPhishing"):
            box = FakeBox([r"\Flagged", kw])
            self.assertFalse(mark_checked(box, 1, acts()))
            self.assertNotIn(CHECKED_KEYWORD, box.flags)

    def test_gmail_checked_label_and_warning_label_guard(self):
        box = FakeBox(keywords=False, gmail=True)
        self.assertTrue(mark_checked(box, 1, acts()))
        self.assertEqual(box.labels, ["Dokimasia/Checked"])
        warned = FakeBox(keywords=False, gmail=True, labels=["Dokimasia/Suspicious"])
        self.assertFalse(mark_checked(warned, 1, acts()))
        self.assertEqual(warned.labels, ["Dokimasia/Suspicious"])

    def test_no_keywords_and_no_gmail_cannot_mark(self):
        self.assertFalse(mark_checked(FakeBox(keywords=False), 1, acts()))

    def test_remove_checked(self):
        box = FakeBox([CHECKED_KEYWORD], gmail=True, labels=["Dokimasia/Checked", "Work"])
        self.assertTrue(remove_checked(box, 1))
        self.assertNotIn(CHECKED_KEYWORD, box.flags)
        self.assertEqual(box.labels, ["Work"])

    def test_restore_warning_to_checked(self):
        box = FakeBox([r"\Flagged", "Dokimasia-Suspicious", "$MailFlagBit0"])
        res = clear_dokimasia_flag(box, 1, opts=label_opts(acts()), mark_checked_after_clear=True)
        self.assertTrue(res["cleared"])
        self.assertTrue(res["checked"])
        self.assertEqual(box.flags, [CHECKED_KEYWORD])

    def test_restore_without_opt_in_does_not_mark(self):
        box = FakeBox([r"\Flagged", "Dokimasia-Review"])
        res = clear_dokimasia_flag(box, 1, mark_checked_after_clear=True)
        self.assertNotIn("checked", res)
        self.assertEqual(box.flags, [])

    def test_apply_decision_mark_clean(self):
        box = FakeBox()
        cfg = SimpleNamespace(actions=acts(), folders=SimpleNamespace(review="AI Quarantine", spam="Junk"))
        from dokimasia.policy import Decision
        actions.apply_decision(cfg=cfg, uid=1, message_id="<a@b>", decision=Decision("none", False, "info", ""),
                               box=box, mark_clean=True)
        self.assertEqual(box.flags, [CHECKED_KEYWORD])


class FinalCleanGateTest(unittest.TestCase):
    def setUp(self):
        from dokimasia import main
        self.gate = main._final_clean_for_checked
        self.cfg = SimpleNamespace(actions=acts())
        self.clean = SimpleNamespace(action="none")

    def ok(self, **kw):
        args = dict(decision=self.clean, effective_apply_imap=True, inv_job_id=None, send_notice=False)
        args.update(kw)
        return self.gate(self.cfg, **args)

    def test_final_clean_only(self):
        self.assertTrue(self.ok())
        self.assertFalse(self.ok(inv_job_id=12))          # Stage 2 pending: worker stamps later
        self.assertFalse(self.ok(effective_apply_imap=False))  # observe-only catch-up
        self.assertFalse(self.ok(send_notice=True))
        self.assertFalse(self.ok(decision=SimpleNamespace(action="flag_only")))

    def test_dark_and_disabled(self):
        self.cfg = SimpleNamespace(actions=acts(mode="dark"))
        self.assertFalse(self.ok())
        self.cfg = SimpleNamespace(actions=acts(mark_checked=False))
        self.assertFalse(self.ok())

    def test_inline_lowered_soft_review_is_final_clean(self):
        # Flag investigation lowered a soft Phase-1 review: decision is rewritten to
        # flag_only/level 0/blue/no alert. That is a final clean verdict (no Stage 2 job).
        lowered = SimpleNamespace(action="flag_only", level=0, alert=False, colour="blue")
        base = dict(decision=lowered, lowered=True, model_verdict="safe", hard=False)
        self.assertTrue(self.ok(**base))
        # Every other final-clean guard still applies.
        self.assertFalse(self.ok(**dict(base, inv_job_id=7)))
        self.assertFalse(self.ok(**dict(base, send_notice=True)))
        self.assertFalse(self.ok(**dict(base, effective_apply_imap=False)))
        self.cfg = SimpleNamespace(actions=acts(mode="dark"))
        self.assertFalse(self.ok(**base))
        self.cfg = SimpleNamespace(actions=acts(mark_checked=False))
        self.assertFalse(self.ok(**base))

    def test_inline_lowered_requires_safe_model_level_zero_and_no_hard(self):
        lowered = SimpleNamespace(action="flag_only", level=0, alert=False, colour="blue")
        base = dict(decision=lowered, lowered=True, model_verdict="safe", hard=False)
        self.assertFalse(self.ok(**dict(base, lowered=False)))          # not lowered: real warning
        self.assertFalse(self.ok(**dict(base, model_verdict="review")))  # model itself warned
        self.assertFalse(self.ok(**dict(base, model_verdict="")))
        self.assertFalse(self.ok(**dict(base, hard=True)))               # hard floors never Checked
        self.assertFalse(self.ok(**dict(base, payment_changed=True)))    # payment risk never Checked
        self.assertFalse(self.ok(**dict(base, decision=SimpleNamespace(
            action="flag_only", level=1, alert=False, colour="yellow"))))
        self.assertFalse(self.ok(**dict(base, decision=SimpleNamespace(
            action="flag_only", level=0, alert=True, colour="blue"))))
        self.assertFalse(self.ok(**dict(base, decision=SimpleNamespace(
            action="flag_and_move", level=0, alert=False, colour="blue"))))
        # A lowered flag must not leak in through a missing or null level attribute.
        self.assertFalse(self.ok(**dict(base, decision=SimpleNamespace(
            action="flag_only", alert=False))))
        self.assertFalse(self.ok(**dict(base, decision=SimpleNamespace(
            action="flag_only", level=None, alert=False))))


class Stage2StampTest(unittest.TestCase):
    def _cfg(self, **kw):
        return SimpleNamespace(actions=acts(**kw), imap=SimpleNamespace(mailbox="a@b.c"))

    def _run(self, box, cfg, *, mid="<m@x>", clear=False, state_mid="<m@x>", uv=7):
        from dokimasia import investigator_worker as iw
        box.select = mock.MagicMock(return_value=uv)
        with mock.patch.object(iw, "_profile_imap_blocked_reason", return_value=None), \
             mock.patch.object(iw, "_peek_inbox_state",
                               return_value={"message_id": state_mid, "flags": list(box.flags)}):
            return iw._stamp_checked_after_stage2(box, cfg, mock.MagicMock(), "a@b.c", uidvalidity=7, uid=3,
                                                  expected_mid=mid, clear_owned_warning=clear)

    def test_disabled_is_noop(self):
        box = FakeBox()
        self.assertEqual(self._run(box, self._cfg(mark_checked=False)), "checked_disabled")
        self.assertEqual(box.flags, [])

    def test_clean_stage2_marks(self):
        box = FakeBox()
        self.assertEqual(self._run(box, self._cfg()), "checked")
        self.assertEqual(box.flags, [CHECKED_KEYWORD])

    def test_downgrade_swaps_owned_warning(self):
        box = FakeBox([r"\Flagged", "Dokimasia-Review", "$MailFlagBit1"])
        self.assertEqual(self._run(box, self._cfg(), clear=True), "checked")
        self.assertEqual(box.flags, [CHECKED_KEYWORD])

    def test_human_flag_survives_downgrade(self):
        box = FakeBox([r"\Flagged"])
        detail = self._run(box, self._cfg(), clear=True)
        self.assertEqual(detail, "checked_refused:not_dokimasia_owned")
        self.assertIn(r"\Flagged", box.flags)
        self.assertNotIn(CHECKED_KEYWORD, box.flags)

    def test_identity_guards(self):
        self.assertEqual(self._run(FakeBox(), self._cfg(), state_mid="<other@x>"), "checked_message_id_mismatch")
        self.assertEqual(self._run(FakeBox(), self._cfg(), uv=8), "checked_uidvalidity_mismatch")

    def test_profile_block(self):
        from dokimasia import investigator_worker as iw
        box = FakeBox()
        with mock.patch.object(iw, "_profile_imap_blocked_reason", return_value="profile_card_only"):
            detail = iw._stamp_checked_after_stage2(box, self._cfg(), mock.MagicMock(), "a@b.c", uidvalidity=7,
                                                    uid=3, expected_mid="<m@x>")
        self.assertEqual(detail, "checked_profile_card_only")
        self.assertEqual(box.flags, [])


class LabelsOnlyLedgerSafetyTest(unittest.TestCase):
    """Gmail labels-only warnings (gmail_star_warnings=False) must NEVER poison the \\Flagged ledger."""

    def test_apply_decision_and_move_record_flagged_false(self):
        from dokimasia.card_intents import _evidence_proves_flag
        from dokimasia.policy import Decision

        cfg_flag = SimpleNamespace(
            actions=acts(mode="flag_only", gmail_star_warnings=False),
            folders=SimpleNamespace(review="AI Quarantine", spam="Junk"),
        )
        box = FakeBox(keywords=False, gmail=True)
        done = actions.apply_decision(cfg=cfg_flag, uid=1, message_id="<m1@x>",
                                      decision=Decision("flag_and_move", True, "high", "orange", level=2), box=box)
        self.assertFalse(done["flagged"])
        self.assertTrue(done["gmail_labelled"])
        self.assertEqual(box.labels, ["Dokimasia/Suspicious"])
        self.assertNotIn(r"\Flagged", box.flags)
        self.assertFalse(_evidence_proves_flag({"result": done}))

        box_mv = FakeBox(keywords=False, gmail=True)
        box_mv.copy_to = mock.MagicMock(return_value=True)
        box_mv.safe_expunge = mock.MagicMock(return_value=True)
        mv = actions.guarded_quarantine_move(
            box_mv, 2, "<m2@x>", "AI Quarantine", colour="red", level=3,
            opts=LabelOpts(gmail_star_warnings=False),
        )
        self.assertFalse(mv["flagged"])
        self.assertTrue(mv["gmail_labelled"])
        self.assertTrue(mv["moved"])
        self.assertFalse(_evidence_proves_flag({"result": mv}))

    def test_investigator_and_clawback_return_labelled_and_fail_ledger_checks(self):
        from dokimasia import card_intents, clawback, investigator_worker as iw

        box = FakeBox(keywords=False, gmail=True)
        opts = LabelOpts(gmail_star_warnings=False)
        self.assertEqual(iw._apply_flag_condstore(box, 1, "red", 9, None, level=3, opts=opts), "labelled")
        self.assertNotIn(r"\Flagged", box.flags)
        self.assertEqual(clawback._apply_red_flag(box, 1, 9, None, opts=opts), "labelled")
        self.assertNotIn(r"\Flagged", box.flags)

        for detail in ("labelled:red", "labelled_moved:AI Quarantine", "labelled_already_seen", "labelled_missing_mid"):
            with self.subTest(detail=detail):
                self.assertFalse(card_intents._investigator_detail_proves_flag(detail))
        for reason in ("labelled_moved_ai_reviewed", "labelled_seen_in_inbox", "labelled_only"):
            with self.subTest(reason=reason):
                self.assertNotIn(reason, card_intents._CLAWBACK_FLAGGED_REASONS)
        self.assertFalse(card_intents._evidence_proves_flag({
            "result": {"flagged": False, "gmail_labelled": True},
            "investigator": {"imap_flagged": False, "imap_labelled": True},
        }))

    def test_add_before_remove_preserves_old_ownership_on_failure(self):
        box = FakeBox([r"\Flagged", "$MailFlagBit1", "Dokimasia-Review"])

        def fail_new(uid, flag):
            if flag == "Dokimasia-Phishing":
                raise RuntimeError("store failed")
            box.flags.append(flag)
            return True

        box.add_flag = fail_new
        set_flag_colour(box, 1, "red", level=3, allow_dokimasia_upgrade=True)
        self.assertIn("Dokimasia-Review", box.flags)

        # Even if an earlier colour bit raises before mg_kw is attempted, old ownership stays.
        box2 = FakeBox([r"\Flagged", "$MailFlagBit1", "Dokimasia-Review"])

        def fail_bit(uid, flag):
            if flag == "$MailFlagBit0":
                raise RuntimeError("bit rejected")
            box2.flags.append(flag)
            return True

        box2.add_flag = fail_bit
        set_flag_colour(box2, 1, "orange", level=2, allow_dokimasia_upgrade=True)
        self.assertIn("Dokimasia-Review", box2.flags)

    def test_rejected_flagged_store_records_flagged_false(self):
        from dokimasia.policy import Decision

        box = FakeBox(keywords=False, gmail=True)
        box.add_flag = mock.MagicMock(return_value=False)
        cfg = SimpleNamespace(
            actions=acts(mode="flag_only", gmail_star_warnings=True),
            folders=SimpleNamespace(review="AI Quarantine", spam="Junk"),
        )
        done = actions.apply_decision(cfg=cfg, uid=1, message_id="<m@x>",
                                      decision=Decision("flag_and_move", True, "high", "red", level=3), box=box)
        self.assertFalse(done["flagged"])
        self.assertTrue(done["gmail_labelled"])

    def test_hybrid_keyword_and_gmail_server_still_stars(self):
        box = FakeBox(keywords=True, gmail=True)
        ok, starred, labelled = actions._set_flag_colour_detail(
            box, 1, "orange", level=2, opts=LabelOpts(gmail_star_warnings=False),
        )
        self.assertTrue(ok)
        self.assertTrue(starred)
        self.assertTrue(labelled)
        self.assertIn(r"\Flagged", box.flags)

    def test_clear_refuses_checked_on_human_flag(self):
        box = FakeBox([r"\Flagged", "Work"])
        res = clear_dokimasia_flag(box, 1, opts=label_opts(acts()), mark_checked_after_clear=True)
        self.assertEqual(res["reason"], "not_dokimasia_owned")
        self.assertFalse(res["checked"])
        self.assertNotIn(CHECKED_KEYWORD, box.flags)
        self.assertIn(r"\Flagged", box.flags)


class ConfigTest(unittest.TestCase):
    BASE = """
        [imap]
        host = "imap.example.org"
        mailbox = "a@example.org"
        password_env = "X"
        [llm]
        base_url = "http://x"
        model = "m"
        [actions]
        mode = "flag_only"
    """

    def load(self, extra=""):
        from dokimasia.config import load_config
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "m.toml"
            p.write_text(textwrap.dedent(self.BASE) + textwrap.dedent(extra), encoding="utf-8")
            with mock.patch.dict("os.environ", {"X": "pw"}):
                return load_config(p)

    def test_defaults(self):
        a = self.load().actions
        self.assertFalse(a.mark_checked)
        self.assertTrue(a.apple_mail_colours)
        self.assertTrue(a.gmail_labels)
        self.assertTrue(a.gmail_star_warnings)
        self.assertEqual(a.gmail_label_map()[0], "Dokimasia/Checked")

    def test_prefix_and_override(self):
        a = self.load('gmail_label_prefix = "Mail Check"\ngmail_label_checked = "Mail Check/OK"\n').actions
        m = a.gmail_label_map()
        self.assertEqual(m[0], "Mail Check/OK")
        self.assertEqual(m[3], "Mail Check/Phishing")
        a_empty = self.load('gmail_label_checked = ""\n').actions
        self.assertEqual(a_empty.gmail_label_map()[0], "Dokimasia/Checked")

    def test_rejections(self):
        for bad in ('mark_checked = "yes"\n', 'gmail_label_prefix = ""\n', 'gmail_label_review = "\\\\Inbox"\n',
                    'gmail_label_review = "INBOX"\n', 'gmail_label_review = "a//b"\n',
                    'gmail_label_review = "Dokimasia/Phishing"\n', 'gmail_label_prefix = "a\\nb"\n',
                    'gmail_label_prefix = "[Gmail]"\n', 'gmail_label_review = "[Google Mail]/Checked"\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.load(bad)


def _load_cleanup():
    spec = importlib.util.spec_from_file_location("cleanup_imap_keywords", ROOT / "scripts/cleanup_imap_keywords.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CleanupScriptTest(unittest.TestCase):
    def setUp(self):
        self.mod = _load_cleanup()

    def test_plan_changes(self):
        plan = self.mod.plan_changes
        self.assertEqual(plan([r"\Flagged", "$DokimasiaReview", "MGInv4"]), ([], ["MGInv4"], "retired"))
        self.assertEqual(plan(["MGAction9", r"\Seen"]), ([], ["MGAction9"], "retired"))
        self.assertEqual(plan([r"\Flagged", "MGClawback2"]), ([], [], "kept_sole_proof"))
        self.assertEqual(plan([r"\Flagged", "Dokimasia-Checked", "MGAction42"]), ([], [], "kept_sole_proof"))
        self.assertEqual(plan([r"\Flagged", "$DokimasiaPhishing"], migrate_legacy=True),
                         (["Dokimasia-Phishing"], ["$DokimasiaPhishing"], "migrated"))
        self.assertEqual(plan([r"\Flagged", "$DokimasiaReview", "$DokimasiaPhishing"], migrate_legacy=True),
                         (["Dokimasia-Phishing"], ["$DokimasiaReview", "$DokimasiaPhishing"], "migrated"))
        self.assertEqual(plan([r"\Flagged", "Dokimasia-Review", "$DokimasiaPhishing"], migrate_legacy=True),
                         (["Dokimasia-Phishing"], ["Dokimasia-Review", "$DokimasiaPhishing"], "migrated"))
        self.assertEqual(plan([r"\Flagged", "Dokimasia-Phishing", "$DokimasiaReview"], migrate_legacy=True),
                         ([], ["$DokimasiaReview"], "migrated"))
        self.assertEqual(plan([r"\Flagged", "$MailFlagBit0", "Work", "$label1"]), ([], [], "clean"))

    def test_parse_fetch_with_modseq_between_uid_and_flags(self):
        rows = [b"1 (UID 5 MODSEQ (42) FLAGS (\\Flagged $DokimasiaReview))"]
        self.assertEqual(self.mod._parse_fetch(rows), [(5, [r"\Flagged", "$DokimasiaReview"])])

    def test_scan_dry_run_never_stores(self):
        conn = mock.MagicMock()
        conn.uid.side_effect = [
            ("OK", [b"5 6"]),
            ("OK", [b"1 (UID 5 FLAGS (\\Flagged $DokimasiaReview MGInv4))", b"2 (UID 6 FLAGS (\\Seen))"]),
        ]
        stats = self.mod.scan_folder(conn, "INBOX", apply=False, migrate_legacy=True)
        self.assertEqual(stats["messages"], 2)
        self.assertEqual(stats["retired_keywords"], 1)
        self.assertEqual(stats["legacy_keywords"], 1)
        self.assertFalse(any(c.args[0] == "STORE" for c in conn.uid.call_args_list))

    def test_scan_apply_adds_before_removing(self):
        conn = mock.MagicMock()
        conn.uid.side_effect = [
            ("OK", [b"5"]),
            ("OK", [b"1 (UID 5 FLAGS (\\Flagged $DokimasiaReview MGInv4))"]),
            ("OK", [None]),
            ("OK", [None]),
        ]
        stats = self.mod.scan_folder(conn, "INBOX", apply=True, migrate_legacy=True)
        stores = [c.args for c in conn.uid.call_args_list if c.args[0] == "STORE"]
        self.assertEqual(stores[0], ("STORE", "5", "+FLAGS.SILENT", "(Dokimasia-Review)"))
        self.assertEqual(stores[1], ("STORE", "5", "-FLAGS.SILENT", "(MGInv4 $DokimasiaReview)"))
        self.assertEqual(stats["updated"], 1)


class PolishFixesTest(unittest.TestCase):
    def test_apply_gmail_state_label_adds_before_removing_and_keeps_old_on_failure(self):
        box = FakeBox(keywords=False, gmail=True, labels=["Dokimasia/Review", "Work"])
        self.assertTrue(actions.apply_gmail_state_label(box, 1, 3, LabelOpts()))
        self.assertEqual(box.ops, [("+L", "Dokimasia/Phishing"), ("-L", "Dokimasia/Review")])
        self.assertEqual(sorted(box.labels), ["Dokimasia/Phishing", "Work"])

        box_fail = FakeBox(keywords=False, gmail=True, labels=["Dokimasia/Review"])
        box_fail.add_gmail_labels = mock.MagicMock(return_value=False)
        self.assertFalse(actions.apply_gmail_state_label(box_fail, 1, 3, LabelOpts()))
        self.assertEqual(box_fail.labels, ["Dokimasia/Review"])

    def test_alert_text_labels_only_wording_all_languages(self):
        from dokimasia.policy import Decision

        verdict = SimpleNamespace(verdict="suspicious", confidence=0.85, category="phish", asks_for={})
        facts = {"subject": "Test", "display_name": "A", "from_addr": "a@b.test", "registrable_domain": "b.test"}
        decision = Decision("flag_and_move", True, "high", "orange", level=2)
        expected = {
            "en": "Gmail warning label applied (no star)",
            "nl": "Gmail-waarschuwingslabel gezet (geen ster)",
            "de": "Gmail-Warnlabel gesetzt (kein Stern)",
        }
        for done in (
            {"mode": "flag_only", "flagged": False, "gmail_labelled": True, "moved": False, "in_place": False},
            {"mode": "move", "flagged": False, "gmail_labelled": True, "moved": False, "in_place": True},
        ):
            for lang, phrase in expected.items():
                with self.subTest(done=done, lang=lang):
                    txt = actions.alert_text(decision=decision, facts=facts, verdict=verdict, done=done,
                                             folder="AI Quarantine", lang=lang)
                    self.assertIn(phrase, txt)

    def test_guarded_restore_checks_preconditions_before_clearing(self):
        box = FakeBox([r"\Flagged", "Dokimasia-Phishing"])
        res1 = actions.guarded_restore_and_unflag(
            box, 1, "<m@x>", "Random Folder", opts=label_opts(acts()), mark_checked_after_clear=True,
        )
        self.assertEqual(res1, {"restored": False, "unflagged": False, "reason": "not_quarantine_folder"})
        self.assertIn("Dokimasia-Phishing", box.flags)
        self.assertNotIn(CHECKED_KEYWORD, box.flags)

        res2 = actions.guarded_restore_and_unflag(
            box, 1, "", "AI Quarantine", opts=label_opts(acts()), mark_checked_after_clear=True,
        )
        self.assertEqual(res2, {"restored": False, "unflagged": False, "reason": "missing_message_id"})
        self.assertIn("Dokimasia-Phishing", box.flags)
        self.assertNotIn(CHECKED_KEYWORD, box.flags)


if __name__ == "__main__":
    unittest.main()
