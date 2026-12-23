"""Capability-adaptive IMAP outbox unit tests (Tier A, Fastmail, Gmail, generic Tier B)."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from dokimasia import card_intents, config, imap_client, instance, profile_actions


RAW_MSG = b"Message-ID: <test-unified-1@example.test>\r\nFrom: sender@example.test\r\nSubject: Test\r\n\r\nHello\r\n"
RAW_DIGEST = sha256(RAW_MSG).hexdigest()


class _FakeBox:
    """Fake Mailbox implementing both Tier A and Tier B IMAP primitives."""

    def __init__(
        self,
        *,
        has_condstore: bool = True,
        has_uidplus: bool = True,
        supports_custom_keywords: bool = True,
        has_gmail: bool = False,
        spam_folder: str = "Junk",
        initial_flags: set[str] | None = None,
        uid: int = 10,
        uv: int = 100,
    ):
        self.has_condstore = has_condstore
        self.has_uidplus = has_uidplus
        self.supports_custom_keywords = supports_custom_keywords
        self.has_gmail = has_gmail
        self.spam_folder = spam_folder
        self.uid = uid
        self.uv = uv
        self.next_dest_uid = 500
        self.folders: dict[str, dict[int, tuple[bytes, set[str]]]] = {
            "INBOX": {uid: (RAW_MSG, set(initial_flags or ()))},
            "AI Quarantine": {},
            spam_folder: {},
        }
        self.folder_uvs = {"INBOX": uv, "AI Quarantine": 200, spam_folder: 300}
        self.gmail_labels: dict[int, set[str]] = {}
        self.calls: list[tuple] = []
        self.selected = "INBOX"

    @property
    def supports_gmail_labels(self) -> bool:
        return self.has_gmail

    def resolve_spam_folder(self, configured: str = "auto") -> str:
        if configured and configured.lower() != "auto":
            return configured
        return self.spam_folder

    def select(self, folder: str, readonly: bool = False) -> int:
        self.selected = folder
        self.calls.append(("SELECT", folder, readonly))
        return self.folder_uvs[folder]

    def current_flags(self, uid: int) -> set[str]:
        entry = self.folders.get(self.selected, {}).get(uid)
        return set(entry[1]) if entry else set()

    def profile_probe(self, folder: str, validity: int, uid: int, *, readonly: bool = True):
        self.selected = folder
        self.calls.append(("PROBE", folder, validity, uid, readonly))
        if self.folder_uvs.get(folder) != validity:
            return None
        entry = self.folders.get(folder, {}).get(uid)
        if entry is None:
            return None
        raw, flags = entry
        return imap_client.ProfileProbe(
            digest=sha256(raw).hexdigest(),
            flags=frozenset(flags),
            modseq=42 if self.has_condstore else None,
            writable_flags=bool(self.has_condstore and self.supports_custom_keywords),
            writable_deleted=bool(self.has_condstore and self.has_uidplus),
            has_condstore=self.has_condstore,
            has_uidplus=self.has_uidplus,
            supports_custom_keywords=self.supports_custom_keywords,
            supports_gmail_labels=self.has_gmail,
            basic_writable_flags=True,
            basic_writable_deleted=True,
        )

    def profile_manual_target(self, folder: str, message_id: str, *, require_condstore_uidplus: bool = True):
        self.calls.append(("MANUAL_TARGET", folder, message_id, require_condstore_uidplus))
        if folder not in self.folder_uvs:
            return None, False
        if require_condstore_uidplus and not (self.has_condstore and self.has_uidplus):
            return None, False
        return self.folder_uvs[folder], True

    def profile_flag(self, uid: int, modseq: int, tokens: list[str]) -> str:
        self.calls.append(("PROFILE_FLAG", uid, modseq, tuple(tokens)))
        raw, flags = self.folders[self.selected][uid]
        flags.update(tokens)
        return "accepted"

    def profile_unflag(self, uid: int, modseq: int, tokens: list[str]) -> str:
        self.calls.append(("PROFILE_UNFLAG", uid, modseq, tuple(tokens)))
        raw, flags = self.folders[self.selected][uid]
        flags.difference_update(tokens)
        return "accepted"

    def add_flag(self, uid: int, flag: str) -> bool:
        self.calls.append(("ADD_FLAG", uid, flag))
        raw, flags = self.folders[self.selected][uid]
        flags.add(flag)
        return True

    def remove_flag(self, uid: int, flag: str) -> bool:
        self.calls.append(("REMOVE_FLAG", uid, flag))
        raw, flags = self.folders[self.selected][uid]
        flags.discard(flag)
        return True

    def current_gmail_labels(self, uid: int) -> set[str]:
        return set(self.gmail_labels.get(uid, ()))

    def add_gmail_labels(self, uid: int, labels: list[str]) -> bool:
        self.calls.append(("GMAIL_LABEL", uid, tuple(labels)))
        self.gmail_labels.setdefault(uid, set()).update(labels)
        return True

    def remove_gmail_labels(self, uid: int, labels: list[str]) -> bool:
        self.gmail_labels.setdefault(uid, set()).difference_update(labels)
        return True

    def profile_copy(self, uid: int, destination: str = "AI Quarantine") -> tuple[int, int]:
        self.calls.append(("PROFILE_COPY", uid, destination))
        raw, flags = self.folders[self.selected][uid]
        self.next_dest_uid += 1
        duid = self.next_dest_uid
        self.folders.setdefault(destination, {})[duid] = (raw, set(flags))
        return self.folder_uvs[destination], duid

    def profile_copy_fallback(self, uid: int, *, destination: str, message_id: str | None = None, digest: str):
        self.calls.append(("PROFILE_COPY_FALLBACK", uid, destination))
        raw, flags = self.folders[self.selected][uid]
        if sha256(raw).hexdigest() != digest:
            return None
        self.next_dest_uid += 1
        duid = self.next_dest_uid
        self.folders.setdefault(destination, {})[duid] = (raw, set(flags))
        return self.folder_uvs[destination], duid

    def profile_delete(self, uid: int, modseq: int) -> str:
        self.calls.append(("PROFILE_DELETE", uid, modseq))
        raw, flags = self.folders[self.selected][uid]
        flags.add(r"\Deleted")
        return "accepted"

    def profile_uid_expunge(self, uid: int) -> bool:
        self.calls.append(("PROFILE_UID_EXPUNGE", uid))
        self.folders[self.selected].pop(uid, None)
        return True

    def safe_expunge(self, uid: int, expected_message_id: str | None = None) -> bool:
        self.calls.append(("SAFE_EXPUNGE", uid, expected_message_id))
        self.folders[self.selected].pop(uid, None)
        return True


def _fake_cfg(*, mode: str = "move", spam: str = "auto", allow_manual_spam_move: bool = True):
    return types.SimpleNamespace(
        imap=types.SimpleNamespace(mailbox="user@example.test"),
        actions=config.ActionsCfg(
            mode=mode,
            flag_review=True,
            gmail_labels=True,
            allow_manual_spam_move=allow_manual_spam_move,
        ),
        folders=types.SimpleNamespace(review="AI Quarantine", spam=spam, archive="Archive"),
        trusted_senders=frozenset(),
    )


class _DummyDB:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class UnifiedOutboxImapTests(unittest.TestCase):
    def _run_with_recorded_receipt(self, fn, box, cfg, action_row):
        receipts = []

        def fake_stage(cur, action, status, stage, proof):
            receipts.append(("stage", status, stage, dict(proof)))

        def fake_finish(cur, action, status, reason, proof):
            receipts.append(("finish", status, reason, dict(proof)))

        with (
            patch.object(profile_actions, "_gate", return_value=None),
            patch.object(profile_actions, "_stage", side_effect=fake_stage),
            patch.object(profile_actions, "_finish", side_effect=fake_finish),
        ):
            fn(_DummyDB(), MagicMock(), box, cfg, action_row)
        return receipts

    def test_tier_a_flag_and_move_uses_condstore_and_uidplus(self):
        box = _FakeBox(has_condstore=True, has_uidplus=True, supports_custom_keywords=True)
        cfg = _fake_cfg(mode="move")
        row = {
            "action_id": 1,
            "action_status": "pending",
            "effective_action": "flag",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "snapshot_digest": RAW_DIGEST,
            "colour": "yellow",
            "proof": {},
            "grant_id": None,
            "stage": None,
        }
        receipts = self._run_with_recorded_receipt(profile_actions._run_flag, box, cfg, row)
        self.assertEqual(receipts[-1][0:3], ("finish", "succeeded", "flag_verified"))
        self.assertTrue(any(c[0] == "PROFILE_FLAG" for c in box.calls))
        self.assertIn("Dokimasia-Review", box.folders["INBOX"][10][1])

        # Fresh unread message -> Tier A move to AI Quarantine
        box2 = _FakeBox(has_condstore=True, has_uidplus=True, supports_custom_keywords=True)
        move_row = dict(row, action_id=2, effective_action="move")
        receipts2 = self._run_with_recorded_receipt(profile_actions._run_move, box2, cfg, move_row)
        self.assertEqual(receipts2[-1][0:3], ("finish", "succeeded", "moved_verified"))
        self.assertTrue(any(c[0] == "PROFILE_COPY" for c in box2.calls))
        self.assertTrue(any(c[0] == "PROFILE_UID_EXPUNGE" for c in box2.calls))
        self.assertNotIn(10, box2.folders["INBOX"])
        self.assertEqual(len(box2.folders["AI Quarantine"]), 1)

    def test_gmail_tier_b_flag_and_manual_spam_with_dynamic_folder(self):
        box = _FakeBox(
            has_condstore=True,
            has_uidplus=True,
            supports_custom_keywords=False,
            has_gmail=True,
            spam_folder="[Gmail]/Spam",
        )
        cfg = _fake_cfg(mode="move", spam="auto")
        flag_row = {
            "action_id": 3,
            "action_status": "pending",
            "effective_action": "flag",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "snapshot_digest": RAW_DIGEST,
            "colour": "yellow",
            "proof": {},
            "grant_id": None,
            "stage": None,
        }
        receipts = self._run_with_recorded_receipt(profile_actions._run_flag, box, cfg, flag_row)
        self.assertEqual(receipts[-1][0:3], ("finish", "succeeded", "flag_verified"))
        self.assertEqual(receipts[-1][3]["tier"], "basic")
        self.assertTrue(receipts[-1][3]["gmail_labelled"])
        self.assertIn("\\Flagged", box.folders["INBOX"][10][1])
        self.assertNotIn("Dokimasia-Review", box.folders["INBOX"][10][1])
        self.assertIn("Dokimasia/Review", box.gmail_labels[10])

        # Manual spam move targets resolved [Gmail]/Spam!
        box_spam = _FakeBox(
            has_condstore=False,
            has_uidplus=False,
            supports_custom_keywords=False,
            has_gmail=True,
            spam_folder="[Gmail]/Spam",
        )
        manual_row = {
            "action_id": 4,
            "mailbox": "user@example.test",
            "action_status": "pending",
            "effective_action": "spam_to_junk",
            "decision_id": 99,
            "source_folder": "INBOX",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "manual_sender": "sender@example.test",
            "manual_effect_ref": "nonce-1",
            "manual_version": 1,
            "manual_cohort": 0,
            "snapshot_digest": RAW_DIGEST,
            "proof": {},
            "stage": None,
        }
        gate_row = {
            "cohort": 0, "mode": "spam_restore", "status": "answered",
            "choice": "review_spam", "effect_ref": "nonce-1", "source_version": 1,
        }

        class _GateCur:
            last_sql = ""

            def execute(self, sql, params=()):
                self.last_sql = sql

            def fetchone(self):
                if "profile_manual_bound" in self.last_sql and "EXISTS" in self.last_sql:
                    return {"bound": True}
                if "observation_id FROM profile_manual_bound" in self.last_sql:
                    return {"observation_id": None}
                return gate_row

        with (
            patch.object(profile_actions, "_stage"),
            patch.object(profile_actions, "_manual_block"),
            patch.object(profile_actions, "_finish") as mock_finish,
        ):
            profile_actions._run_manual(_DummyDB(), _GateCur(), box_spam, cfg, manual_row)
        self.assertEqual(mock_finish.call_args.args[2:4], ("succeeded", "manual_move_verified"))
        self.assertEqual(mock_finish.call_args.args[4]["destination"], "[Gmail]/Spam")
        self.assertEqual(len(box_spam.folders["[Gmail]/Spam"]), 1)
        self.assertNotIn(10, box_spam.folders["INBOX"])

    def test_generic_tier_b_move_without_condstore_or_uidplus(self):
        box = _FakeBox(has_condstore=False, has_uidplus=False, supports_custom_keywords=True)
        cfg = _fake_cfg(mode="move")
        move_row = {
            "action_id": 5,
            "action_status": "pending",
            "effective_action": "move",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "snapshot_digest": RAW_DIGEST,
            "colour": "red",
            "proof": {},
            "grant_id": None,
            "stage": None,
        }
        receipts = self._run_with_recorded_receipt(profile_actions._run_move, box, cfg, move_row)
        self.assertEqual(receipts[-1][0:3], ("finish", "succeeded", "moved_verified"))
        self.assertEqual(receipts[-1][3]["tier"], "basic")
        self.assertTrue(any(c[0] == "PROFILE_COPY_FALLBACK" for c in box.calls))
        self.assertTrue(any(c[0] == "SAFE_EXPUNGE" for c in box.calls))
        self.assertEqual(len(box.folders["AI Quarantine"]), 1)

    def test_seen_mail_falls_back_to_flagging_on_automatic_move(self):
        box = _FakeBox(initial_flags={r"\Seen"})
        cfg = _fake_cfg(mode="move")
        move_row = {
            "action_id": 6,
            "action_status": "pending",
            "effective_action": "move",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "snapshot_digest": RAW_DIGEST,
            "colour": "red",
            "proof": {},
            "grant_id": None,
            "stage": None,
        }
        receipts = self._run_with_recorded_receipt(profile_actions._run_move, box, cfg, move_row)
        self.assertEqual(receipts[-1][0:3], ("finish", "succeeded", "flag_verified"))
        self.assertIn(10, box.folders["INBOX"])
        self.assertEqual(len(box.folders["AI Quarantine"]), 0)

    def test_human_flagged_mail_never_overwritten(self):
        box = _FakeBox(initial_flags={r"\Flagged"})
        cfg = _fake_cfg(mode="move")
        flag_row = {
            "action_id": 7,
            "action_status": "pending",
            "effective_action": "flag",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "snapshot_digest": RAW_DIGEST,
            "colour": "yellow",
            "proof": {},
            "grant_id": None,
            "stage": None,
        }
        receipts = self._run_with_recorded_receipt(profile_actions._run_flag, box, cfg, flag_row)
        self.assertEqual(receipts[-1][0:3], ("finish", "no_effect", "existing_human_flag"))
        self.assertEqual(box.folders["INBOX"][10][1], {r"\Flagged"})

    def test_allow_manual_spam_move_false_blocks_imap_move(self):
        box = _FakeBox()
        cfg = _fake_cfg(mode="move", allow_manual_spam_move=False)
        manual_row = {
            "action_id": 8,
            "mailbox": "user@example.test",
            "action_status": "pending",
            "effective_action": "spam_to_junk",
            "decision_id": 99,
            "source_folder": "INBOX",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "manual_cohort": 0,
            "snapshot_digest": RAW_DIGEST,
            "proof": {},
            "stage": None,
        }
        with patch.object(profile_actions, "_finish") as mock_finish:
            profile_actions._run_manual(_DummyDB(), MagicMock(), box, cfg, manual_row)
        self.assertEqual(mock_finish.call_args.args[2:4], ("no_effect", "manual_spam_disabled"))
        self.assertIn(10, box.folders["INBOX"])

    def test_gmail_ownership_proven_from_profile_action_receipt(self):
        class _FakeCur:
            def __init__(self):
                self.last_sql = ""

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=()):
                self.last_sql = sql

            def fetchall(self):
                if "profile_action_outbox" in self.last_sql:
                    return [("flag_verified", {"flagged": True, "gmail_labelled": True})]
                return []

        class _FakePgConn:
            def cursor(self):
                return _FakeCur()

        def fake_resolve(_cur, name):
            return f"dokimasia.{name}" if name.startswith("profile_") else None

        with (
            patch.object(card_intents, "_is_pg", return_value=True),
            patch.object(card_intents, "_resolve_pg_optional_table", side_effect=fake_resolve),
        ):
            ok = card_intents._ledger_proves_dokimasia_flagged(
                _FakePgConn(),
                "user@example.test",
                "<test-unified-1@example.test>",
                uid=10,
                uidvalidity=100,
            )
        self.assertTrue(ok)

    def test_enable_profile_guard_emits_deprecation_warning(self):
        toml_text = (
            '[instance]\nname = "test"\n'
            '[mailboxes.alice]\n'
            'address = "alice@example.test"\n'
            'config = "config/mailboxes/alice.toml"\n'
            'enable_profile_guard = true\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "instance.toml"
            p.write_text(toml_text, encoding="utf-8")
            with self.assertLogs("dokimasia.instance", level="WARNING") as cm:
                parsed = instance.load_instance(p)
        self.assertTrue(parsed.mailboxes["alice"].enable_profile_guard)
        self.assertTrue(any("deprecated" in line.lower() for line in cm.output))

    def test_profile_copy_fallback_rejects_unsafe_message_id_before_copy(self):
        box = imap_client.Mailbox("imap.example.test", 993, "user@example.test", "secret")
        called = []

        class _Conn:
            def uid(self, *args):
                called.append(args)
                return "OK", [b""]

        box.conn = _Conn()
        box.selected = "INBOX"
        for bad_mid in (
            '<a" OR ALL "b@evil.example>',
            '<a\\b@evil.example>',
            '<a b@evil.example>',
            '<a\r\nLOGOUT@evil.example>',
            'not-bracketed@evil.example',
        ):
            with self.assertRaises(ValueError):
                box.profile_copy_fallback(
                    42, destination="AI Quarantine", message_id=bad_mid, digest="a" * 64,
                )
        self.assertEqual(called, [])

    def test_gmail_label_only_crash_recovery_returns_uncertain(self):
        box = _FakeBox(
            has_condstore=True,
            has_uidplus=True,
            supports_custom_keywords=False,
            has_gmail=True,
            spam_folder="[Gmail]/Spam",
        )
        import dataclasses
        cfg = _fake_cfg(mode="flag_only")
        cfg.actions = dataclasses.replace(cfg.actions, gmail_star_warnings=False)
        action_row = {
            "action_id": 88,
            "action_status": "applying",
            "effective_action": "flag",
            "uidvalidity": 100,
            "uid": 10,
            "message_id": "<test-unified-1@example.test>",
            "snapshot_digest": RAW_DIGEST,
            "colour": "yellow",
            "proof": {},
            "grant_id": None,
            "stage": "flag",
        }
        receipts = self._run_with_recorded_receipt(profile_actions._run_flag, box, cfg, action_row)
        self.assertEqual(receipts[-1][0:3], ("finish", "uncertain", "ack_unknown"))


if __name__ == "__main__":
    unittest.main()
