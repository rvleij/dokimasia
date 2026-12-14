"""PG acceptance tests for Gmail ledger-backed unflagging and backfill flagged-MID exclusion."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dokimasia import backfill, card_intents
from tests.test_decisions_pg import DecisionFixture, SOCKET

ALICE = "alice@example.com"
BOB = "bob@example.org"


class _FakeConn:
    def __init__(self, box):
        self._box = box

    def noop(self):
        return "OK", [b"PONG"]

    def uid(self, cmd, *args):
        c = str(cmd or "").upper()
        if c == "SEARCH":
            # Expect: (None, "HEADER", "Message-ID", message_id)
            if len(args) >= 4 and str(args[1]).upper() == "HEADER" and str(args[2]).upper() == "MESSAGE-ID":
                target = str(args[3]).strip().lower()
                folder_msgs = self._box.folders.get(self._box.selected, {})
                hits = [
                    str(uid).encode("ascii")
                    for uid, item in sorted(folder_msgs.items())
                    if str(item.get("mid") or "").strip().lower() == target
                ]
                return "OK", [b" ".join(hits)]
            return "OK", [b""]
        return "NO", [b"unsupported"]


class _FakeGmailBox:
    def __init__(
        self,
        *,
        supports_custom_keywords: bool = False,
        folders: dict[str, dict[int, dict]] | None = None,
        uidvalidity: dict[str, int] | None = None,
    ):
        self.supports_custom_keywords = supports_custom_keywords
        self.folders: dict[str, dict[int, dict]] = folders if folders is not None else {
            "INBOX": {},
            "AI Quarantine": {},
        }
        self.uidvalidity: dict[str, int] = uidvalidity if uidvalidity is not None else {
            "INBOX": 17,
            "AI Quarantine": 99,
        }
        self.selected = "INBOX"
        self.conn = _FakeConn(self)
        self.removed_flags: list[tuple[str, int, str]] = []
        self.copied: list[tuple[int, str, str]] = []
        self.expunged: list[tuple[str, int]] = []
        self._next_uid = 500

    def select(self, folder: str, readonly: bool = False) -> int:
        _ = readonly
        if folder not in self.folders:
            raise RuntimeError(f"NO [NONEXISTENT] {folder}")
        self.selected = folder
        return int(self.uidvalidity.get(folder, 17))

    def current_flags(self, uid: int) -> list[str]:
        item = self.folders.get(self.selected, {}).get(int(uid))
        return list(item.get("flags", [])) if item else []

    def remove_flag(self, uid: int, flag: str) -> bool:
        item = self.folders.get(self.selected, {}).get(int(uid))
        if not item:
            return False
        self.removed_flags.append((self.selected, int(uid), str(flag)))
        item["flags"] = [f for f in item["flags"] if str(f).strip().lower() != str(flag).strip().lower()]
        return True

    def copy_to(self, uid: int, target: str, message_id: str) -> bool:
        item = self.folders.get(self.selected, {}).get(int(uid))
        if not item or str(item.get("mid") or "").strip().lower() != str(message_id or "").strip().lower():
            return False
        self._next_uid += 1
        self.folders.setdefault(target, {})[self._next_uid] = {
            "mid": item["mid"],
            "flags": list(item["flags"]),
        }
        self.copied.append((int(uid), target, message_id))
        return True

    def safe_expunge(self, uid: int) -> bool:
        folder_map = self.folders.get(self.selected, {})
        if int(uid) not in folder_map:
            return False
        del folder_map[int(uid)]
        self.expunged.append((self.selected, int(uid)))
        return True


def _store_for(conn):
    return SimpleNamespace(db=conn, mailbox=ALICE)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class GmailLedgerUnflagPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        self.query(
            "TRUNCATE dokimasia.card_action, dokimasia.investigator_outbox, "
            "dokimasia.investigator_job, dokimasia.tier3_clawback_outbox, "
            "dokimasia.decision_review_result, dokimasia.decision_audit, "
            "dokimasia.decision, dokimasia.alerts, dokimasia.mail, "
            "dokimasia.mailbox RESTART IDENTITY CASCADE"
        )
        self.query(
            "INSERT INTO dokimasia.mailbox(addr, owner, enabled) "
            "VALUES (%s, 'alice', true), (%s, 'bob', true)",
            (ALICE, BOB),
        )

    def _insert_card_intent(
        self,
        *,
        nonce: str,
        action: str = "unflag_restore",
        mailbox: str = ALICE,
        addr: str = "sender@vendor.example",
        mid: str = "<msg-1@example.org>",
        source_folder: str = "AI Quarantine",
        uid: int = 10,
        uidvalidity: int = 99,
        result: str = "wacht",
        applied: bool = False,
    ) -> None:
        applied_sql = "now()" if applied else "NULL"
        legacy_action = action in ("trust", "hold", "junk", "investigate", "dismiss", "view")
        if legacy_action:
            self.query("ALTER TABLE dokimasia.card_action DISABLE TRIGGER card_rejects_legacy_claim")
        try:
            self.query(
                f"INSERT INTO dokimasia.card_action("
                f"nonce, action, mailbox, addr, mid, minted_at, used_at, result, applied_at, source_folder, uid, uidvalidity"
                f") VALUES (%s, %s, %s, %s, %s, now(), now(), %s, {applied_sql}, %s, %s, %s)",
                (nonce, action, mailbox, addr, mid, result, source_folder, uid, uidvalidity),
            )
        finally:
            if legacy_action:
                self.query("ALTER TABLE dokimasia.card_action ENABLE TRIGGER card_rejects_legacy_claim")

    def _fetch_action_row(self, nonce: str) -> tuple[str | None, str | None, int]:
        rows = self.query(
            "SELECT result, skip_reason, attempts FROM dokimasia.card_action WHERE nonce = %s",
            (nonce,),
        )
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_unflag_restore_gmail_mail_evidence_result_flagged(self):
        mid = "<gmail-ev-1@example.org>"
        self.query(
            "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, from_addr, first_seen, status, verdict, decision_evidence) "
            "VALUES (%s, 17, 10, %s, 'sender@vendor.example', 100.0, 'classified', 'suspicious', %s)",
            (ALICE, mid, json.dumps({"result": {"flagged": True}})),
        )
        self._insert_card_intent(
            nonce="nonce-gmail-ev",
            mid=mid,
            source_folder="AI Quarantine",
            uid=10,
            uidvalidity=99,
        )
        box = _FakeGmailBox(
            supports_custom_keywords=False,
            folders={
                "INBOX": {},
                "AI Quarantine": {10: {"mid": mid, "flags": [r"\Flagged"]}},
            },
        )
        res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)
        self.assertEqual(res["applied"], 1)
        self.assertEqual(res["failed"], 0)
        self.assertEqual(self._fetch_action_row("nonce-gmail-ev"), ("restored_unflagged", None, 0))
        self.assertIn(("AI Quarantine", 10, r"\Flagged"), box.removed_flags)
        self.assertEqual(len(box.copied), 1)
        self.assertEqual(box.folders["AI Quarantine"], {})
        inbox_msgs = list(box.folders["INBOX"].values())
        self.assertEqual(len(inbox_msgs), 1)
        self.assertEqual(inbox_msgs[0]["flags"], [])

    def test_unflag_restore_gmail_investigator_imap_flagged(self):
        mid = "<gmail-inv-ev@example.org>"
        self.query(
            "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, from_addr, first_seen, status, verdict, decision_evidence) "
            "VALUES (%s, 17, 20, %s, 'sender@vendor.example', 100.0, 'classified', 'safe', %s)",
            (ALICE, mid, json.dumps({"investigator": {"imap_flagged": True}})),
        )
        self._insert_card_intent(
            nonce="nonce-gmail-inv-ev",
            mid=mid,
            source_folder="INBOX",
            uid=20,
            uidvalidity=17,
        )
        box = _FakeGmailBox(
            supports_custom_keywords=False,
            folders={
                "INBOX": {20: {"mid": mid, "flags": [r"\Flagged"]}},
                "AI Quarantine": {},
            },
        )
        res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)
        self.assertEqual(res["applied"], 1)
        self.assertEqual(self._fetch_action_row("nonce-gmail-inv-ev"), ("unflagged", None, 0))
        self.assertEqual(box.folders["INBOX"][20]["flags"], [])

    def test_unflag_restore_gmail_investigator_outbox_proves_flag(self):
        mid = "<gmail-inv-outbox@example.org>"
        self.query(
            "INSERT INTO dokimasia.investigator_outbox("
            "mailbox, uidvalidity, uid, message_id, outcome, target_level, target_action, status, detail"
            ") VALUES (%s, 17, 21, %s, 'upgrade', 2, 'flag', 'applied', 'flagged:yellow:L2')",
            (ALICE, mid),
        )
        self._insert_card_intent(
            nonce="nonce-gmail-inv-outbox",
            mid=mid,
            source_folder="INBOX",
            uid=21,
            uidvalidity=17,
        )
        box = _FakeGmailBox(
            supports_custom_keywords=False,
            folders={
                "INBOX": {21: {"mid": mid, "flags": [r"\Flagged"]}},
                "AI Quarantine": {},
            },
        )
        res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)
        self.assertEqual(res["applied"], 1)
        self.assertEqual(self._fetch_action_row("nonce-gmail-inv-outbox"), ("unflagged", None, 0))
        self.assertEqual(box.folders["INBOX"][21]["flags"], [])

    def test_unflag_restore_gmail_clawback_outbox_proves_flag(self):
        mid = "<gmail-cb-outbox@example.org>"
        self.query(
            "INSERT INTO dokimasia.tier3_clawback_outbox("
            "mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode, status, reason"
            ") VALUES (%s, 777, 17, 23, %s, 'phishing', 'flag_only', 'applied', 'flagged_only')",
            (ALICE, mid),
        )
        self._insert_card_intent(
            nonce="nonce-gmail-cb-outbox",
            mid=mid,
            source_folder="INBOX",
            uid=23,
            uidvalidity=17,
        )
        box = _FakeGmailBox(
            supports_custom_keywords=False,
            folders={
                "INBOX": {23: {"mid": mid, "flags": [r"\Flagged"]}},
                "AI Quarantine": {},
            },
        )
        res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)
        self.assertEqual(res["applied"], 1)
        self.assertEqual(self._fetch_action_row("nonce-gmail-cb-outbox"), ("unflagged", None, 0))
        self.assertEqual(box.folders["INBOX"][23]["flags"], [])

    def test_unflag_restore_gmail_rejects_card_action_hold_and_preserved_human_flag(self):
        # 1. Historical card_action hold row WITHOUT mail/investigator/clawback flag proof -> must refuse unflag!
        mid_hold = "<gmail-hold-only@example.org>"
        self.query(
            "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, from_addr, first_seen, status, verdict, decision_evidence) "
            "VALUES (%s, 17, 30, %s, 'sender@vendor.example', 100.0, 'classified', 'safe', %s)",
            (ALICE, mid_hold, json.dumps({"result": {"flagged": False}})),
        )
        self._insert_card_intent(
            nonce="nonce-prior-hold",
            action="hold",
            mid=mid_hold,
            source_folder="INBOX",
            uid=30,
            uidvalidity=17,
            result="held",
            applied=True,
        )
        self._insert_card_intent(
            nonce="nonce-reject-hold",
            action="unflag_restore",
            mid=mid_hold,
            source_folder="INBOX",
            uid=30,
            uidvalidity=17,
        )

        # 2. investigator_outbox preserved_human / flagged_already_seen is NOT Dokimasia-owned -> restore moves, keeps \Flagged
        mid_human = "<gmail-human-star@example.org>"
        self.query(
            "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, from_addr, first_seen, status, verdict, decision_evidence) "
            "VALUES (%s, 17, 31, %s, 'sender@vendor.example', 100.0, 'classified', 'suspicious', %s)",
            (ALICE, mid_human, json.dumps({"result": {"preserved_existing_flag": True}})),
        )
        self.query(
            "INSERT INTO dokimasia.investigator_outbox("
            "mailbox, uidvalidity, uid, message_id, outcome, target_level, target_action, status, detail"
            ") VALUES (%s, 17, 31, %s, 'keep_human', 2, 'flag', 'applied', 'preserved_existing_flag')",
            (ALICE, mid_human),
        )
        self._insert_card_intent(
            nonce="nonce-human-quarantine",
            action="unflag_restore",
            mid=mid_human,
            source_folder="AI Quarantine",
            uid=31,
            uidvalidity=99,
        )

        box = _FakeGmailBox(
            supports_custom_keywords=False,
            folders={
                "INBOX": {30: {"mid": mid_hold, "flags": [r"\Flagged"]}},
                "AI Quarantine": {31: {"mid": mid_human, "flags": [r"\Flagged"]}},
            },
        )
        res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)
        self.assertEqual(res["skipped"], 1)
        self.assertEqual(res["applied"], 1)
        self.assertEqual(self._fetch_action_row("nonce-reject-hold"), ("skipped", "not_dokimasia_owned", 0))
        self.assertEqual(box.folders["INBOX"][30]["flags"], [r"\Flagged"])

        # Human-starred mail was restored to INBOX WITHOUT stripping \Flagged.
        self.assertEqual(self._fetch_action_row("nonce-human-quarantine"), ("restored", None, 0))
        self.assertEqual(box.folders["AI Quarantine"], {})
        restored_items = [v for k, v in box.folders["INBOX"].items() if v["mid"] == mid_human]
        self.assertEqual(len(restored_items), 1)
        self.assertEqual(restored_items[0]["flags"], [r"\Flagged"])

    def test_unflag_restore_custom_keyword_server_ignores_pg_ledger(self):
        mid = "<dovecot-ignores-ledger@example.org>"
        self.query(
            "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, from_addr, first_seen, status, verdict, decision_evidence) "
            "VALUES (%s, 17, 40, %s, 'sender@vendor.example', 100.0, 'classified', 'suspicious', %s)",
            (ALICE, mid, json.dumps({"result": {"flagged": True}})),
        )
        self._insert_card_intent(
            nonce="nonce-custom-kw",
            mid=mid,
            source_folder="INBOX",
            uid=40,
            uidvalidity=17,
        )
        box = _FakeGmailBox(
            supports_custom_keywords=True,
            folders={
                "INBOX": {40: {"mid": mid, "flags": [r"\Flagged"]}},
                "AI Quarantine": {},
            },
        )
        res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)
        self.assertEqual(res["skipped"], 1)
        self.assertEqual(self._fetch_action_row("nonce-custom-kw"), ("skipped", "not_dokimasia_owned", 0))
        self.assertEqual(box.folders["INBOX"][40]["flags"], [r"\Flagged"])

    def test_pg_savepoint_protects_card_action_transaction_on_lookup_error(self):
        mid = "<gmail-savepoint@example.org>"
        self._insert_card_intent(
            nonce="nonce-savepoint-safe",
            mid=mid,
            source_folder="INBOX",
            uid=50,
            uidvalidity=17,
        )
        box = _FakeGmailBox(
            supports_custom_keywords=False,
            folders={
                "INBOX": {50: {"mid": mid, "flags": [r"\Flagged"]}},
                "AI Quarantine": {},
            },
        )

        def _failing_table_probe(cur, name: str):
            _ = name
            # Trigger a real PostgreSQL SQL error inside SAVEPOINT mg_ledger_flag_chk
            cur.execute("SELECT 1 FROM dokimasia.definitely_missing_probe_tbl")
            return None

        with patch("dokimasia.card_intents._resolve_pg_optional_table", side_effect=_failing_table_probe):
            res = card_intents.apply_pending(_store_for(self.admin), box, mailbox=ALICE)

        # Fail-closed (skipped as not_dokimasia_owned), AND enclosing card_action UPDATE committed cleanly.
        self.assertEqual(res["skipped"], 1)
        self.assertEqual(res["failed"], 0)
        self.assertEqual(self._fetch_action_row("nonce-savepoint-safe"), ("skipped", "not_dokimasia_owned", 0))
        self.assertEqual(box.folders["INBOX"][50]["flags"], [r"\Flagged"])


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class GmailBackfillFlaggedMailMidsPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        self.query("TRUNCATE dokimasia.mail RESTART IDENTITY CASCADE")

    def _seed_mail(
        self,
        *,
        uid: int,
        mailbox: str = ALICE,
        mid: str,
        verdict: str,
        evidence: str,
    ) -> None:
        self.query(
            "INSERT INTO dokimasia.mail("
            "mailbox, uidvalidity, uid, message_id, from_addr, first_seen, status, verdict, decision_evidence"
            ") VALUES (%s, 17, %s, %s, 'sender@vendor.example', 100.0, 'classified', %s, %s)",
            (mailbox, uid, mid, verdict, evidence),
        )

    def test_load_flagged_mail_mids_covers_verdict_floor_move_and_investigator_upgrade(self):
        self._seed_mail(uid=1, mid="<Verdict-Phish@Example.ORG>", verdict="phishing", evidence="{}")
        self._seed_mail(uid=2, mid="<eff-lvl-2@example.org>", verdict="safe", evidence=json.dumps({"effective_level": 2}))
        self._seed_mail(uid=3, mid="<floor-phish@example.org>", verdict="safe", evidence=json.dumps({"floor": "phishing"}))
        self._seed_mail(uid=4, mid="<moved-true@example.org>", verdict="safe", evidence=json.dumps({"result": {"moved": True}}))
        self._seed_mail(uid=5, mid="<inv-upgrade@example.org>", verdict="safe", evidence=json.dumps({"investigator": {"outcome": "upgrade"}}))
        # Safe without upgrade or move -> must NOT be excluded
        self._seed_mail(uid=6, mid="<clean-safe@example.org>", verdict="safe", evidence=json.dumps({"effective_level": 0}))
        # Malformed JSON evidence on safe mail must not break pg_input_is_valid check
        self._seed_mail(uid=7, mid="<bad-json-safe@example.org>", verdict="safe", evidence="{not-valid-json")
        # Another mailbox's phishing row must not leak into ALICE
        self._seed_mail(uid=8, mailbox=BOB, mid="<bob-only@example.org>", verdict="phishing", evidence="{}")

        self.admin.autocommit = False
        try:
            mids = backfill._load_flagged_mail_mids(self.admin, "Alice@Example.com")
        finally:
            self.admin.rollback()
            self.admin.autocommit = True

        self.assertEqual(
            mids,
            {
                "<verdict-phish@example.org>",
                "<eff-lvl-2@example.org>",
                "<floor-phish@example.org>",
                "<moved-true@example.org>",
                "<inv-upgrade@example.org>",
            },
        )


if __name__ == "__main__":
    unittest.main()
