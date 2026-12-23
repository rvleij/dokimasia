"""Regression tests for pilot profile_action_outbox vs. Stage-2 investigator_outbox race,
_clear_warning_flags non-flagged server flag handling, and SQL migration 015 indexes.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import types
import unittest

from psycopg2.extras import RealDictCursor

from dokimasia import (
    actions,
    i18n,
    integrity,
    investigator_worker,
    profile_actions,
    profile_observation,
    review_metrics,
)
from dokimasia.imap_client import ProfileProbe
from dokimasia.store import discover_migrations
from tests.gap_fixtures import Box, config
from tests.test_decisions_pg import DecisionFixture, SOCKET, db

MBOX = "pilot-race@example.org"


class _FlagBox:
    def __init__(self, flags=(), *, supports_custom_keywords=True):
        self.flags = list(flags)
        self.supports_custom_keywords = supports_custom_keywords
        self.removed = []
        self.added = []

    def current_flags(self, uid):
        return list(self.flags)

    def remove_flag(self, uid, flag):
        self.removed.append(flag)
        self.flags = [f for f in self.flags if f.lower() != flag.lower()]
        return True

    def add_flag(self, uid, flag):
        self.added.append(flag)
        if not any(f.lower() == flag.lower() for f in self.flags):
            self.flags.append(flag)
        return True


class _RaceTransport(Box):
    """In-memory IMAP double supporting both profile_actions (CONDSTORE) and investigator_worker outbox."""

    def __init__(self, raw: bytes, *, uid: int = 18768, message_id: str = "<case212@sender.example>",
                 initial_flags=(r"\Recent",)):
        super().__init__(raw)
        self.uid_val = uid
        self.message_id = message_id
        self.flags = set(initial_flags)
        self.generation = 1
        self.modseq = 42
        self.supports_custom_keywords = True
        self.profile_writes = []
        self.added_flags = []
        self.removed_flags = []

    def select(self, folder, readonly=False):
        return self.generation

    def current_flags(self, uid):
        return sorted(self.flags)

    def add_flag(self, uid, flag):
        self.added_flags.append(flag)
        self.flags.add(flag)
        self.modseq += 1
        return True

    def remove_flag(self, uid, flag):
        self.removed_flags.append(flag)
        self.flags = {f for f in self.flags if f.lower() != flag.lower()}
        self.modseq += 1
        return True

    def peek_clawback_state(self, uid):
        if int(uid) != self.uid_val:
            return None
        return {
            "flags": sorted(self.flags),
            "modseq": self.modseq,
            "message_id": self.message_id,
        }

    def profile_probe(self, folder, validity, uid, *, readonly):
        if self.generation != validity or int(uid) != self.uid_val:
            return None
        return ProfileProbe(
            sha256(self.raw).hexdigest(),
            tuple(sorted(self.flags)),
            self.modseq,
            not readonly,
            not readonly,
        )

    def profile_flag(self, uid, modseq, flags):
        self.profile_writes.append((uid, modseq, tuple(flags)))
        self.flags.update(flags)
        self.modseq += 1
        return "accepted"


class PilotStage2RaceUnitTests(unittest.TestCase):
    def test_migration_015_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertEqual(migs.get(15), "015-concurrency-and-query-indexes.sql")
        asset = "deploy/sql/015-concurrency-and-query-indexes.sql"
        self.assertIn(asset, integrity.PROFILE_ASSETS)
        self.assertIn(asset, integrity.DAEMON)
        self.assertIn(asset, integrity.PORTAL_ASSETS)

    def test_new_action_reasons_in_metrics_and_trilingual_i18n(self):
        for code in ("stage2_cleared", "decision_resolved"):
            self.assertIn(code, review_metrics.ENUMS["action_reason"])
            for lang in ("en", "nl", "de"):
                with i18n.use_language(lang):
                    label = i18n.t(f"diagnostics.action_reason.{code}", default="")
                    self.assertTrue(label, f"missing {lang} label for {code}")

    def test_clear_dokimasia_flag_treats_unflagged_server_flags_as_no_flags(self):
        for server_flags in ([r"\Recent"], [r"\Seen", "NonJunk"], [actions.CHECKED_KEYWORD]):
            with self.subTest(flags=server_flags):
                box = _FlagBox(server_flags)
                effects = []
                res = actions.clear_dokimasia_flag(
                    box,
                    18768,
                    opts=actions.LabelOpts(mark_checked=True),
                    mark_checked_after_clear=True,
                    effects=effects,
                )
                self.assertEqual(res["reason"], "no_flags")
                self.assertTrue(res["checked"])
                self.assertIn("no_warning", effects)
                self.assertNotIn("warning_unchanged", effects)
                self.assertIn(actions.CHECKED_KEYWORD, box.flags)

    def test_clear_dokimasia_flag_still_preserves_human_flagged(self):
        for human_flags in ([r"\Flagged"], [r"\Flagged", r"\Seen"], [r"\Flagged", actions.CHECKED_KEYWORD]):
            with self.subTest(flags=human_flags):
                box = _FlagBox(human_flags)
                effects = []
                res = actions.clear_dokimasia_flag(
                    box,
                    18768,
                    opts=actions.LabelOpts(mark_checked=True),
                    mark_checked_after_clear=True,
                    effects=effects,
                )
                self.assertEqual(res["reason"], "not_dokimasia_owned")
                self.assertFalse(res.get("checked"))
                self.assertIn("human_flag_preserved", effects)
                self.assertIn("ownership_unproven", effects)
                self.assertIn("warning_unchanged", effects)
                self.assertIn(r"\Flagged", box.flags)
                self.assertEqual(box.removed, [])


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class PilotStage2RacePgTests(DecisionFixture):
    def _seed_pilot_delivery(self, conn, *, uid: int, mid: str, from_addr: str, raw: bytes,
                             outcome: str = "soft_clear", with_notice: bool = True):
        """Seed profile_scope (flag_only), mail, open decision, pending profile_action_outbox, and queued Stage-2 clear."""
        digest = sha256(raw).hexdigest()
        now_dt = datetime.now(timezone.utc)
        with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """INSERT INTO dokimasia.profile_scope(mailbox, active, cutoff, delivery_namespace)
                   VALUES (%s, true, %s, 'dovecot:test')
                   ON CONFLICT (mailbox) DO UPDATE SET active = true, cutoff = EXCLUDED.cutoff""",
                (MBOX, now_dt - timedelta(days=1)),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason)
                   VALUES (%s, 'flag_only', 'test:setup', 'pilot_race_test')""",
                (MBOX,),
            )
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, from_addr, from_domain, subject,
                    first_seen, status, verdict, confidence, reasons, decision_evidence)
                   VALUES (%s, 1, %s, %s, %s, 'sender.example', 'Invoice', %s,
                           'classified', 'review', 0.6, 'mime_divergence', %s)
                   ON CONFLICT (mailbox, uidvalidity, uid) DO UPDATE SET
                       message_id = EXCLUDED.message_id, from_addr = EXCLUDED.from_addr,
                       status = 'classified', verdict = 'review'""",
                (MBOX, uid, mid, from_addr, now_dt.timestamp(), json.dumps({"floor": "safe"})),
            )
            ident = profile_observation.observe_alias(cur, MBOX, ("INBOX", 1, uid))
            decision_id = profile_actions.intake(
                cur,
                mailbox=MBOX,
                uv=1,
                uid=uid,
                ident=ident,
                snapshot=digest,
                dossier={
                    "version": 1, "level": 1, "hard": False, "high_confidence_hard": False,
                    "payment_change": False, "shape": False, "delta": False,
                    "covered_hard": False, "protected": False, "sender_unique": True,
                },
                action="flag_only",
                colour="yellow",
                weak=False,
                delta=False,
                want_card=True,
                may_flag=True,
            )
            self.assertIsNotNone(decision_id)
            batch_id = None
            if with_notice:
                cur.execute(
                    """INSERT INTO dokimasia.decision_notice_batch(mailbox, kind, state, opens_at, send_after)
                       VALUES (%s, 'mail', 'pending', now(), now() + interval '5 minutes') RETURNING id""",
                    (MBOX,),
                )
                batch_id = cur.fetchone()["id"]
                cur.execute(
                    """INSERT INTO dokimasia.decision_notice_member(batch_id, decision_id)
                       VALUES (%s, %s)""",
                    (batch_id, decision_id),
                )
            outbox_id = None
            if outcome:
                cur.execute(
                    """INSERT INTO dokimasia.investigator_job
                       (mailbox, uidvalidity, uid, message_id, gate_reasons,
                        phase1_level, phase1_verdict, phase1_confidence, hold_alert, status, payload)
                       VALUES (%s, 1, %s, %s, ARRAY['phase1_review'], 1, 'review', 0.6, false, 'completed', %s)
                       RETURNING job_id""",
                    (MBOX, uid, mid, json.dumps({"facts": {"from_addr": from_addr}})),
                )
                job_id = cur.fetchone()["job_id"]
                cur.execute(
                    """INSERT INTO dokimasia.investigator_outbox
                       (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                        target_level, target_action, target_colour, summary, reasons, status)
                       VALUES (%s, %s, 1, %s, %s, %s, 0, 'none', '', 'Cleared by AI', ARRAY[]::text[], 'queued')
                       RETURNING outbox_id""",
                    (job_id, MBOX, uid, mid, outcome),
                )
                outbox_id = cur.fetchone()["outbox_id"]
            return decision_id, outbox_id, batch_id

    def _cfg(self, *, mark_checked: bool):
        base = config(mailbox=MBOX)
        return replace(
            base,
            actions=replace(base.actions, mode="move", flag_review=True, mark_checked=mark_checked),
        )

    def test_migration_015_indexes_exist_after_startup(self):
        conn = db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT indexname, indexdef FROM pg_indexes
                       WHERE schemaname = 'dokimasia' AND indexname = ANY(%s)""",
                    ([
                        "decision_audit_decision_id_idx",
                        "decision_review_result_mailbox_decided_idx",
                        "profile_action_outbox_pending_idx",
                        "investigator_outbox_delivery_idx",
                        "card_action_mailbox_delivery_action_idx",
                    ],),
                )
                defs = {r[0]: r[1] for r in cur.fetchall()}
            self.assertEqual(
                set(defs),
                {
                    "decision_audit_decision_id_idx",
                    "decision_review_result_mailbox_decided_idx",
                    "profile_action_outbox_pending_idx",
                    "investigator_outbox_delivery_idx",
                    "card_action_mailbox_delivery_action_idx",
                },
            )
            self.assertIn("lower(mailbox)", defs["investigator_outbox_delivery_idx"].lower())
        finally:
            conn.close()

    def test_stage2_clear_before_profile_drain_avoids_flag_churn_and_expires_card(self):
        """Case #212 exact scenario: Stage-2 soft_clear/iban_verified_clear queued before profile_actions.drain."""
        for idx, (outcome, mark_checked) in enumerate([
            ("soft_clear", True),
            ("soft_clear", False),
            ("iban_verified_clear", True),
            ("iban_verified_clear", False),
        ], start=1):
            with self.subTest(outcome=outcome, mark_checked=mark_checked):
                uid = 18760 + idx
                mid = f"<case212-{idx}@sender.example>"
                raw = f"From: billing@sender.example\r\nMessage-ID: {mid}\r\nSubject: Invoice {idx}\r\n\r\nBody\r\n".encode()
                conn = db()
                try:
                    decision_id, outbox_id, batch_id = self._seed_pilot_delivery(
                        conn, uid=uid, mid=mid, from_addr="billing@sender.example", raw=raw, outcome=outcome,
                    )
                    box = _RaceTransport(raw, uid=uid, message_id=mid, initial_flags=(r"\Recent",))
                    cfg = self._cfg(mark_checked=mark_checked)
                    store = types.SimpleNamespace(db=conn, dsn=conn.dsn, mailbox=MBOX)

                    # New end-of-cycle order: profile_actions.drain BEFORE investigator_worker.drain_outbox.
                    profile_actions.drain(conn.dsn, cfg, box)
                    # Pending flag must be superseded as no_effect (stage2_cleared) with zero IMAP flag writes.
                    self.assertEqual(box.profile_writes, [])
                    self.assertNotIn(r"\Flagged", box.flags)
                    self.assertNotIn("Dokimasia-Review", box.flags)

                    drained = investigator_worker.drain_outbox(store, cfg, box)
                    self.assertEqual(len(drained), 1)
                    self.assertEqual(drained[0]["status"], "applied")

                    # Check IMAP flags: never flagged, and Dokimasia-Checked stamped iff mark_checked=True.
                    self.assertNotIn(r"\Flagged", box.flags)
                    if mark_checked:
                        self.assertIn(actions.CHECKED_KEYWORD, box.flags)
                    else:
                        self.assertNotIn(actions.CHECKED_KEYWORD, box.flags)

                    with conn.cursor(cursor_factory=RealDictCursor) as cur:
                        cur.execute("SELECT status FROM dokimasia.decision WHERE id=%s", (decision_id,))
                        self.assertEqual(cur.fetchone()["status"], "expired")
                        cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id=%s", (batch_id,))
                        self.assertEqual(cur.fetchone()["state"], "cancelled")
                        cur.execute(
                            """SELECT o.status, r.reason FROM dokimasia.profile_action_outbox o
                               JOIN dokimasia.profile_action_receipt r USING(action_id)
                               WHERE o.decision_id=%s""",
                            (decision_id,),
                        )
                        pao = cur.fetchone()
                        self.assertEqual((pao["status"], pao["reason"]), ("no_effect", "stage2_cleared"))
                finally:
                    conn.close()

    def test_reverse_drain_order_supersedes_pending_profile_action_outbox(self):
        """Belt-and-suspenders: even if drain_outbox runs before profile_actions.drain, it never re-flags."""
        uid = 18771
        mid = "<case212-reverse@sender.example>"
        raw = f"From: billing@sender.example\r\nMessage-ID: {mid}\r\nSubject: Reverse\r\n\r\nBody\r\n".encode()
        conn = db()
        try:
            decision_id, _, _ = self._seed_pilot_delivery(
                conn, uid=uid, mid=mid, from_addr="billing@sender.example", raw=raw, outcome="soft_clear",
            )
            box = _RaceTransport(raw, uid=uid, message_id=mid, initial_flags=(r"\Recent", r"\Seen"))
            cfg = self._cfg(mark_checked=True)
            store = types.SimpleNamespace(db=conn, dsn=conn.dsn, mailbox=MBOX)

            # Reverse order: drain_outbox FIRST, then profile_actions.drain.
            drained = investigator_worker.drain_outbox(store, cfg, box)
            self.assertEqual(drained[0]["status"], "applied")
            profile_actions.drain(conn.dsn, cfg, box)

            self.assertEqual(box.profile_writes, [])
            self.assertNotIn(r"\Flagged", box.flags)
            self.assertIn(actions.CHECKED_KEYWORD, box.flags)
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT status FROM dokimasia.decision WHERE id=%s", (decision_id,))
                self.assertEqual(cur.fetchone()["status"], "expired")
                cur.execute(
                    """SELECT o.status, r.reason FROM dokimasia.profile_action_outbox o
                       JOIN dokimasia.profile_action_receipt r USING(action_id)
                       WHERE o.decision_id=%s""",
                    (decision_id,),
                )
                pao = cur.fetchone()
                self.assertEqual((pao["status"], pao["reason"]), ("no_effect", "stage2_cleared"))
        finally:
            conn.close()

    def test_preexisting_human_flag_is_strictly_preserved_in_pilot_race(self):
        """A human \\Flagged without Dokimasia ownership proof must never be cleared or stamped Checked."""
        uid = 18772
        mid = "<case212-human-star@sender.example>"
        raw = f"From: billing@sender.example\r\nMessage-ID: {mid}\r\nSubject: Starred\r\n\r\nBody\r\n".encode()
        conn = db()
        try:
            decision_id, _, _ = self._seed_pilot_delivery(
                conn, uid=uid, mid=mid, from_addr="billing@sender.example", raw=raw, outcome="soft_clear",
            )
            box = _RaceTransport(raw, uid=uid, message_id=mid, initial_flags=(r"\Flagged", r"\Seen"))
            cfg = self._cfg(mark_checked=True)
            store = types.SimpleNamespace(db=conn, dsn=conn.dsn, mailbox=MBOX)

            profile_actions.drain(conn.dsn, cfg, box)
            investigator_worker.drain_outbox(store, cfg, box)

            # Human star preserved, never stamped Checked, card remains open.
            self.assertIn(r"\Flagged", box.flags)
            self.assertNotIn(actions.CHECKED_KEYWORD, box.flags)
            self.assertEqual(box.removed_flags, [])
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT status FROM dokimasia.decision WHERE id=%s", (decision_id,))
                self.assertEqual(cur.fetchone()["status"], "open")
        finally:
            conn.close()

    def test_human_unflag_restore_blocks_pending_profile_action_flag(self):
        """If a human answered the Decision Card / queued unflag_restore before drain, skip stale flag."""
        uid = 18773
        mid = "<case212-human-release@sender.example>"
        raw = f"From: billing@sender.example\r\nMessage-ID: {mid}\r\nSubject: Released\r\n\r\nBody\r\n".encode()
        conn = db()
        try:
            decision_id, _, _ = self._seed_pilot_delivery(
                conn, uid=uid, mid=mid, from_addr="billing@sender.example", raw=raw, outcome="",
            )
            with conn, conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.card_action
                       (nonce, action, mailbox, addr, mid, minted_at, used_at, applied_at, result, source_folder, uid, uidvalidity)
                       VALUES ('nonce-rel-1', 'unflag_restore', %s, 'billing@sender.example', %s,
                               now(), now(), NULL, 'wacht', 'INBOX', %s, 1)""",
                    (MBOX, mid, uid),
                )
            box = _RaceTransport(raw, uid=uid, message_id=mid, initial_flags=(r"\Recent",))
            cfg = self._cfg(mark_checked=True)

            profile_actions.drain(conn.dsn, cfg, box)
            self.assertEqual(box.profile_writes, [])
            self.assertNotIn(r"\Flagged", box.flags)
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    """SELECT o.status, r.reason FROM dokimasia.profile_action_outbox o
                       JOIN dokimasia.profile_action_receipt r USING(action_id)
                       WHERE o.decision_id=%s""",
                    (decision_id,),
                )
                pao = cur.fetchone()
                self.assertEqual((pao["status"], pao["reason"]), ("no_effect", "decision_resolved"))
        finally:
            conn.close()

    def test_unused_unflag_restore_row_does_not_block_pending_profile_action_flag(self):
        """An unclicked/unused card_action row (used_at IS NULL) must not suppress pending flagging."""
        uid = 18774
        mid = "<case212-unused-release@sender.example>"
        raw = f"From: billing@sender.example\r\nMessage-ID: {mid}\r\nSubject: Unused\r\n\r\nBody\r\n".encode()
        conn = db()
        try:
            self._seed_pilot_delivery(
                conn, uid=uid, mid=mid, from_addr="billing@sender.example", raw=raw, outcome="",
            )
            with conn, conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.card_action
                       (nonce, action, mailbox, addr, mid, minted_at, used_at, applied_at, result, source_folder, uid, uidvalidity)
                       VALUES ('nonce-rel-unused', 'unflag_restore', %s, 'billing@sender.example', %s,
                               now(), NULL, NULL, 'wacht', 'INBOX', %s, 1)""",
                    (MBOX, mid, uid),
                )
            box = _RaceTransport(raw, uid=uid, message_id=mid, initial_flags=(r"\Recent",))
            cfg = self._cfg(mark_checked=True)

            profile_actions.drain(conn.dsn, cfg, box)
            self.assertEqual(len(box.profile_writes), 1)
            self.assertIn(r"\Flagged", box.flags)
        finally:
            conn.close()
