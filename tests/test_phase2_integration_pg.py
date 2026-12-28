"""End-to-end Phase 2 integration tests against real disposable PostgreSQL and real Mailbox APIs.

Covers:
1. Full async pipeline: process_uid (hold_alert=True) -> investigator_job ->
   read-only worker claim/process_one_job -> investigator_trace ->
   single-writer drain_outbox (upgrade with verified copy_to + safe_expunge to AI Reviewed)
   + decision_evidence (text column) JSON merge + alerts table delivery.
2. Quiet auto-clear (soft_clear) via deterministic Sent-folder solicitation proof.
3. Real imap_client.Mailbox test (mocked box.conn): _peek_inbox_state, CONDSTORE profile_flag
   (accepted + MODIFIED conflict abort), human \\Flagged preservation, already-\\Seen fallback,
   and copy_to + safe_expunge.
4. ToolBelt(readonly_imap=True) restores INBOX strictly via EXAMINE (readonly=True).
5. Fail-closed fallback_alert on stale held-job sweep AND SAVEPOINT/fallback IMAP protection
   when enqueue_job fails inside process_uid.
6. High-risk Phase-1 (level >= 2 / hard hit) NEVER holds protection (hold_alert=False).
7. Backfill anti-poisoning: spoofed self-sender (dmarc=fail) in INBOX is skipped.
8. Ops scheduler registration (`profile-backfill`) and `integrity` runtime closure.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from email.message import EmailMessage
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import MagicMock, patch

from psycopg2.extras import RealDictCursor

from dokimasia import (
    backfill,
    classify,
    diagnostics,
    imap_client,
    integrity,
    investigator,
    investigator_worker,
    main,
    ops,
    virustotal,
)
from dokimasia.store import Store
from tests.gap_fixtures import Box, config
from tests.instance_fixture import FIXTURE_PATH
from dokimasia.config import BrandsCfg
from tests.test_decisions_pg import DecisionFixture, SOCKET, db


def _make_mail(
    uid: int,
    *,
    sender: str = "Alice Example <alice@supplier.example>",
    to_addr: str = "User <user@example.org>",
    subject: str = "Invoice payment request",
    message_id: str = "",
    refs: str = "",
    body: str = "Hi, please pay the updated invoice today.",
    auth: str = "dmarc=pass; dkim=pass header.d=supplier.example; spf=pass",
    authserv: str = "mail.example.org",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Message-ID"] = message_id or f"<p2-{uid}@supplier.example>"
    if refs:
        msg["References"] = refs
        msg["In-Reply-To"] = refs.split()[-1]
    if auth:
        msg["Authentication-Results"] = f"{authserv}; {auth}"
    msg["X-Spamd-Result"] = "default: False [-1.50 / 8.00]; BAYES_HAM(-1.0); DMARC_POLICY_ALLOW(-0.5)"
    msg.set_content(body)
    return msg.as_bytes()


def _verdict(**changes) -> classify.Verdict:
    asks = {
        "credentials": False, "payment": False, "personal_data": False,
        "attachment_open": False, "paid_service": False,
        "third_party_referral": False, "off_channel": False,
    }
    asks.update(changes.pop("asks_for", {}))
    base = classify.parse_response(json.dumps({
        "verdict": changes.pop("verdict", "safe"),
        "confidence": changes.pop("confidence", 0.90),
        "category": changes.pop("category", "correspondence"),
        "reasons": changes.pop("reasons", ["Normal message"]),
        "asks_for": asks,
    }))
    return replace(base, **changes) if changes else base


class _RealProtocolBox(Box):
    """Box test double implementing exact imap_client.Mailbox methods (copy_to/safe_expunge/profile_flag)."""

    def __init__(self, mails: dict[int, bytes], *, flags_by_uid: dict[int, set[str]] | None = None,
                 uidvalidity: int = 777, modseq: int | None = 42,
                 condstore_modified: bool = False,
                 condstore_unflag_modified: bool = False,
                 strict_modseq: bool = False,
                 supports_custom_keywords: bool = True):
        super().__init__(b"", history=0, sent=0)
        self.mails = dict(mails)
        self._uv = uidvalidity
        self._flags_by_uid = {u: set(f) for u, f in (flags_by_uid or {}).items()}
        self._modseq = modseq
        self._condstore_modified = condstore_modified
        self._condstore_unflag_modified = condstore_unflag_modified
        self._strict_modseq = strict_modseq
        self.selected = "INBOX"
        self.supports_custom_keywords = supports_custom_keywords
        self.select_calls: list[tuple[str, bool]] = []
        self.profile_flag_calls: list[tuple[int, int, list[str]]] = []
        self.profile_unflag_calls: list[tuple[int, int, list[str]]] = []
        self.copy_calls: list[tuple[int, str, str]] = []
        self.expunge_calls: list[int] = []
        self.ensured_folders: list[str] = []
        self.conn = self._make_fake_conn()

    def fetch_raw(self, uid: int) -> bytes:
        self.calls.append(("FETCH", uid))
        return self.mails[uid]

    def current_flags(self, uid: int) -> list[str]:
        return sorted(self._flags_by_uid.get(uid, set()))

    def add_flag(self, uid: int, flag: str) -> bool:
        self.calls.append(("FLAG", uid, flag))
        self._flags_by_uid.setdefault(uid, set()).add(flag)
        return True

    def remove_flag(self, uid: int, flag: str) -> bool:
        self.calls.append(("REMOVE_FLAG", uid, flag))
        cur = self._flags_by_uid.setdefault(uid, set())
        self._flags_by_uid[uid] = {f for f in cur if f.lower() != flag.lower()}
        return True

    def _make_fake_conn(self):
        parent = self

        class _FakeConn:
            is_readonly = False

            def uid(self, cmd, *args):
                if cmd.upper() == "FETCH":
                    uid = int(args[0])
                    raw = parent.mails.get(uid)
                    if raw is None:
                        return "OK", [None]
                    from dokimasia import features
                    msg = features.parse_message(raw)
                    mid = str(msg.get("Message-ID") or "").strip()
                    flags = " ".join(sorted(parent._flags_by_uid.get(uid, set())))
                    ms = f" MODSEQ ({parent._modseq})" if parent._modseq is not None else ""
                    meta = f"{uid} (UID {uid} FLAGS ({flags}){ms} BODY[HEADER.FIELDS (MESSAGE-ID)] {{{len(mid)+14}}}".encode()
                    hdr = f"Message-ID: {mid}\r\n\r\n".encode()
                    return "OK", [(meta, hdr), b")"]
                return "OK", [b""]

        return _FakeConn()

    def select(self, folder: str = "INBOX", readonly: bool = False) -> int:
        self.select_calls.append((folder, readonly))
        self.selected = folder
        self.conn.is_readonly = bool(readonly)
        return self._uv

    def profile_flag(self, uid: int, modseq: int, flags: list[str]) -> str:
        self.profile_flag_calls.append((uid, modseq, list(flags)))
        if self._condstore_modified:
            return "modified"
        if self._strict_modseq and self._modseq is not None and modseq != self._modseq:
            return "modified"
        self._flags_by_uid.setdefault(uid, set()).update(flags)
        if self._strict_modseq and self._modseq is not None:
            self._modseq += 1
        return "accepted"

    def profile_unflag(self, uid: int, modseq: int, flags: list[str]) -> str:
        self.profile_unflag_calls.append((uid, modseq, list(flags)))
        if self._condstore_unflag_modified:
            return "modified"
        if self._strict_modseq and self._modseq is not None and modseq != self._modseq:
            return "modified"
        cur = self._flags_by_uid.setdefault(uid, set())
        rm_low = {f.lower() for f in flags}
        self._flags_by_uid[uid] = {f for f in cur if f.lower() not in rm_low}
        if self._strict_modseq and self._modseq is not None:
            self._modseq += 1
        return "accepted"

    def ensure_folder(self, folder: str) -> None:
        self.ensured_folders.append(folder)

    def copy_to(self, uid: int, folder: str, message_id: str) -> bool:
        self.copy_calls.append((uid, folder, message_id))
        return True

    def safe_expunge(self, uid: int) -> bool:
        self.expunge_calls.append(uid)
        return True


class Phase2OpsAndSafetyUnitTests(unittest.TestCase):
    def test_ops_schedules_profile_backfill_job(self):
        from dokimasia import worker_jobs
        scheduled_ops = ops.jobs()
        self.assertNotIn("profile-backfill", scheduled_ops)
        scheduled_worker = worker_jobs.maintenance_jobs("alice@example.test")
        self.assertIn("profile-backfill", scheduled_worker)
        cmd = scheduled_worker["profile-backfill"]["command"]
        self.assertTrue(any("backfill_conversation_profiles.py" in part for part in cmd))
        self.assertIn("--quiet", cmd)

    def test_integrity_runtime_closure_includes_all_phase2_files(self):
        root = Path(__file__).resolve().parents[1]
        for comp_name, comp in integrity.COMPONENTS.items():
            reached = integrity.runtime_closure(root, comp["entrypoints"])
            missing = sorted(reached - set(comp["files"]))
            self.assertEqual(missing, [], f"component {comp_name} missing from integrity registry: {missing}")
        self.assertIn("deploy/sql/001-baseline.sql", integrity.PROFILE_ASSETS)
        self.assertIn("dokimasia/investigator.py", integrity.DAEMON)
        self.assertIn("dokimasia/investigator_worker.py", integrity.DAEMON)
        self.assertIn("dokimasia/passive_intel.py", integrity.DAEMON)
        self.assertIn("dokimasia/backfill.py", integrity.DAEMON)

    def test_real_mailbox_condstore_and_readonly_restore(self):
        # 1. ToolBelt with readonly_imap=True MUST restore INBOX via EXAMINE (readonly=True).
        raw = _make_mail(201, message_id="<p2-201@supplier.example>")
        box = _RealProtocolBox({201: raw})
        box.select("INBOX", readonly=True)
        belt = investigator.ToolBelt(
            None, box, mailbox="user@example.org",
            message_context={"facts": {"from_addr": "alice@supplier.example"}, "auth": {}},
            allowed_domains={"supplier.example"},
            readonly_imap=True,
        )
        with patch("dokimasia.imap_context.fetch_sender_history", return_value=[]):
            belt.call("get_sender_history", {})
        # Every select on this box must have readonly=True (never writable SELECT!).
        self.assertTrue(all(ro for _folder, ro in box.select_calls), box.select_calls)

        # 2. Real imap_client.Mailbox.profile_flag with mocked imaplib conn exercises 3-arg STORE & MODIFIED.
        mb = imap_client.Mailbox("imap.example", 993, "user@example.org", "secret")
        conn = MagicMock()
        conn.uid.return_value = ("OK", [b""])
        conn.response.side_effect = [("MODIFIED", [None]), ("MODIFIED", [b"201"])]
        mb.conn = conn
        mb.supports_custom_keywords = True
        res = investigator_worker._apply_flag_condstore(mb, 201, "red", 9, 42)
        self.assertEqual(res, "modified")
        # Red flag in actions.FLAG_COLOURS is () -> \Flagged + Dokimasia-Phishing (#112: no MGInv<id>)
        conn.uid.assert_called_once_with(
            "STORE", "201", "(UNCHANGEDSINCE 42) +FLAGS.SILENT", "(\\Flagged Dokimasia-Phishing)",
        )

        # 3. Real imap_client.Mailbox.profile_unflag exercises 3-arg STORE -FLAGS.SILENT & MODIFIED.
        conn2 = MagicMock()
        conn2.uid.return_value = ("OK", [b""])
        conn2.response.side_effect = [("MODIFIED", [None]), ("MODIFIED", [None])]
        mb.conn = conn2
        self.assertEqual(mb.profile_unflag(201, 43, ["$MailFlagBit0", "$DokimasiaSuspicious"]), "accepted")
        conn2.uid.assert_called_once_with(
            "STORE", "201", "(UNCHANGEDSINCE 43) -FLAGS.SILENT", "($MailFlagBit0 $DokimasiaSuspicious)",
        )
        conn2.response.side_effect = [("MODIFIED", [None]), ("MODIFIED", [b"201"])]
        self.assertEqual(mb.profile_unflag(201, 43, ["$MailFlagBit0"]), "modified")
        self.assertEqual(mb.profile_unflag(201, 43, []), "accepted")

    def test_backfill_skips_spoofed_self_sender_in_inbox(self):
        raw = _make_mail(
            202,
            sender="Spoofed Self <user@example.org>",
            to_addr="user@example.org",
            subject="You have been hacked",
            message_id="<spoof-202@bad.example>",
            auth="dmarc=fail; dkim=fail; spf=fail",
        )
        res = backfill.process_backfill_message(
            None, raw, mailbox="user@example.org", folder="INBOX", is_sent=False,
            msg_date=datetime.now(timezone.utc),
            thread_cutoff=datetime.now(timezone.utc),
            authserv_id="mail.example.org",
        )
        self.assertEqual(res["direction"], "inbound")
        self.assertEqual(res["reason"], "dmarc_fail")
        self.assertFalse(res["updated_thread"])

    def test_contract_refuses_sent_solicitation_lowering_on_off_channel_or_bill_warning(self):
        sig = {"floor": "review", "hard": False, "auth": {"dkim": "pass", "dmarc": "pass"}}
        inv_safe = {"verdict": "safe", "confidence": 0.96, "evidence_refs": []}
        ev = {"sent_solicitation_proof": True}
        # off_channel + sensitive ask (compound seatbelt) blocks all clearing routes
        c1 = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig,
            verdict_obj=_verdict(verdict="review", asks_for={"off_channel": True, "personal_data": True}),
            payment={}, inv_result=inv_safe, tool_evidence=ev,
        )
        self.assertEqual(c1["outcome"], "keep_human")
        self.assertIn("off_channel_sensitive_ask", c1["blocked_reasons"])
        # single off_channel skips Contract 1 Sent-proof and clears via Contract 4 grounded_ai_clear
        c1_single = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig,
            verdict_obj=_verdict(verdict="review", asks_for={"off_channel": True}),
            payment={}, inv_result=inv_safe, tool_evidence=ev,
        )
        self.assertEqual(c1_single["outcome"], "soft_clear")
        self.assertEqual(c1_single["reason"], "grounded_ai_clear")
        # bill_warning blocks soft_clear
        c2 = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig,
            verdict_obj=_verdict(verdict="review"),
            payment={}, inv_result=inv_safe, tool_evidence=ev,
            bill_warning="amount_outlier",
        )
        self.assertEqual(c2["outcome"], "keep_human")


@unittest.skipUnless(SOCKET, "local PostgreSQL server not available")
class Phase2IntegrationPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        # 001-baseline.sql already installed by DecisionFixture.setUpClass()

    def setUp(self):
        super().setUp()
        self.mailbox = "user@example.org"
        self.enterContext(patch("dokimasia.baseline.RELATION_PILOT", "other-pilot@example.test"))
        self.query("TRUNCATE dokimasia.investigator_outbox, dokimasia.investigator_trace, dokimasia.investigator_job CASCADE")
        self.query("TRUNCATE dokimasia.contact_identity_graph, dokimasia.sender_style_profile, dokimasia.thread_state")
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        base_cfg = config(self.mailbox, mode="move")
        self.cfg = replace(
            base_cfg,
            imap=replace(base_cfg.imap, mailbox=self.mailbox, authserv_id="mail.example.org"),
        )
        self.store = Store(self.admin.dsn)
        self.store.mailbox = self.mailbox
        self.addCleanup(self.store.close)

    def _alert_count(self) -> int:
        return int(self.query("SELECT count(*) FROM alerts")[0][0])

    def _evidence(self, uid: int) -> dict:
        row = self.query(
            "SELECT decision_evidence FROM mail WHERE mailbox = %s AND uid = %s",
            (self.mailbox, uid),
        )[0]
        return json.loads(row[0])

    def test_end_to_end_held_pivot_upgrade_to_suspicious_stays_flagged(self):
        self.query("TRUNCATE dokimasia.analysis_message CASCADE")
        raw = _make_mail(
            101,
            sender="New Vendor <billing@new-vendor.example>",
            subject="Urgent wire transfer",
            message_id="<p2-101@new-vendor.example>",
            body="Please wire EUR 4200 immediately to our new account.",
        )
        box = _RealProtocolBox({101: raw}, uidvalidity=777)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)

        with patch.object(classify, "call", return_value=_verdict(
                verdict="safe", confidence=0.91, asks_for={"payment": True},
                reasons=["Looks like an invoice"])), \
             patch.object(classify, "api_key_from_env", return_value="test-key"):
            main.process_uid(self.cfg, self.store, box, 101, dry_run=False, investigator_wake=wake)

        # Phase 1 held alert and enqueued job + woke background worker.
        self.assertTrue(wake.is_set())
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(self._alert_count(), 0)

        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job)
        self.assertTrue(job["hold_alert"])
        self.assertEqual(job["uid"], 101)

        turns = [
            {"action": "call_tool", "tool": "get_passive_domain_intel", "args": {"domain": "new-vendor.example"}},
            {
                "action": "final",
                "verdict": "suspicious",
                "confidence": 0.92,
                "pivot_detected": True,
                "solicitation_verified": False,
                "summary": "Newly seen domain requesting immediate wire transfer without prior relation.",
                "reasoning": ["Domain CT age is 4 days", "Unrelated urgent payment ask"],
                "evidence_refs": ["passive_intel:new-vendor.example"],
            },
        ]

        def fake_passive_intel(st, dom):
            return {
                "domain": dom,
                "public": True,
                "cached": False,
                "rdap": {"status": "unavailable", "young": False},
                "dns": {"has_mx": True, "has_spf": True, "has_dmarc": False},
                "ct": {"ct_status": "ok", "ct_age_days": 4, "ct_young": True},
                "vt": None,
                "young_domain": True,
            }

        res = investigator_worker.process_one_job(
            self.store.db, self.cfg, box, job, store=self.store,
            transport=lambda _m, _c: turns.pop(0),
            passive_intel_fn=fake_passive_intel,
        )
        self.assertEqual(res["outcome"], "upgrade")
        # Worker NEVER selected INBOX writable!
        self.assertTrue(all(ro for _f, ro in box.select_calls), box.select_calls)

        # Trace persisted with zero raw email bodies in tool_calls.
        traces = self.query(
            "SELECT verdict, contract_outcome, pivot_detected, tool_calls::text FROM dokimasia.investigator_trace"
        )
        self.assertEqual(len(traces), 1)
        self.assertEqual(traces[0][0], "suspicious")
        self.assertEqual(traces[0][1], "upgrade")
        self.assertTrue(traces[0][2])
        self.assertNotIn("EUR 4200", traces[0][3])

        # The higher risk still produces a warning and an alert, without a move.
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["outcome"], "upgrade")
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(len(box.profile_flag_calls), 1)
        self.assertIn("\\Flagged", box.profile_flag_calls[0][2])
        self.assertIn("Dokimasia-Suspicious", box.current_flags(101))
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(box.expunge_calls, [])
        self.assertEqual(drained[0]["detail"], "flagged:orange")
        self.assertEqual(self._alert_count(), 1)
        ev = self._evidence(101)
        self.assertEqual(ev["investigator"]["outcome"], "upgrade")

        # Read the same timeline the restricted portal sees, after the complete
        # handoff from intake to read-only investigation to the mailbox writer.
        with patch.dict("os.environ", DOKIMASIA_INSTANCE_CONFIG=str(FIXTURE_PATH)), \
                closing(db("dokimasia_cards")) as reader, reader, reader.cursor(cursor_factory=RealDictCursor) as cur:
            result = diagnostics.history(cur, self.mailbox, 777, 101)
        self.assertFalse(result["partial"])
        self.assertEqual([r["kind"] for r in result["runs"]], ["initial", "investigation", "outbox"])
        intake, investigation, outbox = [
            {e["stage"]: e["metrics"] for e in run["events"]} for run in result["runs"]
        ]
        self.assertTrue(intake["verdict"]["held"])
        self.assertTrue(intake["enqueue"]["queued"])
        self.assertIn("ask_non_mature", intake["trigger"]["gates"])
        self.assertEqual(investigation["investigator_tool"]["tool"], "get_passive_domain_intel")
        self.assertEqual(investigation["evidence_contract"]["contract_outcome"], "upgrade")
        self.assertEqual(investigation["evidence_contract"]["upgrade_basis"], "suspicious")
        self.assertEqual(ev["investigator"]["target_action"], "flag_only")
        self.assertEqual(ev["investigator"]["upgrade_basis"], "suspicious")
        self.assertTrue(outbox["mailbox_action"]["flagged"])
        self.assertFalse(outbox["mailbox_action"]["moved"])
        self.assertNotIn("copy_verify", outbox)
        self.assertNotIn("expunge_verify", outbox)
        self.assertEqual(result["runs"][-1]["outcome"], "applied")
        for private in (self.mailbox, "new-vendor.example", "Urgent wire transfer", "EUR 4200",
                        "Looks like an invoice", "Domain CT age", "AI Quarantine"):
            self.assertNotIn(private, result["report"])

    def test_review_to_phishing_requires_a_rule_independent_of_the_models(self):
        for uid, display, expected_basis, move in (
            (131, "Support", "uncorroborated", False),
            (132, "SampleBank", "impersonation", True),
            (133, "Support", "reply_redirect", True),
        ):
            with self.subTest(basis=expected_basis):
                cfg = replace(self.cfg, brands=BrandsCfg(domains={"SampleBank": ("samplebank.example",)}))
                mid = f"<p2-{uid}@supplier.example>"
                raw = _make_mail(uid, sender=f"{display} <help{uid}@supplier.example.org>",
                                 subject="Notice", body="Please sign in.", message_id=mid)
                if expected_basis == "reply_redirect":
                    raw = b"Reply-To: desk@gmail.com\n" + raw
                box = _RealProtocolBox({uid: raw}, uidvalidity=777)
                self.store.set_uidvalidity(self.mailbox, 777)
                with patch.object(classify, "call", return_value=_verdict(
                        verdict="review", confidence=0.85, sender_brand_fit="mismatch",
                        asks_for={"credentials": True})), \
                     patch.object(classify, "api_key_from_env", return_value="test-key"):
                    main.process_uid(cfg, self.store, box, uid, dry_run=False, investigator_wake=threading.Event())
                job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
                self.assertEqual(job["phase1_level"], 1)
                codes = job["payload"]["signals"]["signal_codes"]
                self.assertEqual("brand_mismatch" in codes, expected_basis == "impersonation")
                self.assertEqual("freemail_reply_to" in codes, expected_basis == "reply_redirect")
                final = dict(action="final", verdict="phishing", confidence=.97,
                             pivot_detected=True, solicitation_verified=False,
                             summary="Account risk", reasoning=["Claimed identity"],
                             evidence_refs=["brand_mismatch"])
                result = investigator_worker.process_one_job(
                    self.store.db, cfg, box, job, store=self.store, transport=lambda *_: final)
                self.assertEqual(result["contract"]["upgrade_basis"], expected_basis)
                self.assertEqual(result["contract"]["target_level"], 3)
                self.assertEqual(box.copy_calls, [])
                alerts = self._alert_count()
                drained, = investigator_worker.drain_outbox(self.store, cfg, box)
                self.assertEqual(drained["status"], "applied")
                self.assertEqual(self._alert_count(), alerts + 1)
                self.assertIn("Dokimasia-Phishing", box.current_flags(uid))
                self.assertNotIn(r"\Seen", box.current_flags(uid))
                self.assertEqual(box.copy_calls, [(uid, "AI Quarantine", mid)] if move else [])
                self.assertEqual(box.expunge_calls, [uid] if move else [])
                ev = self._evidence(uid)["investigator"]
                self.assertEqual(ev["upgrade_basis"], expected_basis)
                self.assertEqual(ev["target_action"], "move_review" if move else "flag_only")
                if move:
                    with self.admin, self.admin.cursor(cursor_factory=RealDictCursor) as cur:
                        timeline = diagnostics.history(cur, self.mailbox, 777, uid)
                    checks = {e["stage"]: e["metrics"] for r in timeline["runs"] for e in r["events"]}
                    self.assertTrue(checks["copy_verify"]["verified"])
                    self.assertTrue(checks["expunge_verify"]["verified"])

    def test_pending_upgrade_cannot_bypass_or_expand_the_move_policy(self):
        self.store.set_uidvalidity(self.mailbox, 777)
        for uid, level, codes, action, move in (
            (141, 2, ["link_text_mismatch"], "move_review", False),
            (142, 3, ["ai_brand_domain_mismatch"], "move_review", False),
            (143, 3, ["payment_iban_changed"], "move_review", True),
            (144, 3, ["payment_iban_changed"], "flag_only", False),
        ):
            with self.subTest(uid=uid):
                mid = f"<p2-{uid}@supplier.example>"
                box = _RealProtocolBox({uid: _make_mail(uid, message_id=mid)}, uidvalidity=777)
                jid = investigator_worker.enqueue_job(
                    self.store, mailbox=self.mailbox, uidvalidity=777, uid=uid, message_id=mid,
                    gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
                    phase1_confidence=0.85, hold_alert=True,
                    payload={"facts": {"from_addr": "alice@supplier.example"}, "signals": {"signal_codes": codes}},
                )
                with self.store.db.cursor() as cur:
                    cur.execute(
                        """INSERT INTO dokimasia.investigator_outbox
                            (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                             target_level, target_action, target_colour, summary, reasons)
                        VALUES (%s, %s, 777, %s, %s, 'upgrade', %s, %s, 'red', 'Risk', ARRAY['Risk'])""",
                        (jid, self.mailbox, uid, mid, level, action),
                    )
                drained, = investigator_worker.drain_outbox(self.store, self.cfg, box)
                self.assertTrue(drained["alert_emitted"])
                self.assertIn("Dokimasia-Suspicious" if level == 2 else "Dokimasia-Phishing",
                              box.current_flags(uid))
                self.assertEqual(box.copy_calls, [(uid, "AI Quarantine", mid)] if move else [])
                self.assertEqual(box.expunge_calls, [uid] if move else [])

    def test_safe_assessment_preserves_off_channel_blocker_in_trace(self):
        raw = _make_mail(102, sender="Alice <alice@supplier.example>", subject="New contact",
                         message_id="<pivot@supplier.example>", body="Can we switch to chat?")
        box = _RealProtocolBox({102: raw}, uidvalidity=777)
        self.store.set_uidvalidity(self.mailbox, 777)
        verdict = _verdict(verdict="review", confidence=0.72, asks_for={"off_channel": True})
        with patch.object(classify, "call", return_value=verdict), patch.object(
            classify, "api_key_from_env", return_value="test-key"
        ):
            main.process_uid(self.cfg, self.store, box, 102, dry_run=False, investigator_wake=threading.Event())
        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job)
        result = investigator_worker.process_one_job(
            self.store.db, self.cfg, box, job, store=self.store,
            transport=lambda _m, _c: {"action": "final", "verdict": "safe", "confidence": 0.96,
                                     "pivot_detected": False, "solicitation_verified": False,
                                     "summary": "Looks familiar", "reasoning": ["Known sender"],
                                     "evidence_refs": []},
        )
        self.assertEqual(result["outcome"], "keep_human")
        self.assertEqual(self.query(
            "SELECT verdict, contract_reason, blocked_reason FROM dokimasia.investigator_trace WHERE job_id = %s",
            (job["job_id"],),
        )[0], ("safe", "no_deterministic_lowering_contract", "off_channel_requested"))

    def test_end_to_end_soft_clear_with_sent_solicitation_proof_stays_quiet(self):
        raw = _make_mail(
            102,
            sender="Alice Support <alice@supplier.example>",
            subject="Re: Question about quote",
            message_id="<p2-102@supplier.example>",
            refs="<sent-root-1@example.org>",
            body="Thanks for asking — here are the requested details.",
        )
        box = _RealProtocolBox({102: raw}, uidvalidity=777)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)

        with patch.object(classify, "call", return_value=_verdict(
                verdict="review", confidence=0.72, reasons=["First-time sender reply"])), \
             patch.object(classify, "api_key_from_env", return_value="test-key"):
            main.process_uid(self.cfg, self.store, box, 102, dry_run=False, investigator_wake=wake)

        self.assertEqual(self._alert_count(), 0)
        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job)

        turns = [
            {"action": "call_tool", "tool": "get_thread_history", "args": {}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.95,
                "pivot_detected": False,
                "solicitation_verified": True,
                "summary": "Direct reply to user's own Sent email with valid DKIM.",
                "reasoning": ["Matched Sent root Message-ID"],
                "evidence_refs": ["sent:<sent-root-1@example.org>"],
            },
        ]

        # Real fetch_thread_context shape: list[dict] with a Sent root addressed to sender!
        fake_thread_items = [{
            "direction": "outbound",
            "folder": "Sent",
            "message_id": "<sent-root-1@example.org>",
            "from_addr": "user@example.org",
            "to_addrs": ["alice@supplier.example"],
            "subject": "Question about quote",
            "excerpt": "Could you send me the quote?",
        }]
        with patch("dokimasia.imap_context.fetch_thread_context", return_value=fake_thread_items):
            res = investigator_worker.process_one_job(
                self.store.db, self.cfg, box, job, store=self.store,
                transport=lambda _m, _c: turns.pop(0),
            )
        self.assertEqual(res["outcome"], "soft_clear")

        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["outcome"], "soft_clear")
        self.assertEqual(box.profile_flag_calls, [])
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(self._alert_count(), 0)
        ev = self._evidence(102)
        self.assertEqual(ev["investigator"]["outcome"], "soft_clear")
        # #106 default: no Checked marker unless opted in.
        self.assertNotIn("Dokimasia-Checked", box.current_flags(102))

    def test_soft_clear_stamps_checked_when_opted_in(self):
        self.cfg = replace(self.cfg, actions=replace(self.cfg.actions, mark_checked=True))
        raw = _make_mail(
            112,
            sender="Alice Support <alice@supplier.example>",
            subject="Re: Question about quote",
            message_id="<p2-112@supplier.example>",
            refs="<sent-root-2@example.org>",
            body="Thanks for asking — here are the requested details.",
        )
        box = _RealProtocolBox({112: raw}, uidvalidity=777)
        self.store.set_uidvalidity(self.mailbox, 777)
        with patch.object(classify, "call", return_value=_verdict(
                verdict="review", confidence=0.72, reasons=["First-time sender reply"])), \
             patch.object(classify, "api_key_from_env", return_value="test-key"):
            main.process_uid(self.cfg, self.store, box, 112, dry_run=False, investigator_wake=threading.Event())
        # Stage 2 pending: Stage 1 never stamps Checked.
        self.assertNotIn("Dokimasia-Checked", box.current_flags(112))
        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job)
        turns = [
            {"action": "call_tool", "tool": "get_thread_history", "args": {"max_messages": 5}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.95, "pivot_detected": False,
                "solicitation_verified": True, "summary": "Direct reply to user's own Sent email.",
                "reasoning": ["Matched Sent root Message-ID"], "evidence_refs": ["sent:<sent-root-2@example.org>"],
            },
        ]
        fake_thread_items = [{
            "direction": "outbound", "folder": "Sent", "message_id": "<sent-root-2@example.org>",
            "from_addr": "user@example.org", "to_addrs": ["alice@supplier.example"],
            "subject": "Question about quote", "excerpt": "Could you send me the quote?",
        }]
        with patch("dokimasia.imap_context.fetch_thread_context", return_value=fake_thread_items):
            res = investigator_worker.process_one_job(
                self.store.db, self.cfg, box, job, store=self.store, transport=lambda _m, _c: turns.pop(0),
            )
        self.assertEqual(res["outcome"], "soft_clear")
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(drained[0]["outcome"], "soft_clear")
        flags = box.current_flags(112)
        self.assertIn("Dokimasia-Checked", flags)
        self.assertNotIn("\\Flagged", flags)
        self.assertNotIn("\\Seen", flags)
        ev = self._evidence(112)
        self.assertTrue(ev["investigator"]["checked"])

    def test_no_change_sweep_stamps_checked_once(self):
        self.cfg = replace(self.cfg, actions=replace(self.cfg.actions, mark_checked=True))
        raw = _make_mail(113, message_id="<p2-113@supplier.example>")
        box = _RealProtocolBox({113: raw}, uidvalidity=777)
        job_id = self.query(
            """INSERT INTO dokimasia.investigator_job
               (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict, status, finished_at)
               VALUES (%s, 777, 113, '<p2-113@supplier.example>', 0, 'safe', 'completed', now())
               RETURNING job_id""",
            (self.mailbox,),
        )[0][0]
        self.query(
            """INSERT INTO dokimasia.investigator_trace (job_id, mailbox, verdict, contract_outcome)
               VALUES (%s, %s, 'safe', 'no_change')""",
            (job_id, self.mailbox),
        )
        res = investigator_worker.apply_checked_for_clean_jobs(self.store, self.cfg, box)
        self.assertEqual(res, [{"job_id": job_id, "detail": "checked"}])
        self.assertIn("Dokimasia-Checked", box.current_flags(113))
        self.assertEqual(self.query("SELECT kind FROM analysis_run WHERE job_id=%s", (job_id,)), [("action",)])
        marker = self.query("SELECT payload->>'checked_marker' FROM dokimasia.investigator_job WHERE job_id = %s",
                            (job_id,))[0][0]
        self.assertEqual(marker, "checked")
        self.assertEqual(investigator_worker.apply_checked_for_clean_jobs(self.store, self.cfg, box), [])
        # Disabled config never sweeps.
        self.cfg = replace(self.cfg, actions=replace(self.cfg.actions, mark_checked=False))
        self.assertEqual(investigator_worker.apply_checked_for_clean_jobs(self.store, self.cfg, box), [])

        # Low-confidence suspicious no_change jobs must NEVER be marked Checked.
        self.cfg = replace(self.cfg, actions=replace(self.cfg.actions, mark_checked=True))
        raw_warn = _make_mail(114, message_id="<p2-114@supplier.example>")
        box_warn = _RealProtocolBox({114: raw_warn}, uidvalidity=777)
        job_warn = self.query(
            """INSERT INTO dokimasia.investigator_job
               (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict, status, finished_at)
               VALUES (%s, 777, 114, '<p2-114@supplier.example>', 0, 'safe', 'completed', now())
               RETURNING job_id""",
            (self.mailbox,),
        )[0][0]
        self.query(
            """INSERT INTO dokimasia.investigator_trace (job_id, mailbox, verdict, contract_outcome)
               VALUES (%s, %s, 'suspicious', 'no_change')""",
            (job_warn, self.mailbox),
        )
        self.assertEqual(investigator_worker.apply_checked_for_clean_jobs(self.store, self.cfg, box_warn), [])
        self.assertNotIn("Dokimasia-Checked", box_warn.current_flags(114))

    def test_gmail_labels_only_outbox_never_poisons_flagged_ledger(self):
        from dokimasia import card_intents

        self.cfg = replace(self.cfg, actions=replace(self.cfg.actions, mode="flag_only", gmail_star_warnings=False))
        raw = _make_mail(115, message_id="<p2-115@evil.example>")
        box = _RealProtocolBox({115: raw}, uidvalidity=777)
        box.supports_custom_keywords = False
        box.supports_gmail_labels = True
        gm_labels: list[str] = []
        box.current_gmail_labels = lambda _uid: list(gm_labels)
        box.add_gmail_labels = lambda _uid, lbls: (gm_labels.extend(x for x in lbls if x not in gm_labels) or True)
        box.remove_gmail_labels = lambda _uid, lbls: ([gm_labels.remove(x) for x in lbls if x in gm_labels] or True)
        self.query(
            """INSERT INTO mail (mailbox, uidvalidity, uid, from_addr, message_id, first_seen, status, decision_evidence)
               VALUES (%s, 777, 115, 'x@evil.example', '<p2-115@evil.example>', 1, 'classified', '{}')""",
            (self.mailbox,),
        )
        self.query(
            """INSERT INTO dokimasia.investigator_outbox
               (mailbox, uidvalidity, uid, message_id, outcome, target_level, target_action, target_colour, status)
               VALUES (%s, 777, 115, '<p2-115@evil.example>', 'upgrade', 3, 'flag_only', 'red', 'queued')""",
            (self.mailbox,),
        )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertTrue(drained[0]["detail"].startswith("labelled:"))
        self.assertEqual(gm_labels, ["Dokimasia/Phishing"])
        self.assertNotIn("\\Flagged", box.current_flags(115))
        ev = self._evidence(115)
        self.assertFalse(ev["investigator"]["imap_flagged"])
        self.assertTrue(ev["investigator"]["imap_labelled"])
        self.assertFalse(card_intents._ledger_proves_dokimasia_flagged(
            self.store.db, self.mailbox, "<p2-115@evil.example>", uid=115, uidvalidity=777,
        ))

    def test_drain_outbox_preserves_human_flag_seen_fallback_and_condstore_modified(self):
        raw_flagged = _make_mail(103, message_id="<p2-103@supplier.example>")
        raw_seen = _make_mail(104, message_id="<p2-104@supplier.example>")
        raw_mod = _make_mail(107, message_id="<p2-107@supplier.example>")
        box = _RealProtocolBox(
            {103: raw_flagged, 104: raw_seen},
            flags_by_uid={103: {"\\Flagged"}, 104: {"\\Seen"}},
            uidvalidity=777,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        for uid, mid in ((103, "<p2-103@supplier.example>"), (104, "<p2-104@supplier.example>")):
            jid = investigator_worker.enqueue_job(
                self.store, mailbox=self.mailbox, uidvalidity=777, uid=uid, message_id=mid,
                gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
                phase1_confidence=0.7, hold_alert=True,
                payload={"facts": {"from_addr": "alice@supplier.example", "subject": "Test"}},
            )
            with self.store.db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.investigator_outbox
                        (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                         target_level, target_action, target_colour, summary, reasons)
                    VALUES (%s, %s, 777, %s, %s, 'upgrade', 2, 'move_review', 'red', 'Upgraded', ARRAY['risk'])""",
                    (jid, self.mailbox, uid, mid),
                )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 2)
        self.assertEqual(drained[0]["detail"], "preserved_existing_flag")
        self.assertEqual(drained[1]["detail"], "flagged:orange")
        self.assertEqual(box.copy_calls, [])
        self.assertEqual([c[0] for c in box.profile_flag_calls], [104])

        # CONDSTORE MODIFIED aborts mutation cleanly (no fallthrough to move!).
        box_mod = _RealProtocolBox({107: raw_mod}, uidvalidity=777, condstore_modified=True)
        jid_m = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=107,
            message_id="<p2-107@supplier.example>",
            gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.7, hold_alert=True,
            payload={"facts": {"from_addr": "alice@supplier.example", "subject": "Modified"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 107, '<p2-107@supplier.example>', 'upgrade', 2, 'move_review', 'red', 'Upgraded', ARRAY['risk'])""",
                (jid_m, self.mailbox),
            )
        drained_m = investigator_worker.drain_outbox(self.store, self.cfg, box_mod)
        self.assertEqual(len(drained_m), 1)
        self.assertEqual(drained_m[0]["detail"], "condstore_modified")
        self.assertEqual(drained_m[0]["status"], "skipped")
        self.assertEqual(box_mod.copy_calls, [])

    def test_stale_held_job_emits_fallback_alert_automatically(self):
        raw = _make_mail(105, message_id="<p2-105@supplier.example>")
        box = _RealProtocolBox({105: raw}, uidvalidity=777)
        self.store.set_uidvalidity(self.mailbox, 777)
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=105,
            message_id="<p2-105@supplier.example>",
            gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.7, hold_alert=True,
            payload={
                "facts": {"from_addr": "alice@supplier.example", "subject": "Check this"},
                "decision": {"reasons": ["Original soft flag"]},
            },
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                "UPDATE dokimasia.investigator_job SET created_at = now() - interval '10 minutes' WHERE job_id = %s",
                (jid,),
            )
        # 10 minutes (600s) is inside STALE_HELD_SECONDS (900s): must not prematurely expire.
        self.assertEqual(investigator_worker.drain_outbox(self.store, self.cfg, box), [])
        with self.store.db.cursor() as cur:
            cur.execute(
                "UPDATE dokimasia.investigator_job SET created_at = now() - interval '20 minutes' WHERE job_id = %s",
                (jid,),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["outcome"], "fallback_alert")
        self.assertEqual(self._alert_count(), 1)

    def test_high_risk_phase1_never_holds_alert_or_protection(self):
        raw = _make_mail(
            106,
            sender="Phisher <phish@bad.example>",
            subject="Verify password now",
            message_id="<p2-106@bad.example>",
            body="Click here to verify your credentials immediately.",
            auth="dmarc=fail; dkim=fail; spf=fail",
        )
        box = _RealProtocolBox({106: raw}, uidvalidity=777)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)
        with patch.object(classify, "call", return_value=_verdict(
                verdict="phishing", confidence=0.98, asks_for={"credentials": True},
                reasons=["Credential phishing"])), \
             patch.object(classify, "api_key_from_env", return_value="test-key"):
            main.process_uid(self.cfg, self.store, box, 106, dry_run=False, investigator_wake=wake)

        # High risk MUST alert immediately in Phase 1 (hold_alert=False)!
        self.assertEqual(self._alert_count(), 1)
        jobs = self.query("SELECT hold_alert, phase1_level FROM dokimasia.investigator_job WHERE uid = 106")
        self.assertEqual(len(jobs), 1)
        self.assertFalse(jobs[0][0])
        self.assertGreaterEqual(jobs[0][1], 2)

    def test_failed_enqueue_falls_back_to_phase1_alert_and_imap_flag(self):
        raw = _make_mail(
            108,
            sender="Uncertain <uncertain@vendor.example>",
            subject="Check attachment",
            message_id="<p2-108@vendor.example>",
            body="Please review this document.",
        )
        box = _RealProtocolBox({108: raw}, uidvalidity=777)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)
        with patch.object(classify, "call", return_value=_verdict(
                verdict="review", confidence=0.70, reasons=["Needs check"])), \
             patch.object(classify, "api_key_from_env", return_value="test-key"), \
             patch.object(investigator_worker, "enqueue_job", return_value=None):
            main.process_uid(self.cfg, self.store, box, 108, dry_run=False, investigator_wake=wake)

        # Because enqueue_job returned None, Phase 1 MUST NOT drop the alert or IMAP flag!
        self.assertEqual(self._alert_count(), 1)
        outbox_rows = self.query(
            "SELECT effective_action, status FROM dokimasia.profile_action_outbox WHERE mailbox = %s",
            (self.mailbox,),
        )
        self.assertEqual(outbox_rows, [("flag", "pending")])

    def test_drain_outbox_rolls_back_atomically_under_autocommit_true(self):
        self.assertTrue(self.store.db.autocommit)
        raw = _make_mail(
            109,
            sender="Supplier <billing@supplier.example>",
            subject="Urgent payment",
            message_id="<p2-109@supplier.example>",
            body="Please check this invoice.",
        )
        box = _RealProtocolBox({109: raw}, uidvalidity=777)
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 109, "<p2-109@supplier.example>", status="classified",
            from_addr="billing@supplier.example", from_domain="supplier.example",
            subject="Urgent payment", verdict="review", confidence=0.72,
            category="bill", reasons="Soft flag", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        self.store.record_decision_evidence(
            109, {"facts": {"from_addr": "billing@supplier.example"}},
        )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=109,
            message_id="<p2-109@supplier.example>",
            gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.72, hold_alert=True,
            payload={
                "facts": {"from_addr": "billing@supplier.example", "subject": "Urgent payment"},
                "decision": {"reasons": ["Soft flag"]},
            },
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 109, '<p2-109@supplier.example>', 'keep_human',
                        1, 'flag_only', 'orange', 'Keep human', ARRAY['Soft flag'])""",
                (jid, self.mailbox),
            )
        # Simulate a crash right after add_decision_alert inside _finish_outbox:
        # because _pg_tx opens a real BEGIN/COMMIT/ROLLBACK transaction even when
        # Store.db.autocommit == True, BOTH the alert/decision AND the outbox update
        # must roll back atomically!
        with patch.object(investigator_worker, "_finish_outbox", side_effect=RuntimeError("simulated_crash")):
            with self.assertRaises(RuntimeError):
                investigator_worker.drain_outbox(self.store, self.cfg, box)

        self.assertEqual(self._alert_count(), 0)
        statuses = self.query("SELECT status FROM dokimasia.investigator_outbox WHERE job_id = %s", (jid,))
        self.assertEqual(statuses, [("queued",)])

    def test_profile_scope_pilot_enqueues_investigator_without_holding_phase1(self):
        raw = _make_mail(
            110,
            sender="New Vendor <billing@pilot-vendor.example>",
            subject="Invoice 2026-110",
            message_id="<p2-110@pilot-vendor.example>",
            body="Please review this invoice.",
        )
        box = _RealProtocolBox({110: raw}, uidvalidity=777)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)
        with patch.object(classify, "call", return_value=_verdict(
                verdict="review", confidence=0.70, reasons=["Needs check"])), \
             patch.object(classify, "api_key_from_env", return_value="test-key"), \
             patch("dokimasia.baseline.RELATION_PILOT", self.mailbox), \
             patch.object(main, "_profile_guard_live", return_value=True), \
             patch.object(main.profile_actions, "intake", return_value=None) as mock_intake:
            main.process_uid(
                self.cfg, self.store, box, 110, dry_run=False,
                card_guard=True, investigator_wake=wake,
            )

        self.assertTrue(wake.is_set())
        # Unified mode (v2026.12.16): hold_phase1 is universal across all mailboxes,
        # so soft Phase-1 alerts and flags wait for Stage 2 before emitting.
        mock_intake.assert_not_called()
        jobs = self.query(
            "SELECT hold_alert, phase1_level, status FROM dokimasia.investigator_job WHERE uid = 110",
        )
        self.assertEqual(jobs, [(True, 1, "queued")])
        self.assertEqual(self._alert_count(), 0)

    def test_drain_outbox_does_not_duplicate_alert_on_unheld_fallback(self):
        raw = _make_mail(
            111,
            sender="Supplier <billing@supplier.example>",
            subject="Unheld fallback",
            message_id="<p2-111@supplier.example>",
            body="Please check.",
        )
        box = _RealProtocolBox({111: raw}, uidvalidity=777)
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 111, "<p2-111@supplier.example>", status="classified",
            from_addr="billing@supplier.example", from_domain="supplier.example",
            subject="Unheld fallback", verdict="review", confidence=0.72,
            category="bill", reasons="Soft flag", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        self.store.record_decision_evidence(111, {"facts": {"from_addr": "billing@supplier.example"}})
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=111,
            message_id="<p2-111@supplier.example>",
            gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.72, hold_alert=False,
            payload={"facts": {"from_addr": "billing@supplier.example", "subject": "Unheld fallback"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 111, '<p2-111@supplier.example>', 'fallback_alert',
                        1, 'flag_only', 'orange', 'Timeout fallback', ARRAY['Soft flag'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(self._alert_count(), 0)

    def test_judge_backlog_forwards_both_card_guard_and_investigator_wake(self):
        raw = _make_mail(
            112,
            sender="Vendor <v@backlog-pilot.example>",
            subject="Backlog check",
            message_id="<p2-112@backlog-pilot.example>",
            body="Body.",
        )
        box = _RealProtocolBox({112: raw}, uidvalidity=777)
        wake = threading.Event()
        seen = {}

        def fake_process(cfg, store, box, uid, **kw):
            seen["uid"] = uid
            seen["kw"] = kw
            return "none"

        with patch.object(main, "process_uid", side_effect=fake_process):
            main._judge_backlog(
                self.cfg, self.store, box, [112], None,
                dry_run=False, card_guard=True, investigator_wake=wake,
            )
        self.assertEqual(seen["uid"], 112)
        self.assertTrue(seen["kw"].get("card_guard"))
        self.assertIs(seen["kw"].get("investigator_wake"), wake)

    def test_issue_79_phase1_suspicious_upgrade_to_phishing_upgrades_flag_moves_and_syncs_decision(self):
        raw = _make_mail(
            120,
            sender="Attacker <phish@evil-79.example>",
            subject="Verify payment now",
            message_id="<p2-120@evil-79.example>",
            body="Urgent action required.",
            auth="dmarc=fail; dkim=fail; spf=fail",
        )
        box = _RealProtocolBox({120: raw}, uidvalidity=777, modseq=50, strict_modseq=True)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)
        with self.store.db.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'user') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )

        with patch("dokimasia.decisions.configured_mailboxes", return_value=frozenset({self.mailbox})):
            # Phase 1 classifies as suspicious (level 2): flags orange in INBOX immediately (hold_alert=False)
            with patch.object(classify, "call", return_value=_verdict(
                    verdict="suspicious", confidence=0.88, asks_for={"payment": True},
                    reasons=["Suspicious payment claim"])), \
                 patch.object(classify, "api_key_from_env", return_value="test-key"):
                main.process_uid(self.cfg, self.store, box, 120, dry_run=False, card_guard=False, investigator_wake=wake)

            self.assertIn(r"\Flagged", box.current_flags(120))
            self.assertIn("$MailFlagBit0", box.current_flags(120))
            self.assertIn("Dokimasia-Suspicious", box.current_flags(120))
            self.assertEqual(box.copy_calls, [])
            self.assertEqual(
                self.query("SELECT source_folder, status FROM dokimasia.decision WHERE mailbox = %s AND source_id = '777:120'", (self.mailbox,)),
                [("INBOX", "open")],
            )

            # Investigator upgrades suspicious (2) -> phishing (3)
            job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
            self.assertIsNotNone(job)
            self.assertFalse(job["hold_alert"])
            turns = [
                {"action": "call_tool", "tool": "get_passive_domain_intel", "args": {"domain": "evil-79.example"}},
                {
                    "action": "final",
                    "verdict": "phishing",
                    "confidence": 0.96,
                    "pivot_detected": True,
                    "solicitation_verified": False,
                    "summary": "Confirmed phishing domain.",
                    "reasoning": ["Domain is newly registered and spoofs brand"],
                    "evidence_refs": ["passive_intel:evil-79.example"],
                },
            ]
            with patch("dokimasia.investigator.run_investigation", wraps=investigator.run_investigation):
                res = investigator_worker.process_one_job(
                    self.store.db, self.cfg, box, job, store=self.store,
                    transport=lambda _m, _c: turns.pop(0),
                    passive_intel_fn=lambda _s, d: {
                        "domain": d, "public": True, "cached": False,
                        "rdap": {"status": "ok", "young": True, "age_days": 3},
                        "dns": {"has_mx": True, "has_spf": False, "has_dmarc": False},
                        "ct": {"ct_status": "ok", "ct_age_days": 3, "ct_young": True},
                        "vt": None, "young_domain": True,
                    },
                )
            self.assertEqual(res["outcome"], "upgrade")

            drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "moved:AI Quarantine")
        # Stale orange bit and Dokimasia-Suspicious removed using bumped MODSEQ; red + Dokimasia-Phishing present!
        self.assertEqual(len(box.profile_flag_calls), 1)
        self.assertEqual(box.profile_flag_calls[0][1], 50)
        self.assertEqual(len(box.profile_unflag_calls), 1)
        self.assertEqual(box.profile_unflag_calls[0][1], 51)
        self.assertEqual(set(box.profile_unflag_calls[0][2]), {"$MailFlagBit0", "Dokimasia-Suspicious"})
        final_flags = set(box.current_flags(120))
        self.assertIn(r"\Flagged", final_flags)
        self.assertIn("Dokimasia-Phishing", final_flags)
        self.assertNotIn("$MailFlagBit0", final_flags)
        self.assertNotIn("Dokimasia-Suspicious", final_flags)
        self.assertEqual(box.copy_calls, [(120, "AI Quarantine", "<p2-120@evil-79.example>")])
        self.assertEqual(box.expunge_calls, [120])
        ev = self._evidence(120)
        self.assertTrue(ev["investigator"]["imap_flagged"])
        self.assertEqual(ev["investigator"]["imap_detail"], "moved:AI Quarantine")
        # Open decision row's source_folder synchronized to AI Quarantine so portal Junk/Restore works
        self.assertEqual(
            self.query("SELECT source_folder FROM dokimasia.decision WHERE mailbox = %s AND source_id = '777:120'", (self.mailbox,)),
            [("AI Quarantine",)],
        )

    def test_issue_79_seen_suspicious_upgrade_recolours_to_red_without_moving(self):
        raw = _make_mail(121, message_id="<p2-121@evil-seen.example>")
        box = _RealProtocolBox(
            {121: raw},
            flags_by_uid={121: {r"\Seen", r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"}},
            uidvalidity=777, modseq=60, strict_modseq=True,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        with self.store.db.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'user') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )
        self.store.mark_seen(
            self.mailbox, 121, "<p2-121@evil-seen.example>", status="classified",
            from_addr="phish@evil-seen.example", from_domain="evil-seen.example",
            subject="Seen upgrade", verdict="suspicious", confidence=0.85,
            category="phishing", reasons="Orange", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        self.store.record_decision_evidence(121, {"result": {"flagged": True}})
        with patch("dokimasia.decisions.configured_mailboxes", return_value=frozenset({self.mailbox})):
            self.store.add_decision_alert(
                "high", "Phase 1 suspicious", uid=121, addr="phish@evil-seen.example",
                mid="<p2-121@evil-seen.example>", source_folder="INBOX",
            )
            jid = investigator_worker.enqueue_job(
                self.store, mailbox=self.mailbox, uidvalidity=777, uid=121,
                message_id="<p2-121@evil-seen.example>",
                gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
                phase1_confidence=0.85, hold_alert=False,
                payload={"facts": {"from_addr": "phish@evil-seen.example", "subject": "Seen upgrade"}},
            )
            with self.store.db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.investigator_outbox
                        (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                         target_level, target_action, target_colour, summary, reasons)
                    VALUES (%s, %s, 777, 121, '<p2-121@evil-seen.example>', 'upgrade',
                            3, 'move_review', 'red', 'Phishing confirmed', ARRAY['Phishing'])""",
                    (jid, self.mailbox),
                )
            drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "flagged_already_seen")
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(box.expunge_calls, [])
        final_flags = set(box.current_flags(121))
        self.assertIn("Dokimasia-Phishing", final_flags)
        self.assertNotIn("$MailFlagBit0", final_flags)
        self.assertNotIn("$DokimasiaSuspicious", final_flags)
        self.assertEqual(
            self.query("SELECT source_folder FROM dokimasia.decision WHERE mailbox = %s AND source_id = '777:121'", (self.mailbox,)),
            [("INBOX",)],
        )

    def test_confirmed_suspicious_keep_human_stays_orange_in_inbox_without_move(self):
        raw = _make_mail(122, message_id="<p2-122@suspect.example>")
        box = _RealProtocolBox(
            {122: raw},
            flags_by_uid={122: {r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"}},
            uidvalidity=777, modseq=70,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 122, "<p2-122@suspect.example>", status="classified",
            from_addr="alert@suspect.example", from_domain="suspect.example",
            subject="Suspicious", verdict="suspicious", confidence=0.80,
            category="other", reasons="Orange", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=122,
            message_id="<p2-122@suspect.example>",
            gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
            phase1_confidence=0.80, hold_alert=False,
            payload={"facts": {"from_addr": "alert@suspect.example", "subject": "Suspicious"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 122, '<p2-122@suspect.example>', 'keep_human',
                        2, 'move_review', 'red', 'Confirmed suspicious', ARRAY['Still suspicious'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["detail"], "no_imap_change")
        self.assertFalse(drained[0]["alert_emitted"])
        self.assertEqual(box.profile_flag_calls, [])
        self.assertEqual(box.copy_calls, [])
        self.assertIn("$MailFlagBit0", box.current_flags(122))

    def test_human_flag_preserved_even_if_ledger_has_flagged_on_keyword_server(self):
        raw = _make_mail(123, message_id="<p2-123@human-star.example>")
        box = _RealProtocolBox(
            {123: raw},
            flags_by_uid={123: {r"\Flagged", "$MailFlagBit2"}},  # Human blue star, no $Dokimasia* keyword
            uidvalidity=777, modseq=80, supports_custom_keywords=True,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 123, "<p2-123@human-star.example>", status="classified",
            from_addr="bob@human-star.example", from_domain="human-star.example",
            subject="Human star", verdict="suspicious", confidence=0.80,
            category="other", reasons="Suspicious", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        # Even if ledger says flagged=True, a custom-keyword server strictly demands IMAP keyword proof!
        self.store.record_decision_evidence(123, {"result": {"flagged": True}})
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=123,
            message_id="<p2-123@human-star.example>",
            gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
            phase1_confidence=0.80, hold_alert=False,
            payload={"facts": {"from_addr": "bob@human-star.example", "subject": "Human star"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 123, '<p2-123@human-star.example>', 'upgrade',
                        3, 'move_review', 'red', 'Upgraded', ARRAY['Risk'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["detail"], "preserved_existing_flag")
        self.assertEqual(box.profile_flag_calls, [])
        self.assertEqual(box.copy_calls, [])

    def test_gmail_non_keyword_server_upgrades_and_moves_only_with_ledger_proof(self):
        raw_owned = _make_mail(124, message_id="<p2-124@gmail-owned.example>")
        raw_human = _make_mail(125, message_id="<p2-125@gmail-human.example>")
        box = _RealProtocolBox(
            {124: raw_owned, 125: raw_human},
            flags_by_uid={124: {r"\Flagged"}, 125: {r"\Flagged"}},
            uidvalidity=777, modseq=90, supports_custom_keywords=False,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        for uid, mid, flagged in ((124, "<p2-124@gmail-owned.example>", True), (125, "<p2-125@gmail-human.example>", False)):
            self.store.mark_seen(
                self.mailbox, uid, mid, status="classified",
                from_addr="s@gmail-test.example", from_domain="gmail-test.example",
                subject="Gmail test", verdict="suspicious", confidence=0.82,
                category="other", reasons="Test", model="test",
                tokens_in=10, tokens_out=10, latency_ms=10,
            )
            self.store.record_decision_evidence(uid, {"result": {"flagged": flagged}})
            jid = investigator_worker.enqueue_job(
                self.store, mailbox=self.mailbox, uidvalidity=777, uid=uid,
                message_id=mid,
                gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
                phase1_confidence=0.82, hold_alert=False,
                payload={"facts": {"from_addr": "s@gmail-test.example", "subject": "Gmail test"}},
            )
            with self.store.db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.investigator_outbox
                        (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                         target_level, target_action, target_colour, summary, reasons)
                    VALUES (%s, %s, 777, %s, %s, 'upgrade',
                            3, 'move_review', 'red', 'Upgraded', ARRAY['Risk'])""",
                    (jid, self.mailbox, uid, mid),
                )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 2)
        self.assertEqual(drained[0]["detail"], "moved:AI Quarantine")
        self.assertEqual(drained[1]["detail"], "preserved_existing_flag")
        self.assertEqual(box.copy_calls, [(124, "AI Quarantine", "<p2-124@gmail-owned.example>")])
        self.assertEqual(box.expunge_calls, [124])

    def test_non_condstore_fallback_upgrades_owned_flag_and_moves(self):
        raw = _make_mail(126, message_id="<p2-126@nocondstore.example>")
        box = _RealProtocolBox(
            {126: raw},
            flags_by_uid={126: {r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"}},
            uidvalidity=777, modseq=None,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 126, "<p2-126@nocondstore.example>", status="classified",
            from_addr="p@nocondstore.example", from_domain="nocondstore.example",
            subject="No CONDSTORE", verdict="suspicious", confidence=0.84,
            category="phishing", reasons="Orange", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=126,
            message_id="<p2-126@nocondstore.example>",
            gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
            phase1_confidence=0.84, hold_alert=False,
            payload={"facts": {"from_addr": "p@nocondstore.example", "subject": "No CONDSTORE"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 126, '<p2-126@nocondstore.example>', 'upgrade',
                        3, 'move_review', 'red', 'Upgraded', ARRAY['Phishing'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "moved:AI Quarantine")
        self.assertEqual(box.profile_flag_calls, [])
        self.assertEqual(box.copy_calls, [(126, "AI Quarantine", "<p2-126@nocondstore.example>")])
        self.assertEqual(box.expunge_calls, [126])
        final_flags = set(box.current_flags(126))
        self.assertIn("Dokimasia-Phishing", final_flags)
        self.assertNotIn("$MailFlagBit0", final_flags)
        self.assertNotIn("$DokimasiaSuspicious", final_flags)

    def test_condstore_unflag_modified_aborts_cleanly_without_move(self):
        raw = _make_mail(127, message_id="<p2-127@unflag-race.example>")
        box = _RealProtocolBox(
            {127: raw},
            flags_by_uid={127: {r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"}},
            uidvalidity=777, modseq=95, condstore_unflag_modified=True,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 127, "<p2-127@unflag-race.example>", status="classified",
            from_addr="p@unflag-race.example", from_domain="unflag-race.example",
            subject="Race", verdict="suspicious", confidence=0.84,
            category="phishing", reasons="Orange", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=127,
            message_id="<p2-127@unflag-race.example>",
            gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
            phase1_confidence=0.84, hold_alert=False,
            payload={"facts": {"from_addr": "p@unflag-race.example", "subject": "Race"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 127, '<p2-127@unflag-race.example>', 'upgrade',
                        3, 'move_review', 'red', 'Upgraded', ARRAY['Phishing'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "skipped")
        self.assertEqual(drained[0]["detail"], "condstore_modified")
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(box.expunge_calls, [])

    def test_condstore_unflag_aborts_if_human_adds_seen_mid_upgrade(self):
        class _SeenMidUpgradeBox(_RealProtocolBox):
            def profile_flag(self, uid: int, modseq: int, flags: list[str]) -> str:
                res = super().profile_flag(uid, modseq, flags)
                if res == "accepted":
                    # Simulate human opening the message right after profile_flag before re-peek.
                    self._flags_by_uid.setdefault(uid, set()).add(r"\Seen")
                    if self._modseq is not None:
                        self._modseq += 1
                return res

        raw = _make_mail(128, message_id="<p2-128@seen-race.example>")
        box = _SeenMidUpgradeBox(
            {128: raw},
            flags_by_uid={128: {r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"}},
            uidvalidity=777, modseq=96, strict_modseq=True,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 128, "<p2-128@seen-race.example>", status="classified",
            from_addr="p@seen-race.example", from_domain="seen-race.example",
            subject="Seen race", verdict="suspicious", confidence=0.84,
            category="phishing", reasons="Orange", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=128,
            message_id="<p2-128@seen-race.example>",
            gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
            phase1_confidence=0.84, hold_alert=False,
            payload={"facts": {"from_addr": "p@seen-race.example", "subject": "Seen race"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 128, '<p2-128@seen-race.example>', 'upgrade',
                        3, 'move_review', 'red', 'Upgraded', ARRAY['Phishing'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "skipped")
        self.assertEqual(drained[0]["detail"], "condstore_modified")
        self.assertEqual(box.profile_unflag_calls, [])
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(box.expunge_calls, [])

    def test_issue_80_quarantined_phase1_phishing_is_investigated_readonly_without_failing(self):
        raw = _make_mail(
            130,
            sender="Attacker <phish@quar-80.example>",
            subject="Urgent password reset",
            message_id="<p2-130@quar-80.example>",
            body="Reset password immediately.",
            auth="dmarc=fail; dkim=fail; spf=fail",
        )
        folders: dict[str, dict[int, bytes]] = {"INBOX": {130: raw}, "AI Quarantine": {}}

        class _QuarantineBox(_RealProtocolBox):
            def fetch_raw(self, uid: int) -> bytes:
                self.calls.append(("FETCH", uid))
                cur = folders.get(self.selected, {})
                if uid not in cur:
                    raise RuntimeError(f"FETCH {uid} returned no body")
                return cur[uid]

            def select(self, folder: str = "INBOX", readonly: bool = False) -> int:
                self.select_calls.append((folder, readonly))
                self.selected = folder
                self.conn.is_readonly = bool(readonly)
                return self._uv if folder == "INBOX" else 888

            def copy_to(self, uid: int, folder: str, message_id: str) -> bool:
                self.copy_calls.append((uid, folder, message_id))
                msg_bytes = folders.get(self.selected, {}).get(uid)
                if msg_bytes is None:
                    return False
                folders.setdefault(folder, {})[900 + uid] = msg_bytes
                return True

            def safe_expunge(self, uid: int) -> bool:
                self.expunge_calls.append(uid)
                folders.get(self.selected, {}).pop(uid, None)
                return True

            def _make_fake_conn(self):
                outer = self
                parent_inner = super()._make_fake_conn()

                class _Conn:
                    is_readonly = False

                    def noop(self_conn):
                        return "OK", [b"OK"]

                    def uid(self_conn, cmd, *args):
                        if cmd.upper() == "SEARCH":
                            target = str(args[-1]).strip().strip('"').lower()
                            hits = [
                                str(u) for u, b in folders.get(outer.selected, {}).items()
                                if f"message-id: {target}".encode() in b.lower()
                            ]
                            return "OK", [" ".join(hits).encode()] if hits else [b""]
                        return parent_inner.uid(cmd, *args)

                return _Conn()

        box = _QuarantineBox({130: raw}, uidvalidity=777)
        wake = threading.Event()
        self.store.set_uidvalidity(self.mailbox, 777)
        with self.store.db.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'user') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )

        with patch("dokimasia.decisions.configured_mailboxes", return_value=frozenset({self.mailbox})):
            with patch.object(classify, "call", return_value=_verdict(
                    verdict="phishing", confidence=0.98, asks_for={"credentials": True},
                    reasons=["Credential phishing"])), \
                 patch.object(classify, "api_key_from_env", return_value="test-key"):
                main.process_uid(self.cfg, self.store, box, 130, dry_run=False, card_guard=False, investigator_wake=wake)

        # Phase 1 moved mail out of INBOX into AI Quarantine before Investigator claims job.
        self.assertNotIn(130, folders["INBOX"])
        self.assertEqual(len(folders["AI Quarantine"]), 1)
        self.assertEqual(self._alert_count(), 1)

        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job)
        self.assertEqual((job["payload"] or {}).get("source_folder"), "AI Quarantine")

        # Read-only worker session must NEVER do writable SELECT, yet still find mail in AI Quarantine.
        ro_box = _QuarantineBox(folders["AI Quarantine"], uidvalidity=777)
        ro_box.select_calls.clear()
        final_turn = {
            "action": "final",
            "verdict": "phishing",
            "confidence": 0.99,
            "pivot_detected": True,
            "solicitation_verified": False,
            "summary": "Confirmed phishing inside quarantine.",
            "reasoning": ["DMARC failed and asks for credentials"],
            "evidence_refs": ["phase1:credential_ask"],
        }
        res = investigator_worker.process_one_job(
            self.store.db, self.cfg, ro_box, job, store=self.store,
            transport=lambda _m, _c: dict(final_turn),
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["outcome"], "keep_human")
        self.assertTrue(all(ro for _f, ro in ro_box.select_calls), ro_box.select_calls)

        jobs = self.query(
            "SELECT status, error_detail FROM dokimasia.investigator_job WHERE job_id = %s",
            (job["job_id"],),
        )
        self.assertEqual(jobs, [("completed", None)])
        traces = self.query(
            "SELECT verdict, contract_outcome, summary FROM dokimasia.investigator_trace WHERE job_id = %s",
            (job["job_id"],),
        )
        self.assertEqual(traces, [("phishing", "keep_human", "Confirmed phishing inside quarantine.")])

        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertFalse(drained[0]["alert_emitted"])
        self.assertEqual(self._alert_count(), 1)
        ev = self._evidence(130)
        self.assertEqual(ev["investigator"]["summary"], "Confirmed phishing inside quarantine.")

    def test_issue_80_missing_uid_completes_as_message_unavailable_not_failed(self):
        raw = _make_mail(131, message_id="<p2-131@vanished.example>")
        box = _RealProtocolBox({}, uidvalidity=777)

        def missing_fetch(uid: int) -> bytes:
            raise RuntimeError(f"FETCH {uid} returned no body")

        box.fetch_raw = missing_fetch
        self.store.set_uidvalidity(self.mailbox, 777)
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=131,
            message_id="<p2-131@vanished.example>",
            gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.65, hold_alert=True,
            payload={"facts": {"from_addr": "alice@vanished.example"}, "decision": {"reasons": ["Soft"]}},
        )
        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertEqual(job["job_id"], jid)
        res = investigator_worker.process_one_job(
            self.store.db, self.cfg, box, job, store=self.store,
            transport=lambda _m, _c: self.fail("LLM should not be called"),
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["outcome"], "message_unavailable")
        self.assertEqual(
            self.query("SELECT status, error_detail FROM dokimasia.investigator_job WHERE job_id = %s", (jid,)),
            [("completed", "message_unavailable")],
        )
        # Held Phase-1 alert must still fail closed via fallback_alert outbox.
        self.assertEqual(
            self.query("SELECT outcome FROM dokimasia.investigator_outbox WHERE job_id = %s", (jid,)),
            [("fallback_alert",)],
        )
        self.assertTrue(raw)

    def test_issue_80_manual_deep_investigate_on_quarantined_card_sets_source_folder(self):
        from dokimasia import card_intents
        raw = _make_mail(
            132,
            sender="Attacker <phish@manual-80.example>",
            subject="Manual quarantine check",
            message_id="<p2-132@manual-80.example>",
            body="Body.",
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        with self.store.db.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.card_action WHERE nonce = 'nonce-deep-80'")
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'user') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, reasons, model, latency_ms, status, decision_evidence)
                   VALUES (%s, 777, 132, '<p2-132@manual-80.example>', 1000,
                           'phish@manual-80.example', 'manual-80.example',
                           'Manual quarantine check', 'phishing', 0.95, 'other',
                           'High risk', 'fast', 50, 'classified', '{"effective_level": 3, "action": "flag_and_move"}')""",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.card_action
                   (nonce, action, mailbox, addr, mid, source_folder, uid, uidvalidity, minted_at, used_at, result)
                   VALUES ('nonce-deep-80', 'deep_investigate', %s, 'phish@manual-80.example',
                           '<p2-132@manual-80.example>', 'AI Quarantine', 132, 777, now(), now(), 'wacht')""",
                (self.mailbox,),
            )

        folders = {"INBOX": {}, "AI Quarantine": {888: raw}}

        class _ManualBox(_RealProtocolBox):
            def select(self, folder: str = "INBOX", readonly: bool = False) -> int:
                self.select_calls.append((folder, readonly))
                self.selected = folder
                self.conn.is_readonly = bool(readonly)
                return 777 if folder == "INBOX" else 999

            def fetch_raw(self, uid: int) -> bytes:
                cur = folders.get(self.selected, {})
                if uid not in cur:
                    raise RuntimeError(f"FETCH {uid} returned no body")
                return cur[uid]

            def _make_fake_conn(self):
                outer = self

                class _Conn:
                    is_readonly = False

                    def noop(self_conn):
                        return "OK", [b"OK"]

                    def uid(self_conn, cmd, *args):
                        if cmd.upper() == "SEARCH":
                            target = str(args[-1]).strip().strip('"').lower()
                            hits = [
                                str(u) for u, b in folders.get(outer.selected, {}).items()
                                if f"message-id: {target}".encode() in b.lower()
                            ]
                            return "OK", [" ".join(hits).encode()] if hits else [b""]
                        return "OK", [b""]

                return _Conn()

        box = _ManualBox({}, uidvalidity=777)
        wake = threading.Event()
        applied = card_intents.apply_pending(
            self.store, box, mailbox=self.mailbox,
            cfg=self.cfg, investigator_wake=wake,
            enqueue_investigator=main._enqueue_human_investigation,
        )
        self.assertEqual(applied["applied"], 1)
        self.assertEqual(box.selected, "INBOX")
        self.assertEqual(box.select_calls[-1], ("INBOX", True))
        job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job)
        self.assertEqual((job["payload"] or {}).get("source_folder"), "AI Quarantine")

        res = investigator_worker.process_one_job(
            self.store.db, self.cfg, box, job, store=self.store,
            transport=lambda _m, _c: {
                "action": "final", "verdict": "phishing", "confidence": 0.99,
                "pivot_detected": False, "solicitation_verified": False,
                "summary": "Manual deep check succeeded.", "reasoning": ["Quarantined lure"],
                "evidence_refs": ["phase1"],
            },
        )
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["outcome"], "keep_human")

    def test_issue_80_deep_investigate_refuses_configured_spam_source_folder(self):
        import copy
        from dokimasia import card_intents, config
        raw_133 = _make_mail(133, message_id="<p2-133@manual-spam.example>")
        raw_134 = _make_mail(134, message_id="<p2-134@manual-spam-sub.example>")
        self.store.set_uidvalidity(self.mailbox, 777)
        with self.store.db.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.card_action WHERE nonce IN ('nonce-deep-80-spam', 'nonce-deep-80-spam-sub')")
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'user') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, reasons, model, latency_ms, status, decision_evidence)
                   VALUES
                   (%s, 777, 133, '<p2-133@manual-spam.example>', 1000,
                    'phish@manual-spam.example', 'manual-spam.example',
                    'Manual spam check', 'phishing', 0.95, 'other',
                    'High risk', 'fast', 50, 'classified', '{"effective_level": 3, "action": "flag_and_move"}'),
                   (%s, 777, 134, '<p2-134@manual-spam-sub.example>', 1001,
                    'phish-sub@manual-spam.example', 'manual-spam.example',
                    'Manual spam sub check', 'phishing', 0.95, 'other',
                    'High risk', 'fast', 50, 'classified', '{"effective_level": 3, "action": "flag_and_move"}')""",
                (self.mailbox, self.mailbox),
            )
            cur.execute(
                """INSERT INTO dokimasia.card_action
                   (nonce, action, mailbox, addr, mid, source_folder, uid, uidvalidity, minted_at, used_at, result)
                   VALUES
                   ('nonce-deep-80-spam', 'deep_investigate', %s, 'phish@manual-spam.example',
                    '<p2-133@manual-spam.example>', 'Configured Spam', 133, 777, now(), now(), 'wacht'),
                   ('nonce-deep-80-spam-sub', 'deep_investigate', %s, 'phish-sub@manual-spam.example',
                    '<p2-134@manual-spam-sub.example>', 'Configured Spam/Sub', 134, 777, now(), now(), 'wacht')""",
                (self.mailbox, self.mailbox),
            )

        box = _RealProtocolBox({133: raw_133, 134: raw_134}, uidvalidity=777)
        box.conn.noop = lambda: ("OK", [b"OK"])
        custom_cfg = copy.deepcopy(self.cfg)
        object.__setattr__(custom_cfg, "folders", config.FoldersCfg(review="Configured Spam", spam="Configured Spam"))
        applied = card_intents.apply_pending(
            self.store, box, mailbox=self.mailbox,
            cfg=custom_cfg,
            enqueue_investigator=main._enqueue_human_investigation,
        )
        self.assertEqual(applied["applied"], 2)
        selected = [f for f, _ in getattr(box, "select_calls", [])]
        self.assertNotIn("Configured Spam", selected)
        self.assertNotIn("Configured Spam/Sub", selected)
        job1 = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        job2 = investigator_worker.claim_next_job(self.store.db, self.mailbox)
        self.assertIsNotNone(job1)
        self.assertIsNotNone(job2)
        for job in (job1, job2):
            self.assertNotIn("source_folder", job["payload"] or {})
            self.assertEqual((job["payload"] or {}).get("source_folder", ""), "")


@unittest.skipUnless(SOCKET, "local PostgreSQL server not available")
class ProfileScopeInvestigatorPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        # 001-baseline.sql already installed by DecisionFixture.setUpClass()

    def setUp(self):
        self.mailbox = "robin@example.com"
        self.query(
            "TRUNCATE dokimasia.profile_action_policy, dokimasia.profile_action_outbox, "
            "dokimasia.profile_scope, dokimasia.investigator_outbox, dokimasia.investigator_trace, "
            "dokimasia.investigator_job, dokimasia.decision, dokimasia.alerts, dokimasia.mail, "
            "dokimasia.card_action, dokimasia.meta RESTART IDENTITY CASCADE"
        )
        base_cfg = config(self.mailbox, mode="move")
        self.cfg = replace(
            base_cfg,
            imap=replace(base_cfg.imap, mailbox=self.mailbox, authserv_id="mail.example.com"),
        )
        self.store = Store(self.admin.dsn)
        self.store.mailbox = self.mailbox
        self.addCleanup(self.store.close)

    def test_drain_outbox_respects_profile_scope_card_only_stop_switch(self):
        raw = _make_mail(
            113,
            sender="Attacker <phish@cardonly-test.example>",
            subject="Urgent account lock",
            message_id="<p2-113@cardonly-test.example>",
            body="Click here now.",
        )
        box = _RealProtocolBox({113: raw}, uidvalidity=777)
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 113, "<p2-113@cardonly-test.example>", status="classified",
            from_addr="phish@cardonly-test.example", from_domain="cardonly-test.example",
            subject="Urgent account lock", verdict="review", confidence=0.70,
            category="phishing", reasons="Needs check", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        self.store.record_decision_evidence(113, {"facts": {"from_addr": "phish@cardonly-test.example"}})
        # Enroll mailbox in profile_scope with card_only policy (stop-switch active).
        with self.store.db.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'robin') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_scope(mailbox, cutoff, active)
                VALUES (%s, clock_timestamp() - interval '1 hour', true)
                ON CONFLICT (mailbox) DO UPDATE SET active = true, cutoff = EXCLUDED.cutoff""",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason)
                VALUES (%s, 'card_only', 'test', 'tripwire_stop')""",
                (self.mailbox,),
            )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=113,
            message_id="<p2-113@cardonly-test.example>",
            gate_reasons=["phase1_review"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.70, hold_alert=False,
            payload={"facts": {"from_addr": "phish@cardonly-test.example", "subject": "Urgent account lock"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 113, '<p2-113@cardonly-test.example>', 'upgrade',
                        3, 'move_review', 'red', 'Confirmed phishing', ARRAY['Phishing'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)

        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "profile_card_only")
        # Zero IMAP mutations when profile_action_policy is card_only!
        self.assertEqual(box.profile_flag_calls, [])
        self.assertEqual(box.copy_calls, [])
        self.assertEqual(box.expunge_calls, [])
        # Evidence and upgrade alert are still recorded for the human.
        alerts = int(self.query("SELECT count(*) FROM alerts")[0][0])
        self.assertEqual(alerts, 1)
        ev = json.loads(
            self.query("SELECT decision_evidence FROM mail WHERE mailbox = %s AND uid = 113", (self.mailbox,))[0][0]
        )
        self.assertEqual(ev["investigator"]["imap_detail"], "profile_card_only")

    def test_drain_outbox_move_with_profile_source_key_respects_check_constraint(self):
        raw = _make_mail(
            114,
            sender="Attacker <phish@flagonly-profile.example>",
            subject="Urgent move test",
            message_id="<p2-114@flagonly-profile.example>",
            body="Click here now.",
        )
        box = _RealProtocolBox(
            {114: raw},
            flags_by_uid={114: {r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"}},
            uidvalidity=777, modseq=40, strict_modseq=True,
        )
        self.store.set_uidvalidity(self.mailbox, 777)
        self.store.mark_seen(
            self.mailbox, 114, "<p2-114@flagonly-profile.example>", status="classified",
            from_addr="phish@flagonly-profile.example", from_domain="flagonly-profile.example",
            subject="Urgent move test", verdict="suspicious", confidence=0.80,
            category="phishing", reasons="Orange", model="test",
            tokens_in=10, tokens_out=10, latency_ms=10,
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr, owner) VALUES (%s, 'robin') ON CONFLICT DO NOTHING",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_scope(mailbox, cutoff, active)
                VALUES (%s, clock_timestamp() - interval '1 hour', true)
                ON CONFLICT (mailbox) DO UPDATE SET active = true, cutoff = EXCLUDED.cutoff""",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason)
                VALUES (%s, 'flag_only', 'test', 'flag_only_enabled')""",
                (self.mailbox,),
            )
            cur.execute(
                """INSERT INTO dokimasia.profile_decision_source
                    (mailbox, uidvalidity, uid, snapshot_digest, reason, dossier)
                VALUES (%s, 777, 114, %s, 'source_unbound', '{}'::jsonb)
                RETURNING source_key""",
                (self.mailbox, "a" * 64),
            )
            source_key = int(cur.fetchone()[0])
            cur.execute(
                """INSERT INTO dokimasia.decision
                    (mailbox, kind, source_id, source_version, source_digest, source_folder,
                     profile_source_key, published_at, deadline)
                VALUES (%s, 'mail', '777:114', 1, 'd114', 'INBOX', %s, now(), now() + interval '7 days')""",
                (self.mailbox, source_key),
            )
        jid = investigator_worker.enqueue_job(
            self.store, mailbox=self.mailbox, uidvalidity=777, uid=114,
            message_id="<p2-114@flagonly-profile.example>",
            gate_reasons=["high_risk_phase1"], phase1_level=2, phase1_verdict="suspicious",
            phase1_confidence=0.80, hold_alert=False,
            payload={"facts": {"from_addr": "phish@flagonly-profile.example", "subject": "Urgent move test"}},
        )
        with self.store.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                    (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                     target_level, target_action, target_colour, summary, reasons)
                VALUES (%s, %s, 777, 114, '<p2-114@flagonly-profile.example>', 'upgrade',
                        3, 'move_review', 'red', 'Confirmed phishing', ARRAY['Phishing'])""",
                (jid, self.mailbox),
            )
        drained = investigator_worker.drain_outbox(self.store, self.cfg, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "moved:AI Quarantine")
        self.assertEqual(box.copy_calls, [(114, "AI Quarantine", "<p2-114@flagonly-profile.example>")])
        # profile_source_key IS NOT NULL must stay 'INBOX' (decision_profile_source_check preserved)
        self.assertEqual(
            self.query("SELECT source_folder FROM dokimasia.decision WHERE mailbox = %s AND source_id = '777:114'", (self.mailbox,)),
            [("INBOX",)],
        )


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
