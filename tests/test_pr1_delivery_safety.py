"""PR 1 (v2026.12.21) tests: delivery safety, durable quarantine marking, auth recovery, PSL, and pivot guard."""
from __future__ import annotations

from dataclasses import dataclass, field
from email import message_from_bytes
import email.policy
import hashlib
import unittest

from dokimasia import (
    classify,
    features,
    investigation_evidence as evidence,
    investigator,
    profile_actions,
    review_metrics,
)


def _msg(raw: str):
    return message_from_bytes(raw.encode("utf-8"), policy=email.policy.default)


@dataclass
class _FakeProbe:
    digest: str
    flags: list[str] = field(default_factory=list)
    modseq: int | None = 10
    writable_flags: bool = True
    writable_deleted: bool = True
    basic_writable_flags: bool = True
    basic_writable_deleted: bool = True
    has_uidplus: bool = True
    has_condstore: bool = True
    supports_custom_keywords: bool = True
    supports_gmail_labels: bool = False


class _FakeCfg:
    class imap:
        mailbox = "user@example.com"

    class actions:
        mode = "move"
        flag_review = True
        apple_mail_colours = True
        thunderbird_labels = False
        gmail_labels = False
        gmail_star_warnings = True

    class folders:
        review = "AI Quarantine"

    trusted_senders = frozenset()


class _FakeDB:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeCursor:
    """Minimal in-memory cursor double for _run_move/_run_flag/_run_quarantine_mark tests."""

    def __init__(self, *, mark_table_installed: bool = True, decision_status: str = "open"):
        self.mark_table_installed = mark_table_installed
        self.decision_status = decision_status
        self.finished: list[tuple] = []
        self.staged: list[tuple] = []
        self.marks: dict[int, dict] = {}
        self.events: list[tuple] = []
        self._next_mark_id = 1
        self._last = None

    def execute(self, sql, params=()):
        q = " ".join(sql.split()).lower()
        if "to_regclass('profile_quarantine_mark')" in q:
            self._last = {"installed": self.mark_table_installed}
        elif "to_regclass('dokimasia.investigator_outbox')" in q:
            self._last = {"installed": False}
        elif "from profile_action_policy" in q:
            self._last = {"policy_id": 1, "mode": "active"}
        elif "from card_action" in q:
            self._last = {"held": False, "released": False}
        elif "select status from decision" in q:
            self._last = {"status": self.decision_status}
        elif "insert into profile_quarantine_mark" in q:
            orig_id = params[1]
            if orig_id not in self.marks:
                mid = self._next_mark_id
                self._next_mark_id += 1
                self.marks[orig_id] = {
                    "mark_id": mid,
                    "mailbox": params[0],
                    "original_action_id": orig_id,
                    "decision_id": params[2],
                    "target_folder": params[3],
                    "dest_validity": params[4],
                    "dest_uid": params[5],
                    "snapshot_digest": params[6],
                    "colour": params[7],
                    "level": params[8],
                    "status": "pending",
                    "reason": "move_verified",
                    "attempts": 0,
                    "proof": params[9].adapted if hasattr(params[9], "adapted") else params[9],
                }
            self._last = None
        elif "update profile_quarantine_mark" in q:
            status, reason, attempts, proof, mark_id, _mb = params
            for row in self.marks.values():
                if row["mark_id"] == mark_id:
                    row["status"] = status
                    row["reason"] = reason
                    row["attempts"] = attempts
                    row["proof"] = proof.adapted if hasattr(proof, "adapted") else proof
            self._last = None
        elif "insert into profile_action_receipt" in q:
            self.finished.append(params)
            self._last = None
        elif "update profile_action_outbox set status=%s,stage=%s" in q:
            self.staged.append(params)
            self._last = None
        elif "insert into profile_action_event" in q:
            self.events.append(params)
            self._last = None
        else:
            self._last = None

    def fetchone(self):
        return self._last


class _FakeMailbox:
    def __init__(self, digest: str, *, tier_a: bool = True, dest_flags: list[str] | None = None,
                 src_flags: list[str] | None = None, fail_mark_probe: bool = False):
        self.digest = digest
        self.tier_a = tier_a
        self.src_present = True
        self.dest_present = False
        self.src_flags = list(src_flags or [])
        self.dest_flags = list(dest_flags or [])
        self.src_modseq = 10
        self.dest_modseq = 20
        self.selected = "INBOX"
        self.copy_calls = 0
        self.fallback_calls = 0
        self.expunge_calls = 0
        self.fail_mark_probe = fail_mark_probe
        self.supports_custom_keywords = True

    def ensure_folder(self, folder: str):
        return True

    def select(self, folder: str, readonly: bool = False):
        self.selected = folder
        return 100 if folder == "INBOX" else 200

    def profile_probe(self, folder: str, uv: int, uid: int, readonly: bool = True):
        self.selected = folder
        if folder == "INBOX":
            if not self.src_present:
                return None
            return _FakeProbe(
                digest=self.digest, flags=list(self.src_flags), modseq=self.src_modseq,
                writable_flags=self.tier_a, writable_deleted=self.tier_a,
                basic_writable_flags=True, basic_writable_deleted=True,
                has_uidplus=self.tier_a, has_condstore=self.tier_a,
            )
        if self.fail_mark_probe:
            raise OSError("transient timeout")
        if not self.dest_present:
            return None
        return _FakeProbe(
            digest=self.digest, flags=list(self.dest_flags), modseq=self.dest_modseq,
            writable_flags=self.tier_a, writable_deleted=self.tier_a,
            basic_writable_flags=True, basic_writable_deleted=True,
            has_uidplus=self.tier_a, has_condstore=self.tier_a,
        )

    def profile_copy(self, uid: int, *, destination: str = "AI Quarantine"):
        self.copy_calls += 1
        self.dest_present = True
        self.dest_flags = list(self.src_flags)
        return (200, 55)

    def profile_copy_fallback(self, uid: int, *, destination: str, message_id: str, digest: str):
        self.fallback_calls += 1
        raise AssertionError("profile_copy_fallback must never be called for invalid Message-ID")

    def profile_flag(self, uid: int, modseq: int, flags: list[str]):
        if self.selected == "INBOX" or uid == 42:
            for f in flags:
                if f not in self.src_flags:
                    self.src_flags.append(f)
            self.src_modseq += 1
        else:
            for f in flags:
                if f not in self.dest_flags:
                    self.dest_flags.append(f)
            self.dest_modseq += 1
        return "accepted"

    def profile_unflag(self, uid: int, modseq: int, flags: list[str]):
        low = {f.lower() for f in flags}
        if self.selected == "INBOX" or uid == 42:
            self.src_flags = [f for f in self.src_flags if f.lower() not in low]
            self.src_modseq += 1
        else:
            self.dest_flags = [f for f in self.dest_flags if f.lower() not in low]
            self.dest_modseq += 1
        return "accepted"

    def add_flag(self, uid: int, flag: str):
        if self.selected == "INBOX" or uid == 42:
            if flag not in self.src_flags:
                self.src_flags.append(flag)
        else:
            if flag not in self.dest_flags:
                self.dest_flags.append(flag)
        return True

    def remove_flag(self, uid: int, flag: str):
        low = flag.lower()
        if self.selected == "INBOX" or uid == 42:
            self.src_flags = [f for f in self.src_flags if f.lower() != low]
        else:
            self.dest_flags = [f for f in self.dest_flags if f.lower() != low]
        return True

    def profile_uid_expunge(self, uid: int):
        self.expunge_calls += 1
        self.src_present = False
        return True

    def safe_expunge(self, uid: int):
        self.expunge_calls += 1
        self.src_present = False
        return True


class TestPR1DeliverySafety(unittest.TestCase):
    def test_unbound_protective_tier_a_moves_and_enqueues_durable_quarantine_mark(self):
        snap = hashlib.sha256(b"phishing-broken-mid").hexdigest()
        pdig = profile_actions.protective_delivery_digest("user@example.com", 100, 42, snap)
        db, cur = _FakeDB(), _FakeCursor()
        box = _FakeMailbox(snap, tier_a=True)
        action_row = {
            "action_id": 7,
            "decision_id": 11,
            "action_status": "pending",
            "effective_action": "move",
            "colour": "red",
            "action_reason": "unbound_high_risk_quarantine",
            "stage": None,
            "proof": {},
            "grant_id": None,
            "evidence_id": None,
            "dossier": {"level": 3, "high_confidence_hard": True, "protected": False, "protective_digest": pdig},
            "source_digest": snap,
            "uidvalidity": 100,
            "uid": 42,
            "observation_id": None,
            "snapshot_digest": snap,
            "status": "classified",
            "from_addr": "noreply@brand.example #test",
            "message_id": "",
            "protected": False,
        }
        profile_actions._run_move(db, cur, box, _FakeCfg(), action_row)
        self.assertEqual(box.copy_calls, 1)
        self.assertEqual(box.expunge_calls, 1)
        self.assertEqual(cur.finished[-1][1:3], ("succeeded", "moved_verified"))
        self.assertIn(7, cur.marks)
        mark = cur.marks[7]
        self.assertEqual(mark["status"], "pending")
        self.assertEqual((mark["target_folder"], mark["dest_validity"], mark["dest_uid"]), ("AI Quarantine", 200, 55))

        # Executing the durable mark sets \Flagged + Dokimasia-Phishing without setting \Seen.
        box.selected = "AI Quarantine"
        st = profile_actions._run_quarantine_mark(db, cur, box, _FakeCfg(), mark)
        self.assertEqual(st, "verified")
        self.assertIn(r"\Flagged", box.dest_flags)
        self.assertIn("Dokimasia-Phishing", box.dest_flags)
        self.assertNotIn(r"\Seen", box.dest_flags)
        self.assertEqual(box.copy_calls, 1)
        self.assertEqual(box.expunge_calls, 1)

    def test_unbound_protective_tier_b_falls_back_to_inbox_flag_only(self):
        snap = hashlib.sha256(b"phishing-broken-mid-tier-b").hexdigest()
        pdig = profile_actions.protective_delivery_digest("user@example.com", 100, 42, snap)
        db, cur = _FakeDB(), _FakeCursor()
        box = _FakeMailbox(snap, tier_a=False)
        action_row = {
            "action_id": 8,
            "decision_id": 12,
            "action_status": "pending",
            "effective_action": "move",
            "colour": "red",
            "action_reason": "unbound_high_risk_quarantine",
            "stage": None,
            "proof": {},
            "grant_id": None,
            "evidence_id": None,
            "dossier": {"level": 3, "high_confidence_hard": True, "protected": False, "protective_digest": pdig},
            "source_digest": snap,
            "uidvalidity": 100,
            "uid": 42,
            "observation_id": None,
            "snapshot_digest": snap,
            "status": "classified",
            "from_addr": "phish@example.org",
            "message_id": "",
            "protected": False,
        }
        profile_actions._run_move(db, cur, box, _FakeCfg(), action_row)
        self.assertEqual(box.copy_calls, 0)
        self.assertEqual(box.fallback_calls, 0)
        self.assertEqual(box.expunge_calls, 0)
        self.assertIn(r"\Flagged", box.src_flags)
        self.assertNotIn(r"\Seen", box.src_flags)
        self.assertEqual(cur.finished[-1][1:3], ("succeeded", "flag_verified"))
        proof = cur.finished[-1][3].adapted
        self.assertEqual(proof.get("fallback_reason"), "tier_b_unbound_flag_only")

    def test_quarantine_mark_replaces_dokimasia_orange_and_preserves_human_flag(self):
        snap = hashlib.sha256(b"orange-to-red").hexdigest()
        db, cur = _FakeDB(), _FakeCursor()
        box = _FakeMailbox(snap, tier_a=True, dest_flags=[r"\Flagged", "$MailFlagBit0", "Dokimasia-Suspicious", "CustomTag"])
        box.dest_present = True
        box.selected = "AI Quarantine"
        mark = {
            "mark_id": 1, "mailbox": "user@example.com", "original_action_id": 20, "decision_id": 21,
            "target_folder": "AI Quarantine", "dest_validity": 200, "dest_uid": 55,
            "snapshot_digest": snap, "colour": "red", "level": 3, "attempts": 0, "proof": {},
        }
        cur.marks[20] = mark
        st = profile_actions._run_quarantine_mark(db, cur, box, _FakeCfg(), mark)
        self.assertEqual(st, "verified")
        self.assertIn(r"\Flagged", box.dest_flags)
        self.assertIn("Dokimasia-Phishing", box.dest_flags)
        self.assertIn("CustomTag", box.dest_flags)
        self.assertNotIn("$MailFlagBit0", box.dest_flags)
        self.assertNotIn("Dokimasia-Suspicious", box.dest_flags)
        self.assertNotIn(r"\Seen", box.dest_flags)

        # Human-owned flag (no Dokimasia warning keyword) must NEVER be overwritten.
        box_human = _FakeMailbox(snap, tier_a=True, dest_flags=[r"\Flagged", "$MailFlagBit2"])
        box_human.dest_present = True
        box_human.selected = "AI Quarantine"
        mark_h = dict(mark, mark_id=2, original_action_id=22)
        cur.marks[22] = mark_h
        st_h = profile_actions._run_quarantine_mark(db, cur, box_human, _FakeCfg(), mark_h)
        self.assertEqual(st_h, "superseded")
        self.assertEqual(mark_h["reason"], "existing_human_flag")
        self.assertIn("$MailFlagBit2", box_human.dest_flags)

    def test_quarantine_mark_applies_gmail_label_under_readwrite_selection(self):
        snap = hashlib.sha256(b"gmail-no-star").hexdigest()
        db, cur = _FakeDB(), _FakeCursor()

        class _GmailBox(_FakeMailbox):
            def __init__(self):
                super().__init__(snap, tier_a=True)
                self.dest_present = True
                self.supports_custom_keywords = False
                self.supports_gmail_labels = True
                self.readonly = False
                self.gmail_labels_added: list[tuple[int, list[str], bool]] = []

            def select(self, folder: str, readonly: bool = False):
                self.readonly = readonly
                return super().select(folder, readonly=readonly)

            def profile_probe(self, folder: str, uv: int, uid: int, readonly: bool = True):
                self.readonly = readonly
                p = super().profile_probe(folder, uv, uid, readonly=readonly)
                if p is not None:
                    p.supports_custom_keywords = False
                    p.supports_gmail_labels = True
                return p

            def fetch_gmail_labels(self, uid: int):
                return []

            def add_gmail_labels(self, uid: int, labels: list[str]):
                self.gmail_labels_added.append((uid, list(labels), self.readonly))
                return not self.readonly

        class _GmailCfg(_FakeCfg):
            class actions(_FakeCfg.actions):
                gmail_labels = True
                gmail_star_warnings = False

        box = _GmailBox()
        mark = {
            "mark_id": 4, "mailbox": "user@example.com", "original_action_id": 40, "decision_id": 41,
            "target_folder": "AI Quarantine", "dest_validity": 200, "dest_uid": 55,
            "snapshot_digest": snap, "colour": "red", "level": 3, "attempts": 0, "proof": {},
        }
        cur.marks[40] = mark
        st = profile_actions._run_quarantine_mark(db, cur, box, _GmailCfg(), mark)
        self.assertEqual(st, "verified")
        self.assertEqual(len(box.gmail_labels_added), 1)
        uid_g, labels_g, was_readonly = box.gmail_labels_added[0]
        self.assertEqual(uid_g, 55)
        self.assertFalse(was_readonly)
        self.assertTrue(any("Phishing" in lbl for lbl in labels_g))

    def test_gate_rejects_low_risk_or_protected_unbound_protective_flag(self):
        snap = hashlib.sha256(b"low-risk-unbound").hexdigest()
        pdig = profile_actions.protective_delivery_digest("user@example.com", 100, 42, snap)
        cur = _FakeCursor()
        base = {
            "action_id": 9, "decision_id": 15, "action_status": "pending",
            "effective_action": "flag", "colour": "red", "action_reason": "unbound_protective_flag",
            "stage": None, "proof": {}, "grant_id": None, "evidence_id": None,
            "source_digest": snap, "uidvalidity": 100, "uid": 42, "observation_id": None,
            "snapshot_digest": snap, "status": "classified", "from_addr": "sender@example.test",
            "message_id": "", "protected": False,
        }
        low_risk = dict(base, dossier={"level": 1, "high_confidence_hard": False, "protected": False, "protective_digest": pdig})
        self.assertEqual(profile_actions._gate(cur, "user@example.com", low_risk, _FakeCfg()), "risk_veto")
        prot = dict(base, dossier={"level": 3, "high_confidence_hard": True, "protected": True, "protective_digest": pdig})
        self.assertEqual(profile_actions._gate(cur, "user@example.com", prot, _FakeCfg()), "protected_contact")

    def test_quarantine_mark_retries_only_marking_on_timeout_and_bounds_attempts(self):
        snap = hashlib.sha256(b"timeout-mark").hexdigest()
        db, cur = _FakeDB(), _FakeCursor()
        box = _FakeMailbox(snap, tier_a=True, fail_mark_probe=True)
        box.dest_present = True
        mark = {
            "mark_id": 3, "mailbox": "user@example.com", "original_action_id": 30, "decision_id": 31,
            "target_folder": "AI Quarantine", "dest_validity": 200, "dest_uid": 55,
            "snapshot_digest": snap, "colour": "red", "level": 3, "attempts": 0, "proof": {},
        }
        cur.marks[30] = mark
        for i in range(profile_actions.MAX_QUARANTINE_MARK_ATTEMPTS - 1):
            st = profile_actions._run_quarantine_mark(db, cur, box, _FakeCfg(), mark)
            self.assertEqual(st, "pending")
            self.assertEqual(mark["attempts"], i + 1)
        st_final = profile_actions._run_quarantine_mark(db, cur, box, _FakeCfg(), mark)
        self.assertEqual(st_final, "failed")
        self.assertEqual(box.copy_calls, 0)
        self.assertEqual(box.expunge_calls, 0)

    def test_display_only_from_defects_recover_dmarc_pass_but_not_self_mail(self):
        # Quoted RFC 2047 display name + explicit matching header.from
        m1 = _msg(
            'From: "=?utf-8?Q?H=C3=B6lle?=" <info@example.de>\r\n'
            'Authentication-Results: mx.local; spf=pass; dkim=pass header.d=example.de; '
            'dmarc=pass header.from=example.de\r\n'
            '\r\nhello'
        )
        a1 = features.auth_summary(m1, "mx.local", "example.de")
        self.assertEqual(a1["dmarc"], "pass")
        self.assertEqual(features.dmarc_reason(m1, "mx.local"), "pass")
        self.assertTrue(a1["dkim_aligned"])

        # Unquoted dot in phrase
        m2 = _msg(
            'From: Shop.de <orders@shop.de>\r\n'
            'Authentication-Results: mx.local; spf=pass; dkim=pass header.d=shop.de; '
            'dmarc=pass header.from=shop.de\r\n'
            '\r\nhello'
        )
        a2 = features.auth_summary(m2, "mx.local")
        self.assertEqual(a2["dmarc"], "pass")
        self.assertEqual(features.dmarc_reason(m2, "mx.local"), "pass")

        # Display-defect From MUST NOT unlock authenticated self-mail submission!
        m3 = _msg(
            'From: Shop.de <ops@own.example>\r\n'
            'Authentication-Results: mx.local; auth=pass smtp.auth=ops@own.example\r\n'
            '\r\nhello'
        )
        a3 = features.auth_summary(m3, "mx.local", "own.example")
        self.assertEqual(a3["submitted_as"], "")
        self.assertFalse(a3["local_submission"])

        # Punycode TLD and UTF-8 IDN domain remain accepted on strict zero-defect From
        m_puny = _msg(
            'From: Sender <info@example.xn--p1ai>\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=example.xn--p1ai\r\n'
            '\r\nhello'
        )
        self.assertEqual(features.auth_summary(m_puny, "mx.local")["dmarc"], "pass")

        from email import message_from_string
        m_idn = message_from_string(
            'From: Sender <info@b\u00fccher.example>\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=xn--bcher-kva.example\r\n'
            '\r\nhello',
            policy=email.policy.default,
        )
        self.assertEqual(features.auth_summary(m_idn, "mx.local")["dmarc"], "pass")

        # Duplicate matching edge stamps MUST keep dmarc_reason == "unavailable"
        m_dup = _msg(
            'From: Sender <info@example.de>\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=example.de\r\n'
            'Authentication-Results: mx.local; dmarc=fail header.from=example.de\r\n'
            '\r\nhello'
        )
        self.assertEqual(features.dmarc_reason(m_dup, "mx.local"), "unavailable")

        # Group syntax and malformed From stay rejected
        m_grp = _msg(
            'From: team: info@example.de;\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=example.de\r\n'
            '\r\nhello'
        )
        self.assertEqual(features.auth_summary(m_grp, "mx.local")["dmarc"], "none")

        m_bad = _msg(
            'From: "noreply@brand.example"(Brand) #TEST [ <spoof@example.test>\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=example.test\r\n'
            '\r\nhello'
        )
        self.assertEqual(features.auth_summary(m_bad, "mx.local")["dmarc"], "none")

        # Explicit dmarc=none vs absent DMARC preserved into safe_auth via edge_auth with legacy compatibility
        m_none = _msg(
            'From: Sender <billing@vendor.de>\r\n'
            'Authentication-Results: mx.local; spf=pass; dkim=pass header.d=vendor.de; dmarc=none\r\n'
            '\r\nhello'
        )
        cfg_stub = type("C", (), {"imap": type("I", (), {"authserv_id": "mx.local"})()})()
        e_none = evidence.edge_auth(m_none, cfg_stub, "user@example.com")
        self.assertEqual(e_none["dmarc"], "none")
        self.assertEqual(e_none["dmarc_reason"], "explicit_none")
        safe = evidence.safe_auth(e_none)
        self.assertEqual(safe["dmarc_reason"], "explicit_none")
        legacy = {k: v for k, v in safe.items() if k != "dmarc_reason"}
        self.assertTrue(evidence.auth_matches(legacy, safe))

    def test_private_suffix_apex_alignment_and_psl_domains(self):
        # Exact private-suffix apex self-alignment: myfritz.net == myfritz.net
        m_apex = _msg(
            'From: MyFRITZ <noreply@myfritz.net>\r\n'
            'Authentication-Results: mx.local; spf=pass; dkim=pass header.d=myfritz.net; '
            'dmarc=pass header.from=myfritz.net\r\n'
            '\r\nhello'
        )
        a_apex = features.auth_summary(m_apex, "mx.local")
        self.assertEqual(a_apex["dmarc"], "pass")
        self.assertTrue(a_apex["dkim_aligned"])

        # Sibling tenants MUST NOT align with each other or with apex
        m_sib = _msg(
            'From: Device A <a@a.myfritz.net>\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=b.myfritz.net\r\n'
            '\r\nhello'
        )
        a_sib = features.auth_summary(m_sib, "mx.local")
        self.assertEqual(a_sib["dmarc"], "none")
        self.assertEqual(features.dmarc_reason(m_sib, "mx.local"), "alignment_rejected")

        m_parent = _msg(
            'From: Device A <a@a.myfritz.net>\r\n'
            'Authentication-Results: mx.local; dmarc=pass header.from=myfritz.net\r\n'
            '\r\nhello'
        )
        self.assertEqual(features.auth_summary(m_parent, "mx.local")["dmarc"], "none")

        # Multi-label country suffixes & private-suffix tenant isolation
        self.assertEqual(features.registrable_domain("shop.vendor.com.ar"), "vendor.com.ar")
        self.assertEqual(features.registrable_domain("mail.news.com.np"), "news.com.np")
        self.assertEqual(features.tenant_registrable_domain("a.pages.dev"), "a.pages.dev")
        self.assertEqual(features.tenant_registrable_domain("b.pages.dev"), "b.pages.dev")
        self.assertEqual(features.tenant_registrable_domain("myfritz.net"), "myfritz.net")
        ls = features.summarize_link_roles(
            [{"href": "https://click.promo.com.ar/x", "anchor": "promo"},
             {"href": "https://a.pages.dev/doc", "anchor": "doc"}],
            from_domain="sender.example.de",
        )
        self.assertIn("promo.com.ar", ls["external_content_domains"])
        self.assertNotIn("com.ar", ls["external_content_domains"])

    def test_pivot_detected_blocks_clearance_across_every_route(self):
        v = classify.Verdict(verdict="review", confidence=0.85, category="correspondence", reasons=["check"])
        base_sig = {
            "floor": "review", "hard": False, "hard_hits": [], "signal_codes": [],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "stamped": True},
            "facts": {"from_addr": "alice@vendor.example", "from_domain": "vendor.example",
                      "registrable_domain": "vendor.example", "freemail": False},
        }
        ev = {
            "sent_solicitation_proof": True,
            "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
        }
        # Paired ordinary continuation clears via sent_solicitation_proof
        ok = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=base_sig, verdict_obj=v, payment={},
            inv_result={"verdict": "safe", "confidence": 0.96, "pivot_detected": False,
                        "summary": "normal", "reasoning": [], "evidence_refs": ["get_thread_history"]},
            tool_evidence=ev,
            relation={"in_n": 5, "out_n": 3, "in_junk": 0},
            domain_relation={"dom": "vendor.example", "in_n": 10, "out_n": 4, "in_junk": 0, "first_seen_days": 90},
        )
        self.assertEqual(ok["outcome"], "soft_clear")

        # Same inputs with pivot_detected=True MUST block clearance universally (even with website IBAN proof!)
        blocked = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=base_sig, verdict_obj=v,
            payment={"accounts": [{"iban": "NL91ABNA0417164300"}], "anchors": [], "changed": False, "uncertain": False},
            inv_result={"verdict": "safe", "confidence": 0.98, "pivot_detected": True,
                        "iban_context_logical": True,
                        "summary": "contradictory", "reasoning": [], "evidence_refs": ["get_thread_history"]},
            tool_evidence=ev,
            iban_website_proof={
                "verified": True, "iban": "NL91ABNA0417164300",
                "verified_url": "https://vendor.example/impressum", "domain": "vendor.example",
            },
            relation={"in_n": 5, "out_n": 3, "in_junk": 0},
            domain_relation={"dom": "vendor.example", "in_n": 10, "out_n": 4, "in_junk": 0, "first_seen_days": 90},
        )
        self.assertEqual(blocked["outcome"], "keep_human")
        self.assertEqual(blocked["reason"], "pivot_unresolved")
        self.assertIn("pivot_unresolved", blocked["blocked_reasons"])
        self.assertNotIn("observed_iban", blocked)
        self.assertIn("pivot_unresolved", review_metrics.ENUMS["contract_reason"])


if __name__ == "__main__":
    unittest.main()
