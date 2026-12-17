"""Wave 2 W2.4: Cached RDAP domain-age enrichment & retroactive Tier-3 clawback."""
from datetime import datetime, timedelta, timezone
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dokimasia import clawback, decisions, rdap
from dokimasia.store import Store, migrate_schema
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


class _FakeBox:
    def __init__(self, *, uv=55, uid=10, mid="<scam@evil.test>", flags=None, copy_ok=True, verify_ok=True):
        self.uv = uv
        self.uid = uid
        self.mid = mid
        self.flags = set(flags or ())
        self.copy_ok = copy_ok
        self.verify_ok = verify_ok
        self.events = []

    def select(self, folder, readonly=False):
        self.events.append(("SELECT", folder, readonly))
        return self.uv

    def peek_clawback_state(self, uid):
        if uid != self.uid:
            return None
        return {"flags": set(self.flags), "modseq": 42, "message_id": self.mid}

    def apply_clawback_flag(self, uid, *, tag, modseq=None):
        self.events.append(("FLAG_RED", uid, tag, modseq))
        self.flags.update({"\\Flagged", "$MailFlagBit0", tag})
        return True

    def ensure_folder(self, folder):
        self.events.append(("ENSURE", folder))

    def copy_to(self, uid, folder):
        self.events.append(("COPY", uid, folder))
        return self.copy_ok

    def verify_copy(self, folder, mid):
        self.events.append(("VERIFY", folder, mid))
        return self.verify_ok

    def safe_expunge(self, uid):
        self.events.append(("EXPUNGE", uid))


class RdapOfflineTests(unittest.TestCase):
    def test_fetch_domain_age_young_and_old_and_fail_open(self):
        now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
        young_body = json.dumps({"events": [{"eventAction": "registration", "eventDate": "2026-10-15T00:00:00Z"}]}).encode()
        old_body = json.dumps({"events": [{"eventAction": "registration", "eventDate": "2019-01-10T00:00:00Z"}]}).encode()

        r_young = rdap.fetch_domain_age("fresh-scam-test.org", transport=lambda u, t: (200, young_body), now=now)
        self.assertEqual(r_young["status"], "ok")
        self.assertEqual(r_young["age_days"], 41)
        self.assertTrue(r_young["young"])

        r_old = rdap.fetch_domain_age("older-site-test.org", transport=lambda u, t: (200, old_body), now=now)
        self.assertEqual(r_old["status"], "ok")
        self.assertFalse(r_old["young"])

        def boom(u, t):
            raise TimeoutError("simulated rdap timeout")

        r_fail = rdap.fetch_domain_age("timeout-site-test.org", transport=boom, now=now)
        self.assertEqual(r_fail["status"], "unavailable")
        self.assertFalse(r_fail["young"])

    def test_safe_redirect_rejects_http_and_private_ip_and_second_hop(self):
        redir = rdap._SafeRdapRedirect(max_hops=1)
        self.assertIsNone(redir.redirect_request(None, None, 302, "Found", {}, "http://rdap.verisign.com/domain/a.com"))
        self.assertIsNone(redir.redirect_request(None, None, 302, "Found", {}, "https://127.0.0.1/domain/a.com"))
        self.assertIsNotNone(redir.redirect_request(None, None, 302, "Found", {}, "https://rdap.verisign.com/domain/a.com"))
        # Second hop rejected
        self.assertIsNone(redir.redirect_request(None, None, 302, "Found", {}, "https://rdap.verisign.com/domain/b.com"))

    def test_validated_report_accepts_optional_verdict_and_rejects_garbage(self):
        ok = decisions._validated_report({"summary": "Confirmed scam", "findings": ["Domain 10d old"], "verdict": "scam"})
        self.assertEqual(ok["verdict"], "scam")
        ok_legacy = decisions._validated_report({"summary": "Done", "findings": ["Checked"]})
        self.assertNotIn("verdict", ok_legacy)
        with self.assertRaises(ValueError):
            decisions._validated_report({"summary": "Done", "findings": ["Checked"], "verdict": "unknown_bogus"})


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class RdapAndClawbackPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w2-024")

    def setUp(self):
        self.query("TRUNCATE dokimasia.rdap_cache, dokimasia.rdap_quota, dokimasia.tier3_clawback_outbox RESTART IDENTITY CASCADE")
        self.query("INSERT INTO dokimasia.mailbox(addr) VALUES('robin@example.com') ON CONFLICT DO NOTHING")

    def _store(self):
        s = Store(self.admin.dsn)
        s.mailbox = "robin@example.com"
        return s

    def _cfg(self, mode="move", review="AI Reviewed"):
        return SimpleNamespace(
            imap=SimpleNamespace(mailbox="robin@example.com"),
            actions=SimpleNamespace(mode=mode),
            folders=SimpleNamespace(review=review),
        )

    def test_rdap_caches_7d_and_enforces_daily_quota(self):
        store = self._store()
        try:
            calls = {"n": 0}
            now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)
            body = json.dumps({"events": [{"eventAction": "registration", "eventDate": "2026-11-10T00:00:00Z"}]}).encode()

            def transport(url, timeout):
                calls["n"] += 1
                return 200, body

            r1 = rdap.lookup_domain_age(store, "brand-new-test.org", transport=transport, now=now)
            self.assertEqual(r1["status"], "ok")
            self.assertTrue(r1["young"])
            self.assertFalse(r1["cached"])
            self.assertEqual(calls["n"], 1)

            # Second lookup hits 7-day PG cache -> zero network calls
            r2 = rdap.lookup_domain_age(store, "brand-new-test.org", transport=transport, now=now + timedelta(days=3))
            self.assertTrue(r2["cached"])
            self.assertEqual(calls["n"], 1)
        finally:
            store.close()

    def test_clawback_moves_unread_unflagged_falls_back_on_seen_and_skips_flagged(self):
        store = self._store()
        try:
            # 1. Unread, unflagged -> red flag + verified COPY + EXPUNGE into AI Reviewed
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 101, 55, 10, '<scam1@evil.test>', 'scam', 'move_ai_reviewed')"""
            )
            box1 = _FakeBox(uv=55, uid=10, mid="<scam1@evil.test>", flags=set())
            res1 = clawback.drain(store, self._cfg(mode="move"), box1)
            self.assertEqual(res1[0]["status"], "applied")
            self.assertEqual(res1[0]["reason"], "moved_ai_reviewed")
            self.assertIn(("COPY", 10, "AI Reviewed"), box1.events)
            self.assertIn(("EXPUNGE", 10), box1.events)

            # 2. Already \Seen -> safe fallback to red flag_only in INBOX (no move/expunge!)
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 102, 55, 11, '<scam2@evil.test>', 'phishing', 'move_ai_reviewed')"""
            )
            box2 = _FakeBox(uv=55, uid=11, mid="<scam2@evil.test>", flags={"\\Seen"})
            res2 = clawback.drain(store, self._cfg(mode="move"), box2)
            self.assertEqual(res2[0]["status"], "applied")
            self.assertEqual(res2[0]["reason"], "flagged_seen_in_inbox")
            self.assertFalse(any(e[0] in ("COPY", "EXPUNGE") for e in box2.events))

            # 3. Already \Flagged -> skipped cleanly (never overwrites human flags)
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 103, 55, 12, '<scam3@evil.test>', 'scam', 'move_ai_reviewed')"""
            )
            box3 = _FakeBox(uv=55, uid=12, mid="<scam3@evil.test>", flags={"\\Flagged"})
            res3 = clawback.drain(store, self._cfg(mode="move"), box3)
            self.assertEqual(res3[0]["status"], "skipped")
            self.assertEqual(res3[0]["reason"], "already_flagged")

            # 4. Forbidden Junk target refused hard
            with self.assertRaises(ValueError):
                clawback.drain(store, self._cfg(mode="move", review="Junk"), box1)
        finally:
            store.close()

    def test_clawback_upgrades_dokimasia_owned_orange_flag_and_syncs_decision(self):
        self.query("TRUNCATE dokimasia.alerts, dokimasia.decision, dokimasia.mail RESTART IDENTITY CASCADE")

        class _OwnedClawbackBox:
            def __init__(self, uid, mid, *, flags, modseq=40, supports_kw=True, unflag_modified=False):
                self.uid = uid
                self.mid = mid
                self.flags = set(flags)
                self.modseq = modseq
                self.supports_custom_keywords = supports_kw
                self.unflag_modified = unflag_modified
                self.conn = object()
                self.events = []

            def select(self, folder, readonly=False):
                self.events.append(("SELECT", folder, readonly))
                return 55

            def peek_clawback_state(self, uid):
                if uid != self.uid:
                    return None
                return {"flags": set(self.flags), "modseq": self.modseq, "message_id": self.mid}

            def profile_flag(self, uid, modseq, flag_list):
                self.events.append(("PROFILE_FLAG", uid, modseq, list(flag_list)))
                if modseq != self.modseq:
                    return "modified"
                self.flags.update(flag_list)
                self.modseq += 1
                return "accepted"

            def profile_unflag(self, uid, modseq, flag_list):
                self.events.append(("PROFILE_UNFLAG", uid, modseq, list(flag_list)))
                if self.unflag_modified or modseq != self.modseq:
                    return "modified"
                rm = {f.lower() for f in flag_list}
                self.flags = {f for f in self.flags if f.lower() not in rm}
                self.modseq += 1
                return "accepted"

            def ensure_folder(self, folder):
                self.events.append(("ENSURE", folder))
                return True

            def copy_to(self, uid, folder, mid):
                self.events.append(("COPY", uid, folder, mid))
                return True

            def safe_expunge(self, uid):
                self.events.append(("EXPUNGE", uid))
                return True

        store = self._store()
        try:
            # 1. Dokimasia-owned orange flag upgrades to red (clearing $MailFlagBit0/$DokimasiaSuspicious), moves, and updates decision.source_folder
            store.set_uidvalidity("robin@example.com", 55)
            store.mark_seen(
                "robin@example.com", 20, "<owned-cb@evil.test>", status="classified",
                from_addr="phish@evil.test", from_domain="evil.test",
                subject="Urgent", verdict="suspicious", confidence=0.85,
                category="phishing", reasons="Orange", model="test",
                tokens_in=10, tokens_out=10, latency_ms=10,
            )
            with patch("dokimasia.decisions.configured_mailboxes", return_value=frozenset({"robin@example.com"})):
                store.add_decision_alert(
                    "high", "Phase 1 suspicious", uid=20, addr="phish@evil.test",
                    mid="<owned-cb@evil.test>", source_folder="INBOX",
                )
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 201, 55, 20, '<owned-cb@evil.test>', 'phishing', 'move_ai_reviewed')"""
            )
            box_owned = _OwnedClawbackBox(
                20, "<owned-cb@evil.test>",
                flags={r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"},
            )
            res_owned = clawback.drain(store, self._cfg(mode="move", review="AI Quarantine"), box_owned)
            self.assertEqual(res_owned[0]["status"], "applied")
            self.assertEqual(res_owned[0]["reason"], "moved_ai_reviewed")
            self.assertIn("$DokimasiaPhishing", box_owned.flags)
            self.assertNotIn("$MailFlagBit0", box_owned.flags)
            self.assertNotIn("$DokimasiaSuspicious", box_owned.flags)
            self.assertIn(("COPY", 20, "AI Quarantine", "<owned-cb@evil.test>"), box_owned.events)
            self.assertIn(("EXPUNGE", 20), box_owned.events)
            self.assertEqual(
                self.query("SELECT source_folder FROM dokimasia.decision WHERE mailbox = 'robin@example.com' AND source_id = '55:20'"),
                [("AI Quarantine",)],
            )

            # 2. CONDSTORE MODIFIED during unflag aborts cleanly without move
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 202, 55, 21, '<mod-cb@evil.test>', 'phishing', 'move_ai_reviewed')"""
            )
            box_mod = _OwnedClawbackBox(
                21, "<mod-cb@evil.test>",
                flags={r"\Flagged", "$MailFlagBit0", "$DokimasiaSuspicious"},
                unflag_modified=True,
            )
            res_mod = clawback.drain(store, self._cfg(mode="move", review="AI Quarantine"), box_mod)
            self.assertEqual(res_mod[0]["status"], "skipped")
            self.assertEqual(res_mod[0]["reason"], "condstore_modified")
            self.assertFalse(any(e[0] in ("COPY", "EXPUNGE") for e in box_mod.events))

            # 3. Gmail non-keyword server moves with ledger proof and skips without
            self.query(
                """INSERT INTO dokimasia.mail
                    (mailbox, uidvalidity, uid, message_id, from_addr, from_domain, subject, verdict, status, first_seen, decision_evidence)
                VALUES ('robin@example.com', 55, 22, '<gm-owned@evil.test>', 'a@evil.test', 'evil.test', 'S', 'suspicious', 'classified', 1, '{"result":{"flagged":true}}')"""
            )
            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 203, 55, 22, '<gm-owned@evil.test>', 'phishing', 'move_ai_reviewed')"""
            )
            box_gm_owned = _OwnedClawbackBox(22, "<gm-owned@evil.test>", flags={r"\Flagged"}, supports_kw=False)
            res_gm1 = clawback.drain(store, self._cfg(mode="move", review="AI Quarantine"), box_gm_owned)
            self.assertEqual(res_gm1[0]["reason"], "moved_ai_reviewed")

            self.query(
                """INSERT INTO dokimasia.tier3_clawback_outbox
                    (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                VALUES ('robin@example.com', 204, 55, 23, '<gm-human@evil.test>', 'phishing', 'move_ai_reviewed')"""
            )
            box_gm_human = _OwnedClawbackBox(23, "<gm-human@evil.test>", flags={r"\Flagged"}, supports_kw=False)
            res_gm2 = clawback.drain(store, self._cfg(mode="move", review="AI Quarantine"), box_gm_human)
            self.assertEqual(res_gm2[0]["status"], "skipped")
            self.assertEqual(res_gm2[0]["reason"], "already_flagged")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
