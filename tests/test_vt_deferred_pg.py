"""Real PostgreSQL 17 integration tests for PR 3:
- Migration 033 (`vt_delivery_budget`, `vt_deferred_lookup`, `vt_late_escalation`) + RLS isolation
- Atomic multi-mailbox pacing (16s spacing, >=1/4 foreground reserve, 429 survival, hard 10-req per-delivery cap)
- Shared cached malicious host evaluated per mailbox trust context (human-trusted vs untrusted, same-brand suppression)
- Crash injection & expired lease recovery with claim-token fencing + max_attempts exhaustion
- Durable late malicious hit surviving Stage 2 disabled, queued/running, completed, and already-cleared states
- Pending-VT guards on Checked marker, deferred learning, and archive credit + clean release on completion
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import time
import unittest
from unittest.mock import patch

import psycopg2
import psycopg2.errors
from psycopg2.extras import RealDictCursor

from dokimasia import (
    integrity,
    investigator_worker,
    migrate,
    profile_behavior,
    service_env,
    virustotal,
)
from dokimasia.store import Store
from tests.gap_fixtures import config
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name
from tests.test_phase2_integration_pg import _RealProtocolBox, _make_mail


def _admin_dsn() -> str:
    sock = str(Path(SOCKET).resolve())
    return f"host={sock} dbname={test_db_name()} user=postgres options='-csearch_path=dokimasia,public'"


def _login_dsn(role: str, pw: str) -> str:
    sock = str(Path(SOCKET).resolve())
    return service_env.build_pg_uri(
        user=role,
        password=pw,
        host=sock,
        port="5432",
        dbname=test_db_name(),
    )


def _seed_mail(
    store: Store,
    *,
    mailbox: str,
    uv: int,
    uid: int,
    from_addr: str = "sender@external.example",
    from_domain: str = "external.example",
    message_id: str = "<vt-def-1@external.example>",
    evidence: dict | None = None,
) -> None:
    store.mailbox = mailbox
    store.set_uidvalidity(mailbox, uv)
    with store.db, store.db.cursor() as cur:
        cur.execute(
            """INSERT INTO dokimasia.mail
                (mailbox, uidvalidity, uid, message_id, first_seen,
                 from_addr, from_domain, subject, verdict, confidence,
                 category, reasons, status, decision_evidence)
            VALUES (%s, %s, %s, %s, extract(epoch from now()),
                    %s, %s, 'Notice', 'safe', 0.9,
                    'correspondence', '[]', 'classified', %s)
            ON CONFLICT (mailbox, uidvalidity, uid) DO UPDATE
              SET decision_evidence = excluded.decision_evidence,
                  from_addr = excluded.from_addr,
                  from_domain = excluded.from_domain,
                  message_id = excluded.message_id""",
            (
                mailbox,
                uv,
                uid,
                message_id,
                from_addr,
                from_domain,
                json.dumps(evidence or {}, ensure_ascii=False),
            ),
        )


@unittest.skipUnless(SOCKET, "local PostgreSQL server not available")
class VtDeferredPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        self.dsn = _admin_dsn()
        self.mailbox_a = "alice-vt@example.org"
        self.mailbox_b = "bob-vt@example.org"
        self.store_a = Store(self.dsn)
        self.store_a.mailbox = self.mailbox_a
        self.store_b = Store(self.dsn)
        self.store_b.mailbox = self.mailbox_b
        with closing(db()) as conn, conn, conn.cursor() as cur:
            for tbl in (
                "dokimasia.vt_late_escalation",
                "dokimasia.vt_deferred_lookup",
                "dokimasia.vt_delivery_budget",
                "dokimasia.vt_cache",
                "dokimasia.vt_counts",
                "dokimasia.vt_requests",
                "dokimasia.vt_metrics",
                "dokimasia.investigator_outbox",
                "dokimasia.investigator_trace",
                "dokimasia.investigator_job",
                "dokimasia.profile_action_receipt",
                "dokimasia.profile_action_outbox",
                "dokimasia.decision",
                "dokimasia.profile_decision_source",
                "dokimasia.alerts",
                "dokimasia.mail",
                "dokimasia.contact",
                "dokimasia.sender_style_profile",
                "dokimasia.sender_infra_profile",
            ):
                cur.execute(f"SELECT to_regclass('{tbl}') IS NOT NULL")
                if cur.fetchone()[0]:
                    cur.execute(f"DELETE FROM {tbl}")
            cur.execute(
                """UPDATE dokimasia.vt_quota_state
                      SET disabled_until = 0, reason = '', last_paced_at = 0
                    WHERE id = 1"""
            )
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
                (self.mailbox_a, self.mailbox_b),
            )
        self.cfg_a = config(mode="flag")
        self.cfg_a = replace(
            self.cfg_a,
            imap=replace(self.cfg_a.imap, mailbox=self.mailbox_a),
            actions=replace(self.cfg_a.actions, mode="flag", flag_review=True, mark_checked=True),
        )
        self.cfg_b = replace(
            self.cfg_a,
            imap=replace(self.cfg_a.imap, mailbox=self.mailbox_b),
        )

    def tearDown(self):
        self.store_a.close()
        self.store_b.close()

    def test_migration_033_registered_in_integrity_and_installed(self):
        self.assertIn("deploy/sql/033-vt-deferred-queue.sql", integrity.PROFILE_ASSETS)
        self.assertTrue(virustotal.deferred_queue_installed(self.store_a))

    def test_two_mailboxes_atomic_pacing_foreground_reserve_429_and_10_req_cap(self):
        import time as _time
        base_now = float(int(_time.time())) + 10.0
        dk_a = (self.mailbox_a, 10, 101)
        dk_b = (self.mailbox_b, 20, 202)

        # 1. Two concurrent background workers at the same timestamp -> ONLY ONE passes 16s atomic spacing!
        def reserve_bg(pair):
            mb, dk = pair
            s = Store(self.dsn)
            s.mailbox = mb
            try:
                return s.vt_reserve(now=base_now, background=True, delivery_key=dk)
            finally:
                s.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            res = list(pool.map(reserve_bg, [(self.mailbox_a, dk_a), (self.mailbox_b, dk_b)]))
        self.assertEqual(sorted(res), ["ok", "paced"])

        # 2. Foreground intake racing immediately STILL gets slots while background is paced/reserved.
        self.assertEqual(self.store_a.vt_reserve(now=base_now + 1, background=False, delivery_key=dk_a), "ok")
        self.assertEqual(self.store_b.vt_reserve(now=base_now + 2, background=False, delivery_key=dk_b), "ok")
        # Now 3/4 minute slots used -> background at +17s MUST see 'reserved' (preserving >=1/4 for foreground).
        self.assertEqual(self.store_b.vt_reserve(now=base_now + 17, background=True, delivery_key=dk_b), "reserved")
        # Foreground claims the 4th reserved slot cleanly.
        self.assertEqual(self.store_a.vt_reserve(now=base_now + 17, background=False, delivery_key=dk_a), "ok")

        # 3. 429 survival: recording a quota outcome pauses silently and reschedules deferred lookup cleanly.
        t2 = base_now + 120.0
        _seed_mail(self.store_a, mailbox=self.mailbox_a, uv=10, uid=101, message_id="<q429@external.example>")
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=10,
            uid=101,
            message_id="<q429@external.example>",
            delivery_sha256="a" * 64,
            candidates=[{"host": "rate429.example", "priority": 2, "order": 0}],
        )
        claimed = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=t2)
        self.assertIsNotNone(claimed)
        r429 = virustotal.process_one_deferred_lookup(
            self.store_a,
            self.cfg_a,
            claimed,
            api_key="TEST_KEY",
            now=t2,
            fetch_fn=lambda h, k: {"host": h, "status": "quota"},
        )
        self.assertEqual(r429["status"], "retry")
        self.assertEqual(r429["vt_status"], "quota")
        self.assertGreater(self.store_a.vt_quota_disabled_until(), t2)

        # 4. Hard 10-live-request per-delivery cap across immediate + deferred + retries.
        dk_cap = (self.mailbox_b, 20, 999)
        t_cap = base_now + 600.0
        for i in range(10):
            st = self.store_b.vt_reserve(now=t_cap + i * 65.0, background=(i >= 3), delivery_key=dk_cap)
            self.assertEqual(st, "ok", f"req {i} failed with {st}")
        self.assertEqual(
            self.store_b.vt_reserve(now=t_cap + 2000.0, background=True, delivery_key=dk_cap),
            "delivery_cap",
        )
        self.assertEqual(
            self.store_b.vt_reserve(now=t_cap + 2000.0, background=False, delivery_key=dk_cap),
            "delivery_cap",
        )

    def test_shared_cache_evaluated_per_mailbox_trust_context_and_same_brand(self):
        now_f = float(int(time.time())) + 10.0
        # Mailbox A explicitly trusts vendor@partner.example; Mailbox B does not.
        with self.store_a.db, self.store_a.db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.contact(mailbox, addr, dom, kind, kind_source)
                   VALUES (%s, 'vendor@partner.example', 'partner.example', 'vertrouwd', 'human')""",
                (self.mailbox_a,),
            )
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=30,
            uid=301,
            from_addr="vendor@partner.example",
            from_domain="partner.example",
            message_id="<trust-a@partner.example>",
            evidence={"facts": {"from_addr": "vendor@partner.example", "from_domain": "partner.example"}},
        )
        _seed_mail(
            self.store_b,
            mailbox=self.mailbox_b,
            uv=40,
            uid=401,
            from_addr="vendor@partner.example",
            from_domain="partner.example",
            message_id="<trust-b@partner.example>",
            evidence={"facts": {"from_addr": "vendor@partner.example", "from_domain": "partner.example"}},
        )
        # Warm cache for BOTH mailboxes with the same malicious host (zero HTTP calls needed).
        mal_payload = {"host": "evil-shared.example", "status": "ok", "malicious": 18, "suspicious": 2, "total": 90}
        self.store_a.vt_cache_put("evil-shared.example", mal_payload, now=now_f, ttl=virustotal.HOST_TTL)
        self.store_b.vt_cache_put("evil-shared.example", mal_payload, now=now_f, ttl=virustotal.HOST_TTL)

        for store, mb, uv, uid, mid in (
            (self.store_a, self.mailbox_a, 30, 301, "<trust-a@partner.example>"),
            (self.store_b, self.mailbox_b, 40, 401, "<trust-b@partner.example>"),
        ):
            virustotal.enqueue_deferred_lookups(
                store,
                mailbox=mb,
                uidvalidity=uv,
                uid=uid,
                message_id=mid,
                delivery_sha256="b" * 64,
                candidates=[{"host": "evil-shared.example", "priority": 2, "order": 0}],
            )

        def fail_if_called(h, k):
            raise AssertionError("warm cache hit must not invoke live HTTP fetch")

        row_a = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=now_f)
        res_a = virustotal.process_one_deferred_lookup(
            self.store_a, self.cfg_a, row_a, api_key="TEST_KEY", now=now_f, fetch_fn=fail_if_called,
        )
        self.assertEqual(res_a["status"], "done")
        self.assertFalse(res_a["escalated"])
        self.assertEqual(res_a["reason"], "human_trusted")

        row_b = virustotal.claim_next_deferred_lookup(self.store_b.db, self.mailbox_b, now=now_f)
        res_b = virustotal.process_one_deferred_lookup(
            self.store_b, self.cfg_b, row_b, api_key="TEST_KEY", now=now_f, fetch_fn=fail_if_called,
        )
        self.assertEqual(res_b["status"], "done")
        self.assertTrue(res_b["escalated"])
        self.assertEqual(res_b["reason"], "credible_malicious")

        # Wave 2 capability split: exclusive brand (americanexpress.com -> go.amex) suppresses as same_brand,
        # while shared service google.com linking to shortener c.gle MUST escalate on credible VT hits.
        _seed_mail(
            self.store_b,
            mailbox=self.mailbox_b,
            uv=40,
            uid=402,
            from_addr="alerts@welcome.americanexpress.com",
            from_domain="welcome.americanexpress.com",
            message_id="<amex-brand@welcome.americanexpress.com>",
            evidence={"facts": {"from_addr": "alerts@welcome.americanexpress.com", "from_domain": "welcome.americanexpress.com"}},
        )
        self.store_b.vt_cache_put(
            "go.amex",
            {"host": "go.amex", "status": "ok", "malicious": 25, "suspicious": 0, "total": 90},
            now=now_f,
            ttl=virustotal.HOST_TTL,
        )
        virustotal.enqueue_deferred_lookups(
            self.store_b,
            mailbox=self.mailbox_b,
            uidvalidity=40,
            uid=402,
            message_id="<amex-brand@welcome.americanexpress.com>",
            delivery_sha256="c" * 64,
            candidates=[{"host": "go.amex", "priority": 4, "order": 0}],
        )
        row_amex = virustotal.claim_next_deferred_lookup(self.store_b.db, self.mailbox_b, now=now_f)
        res_amex = virustotal.process_one_deferred_lookup(
            self.store_b, self.cfg_b, row_amex, api_key="TEST_KEY", now=now_f, fetch_fn=fail_if_called,
        )
        self.assertFalse(res_amex["escalated"])
        self.assertEqual(res_amex["reason"], "same_brand")

        _seed_mail(
            self.store_b,
            mailbox=self.mailbox_b,
            uv=40,
            uid=403,
            from_addr="noreply@google.com",
            from_domain="google.com",
            message_id="<google-short@google.com>",
            evidence={"facts": {"from_addr": "noreply@google.com", "from_domain": "google.com"}},
        )
        self.store_b.vt_cache_put(
            "c.gle",
            {"host": "c.gle", "status": "ok", "malicious": 25, "suspicious": 0, "total": 90},
            now=now_f,
            ttl=virustotal.HOST_TTL,
        )
        virustotal.enqueue_deferred_lookups(
            self.store_b,
            mailbox=self.mailbox_b,
            uidvalidity=40,
            uid=403,
            message_id="<google-short@google.com>",
            delivery_sha256="d" * 64,
            candidates=[{"host": "c.gle", "priority": 4, "order": 0}],
        )
        row_g = virustotal.claim_next_deferred_lookup(self.store_b.db, self.mailbox_b, now=now_f)
        res_g = virustotal.process_one_deferred_lookup(
            self.store_b, self.cfg_b, row_g, api_key="TEST_KEY", now=now_f, fetch_fn=fail_if_called,
        )
        self.assertTrue(res_g["escalated"])
        self.assertEqual(res_g["reason"], "credible_malicious")

    def test_crash_injection_lease_recovery_claim_token_fencing_and_exhaustion(self):
        t0 = float(int(time.time())) + 10.0
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=50,
            uid=501,
            message_id="<crash-501@external.example>",
            evidence={"vt_deferred_pending": True},
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=50,
            uid=501,
            message_id="<crash-501@external.example>",
            delivery_sha256="d" * 64,
            candidates=[{"host": "crash-test.example", "priority": 2, "order": 0}],
            max_attempts=2,
        )
        # Worker 1 claims row with a short 30s lease and "crashes" before completing.
        stale_row = virustotal.claim_next_deferred_lookup(
            self.store_a.db, self.mailbox_a, lease_seconds=30, now=t0,
        )
        self.assertIsNotNone(stale_row)
        self.assertEqual(stale_row["attempts"], 1)

        # After lease expires (+60s), recovery requeues it and Worker 2 claims with a NEW claim_token.
        recovered = virustotal.recover_expired_deferred_leases(self.store_a.db, self.mailbox_a, now=t0 + 60.0)
        self.assertEqual(recovered, 1)
        fresh_row = virustotal.claim_next_deferred_lookup(
            self.store_a.db, self.mailbox_a, lease_seconds=60, now=t0 + 90.0,
        )
        self.assertIsNotNone(fresh_row)
        self.assertEqual(fresh_row["attempts"], 2)
        self.assertNotEqual(fresh_row["claim_token"], stale_row["claim_token"])

        # Stale Worker 1 wakes up and tries to finish -> MUST be rejected with lease_lost!
        stale_res = virustotal.process_one_deferred_lookup(
            self.store_a,
            self.cfg_a,
            stale_row,
            api_key="TEST_KEY",
            now=t0 + 95.0,
            fetch_fn=lambda h, k: {"host": h, "status": "ok", "malicious": 0, "suspicious": 0, "total": 90},
        )
        self.assertEqual(stale_res["status"], "lease_lost")

        # Worker 2 hits a transport timeout on its final (2nd) attempt -> transitions to failed & clears pending.
        final_res = virustotal.process_one_deferred_lookup(
            self.store_a,
            self.cfg_a,
            fresh_row,
            api_key="TEST_KEY",
            now=t0 + 180.0,
            fetch_fn=lambda h, k: {"host": h, "status": "timeout"},
        )
        self.assertEqual(final_res["status"], "failed")
        with self.store_a.db.cursor() as cur:
            self.assertFalse(virustotal.has_pending_deferred_vt(cur, self.mailbox_a, 50, 501))

    def test_late_malicious_hit_survives_stage2_disabled_and_blocks_stale_stage2_clear(self):
        t0 = float(int(time.time())) + 10.0
        raw = _make_mail(601, sender="Vendor <vendor@external.example>", message_id="<late-601@external.example>")
        raw_sha = sha256(raw).hexdigest()
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=60,
            uid=601,
            from_addr="vendor@external.example",
            from_domain="external.example",
            message_id="<late-601@external.example>",
            evidence={
                "effective_level": 0,
                "floor": "safe",
                "hard": False,
                "vt_deferred_pending": True,
                "deferred_learning": {
                    "message_id": "<late-601@external.example>",
                    "from_addr": "vendor@external.example",
                    "domain": "external.example",
                    "auth_ok": True,
                },
            },
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=60,
            uid=601,
            message_id="<late-601@external.example>",
            delivery_sha256=raw_sha,
            candidates=[{"host": "late-phish.example", "priority": 2, "order": 0}],
        )

        # Stage 2 disabled (`DOKIMASIA_INVESTIGATOR=0`): deferred worker finds malicious hit!
        row = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=t0)
        with patch.dict(os.environ, {"DOKIMASIA_INVESTIGATOR": "0"}):
            res = virustotal.process_one_deferred_lookup(
                self.store_a,
                self.cfg_a,
                row,
                api_key="TEST_KEY",
                now=t0,
                fetch_fn=lambda h, k: {"host": h, "status": "ok", "malicious": 20, "suspicious": 1, "total": 90},
            )
        self.assertTrue(res["escalated"])
        self.assertTrue(virustotal.has_pending_work(self.store_a, self.mailbox_a))

        # No Stage-2 job was created (since disabled), YET durable vt_late_escalation exists!
        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT count(*) AS n FROM dokimasia.investigator_job WHERE mailbox=%s", (self.mailbox_a,))
            self.assertEqual(cur.fetchone()["n"], 0)
            cur.execute("SELECT * FROM dokimasia.vt_late_escalation WHERE mailbox=%s", (self.mailbox_a,))
            esc = cur.fetchone()
            self.assertIsNotNone(esc)
            self.assertEqual(esc["status"], "queued")
            self.assertEqual(esc["target_level"], 2)
            # Stale Stage-2 clear MUST be blocked by _delayed_clear_blocked_reason!
            block = investigator_worker._delayed_clear_blocked_reason(
                self.store_a.db,
                self.mailbox_a,
                uidvalidity=60,
                uid=601,
                expected_mid="<late-601@external.example>",
                from_addr="vendor@external.example",
            )
            self.assertEqual(block, "warning_superseded")
            # Deferred positive learning MUST be vetoed!
            self.assertFalse(investigator_worker._commit_deferred_learning(self.store_a, self.mailbox_a, 60, 601))

        # Single-writer mailbox daemon drains vt_late_escalation directly (even with Stage 2 disabled!)
        box = _RealProtocolBox({601: raw}, uidvalidity=60)
        drained = virustotal.drain_late_escalations(self.store_a, self.cfg_a, box)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertTrue(box.profile_flag_calls, "late malicious hit must flag message in INBOX")
        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT count(*) AS n FROM dokimasia.alerts WHERE mailbox=%s", (self.mailbox_a,))
            self.assertGreaterEqual(cur.fetchone()["n"], 1)
            cur.execute("SELECT status FROM dokimasia.vt_late_escalation WHERE mailbox=%s", (self.mailbox_a,))
            self.assertEqual(cur.fetchone()["status"], "applied")

        # When Stage 2 IS enabled, late malicious hit ALSO enqueues high-priority Stage-2 enrichment!
        raw2 = _make_mail(602, sender="Vendor <vendor@external.example>", message_id="<late-602@external.example>")
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=60,
            uid=602,
            from_addr="vendor@external.example",
            from_domain="external.example",
            message_id="<late-602@external.example>",
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=60,
            uid=602,
            message_id="<late-602@external.example>",
            delivery_sha256=sha256(raw2).hexdigest(),
            candidates=[{"host": "late-phish2.example", "priority": 2, "order": 0}],
        )
        row2 = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=t0 + 120.0)
        with patch.dict(os.environ, {"DOKIMASIA_INVESTIGATOR": "1"}):
            res2 = virustotal.process_one_deferred_lookup(
                self.store_a,
                self.cfg_a,
                row2,
                api_key="TEST_KEY",
                now=t0 + 120.0,
                fetch_fn=lambda h, k: {"host": h, "status": "ok", "malicious": 15, "suspicious": 0, "total": 90},
            )
        self.assertTrue(res2["escalated"])
        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT gate_reasons FROM dokimasia.investigator_job WHERE mailbox=%s AND uid=602",
                (self.mailbox_a,),
            )
            jrow = cur.fetchone()
            self.assertIsNotNone(jrow)
            self.assertIn("virustotal_deferred_malicious", jrow["gate_reasons"])

    def test_pending_vt_blocks_checked_learning_and_archive_credit_then_releases_cleanly(self):
        t0 = float(int(time.time())) + 10.0
        raw = _make_mail(701, sender="Clean <clean@legit.example>", message_id="<clean-701@legit.example>")
        ev = {
            "effective_level": 0,
            "floor": "safe",
            "hard": False,
            "investigation_evidence": {"auth": {"dmarc": "pass", "dkim": "pass", "dkim_aligned": True}},
            "vt_deferred_pending": True,
            "vt_checked_pending": True,
            "deferred_learning": {
                "message_id": "<clean-701@legit.example>",
                "from_addr": "clean@legit.example",
                "from_domain": "legit.example",
                "domain": "legit.example",
                "display_name": "Clean",
                "auth_ok": True,
                "dmarc_pass": True,
                "established_contact": False,
                "intent": "correspondence",
                "asks_for": {},
                "lang": "en",
                "infra": {},
                "style_feats": {},
            },
        }
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=70,
            uid=701,
            from_addr="clean@legit.example",
            from_domain="legit.example",
            message_id="<clean-701@legit.example>",
            evidence=ev,
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=70,
            uid=701,
            message_id="<clean-701@legit.example>",
            delivery_sha256=sha256(raw).hexdigest(),
            candidates=[{"host": "clean-footer.example", "priority": 3, "order": 0}],
        )

        # While pending: archive credit blocked, pending investigation True, Checked blocked, learning blocked!
        self.assertFalse(profile_behavior._mail_archive_eligible(ev))
        with self.store_a.db.cursor() as cur:
            self.assertTrue(profile_behavior._has_pending_investigation(cur, self.mailbox_a, "<clean-701@legit.example>"))
        self.assertFalse(investigator_worker._commit_deferred_learning(self.store_a, self.mailbox_a, 70, 701))
        box = _RealProtocolBox({701: raw}, uidvalidity=70)
        self.assertEqual(
            investigator_worker._checked_action(
                box, self.cfg_a, self.store_a.db, self.mailbox_a,
                uidvalidity=70, uid=701, expected_mid="<clean-701@legit.example>", from_addr="clean@legit.example",
            ),
            "checked_vt_pending",
        )

        # Deferred VT completes CLEAN -> drain_late_escalations releases deferred learning + Checked marker!
        row = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=t0)
        res = virustotal.process_one_deferred_lookup(
            self.store_a,
            self.cfg_a,
            row,
            api_key="TEST_KEY",
            now=t0,
            fetch_fn=lambda h, k: {"host": h, "status": "ok", "malicious": 0, "suspicious": 0, "total": 90},
        )
        self.assertFalse(res["escalated"])
        virustotal.drain_late_escalations(self.store_a, self.cfg_a, box)

        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            self.assertFalse(profile_behavior._has_pending_investigation(cur, self.mailbox_a, "<clean-701@legit.example>"))
            cur.execute(
                "SELECT decision_evidence FROM dokimasia.mail WHERE mailbox=%s AND uidvalidity=70 AND uid=701",
                (self.mailbox_a,),
            )
            updated_ev = json.loads(cur.fetchone()["decision_evidence"])
            self.assertFalse(updated_ev["vt_deferred_pending"])
            self.assertTrue(updated_ev.get("deferred_learning_committed"))
            self.assertFalse(updated_ev.get("vt_checked_pending"))
            self.assertEqual(updated_ev.get("vt_checked_result"), "checked")
            self.assertTrue(profile_behavior._mail_archive_eligible(updated_ev))

    def test_pg17_rls_isolation_on_vt_deferred_tables(self):
        with closing(psycopg2.connect(_admin_dsn())) as aconn_adm:
            migrate.provision_mailbox_roles(
                aconn_adm,
                [
                    ("alice_vt", self.mailbox_a, "alice-vt-pw-1"),
                    ("bob_vt", self.mailbox_b, "bob-vt-pw-2"),
                ],
            )
            migrate.reapply_grants(aconn_adm)

        # Seed rows for both mailboxes as owner.
        for store, mb, uv, uid in (
            (self.store_a, self.mailbox_a, 80, 801),
            (self.store_b, self.mailbox_b, 80, 802),
        ):
            virustotal.enqueue_deferred_lookups(
                store,
                mailbox=mb,
                uidvalidity=uv,
                uid=uid,
                message_id=f"<rls-{uid}@example.test>",
                delivery_sha256="e" * 64,
                candidates=[{"host": f"host-{uid}.example", "priority": 3, "order": 0}],
            )
            with store.db, store.db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.vt_delivery_budget(mailbox, uidvalidity, uid, live_requests)
                       VALUES (%s, %s, %s, 2) ON CONFLICT DO NOTHING""",
                    (mb, uv, uid),
                )
                cur.execute(
                    """INSERT INTO dokimasia.vt_late_escalation
                        (mailbox, uidvalidity, uid, message_id, delivery_sha256,
                         host, malicious, suspicious, total, revision, effect_key)
                       VALUES (%s, %s, %s, %s, %s, %s, 15, 0, 90, 1, %s)""",
                    (mb, uv, uid, f"<rls-{uid}@example.test>", "e" * 64, f"host-{uid}.example", f"k:{uid}"),
                )

        # Non-superuser dokimasia_mb_alice_vt sees ONLY Alice's rows and cannot insert Bob's rows!
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice_vt", "alice-vt-pw-1"))) as aconn:
            aconn.autocommit = True
            with aconn.cursor() as cur:
                for tbl in ("vt_delivery_budget", "vt_deferred_lookup", "vt_late_escalation"):
                    cur.execute(f"SELECT DISTINCT mailbox FROM dokimasia.{tbl}")
                    mbs = {r[0] for r in cur.fetchall()}
                    self.assertEqual(mbs, {self.mailbox_a}, f"{tbl} leaked cross-mailbox rows: {mbs}")
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute(
                        """INSERT INTO dokimasia.vt_deferred_lookup
                            (mailbox, uidvalidity, uid, host, delivery_sha256)
                           VALUES (%s, 80, 999, 'inject.example', %s)""",
                        (self.mailbox_b, "f" * 64),
                    )

    def test_start_deferred_worker_drains_and_stops_cleanly(self):
        import time as _time
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=90,
            uid=901,
            message_id="<bg-worker-901@external.example>",
            evidence={"vt_deferred_pending": True},
        )
        # Seed warm cache so the worker thread completes immediately without live HTTP.
        self.store_a.vt_cache_put(
            "worker-clean.example",
            {"host": "worker-clean.example", "status": "ok", "malicious": 0, "suspicious": 0, "total": 90},
            now=_time.time(),
            ttl=virustotal.HOST_TTL,
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=90,
            uid=901,
            message_id="<bg-worker-901@external.example>",
            delivery_sha256="1" * 64,
            candidates=[{"host": "worker-clean.example", "priority": 3, "order": 0}],
        )
        started = virustotal.start_deferred_worker(
            self.cfg_a, self.dsn, api_key="TEST_KEY", poll_seconds=1.0,
        )
        self.assertIsNotNone(started)
        stop_ev, wake_ev, thr = started
        try:
            wake_ev.set()
            deadline = _time.monotonic() + 5.0
            done = False
            while _time.monotonic() < deadline:
                with self.store_a.db.cursor() as cur:
                    cur.execute(
                        """SELECT status FROM dokimasia.vt_deferred_lookup
                           WHERE mailbox=%s AND uidvalidity=90 AND uid=901""",
                        (self.mailbox_a,),
                    )
                    r = cur.fetchone()
                    if r and r[0] == "done":
                        done = True
                        break
                _time.sleep(0.05)
            self.assertTrue(done, "background deferred VT worker did not drain queued row")
        finally:
            stop_ev.set()
            wake_ev.set()
            thr.join(timeout=3.0)
            self.assertFalse(thr.is_alive())

    def test_drain_late_escalations_with_profile_probe_box_enqueues_outbox_and_handles_errors(self):
        from dokimasia import profile_actions as _pa
        t0 = float(int(time.time())) + 10.0
        raw = _make_mail(951, sender="Vendor <v951@external.example>", message_id="<probe-951@external.example>")
        raw_sha = sha256(raw).hexdigest()
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=95,
            uid=951,
            from_addr="v951@external.example",
            from_domain="external.example",
            message_id="<probe-951@external.example>",
            evidence={"effective_level": 0, "floor": "safe", "hard": False},
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=95,
            uid=951,
            message_id="<probe-951@external.example>",
            delivery_sha256=raw_sha,
            candidates=[{"host": "probe-mal.example", "priority": 2, "order": 0}],
        )
        row = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=t0)
        res = virustotal.process_one_deferred_lookup(
            self.store_a,
            self.cfg_a,
            row,
            api_key="TEST_KEY",
            now=t0,
            fetch_fn=lambda h, k: {"host": h, "status": "ok", "malicious": 22, "suspicious": 0, "total": 90},
        )
        self.assertTrue(res["escalated"])

        class _ProbeBox(_RealProtocolBox):
            def profile_probe(self, folder, uid):
                return {"present": True, "uid": uid, "flags": [], "modseq": 42, "message_id": "<probe-951@external.example>"}

        pbox = _ProbeBox({951: raw}, uidvalidity=95)
        with patch.object(_pa, "drain", return_value=None) as drain_mock:
            drained = virustotal.drain_late_escalations(self.store_a, self.cfg_a, pbox)
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0]["status"], "applied")
        self.assertEqual(drained[0]["detail"], "outbox_queued")
        drain_mock.assert_called_once()
        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT count(*) AS n FROM dokimasia.profile_action_outbox WHERE mailbox=%s",
                (self.mailbox_a,),
            )
            self.assertGreaterEqual(cur.fetchone()["n"], 1)

        # If enqueue_stage2_action raises on a profile_probe box -> status='uncertain', NOT 'applied'!
        raw2 = _make_mail(952, sender="Vendor <v952@external.example>", message_id="<probe-952@external.example>")
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=95,
            uid=952,
            from_addr="v952@external.example",
            from_domain="external.example",
            message_id="<probe-952@external.example>",
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=95,
            uid=952,
            message_id="<probe-952@external.example>",
            delivery_sha256=sha256(raw2).hexdigest(),
            candidates=[{"host": "probe-mal2.example", "priority": 2, "order": 0}],
        )
        row2 = virustotal.claim_next_deferred_lookup(self.store_a.db, self.mailbox_a, now=t0 + 60.0)
        virustotal.process_one_deferred_lookup(
            self.store_a,
            self.cfg_a,
            row2,
            api_key="TEST_KEY",
            now=t0 + 60.0,
            fetch_fn=lambda h, k: {"host": h, "status": "ok", "malicious": 22, "suspicious": 0, "total": 90},
        )
        pbox2 = _ProbeBox({952: raw2}, uidvalidity=95)
        with patch.object(_pa, "enqueue_stage2_action", side_effect=RuntimeError("boom")):
            drained2 = virustotal.drain_late_escalations(self.store_a, self.cfg_a, pbox2)
        self.assertEqual(len(drained2), 1)
        self.assertEqual(drained2[0]["status"], "uncertain")
        self.assertEqual(drained2[0]["detail"], "outbox_enqueue_error:RuntimeError")

    def test_process_uid_safe_mail_stage2_disabled_enqueues_deferred_vt_and_defers_checked(self):
        import contextlib
        import io
        from dokimasia import classify, main
        from tests.gap_fixtures import FrozenBaseline

        body = (
            "Hello team, check these links: "
            "https://link1.example/a https://link2.example/b "
            "https://link3.example/c https://link4-deferred.example/d"
        )
        raw = _make_mail(
            961,
            sender="Colleague <col@partner-safe.example>",
            to_addr=self.mailbox_a,
            subject="Weekly links",
            message_id="<safe-vt-961@partner-safe.example>",
            body=body,
            auth="dmarc=pass; dkim=pass header.d=partner-safe.example; spf=pass",
            authserv=self.cfg_a.imap.authserv_id,
        )
        self.store_a.set_uidvalidity(self.mailbox_a, 96)
        box = _RealProtocolBox({961: raw}, uidvalidity=96)
        box.history = 40
        safe_model = classify.Verdict(
            verdict="safe", confidence=0.95, category="correspondence", reasons=["Routine mail"],
        )
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "TEST_KEY", "DOKIMASIA_INVESTIGATOR": "0"}), \
             patch.object(
                 virustotal,
                 "fetch",
                 side_effect=lambda h, k: {"host": h, "status": "ok", "malicious": 0, "suspicious": 0, "total": 90},
             ), \
             patch.object(classify, "call", return_value=safe_model), \
             patch.object(classify, "api_key_from_env", return_value="TEST"), \
             contextlib.redirect_stdout(io.StringIO()):
            main.process_uid(
                self.cfg_a, self.store_a, box, 961,
                dry_run=False, baseline=FrozenBaseline({}), card_guard=False, uidvalidity=96,
            )

        # Even with safe verdict & Stage 2 disabled (inv_uv == 0), deferred 4th host MUST be enqueued!
        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """SELECT host, status FROM dokimasia.vt_deferred_lookup
                   WHERE mailbox=%s AND uidvalidity=96 AND uid=961""",
                (self.mailbox_a,),
            )
            qrows = cur.fetchall()
            self.assertEqual(len(qrows), 1)
            self.assertEqual(qrows[0]["host"], "link4-deferred.example")
            self.assertEqual(qrows[0]["status"], "queued")
            cur.execute(
                "SELECT decision_evidence FROM dokimasia.mail WHERE mailbox=%s AND uidvalidity=96 AND uid=961",
                (self.mailbox_a,),
            )
            ev = json.loads(cur.fetchone()["decision_evidence"])
            self.assertTrue(ev.get("vt_deferred_pending"))
            self.assertTrue(ev.get("vt_checked_pending"))
            self.assertIn("deferred_learning", ev)
            self.assertIn("thread_turn_snapshot", ev)
            self.assertFalse((ev.get("result") or {}).get("checked"))

    def test_clean_release_no_limit20_starvation_and_expired_lease_clears_pending(self):
        t0 = float(int(time.time())) + 10.0
        # 1. Seed 22 clean deliveries whose deferred VT finished; LIMIT 20 must release 20 then 2 (no starvation).
        for idx in range(1, 23):
            uid = 1000 + idx
            mid = f"<batch-{uid}@legit.example>"
            _seed_mail(
                self.store_a,
                mailbox=self.mailbox_a,
                uv=100,
                uid=uid,
                from_addr=f"user{idx}@legit.example",
                from_domain="legit.example",
                message_id=mid,
                evidence={
                    "effective_level": 0,
                    "floor": "safe",
                    "hard": False,
                    "vt_deferred_pending": False,
                    "thread_turn_snapshot": {
                        "message_id": mid,
                        "refs": [],
                        "subject_key_text": f"batch {uid}",
                        "from_addr": f"user{idx}@legit.example",
                        "reply_to_domain": "",
                        "cc_addrs": [],
                        "asks_for": {},
                        "initiated_by": "external",
                        "has_external_links": True,
                        "has_attachments": False,
                        "origin_pretext_flags": [],
                        "dmarc": "pass",
                        "participant_shift": False,
                    },
                    "deferred_learning": {
                        "message_id": mid,
                        "from_addr": f"user{idx}@legit.example",
                        "from_domain": "legit.example",
                        "domain": "legit.example",
                        "display_name": f"User {idx}",
                        "auth_ok": True,
                        "dmarc_pass": True,
                        "established_contact": False,
                        "intent": "correspondence",
                        "asks_for": {},
                        "lang": "en",
                        "infra": {},
                        "style_feats": {},
                    },
                },
            )
            with self.store_a.db, self.store_a.db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.vt_deferred_lookup
                        (mailbox, uidvalidity, uid, message_id, delivery_sha256, host, status, finished_at)
                       VALUES (%s, 100, %s, %s, %s, %s, 'done', now())""",
                    (self.mailbox_a, uid, mid, "2" * 64, f"h{idx}.example"),
                )
        n1 = virustotal._release_clean_deferred_vt_deliveries(self.store_a, self.mailbox_a, limit=20)
        n2 = virustotal._release_clean_deferred_vt_deliveries(self.store_a, self.mailbox_a, limit=20)
        n3 = virustotal._release_clean_deferred_vt_deliveries(self.store_a, self.mailbox_a, limit=20)
        # Each of the 22 deliveries releases both thread_turn_snapshot + deferred_learning (20*2=40, then 2*2=4, then 0).
        self.assertEqual(n1, 40)
        self.assertEqual(n2, 4)
        self.assertEqual(n3, 0)

        # 2. Expired deferred lookup clears vt_deferred_pending on mail (does not wedge forever).
        _seed_mail(
            self.store_a,
            mailbox=self.mailbox_a,
            uv=101,
            uid=1101,
            message_id="<exp-1101@legit.example>",
            evidence={"vt_deferred_pending": True},
        )
        virustotal.enqueue_deferred_lookups(
            self.store_a,
            mailbox=self.mailbox_a,
            uidvalidity=101,
            uid=1101,
            message_id="<exp-1101@legit.example>",
            delivery_sha256="3" * 64,
            candidates=[{"host": "expired-host.example", "priority": 3, "order": 0}],
            ttl_hours=1,
        )
        changed = virustotal.recover_expired_deferred_leases(self.store_a.db, self.mailbox_a, now=t0 + 7200.0)
        self.assertGreaterEqual(changed, 1)
        with self.store_a.db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT decision_evidence FROM dokimasia.mail WHERE mailbox=%s AND uidvalidity=101 AND uid=1101",
                (self.mailbox_a,),
            )
            ev_exp = json.loads(cur.fetchone()["decision_evidence"])
            self.assertFalse(ev_exp["vt_deferred_pending"])


if __name__ == "__main__":
    unittest.main()
