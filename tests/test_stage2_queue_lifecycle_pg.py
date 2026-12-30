"""Unit and PostgreSQL 17 tests for Stage-2 Investigator queue lifecycle, priority, concurrency & backpressure."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import tempfile
import threading
import unittest
from unittest import mock

from dokimasia import catchup, config, investigator_worker
from dokimasia.store import Store
from tests.gap_fixtures import config as fixture_config
from tests.test_decisions_pg import SOCKET, DecisionFixture, db as pg_db
from tests.test_inbox_catchup import _FakeCatchupStore, _FakeIMAPBox, _cfg_from_toml


def _load_mailbox_toml(extra: str = "") -> config.Config:
    base = (
        '[imap]\nhost = "imap.example.test"\nmailbox = "alice@example.test"\n'
        'password_env = "PW"\nauthserv_id = "mail.example.test"\n'
        '[llm]\nbase_url = "https://api.example.test/v1"\nmodel = "fast-1"\nkey_env = "KEY"\n'
    )
    with tempfile.NamedTemporaryFile("w", suffix=".toml", encoding="utf-8") as fh:
        fh.write(base + extra)
        fh.flush()
        with mock.patch.dict("os.environ", {"PW": "dummy-pw", "KEY": "dummy-key"}):
            return config.load_config(fh.name)


class Stage2QueueConfigAndBackpressureUnitTests(unittest.TestCase):
    def test_investigator_concurrency_defaults_to_one_and_validates_bounds(self):
        cfg_default = _load_mailbox_toml()
        self.assertEqual(cfg_default.investigator_llm.concurrency, 1)
        self.assertEqual(investigator_worker.effective_concurrency(cfg_default), 1)
        self.assertEqual(investigator_worker.catchup_queue_watermark(cfg_default), 8)

        for n, expected_wm in ((1, 8), (2, 8), (3, 12), (4, 16)):
            cfg = _load_mailbox_toml(f"\n[investigator_llm]\nconcurrency = {n}\n")
            self.assertEqual(cfg.investigator_llm.concurrency, n)
            self.assertEqual(investigator_worker.effective_concurrency(cfg), n)
            self.assertEqual(investigator_worker.catchup_queue_watermark(cfg), expected_wm)

        for bad in ("0", "-1", "5", "true", '"2"', "1.5"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _load_mailbox_toml(f"\n[investigator_llm]\nconcurrency = {bad}\n")

    def test_start_worker_spawns_default_one_or_configured_pool_and_stops_cleanly(self):
        cfg_one = replace(
            fixture_config("alice@example.test"),
            investigator_llm=config.InvestigatorLlmCfg(concurrency=1),
        )
        cfg_three = replace(
            fixture_config("alice@example.test"),
            investigator_llm=config.InvestigatorLlmCfg(concurrency=3),
        )

        class _StubStore:
            def __init__(self, dsn):
                self.dsn = dsn
                self.db = object()
                self.mailbox = ""

            def close(self):
                pass

        with mock.patch.object(investigator_worker, "Store", _StubStore), \
                mock.patch.object(investigator_worker, "claim_next_job", return_value=None):
            stop1, wake1, threads1 = investigator_worker.start_worker(
                cfg_one, "dbname=dummy", poll_interval=30.0
            )
            try:
                self.assertEqual(len(threads1), 1)
                self.assertEqual(threads1[0].name, "investigator-alice@example.test")
                wake1.set()
                self.assertTrue(wake1.is_set())
            finally:
                stop1.set()
                for t in threads1:
                    t.join(timeout=2.0)
            self.assertFalse(threads1[0].is_alive())

            stop3, wake3, threads3 = investigator_worker.start_worker(
                cfg_three, "dbname=dummy", poll_interval=30.0
            )
            try:
                self.assertEqual(len(threads3), 3)
                self.assertEqual(
                    [t.name for t in threads3],
                    [
                        "investigator-alice@example.test-1",
                        "investigator-alice@example.test-2",
                        "investigator-alice@example.test-3",
                    ],
                )
                wake3.set()
                self.assertTrue(wake3.is_set())
            finally:
                stop3.set()
                for t in threads3:
                    t.join(timeout=2.0)
            self.assertTrue(all(not t.is_alive() for t in threads3))

    def test_catchup_slice_backpressure_before_and_mid_slice_and_resume(self):
        cfg = _cfg_from_toml(
            "[limits]\ninitial_triage_days = 30\ninitial_triage_max_mails = 10\ncatchup_batch_size = 5\n"
        )
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        uid_dates = {
            1: now - timedelta(days=5),
            2: now - timedelta(days=4),
            3: now - timedelta(days=3),
            4: now - timedelta(days=2),
            5: now - timedelta(days=1),
        }
        store = _FakeCatchupStore("alice@example.com", last_uid=0)
        box = _FakeIMAPBox(uid_dates)
        catchup.ensure_first_start_bootstrap(store, cfg, box, uv=20, now=now)

        judged: list[int] = []

        # Backpressure active before slice starts -> yields immediately without judging anything.
        res_pre = catchup.run_catchup_slice(
            store, cfg, box, uv=20,
            judge_uid_fn=lambda uid, **_: judged.append(uid),
            backpressure_fn=lambda: True,
        )
        self.assertEqual(res_pre, {"processed": 0, "skipped": 0, "status": "backpressure"})
        self.assertEqual(judged, [])
        self.assertEqual(catchup.get_state(store, "alice@example.com")["status"], "running")

        # Backpressure trips mid-slice after 2 messages -> stops cleanly, preserves cursor, stays running.
        res_mid = catchup.run_catchup_slice(
            store, cfg, box, uv=20,
            judge_uid_fn=lambda uid, **_: judged.append(uid),
            backpressure_fn=lambda: len(judged) >= 2,
        )
        self.assertEqual(res_mid, {"processed": 2, "skipped": 0, "status": "backpressure"})
        self.assertEqual(judged, [5, 4])
        st = catchup.get_state(store, "alice@example.com")
        self.assertEqual(st["status"], "running")
        self.assertEqual(st["cursor_uid"], 4)

        # Once queue drains (backpressure_fn -> False), remaining UIDs finish cleanly to complete.
        res_done = catchup.run_catchup_slice(
            store, cfg, box, uv=20,
            judge_uid_fn=lambda uid, **_: judged.append(uid),
            backpressure_fn=lambda: False,
        )
        self.assertEqual(res_done, {"processed": 3, "skipped": 0, "status": "complete"})
        self.assertEqual(judged, [5, 4, 3, 2, 1])

    def test_idle_policy_uses_short_idle_under_backpressure_without_blocking_live_or_commands(self):
        store = _FakeCatchupStore("alice@example.test")
        store.db.rows["alice@example.test"] = {"status": "running", "pending_command": None}
        # Running without backpressure skips IDLE.
        self.assertEqual(
            catchup.idle_policy(
                store, "alice@example.test", default_idle=1500,
                has_live_backlog=False, has_inv_work=True, catchup_backpressured=False,
            ),
            (True, 0),
        )
        # Running under Stage-2 backpressure enters short IDLE (<=15s) instead of busy-looping.
        self.assertEqual(
            catchup.idle_policy(
                store, "alice@example.test", default_idle=1500,
                has_live_backlog=False, has_inv_work=True, catchup_backpressured=True,
            ),
            (False, 15),
        )
        # Live backlog always skips IDLE even when catch-up is backpressured.
        self.assertEqual(
            catchup.idle_policy(
                store, "alice@example.test", default_idle=1500,
                has_live_backlog=True, has_inv_work=True, catchup_backpressured=True,
            ),
            (True, 0),
        )
        # Pending operator command (e.g. pause/cancel) still skips IDLE immediately.
        store.db.rows["alice@example.test"] = {"status": "running", "pending_command": "pause"}
        self.assertEqual(
            catchup.idle_policy(
                store, "alice@example.test", default_idle=1500,
                has_live_backlog=False, has_inv_work=True, catchup_backpressured=True,
            ),
            (True, 0),
        )


@unittest.skipUnless(SOCKET, "local PostgreSQL server not available")
class Stage2QueueLifecyclePgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        self.mailbox = "queue-test@example.org"
        self.other_mailbox = "other-queue@example.org"
        self.query(
            "TRUNCATE dokimasia.investigator_outbox, dokimasia.investigator_trace, "
            "dokimasia.investigator_job CASCADE"
        )
        self.store = Store(self.admin.dsn)
        self.store.mailbox = self.mailbox
        self.addCleanup(self.store.close)
        self.store.set_uidvalidity(self.mailbox, 777)

    def _enqueue(
        self,
        uid: int,
        *,
        mailbox: str | None = None,
        hold_alert: bool = True,
        phase1_level: int = 1,
        gate_reasons: list[str] | None = None,
        payload: dict | None = None,
    ) -> int:
        jid = investigator_worker.enqueue_job(
            self.store,
            mailbox=mailbox or self.mailbox,
            uidvalidity=777,
            uid=uid,
            message_id=f"<q-{uid}@supplier.example>",
            gate_reasons=gate_reasons or ["phase1_review"],
            phase1_level=phase1_level,
            phase1_verdict="review" if phase1_level >= 1 else "safe",
            phase1_confidence=0.70,
            hold_alert=hold_alert,
            payload=payload or {"decision": {"reasons": ["Original soft flag"]}},
        )
        self.assertIsNotNone(jid)
        return int(jid)

    def test_healthy_backlog_survives_past_stale_window_when_worker_is_active_or_progressing(self):
        # Enqueue a batch of live held, live required, and catch-up held jobs aged 2 hours.
        j_run = self._enqueue(101, hold_alert=True)
        j_live_held = self._enqueue(102, hold_alert=True)
        j_live_req = self._enqueue(
            103, hold_alert=False, phase1_level=0,
            payload={"required_investigation": True, "decision": {"reasons": []}},
        )
        j_catchup = self._enqueue(
            104, hold_alert=True,
            payload={"catchup": True, "decision": {"reasons": ["Catch-up soft flag"]}},
        )
        self.query(
            "UPDATE dokimasia.investigator_job SET created_at = now() - interval '2 hours' "
            "WHERE mailbox = %s",
            (self.mailbox,),
        )
        # Claim j_run -> active valid lease (lease_until > now()).
        claimed = investigator_worker.claim_next_job(self.store.db, self.mailbox, lease_seconds=600)
        self.assertEqual(claimed["job_id"], j_run)

        # Active lease proves worker is healthy: neither the running job nor queued backlog expires!
        self.assertEqual(
            investigator_worker.expire_stale_held_jobs(self.store, self.mailbox, max_age_s=900),
            0,
        )
        statuses = dict(
            self.query(
                "SELECT job_id, status FROM dokimasia.investigator_job WHERE mailbox = %s",
                (self.mailbox,),
            )
        )
        self.assertEqual(statuses[j_run], "running")
        self.assertEqual(statuses[j_live_held], "queued")
        self.assertEqual(statuses[j_live_req], "queued")
        self.assertEqual(statuses[j_catchup], "queued")

        # Complete j_run (no job running right now, but recent finished_at < max_age_s).
        self.query(
            "UPDATE dokimasia.investigator_job SET status = 'completed', lease_until = NULL, "
            "finished_at = now() - interval '30 seconds' WHERE job_id = %s",
            (j_run,),
        )
        self.assertEqual(
            investigator_worker.expire_stale_held_jobs(self.store, self.mailbox, max_age_s=900),
            0,
        )

    def test_true_worker_stall_expires_live_and_expired_lease_but_spares_catchup_until_catchup_window(self):
        # Completed job finished 30 minutes ago (older than live 900s, newer than catch-up 3600s).
        j_old_done = self._enqueue(200, hold_alert=False)
        self.query(
            "UPDATE dokimasia.investigator_job SET status = 'completed', lease_until = NULL, "
            "created_at = now() - interval '40 minutes', finished_at = now() - interval '30 minutes' "
            "WHERE job_id = %s",
            (j_old_done,),
        )
        j_live_queued = self._enqueue(201, hold_alert=True)
        j_live_stuck_lease = self._enqueue(202, hold_alert=True)
        j_catchup_recent = self._enqueue(
            203, hold_alert=True,
            payload={"catchup": True, "decision": {"reasons": ["Catch-up review"]}},
        )
        # Age all three to 25 minutes; j_live_stuck_lease is running with an EXPIRED lease.
        self.query(
            "UPDATE dokimasia.investigator_job SET created_at = now() - interval '25 minutes' "
            "WHERE job_id IN (%s, %s, %s)",
            (j_live_queued, j_live_stuck_lease, j_catchup_recent),
        )
        self.query(
            "UPDATE dokimasia.investigator_job SET status = 'running', attempts = 1, "
            "lease_until = now() - interval '5 minutes' WHERE job_id = %s",
            (j_live_stuck_lease,),
        )

        # True stall > 900s: both live jobs expire fail-closed; catch-up job survives (< 3600s).
        expired_1 = investigator_worker.expire_stale_held_jobs(self.store, self.mailbox, max_age_s=900)
        self.assertEqual(expired_1, 2)
        statuses = dict(
            self.query(
                "SELECT job_id, status FROM dokimasia.investigator_job WHERE job_id IN (%s, %s, %s)",
                (j_live_queued, j_live_stuck_lease, j_catchup_recent),
            )
        )
        self.assertEqual(statuses[j_live_queued], "expired")
        self.assertEqual(statuses[j_live_stuck_lease], "expired")
        self.assertEqual(statuses[j_catchup_recent], "queued")
        outbox_jobs = {
            r[0]
            for r in self.query(
                "SELECT job_id FROM dokimasia.investigator_outbox WHERE mailbox = %s AND outcome = 'fallback_alert'",
                (self.mailbox,),
            )
        }
        self.assertEqual(outbox_jobs, {j_live_queued, j_live_stuck_lease})

        # Once worker has zero progress past catchup_max_age_s (2h) and catch-up job is 2h old, it fails closed too.
        self.query(
            "UPDATE dokimasia.investigator_job SET finished_at = now() - interval '2 hours' WHERE job_id = %s",
            (j_old_done,),
        )
        self.query(
            "UPDATE dokimasia.investigator_job SET created_at = now() - interval '2 hours' WHERE job_id = %s",
            (j_catchup_recent,),
        )
        expired_2 = investigator_worker.expire_stale_held_jobs(self.store, self.mailbox, max_age_s=900)
        self.assertEqual(expired_2, 1)
        self.assertEqual(
            self.query("SELECT status FROM dokimasia.investigator_job WHERE job_id = %s", (j_catchup_recent,)),
            [("expired",)],
        )

    def test_claim_next_job_prioritizes_live_urgent_and_human_over_catchup_and_preserves_fifo(self):
        # Enqueue intentionally in reverse-priority chronological order (oldest = lowest priority).
        j_cu_nonheld = self._enqueue(301, hold_alert=False, payload={"catchup": True})
        j_cu_held = self._enqueue(302, hold_alert=True, payload={"catchup": True})
        j_live_nonheld = self._enqueue(303, hold_alert=False, payload={"catchup": False})
        j_live_held = self._enqueue(304, hold_alert=True, payload={"catchup": False})
        j_live_req = self._enqueue(
            305, hold_alert=False, phase1_level=0,
            payload={"required_investigation": True},
        )
        j_human = self._enqueue(
            306, hold_alert=False, gate_reasons=["human_requested"],
            payload={"catchup": True},
        )

        # Space created_at monotonically so FIFO order within each tier is unambiguous.
        for offset, jid in enumerate(
            (j_cu_nonheld, j_cu_held, j_live_nonheld, j_live_held, j_live_req, j_human),
            start=1,
        ):
            self.query(
                "UPDATE dokimasia.investigator_job SET created_at = now() - (%s || ' minutes')::interval "
                "WHERE job_id = %s",
                (20 - offset, jid),
            )

        claimed_order = []
        while True:
            job = investigator_worker.claim_next_job(self.store.db, self.mailbox)
            if job is None:
                break
            claimed_order.append(job["job_id"])

        # Tier 0 (FIFO: live held -> live required -> human_requested), Tier 1 (live non-held),
        # Tier 2 (catch-up held), Tier 3 (catch-up non-held).
        self.assertEqual(
            claimed_order,
            [j_live_held, j_live_req, j_human, j_live_nonheld, j_cu_held, j_cu_nonheld],
        )

    def test_concurrent_workers_claim_distinct_jobs_and_pending_job_count_is_mailbox_scoped(self):
        expected_ids = {self._enqueue(400 + i, hold_alert=True) for i in range(9)}
        other_id = self._enqueue(999, mailbox=self.other_mailbox, hold_alert=True)

        self.assertEqual(investigator_worker.pending_job_count(self.store, self.mailbox), 9)
        self.assertEqual(investigator_worker.pending_job_count(self.store, self.other_mailbox), 1)

        barrier = threading.Barrier(3)
        claimed_by_worker: list[list[int]] = [[], [], []]

        def _worker(slot: int) -> None:
            with closing(pg_db()) as conn:
                barrier.wait(timeout=5.0)
                while True:
                    job = investigator_worker.claim_next_job(conn, self.mailbox)
                    if job is None:
                        break
                    claimed_by_worker[slot].append(int(job["job_id"]))
                    with conn, conn.cursor() as cur:
                        cur.execute(
                            "UPDATE dokimasia.investigator_job "
                            "SET status = 'completed', lease_until = NULL, finished_at = now() "
                            "WHERE job_id = %s",
                            (int(job["job_id"]),),
                        )

        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(_worker, i) for i in range(3)]
            for f in futs:
                f.result(timeout=15.0)

        flat = [jid for bucket in claimed_by_worker for jid in bucket]
        self.assertEqual(len(flat), 9)
        self.assertEqual(set(flat), expected_ids)
        self.assertEqual(investigator_worker.pending_job_count(self.store, self.mailbox), 0)
        self.assertEqual(investigator_worker.pending_job_count(self.store, self.other_mailbox), 1)
        self.assertEqual(
            self.query("SELECT status FROM dokimasia.investigator_job WHERE job_id = %s", (other_id,)),
            [("queued",)],
        )

    def test_imap_connect_failure_releases_unstarted_claim_without_phantom_lease(self):
        jid = self._enqueue(501, hold_alert=True)
        self.query(
            "UPDATE dokimasia.investigator_job SET created_at = now() - interval '25 minutes' "
            "WHERE job_id = %s",
            (jid,),
        )
        cfg = replace(
            fixture_config(self.mailbox),
            investigator_llm=config.InvestigatorLlmCfg(concurrency=1),
        )
        attempted = threading.Event()
        stop_event = threading.Event()
        wake_event = threading.Event()

        class _FailingMailbox:
            def __init__(self, *args, **kwargs):
                pass

            def alive(self) -> bool:
                return False

            def connect(self) -> None:
                attempted.set()
                stop_event.set()
                raise OSError("too many IMAP sessions")

            def close(self) -> None:
                pass

        with mock.patch.object(investigator_worker, "Mailbox", _FailingMailbox):
            thread = investigator_worker.InvestigatorThread(
                cfg,
                self.admin.dsn,
                stop_event=stop_event,
                wake_event=wake_event,
                poll_interval=0.05,
            )
            thread.start()
            self.assertTrue(attempted.wait(timeout=5.0))
            thread.join(timeout=5.0)
            self.assertFalse(thread.is_alive())

        # Claim must be immediately released back to queued with attempts=0 and lease_until=NULL.
        row = self.query(
            "SELECT status, attempts, lease_until FROM dokimasia.investigator_job WHERE job_id = %s",
            (jid,),
        )[0]
        self.assertEqual(row, ("queued", 0, None))

        # No phantom active lease masks fail-closed stale-hold recovery when IMAP stays down.
        self.assertEqual(
            investigator_worker.expire_stale_held_jobs(self.store, self.mailbox, max_age_s=900),
            1,
        )
        self.assertEqual(
            self.query("SELECT status, error_detail FROM dokimasia.investigator_job WHERE job_id = %s", (jid,)),
            [("expired", "stale_hold_timeout")],
        )

    def test_queue_operations_work_under_dokimasia_worker_least_privilege_role(self):
        from types import SimpleNamespace

        jid = self._enqueue(601, hold_alert=True)
        with closing(pg_db("dokimasia_worker")) as wconn:
            wstore = SimpleNamespace(db=wconn, dsn=self.admin.dsn)
            self.assertEqual(investigator_worker.pending_job_count(wstore, self.mailbox), 1)
            claimed = investigator_worker.claim_next_job(wconn, self.mailbox)
            self.assertIsNotNone(claimed)
            self.assertEqual(int(claimed["job_id"]), jid)
            self.assertTrue(
                investigator_worker._release_unstarted_claim(wconn, jid, int(claimed["attempts"]))
            )
            self.assertEqual(investigator_worker.expire_stale_held_jobs(wstore, self.mailbox, max_age_s=900), 0)
            self.query(
                "UPDATE dokimasia.investigator_job SET created_at = now() - interval '25 minutes' "
                "WHERE job_id = %s",
                (jid,),
            )
            self.assertEqual(investigator_worker.expire_stale_held_jobs(wstore, self.mailbox, max_age_s=900), 1)


if __name__ == "__main__":
    unittest.main()
