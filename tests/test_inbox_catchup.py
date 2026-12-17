"""Unit tests for live-first initial INBOX catch-up and cold-start alignment (issue #76)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from dokimasia import backfill, baseline, catchup, classify, config, imap_client, main, policy, sent_watch
import scripts.baseline_update as baseline_update


class _FakeCatchupCursor:
    def __init__(self, db: _FakeCatchupDB):
        self.db = db
        self._one = None
        self._all: list = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql: str, params=None):
        s = " ".join(sql.split())
        if "to_regclass('inbox_catchup_state')" in s:
            self._one = (self.db.has_catchup_table,)
            return
        if "to_regclass('mail')" in s:
            self._one = (True,)
            return
        if s.startswith("SELECT uid FROM mail"):
            mb, uv, upper = params
            self._all = [
                (u,) for u in sorted(self.db.mail_uids)
                if u < int(upper)
            ]
            return
        if s.startswith("SELECT * FROM inbox_catchup_state WHERE mailbox ="):
            mb = params[0]
            row = self.db.rows.get(mb)
            self._one = dict(row) if row is not None else None
            return
        if s.startswith("INSERT INTO inbox_catchup_state"):
            rec = dict(params)
            self.db.rows[rec["mailbox"]] = rec
            self._one = None
            return
        if s.startswith("UPDATE inbox_catchup_state SET"):
            mb = params[-1]
            row = self.db.rows.get(mb)
            if row is None:
                self._one = None
                return
            if "WHERE mailbox = %s AND status = 'running'" in s and row.get("status") != "running":
                self._one = None
                return
            if "WHERE mailbox = %s AND status = 'probe_requested'" in s and row.get("status") != "probe_requested":
                self._one = None
                return
            if "skipped_total_n = skipped_total_n + 1" in s:
                row["cursor_uid"] = int(params[0])
                row["skipped_total_n"] = int(row.get("skipped_total_n") or 0) + 1
                self._one = (row["status"],)
                return
            if "processed_run_n = processed_run_n + 1" in s:
                row["cursor_uid"] = int(params[0])
                row["processed_run_n"] = int(row.get("processed_run_n") or 0) + 1
                row["processed_total_n"] = int(row.get("processed_total_n") or 0) + 1
                if self.db.on_progress_hook:
                    self.db.on_progress_hook(row)
                self._one = (row["status"],)
                return
            if "last_error = 'uidvalidity_changed'" in s:
                row["status"] = "error"
                row["last_error"] = "uidvalidity_changed"
                self._one = None
                return
            if "SET status = 'awaiting_choice'" in s:
                row["status"] = "awaiting_choice"
                row["phase"] = "older_prompt"
                row["remaining_older_n"] = int(params[0])
                row["oldest_remaining_at"] = params[1]
                return
            if "SET status = 'complete'" in s:
                row["status"] = "complete"
                row["phase"] = "complete"
                row["remaining_older_n"] = 0
                row["oldest_remaining_at"] = None
                return
            if "SET uidvalidity = %s, anchor_uid = %s, cursor_uid = %s" in s:
                (
                    row["uidvalidity"], row["anchor_uid"], row["cursor_uid"],
                    row["total_inbox_at_start"], row["remaining_older_n"],
                    row["oldest_remaining_at"], row["status"], row["phase"],
                    row["completed_at"], _,
                ) = params
                row["prompt_eligible"] = True
                row["pending_command"] = None
                row["pending_scope"] = None
                row["pending_batch_size"] = None
                row["pending_apply_actions"] = None
                row["last_error"] = None
                return
            if "phase = 'older_manual'" in s:
                (
                    row["uidvalidity"], row["anchor_uid"], row["target_scope"],
                    row["target_min_uid"], row["target_max_count"], row["cursor_uid"],
                    row["batch_size"], row["apply_actions"], row["planned_n"],
                    row["remaining_older_n"], row["oldest_remaining_at"],
                    row["started_at"], _,
                ) = params
                row["phase"] = "older_manual"
                row["status"] = "running"
                row["suppress_push"] = True
                row["processed_run_n"] = 0
                row["pending_command"] = None
                row["pending_scope"] = None
                row["pending_batch_size"] = None
                row["pending_apply_actions"] = None
                row["completed_at"] = None
                row["last_error"] = None
                return
            if "phase = 'older_prompt', status = 'awaiting_choice'" in s:
                row["uidvalidity"], row["anchor_uid"], row["remaining_older_n"], row["oldest_remaining_at"], _ = params
                row["phase"] = "older_prompt"
                row["status"] = "awaiting_choice"
                row["planned_n"] = 0
                row["processed_run_n"] = 0
                row["pending_command"] = None
                return
            if "phase = 'complete', status = 'complete'" in s:
                row["uidvalidity"], row["anchor_uid"], row["completed_at"], _ = params
                row["phase"] = "complete"
                row["status"] = "complete"
                row["planned_n"] = 0
                row["processed_run_n"] = 0
                row["remaining_older_n"] = 0
                row["oldest_remaining_at"] = None
                row["pending_command"] = None
                return
        raise AssertionError(f"Unexpected SQL in test fake: {s}")

    def fetchone(self):
        return self._one

    def fetchall(self):
        return list(self._all)


class _FakeCatchupDB:
    def __init__(self, mail_uids: set[int] | None = None):
        self.has_catchup_table = True
        self.rows: dict[str, dict] = {}
        self.mail_uids = set(mail_uids or ())
        self.commits = 0
        self.rollbacks = 0
        self.on_progress_hook = None

    def cursor(self, cursor_factory=None):
        return _FakeCatchupCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class _FakeCatchupStore:
    def __init__(self, mailbox: str = "Alice@Example.COM", last_uid: int = 0, mail_uids: set[int] | None = None):
        self.mailbox = mailbox
        self.db = _FakeCatchupDB(mail_uids=mail_uids)
        self._last_uids: dict[str, int] = {mailbox: last_uid} if last_uid else {}
        self.seen_calls: list[tuple[str, int]] = []
        self.set_last_calls: list[tuple[str, int]] = []
        self.already_known: set[int] = set(mail_uids or ())

    def last_uid(self, mb: str) -> int:
        return self._last_uids.get(mb, 0)

    def set_last_uid(self, mb: str, uid: int) -> None:
        self.set_last_calls.append((mb, int(uid)))
        self._last_uids[mb] = int(uid)

    def is_new(self, mb: str, uid: int, mid) -> bool:
        self.seen_calls.append((mb, int(uid)))
        return int(uid) not in self.already_known


class _FakeIMAPBox:
    def __init__(
        self,
        uid_dates: dict[int, datetime],
        deleted: set[int] | None = None,
        internaldate_raw: bytes | None = None,
    ):
        self.uid_dates = dict(uid_dates)
        self.deleted = set(deleted or ())
        self.commands: list[tuple] = []
        self.internaldate_raw = internaldate_raw

        class _Conn:
            def __init__(self, outer):
                self.outer = outer

            def uid(self, op, *args):
                self.outer.commands.append((op, *args))
                if op == "SEARCH" and len(args) >= 3 and args[1] == "UID":
                    hi = int(str(args[2]).split(":")[1])
                    matched = [str(u) for u in sorted(self.outer.uid_dates) if 1 <= u <= hi]
                    return ("OK", [" ".join(matched).encode("ascii")])
                if op == "SEARCH" and len(args) >= 3 and args[1] == "SINCE":
                    since_dt = datetime.strptime(args[2], "%d-%b-%Y").replace(tzinfo=timezone.utc)
                    matched = [str(u) for u, dt in sorted(self.outer.uid_dates.items()) if dt >= since_dt]
                    return ("OK", [" ".join(matched).encode("ascii")])
                if op == "FETCH" and len(args) >= 2 and args[1] == "(INTERNALDATE)":
                    if self.outer.internaldate_raw is not None:
                        return ("OK", [self.outer.internaldate_raw])
                    uid = int(args[0])
                    dt = self.outer.uid_dates.get(uid)
                    if dt is None:
                        return ("OK", [])
                    stamp = dt.strftime("%d-%b-%Y %H:%M:%S +0000")
                    return ("OK", [f'{uid} (INTERNALDATE "{stamp}")'.encode("ascii")])
                return ("OK", [b""])

        self.conn = _Conn(self)

    def uids_since(self, last_uid: int) -> list[int]:
        return sorted(u for u in self.uid_dates if u > last_uid)

    def uids_before(self, upper_uid: int) -> list[int]:
        return sorted(u for u in self.uid_dates if 0 < u < upper_uid)

    def uids_since_date(self, since_dt: datetime) -> list[int]:
        cutoff = since_dt.replace(tzinfo=timezone.utc) if since_dt.tzinfo is None else since_dt.astimezone(timezone.utc)
        cutoff_day = datetime(cutoff.year, cutoff.month, cutoff.day, tzinfo=timezone.utc)
        return sorted(u for u, dt in self.uid_dates.items() if dt >= cutoff_day)

    def fetch_internaldate(self, uid: int) -> datetime | None:
        return self.uid_dates.get(uid)

    def current_flags(self, uid: int) -> set[str]:
        return {"\\Deleted"} if uid in self.deleted else set()


def _cfg_from_toml(body: str) -> config.Config:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "mailbox.toml"
        p.write_text(
            '[imap]\nhost = "imap.example.org"\nmailbox = "Alice@Example.COM"\n'
            'password = "test-pw"\nauthserv_id = "mx.example.org"\n'
            '[llm]\nbase_url = "https://llm.example/v1"\n'
            + body,
            encoding="utf-8",
        )
        return config.load_config(p)


class LimitsConfigTests(unittest.TestCase):
    def test_defaults_and_legacy_backfill_hours_compat(self):
        cfg_default = _cfg_from_toml("")
        self.assertEqual(cfg_default.limits.initial_triage_days, 30)
        self.assertEqual(cfg_default.limits.initial_triage_hours, 720)
        self.assertEqual(cfg_default.limits.initial_triage_max_mails, 500)
        self.assertEqual(cfg_default.limits.max_mails_per_cycle, 25)
        self.assertEqual(cfg_default.limits.catchup_batch_size, 25)

        # Legacy default backfill_hours = 24 without explicit initial_triage_days uses 30d default
        cfg_legacy_24 = _cfg_from_toml("[limits]\nbackfill_hours = 24\n")
        self.assertEqual(cfg_legacy_24.limits.initial_triage_hours, 720)

        # Explicit non-default legacy backfill_hours != 24 is honored
        cfg_legacy_48 = _cfg_from_toml("[limits]\nbackfill_hours = 48\n")
        self.assertEqual(cfg_legacy_48.limits.initial_triage_hours, 48)

        # Explicit initial_triage_days always wins over backfill_hours
        cfg_explicit = _cfg_from_toml("[limits]\ninitial_triage_days = 7\nbackfill_hours = 48\n")
        self.assertEqual(cfg_explicit.limits.initial_triage_hours, 168)

        # initial_triage_days = 0 means live-only startup
        cfg_zero = _cfg_from_toml("[limits]\ninitial_triage_days = 0\n")
        self.assertEqual(cfg_zero.limits.initial_triage_hours, 0)

    def test_limits_reject_invalid_values(self):
        for bad in (
            "[limits]\ninitial_triage_days = -1\n",
            "[limits]\ninitial_triage_max_mails = -1\n",
            "[limits]\ncatchup_batch_size = 201\n",
            "[limits]\nmax_mails_per_cycle = true\n",
        ):
            with self.assertRaises(ValueError):
                _cfg_from_toml(bad)


class ImapHelpersTests(unittest.TestCase):
    def test_uids_before_since_date_and_internaldate_timezone(self):
        now = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
        box = imap_client.Mailbox.__new__(imap_client.Mailbox)
        inner = _FakeIMAPBox(
            {1: now - timedelta(days=40), 5: now - timedelta(days=5), 9: now},
            internaldate_raw=b'9 (INTERNALDATE "01-May-2026 10:00:00 +0200")',
        )
        box.conn = inner.conn

        self.assertEqual(box.uids_before(9), [1, 5])
        self.assertEqual(box.uids_before(1), [])
        self.assertEqual(box.uids_since_date(now - timedelta(days=10)), [5, 9])
        dt = box.fetch_internaldate(9)
        self.assertEqual(dt, datetime(2026, 5, 1, 8, 0, tzinfo=timezone.utc))
        # Read-only commands only — never STORE/FLAGS
        self.assertTrue(all(cmd[0] in ("SEARCH", "FETCH") for cmd in inner.commands))


class CatchupEngineTests(unittest.TestCase):
    def test_bootstrap_empty_inbox_does_not_rebootstrap_on_first_live_mail(self):
        cfg = _cfg_from_toml("")
        store = _FakeCatchupStore("Alice@Example.COM", last_uid=0)
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)

        st1 = catchup.ensure_first_start_bootstrap(store, cfg, _FakeIMAPBox({}), uv=77, now=now)
        self.assertEqual(st1["status"], "complete")
        self.assertEqual(st1["anchor_uid"], 0)

        # First real email arrives later while last_uid is still 0: must NOT re-anchor or suppress live triage
        box_with_new = _FakeIMAPBox({1: now})
        st2 = catchup.ensure_first_start_bootstrap(store, cfg, box_with_new, uv=77, now=now)
        self.assertEqual(st2["status"], "complete")
        self.assertEqual(store.last_uid("Alice@Example.COM"), 0)

    def test_bootstrap_anchors_tip_and_caps_30d_plus_tracks_older(self):
        cfg = _cfg_from_toml("[limits]\ninitial_triage_days = 30\ninitial_triage_max_mails = 5\ncatchup_batch_size = 3\n")
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        uid_dates = {
            1: now - timedelta(days=120),
            2: now - timedelta(days=60),
            3: now - timedelta(days=20),
            4: now - timedelta(days=15),
            5: now - timedelta(days=10),
            6: now - timedelta(days=5),
            7: now - timedelta(days=2),
            8: now - timedelta(days=1),
            9: now - timedelta(hours=3),
        }
        store = _FakeCatchupStore("Alice@Example.COM", last_uid=0)
        box = _FakeIMAPBox(uid_dates)

        state = catchup.ensure_first_start_bootstrap(store, cfg, box, uv=99, now=now)
        # Raw mailbox casing preserved on store cursor calls
        self.assertEqual(store.set_last_calls, [("Alice@Example.COM", 9)])
        self.assertEqual(state["anchor_uid"], 9)
        self.assertEqual(state["status"], "running")
        self.assertEqual(state["planned_n"], 5)
        self.assertEqual(state["target_min_uid"], 5)  # newest 5 of {3..9}
        # Remaining older includes uids {1, 2} outside 30d AND {3, 4} beyond 5-cap
        self.assertEqual(state["remaining_older_n"], 4)
        self.assertEqual(state["oldest_remaining_at"], uid_dates[1])

    def test_bootstrap_initial_triage_zero_goes_to_awaiting_choice_or_complete(self):
        cfg = _cfg_from_toml("[limits]\ninitial_triage_days = 0\n")
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        box = _FakeIMAPBox({1: now - timedelta(days=2), 2: now - timedelta(hours=1)})
        store = _FakeCatchupStore("Alice@Example.COM", last_uid=0)

        st = catchup.ensure_first_start_bootstrap(store, cfg, box, uv=11, now=now)
        self.assertEqual(st["anchor_uid"], 2)
        self.assertEqual(st["status"], "awaiting_choice")
        self.assertEqual(st["remaining_older_n"], 2)

    def test_bootstrap_leaves_existing_deployment_untouched(self):
        cfg = _cfg_from_toml("")
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        store = _FakeCatchupStore("Alice@Example.COM", last_uid=50)
        box = _FakeIMAPBox({1: now - timedelta(days=90), 50: now})
        self.assertIsNone(catchup.ensure_first_start_bootstrap(store, cfg, box, uv=11, now=now))

    def test_bootstrap_search_since_fallback_and_crash_recovery(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)

        class _NoSinceBox(_FakeIMAPBox):
            def uids_since_date(self, since_dt):
                raise RuntimeError("SEARCH SINCE unsupported")

        # Small inbox (<= max_mails_per_cycle): return None cleanly, leave last_uid at 0 and no catchup row
        cfg_small = _cfg_from_toml("[limits]\nmax_mails_per_cycle = 5\n")
        store_small = _FakeCatchupStore("Alice@Example.COM", last_uid=0)
        res_small = catchup.ensure_first_start_bootstrap(
            store_small, cfg_small, _NoSinceBox({1: now - timedelta(days=2), 2: now}), uv=11, now=now,
        )
        self.assertIsNone(res_small)
        self.assertEqual(store_small.last_uid("Alice@Example.COM"), 0)
        self.assertIsNone(catchup.get_state(store_small, "alice@example.com"))

        # Large inbox (> max_mails_per_cycle): falls back to newest initial_triage_max_mails & tracks older
        cfg_large = _cfg_from_toml("[limits]\nmax_mails_per_cycle = 2\ninitial_triage_max_mails = 2\n")
        store_large = _FakeCatchupStore("Alice@Example.COM", last_uid=0)
        res_large = catchup.ensure_first_start_bootstrap(
            store_large,
            cfg_large,
            _NoSinceBox({i: now - timedelta(days=5 - i) for i in (1, 2, 3, 4)}),
            uv=22,
            now=now,
        )
        self.assertEqual(res_large["status"], "running")
        self.assertEqual(res_large["anchor_uid"], 4)
        self.assertEqual(res_large["planned_n"], 2)
        self.assertEqual(res_large["target_min_uid"], 3)
        self.assertEqual(res_large["remaining_older_n"], 2)
        self.assertEqual(store_large.last_uid("Alice@Example.COM"), 4)

        # Crash between _upsert_state and set_last_uid: next bootstrap syncs anchor_uid to last_uid
        store_recover = _FakeCatchupStore("Alice@Example.COM", last_uid=0)
        store_recover.db.rows["alice@example.com"] = {
            "mailbox": "alice@example.com",
            "uidvalidity": 22,
            "anchor_uid": 4,
            "status": "running",
        }
        res_rec = catchup.ensure_first_start_bootstrap(
            store_recover, cfg_large, _NoSinceBox({1: now}), uv=22, now=now,
        )
        self.assertEqual(res_rec["anchor_uid"], 4)
        self.assertEqual(store_recover.last_uid("Alice@Example.COM"), 4)

    def test_run_catchup_slice_newest_first_skip_pause_and_uv_error(self):
        cfg = _cfg_from_toml("[limits]\ninitial_triage_days = 30\ninitial_triage_max_mails = 10\ncatchup_batch_size = 3\n")
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        uid_dates = {
            1: now - timedelta(days=60),
            2: now - timedelta(days=10),
            3: now - timedelta(days=8),
            4: now - timedelta(days=5),
            5: now - timedelta(days=2),
            6: now - timedelta(hours=1),
        }
        store = _FakeCatchupStore("Alice@Example.COM", last_uid=0, mail_uids={5})
        box = _FakeIMAPBox(uid_dates, deleted={4})
        catchup.ensure_first_start_bootstrap(store, cfg, box, uv=20, now=now)

        judged: list[tuple[int, bool, bool]] = []
        res1 = catchup.run_catchup_slice(
            store, cfg, box, uv=20,
            judge_uid_fn=lambda uid, *, apply_actions, suppress_push: judged.append((uid, apply_actions, suppress_push)),
        )
        self.assertEqual(res1["status"], "running")
        # Slice newest-first up to 3 UIDs: 6 (judged), 5 (seen -> skipped), 4 (\Deleted -> skipped)
        self.assertEqual(judged, [(6, True, True)])
        self.assertIn(("Alice@Example.COM", 5), store.seen_calls)
        st = catchup.get_state(store, "alice@example.com")
        self.assertEqual(st["cursor_uid"], 4)
        self.assertEqual(st["skipped_total_n"], 2)

        # Next slice stops early if operator pauses concurrently after first processed UID (uid 3)
        def _pause_mid_slice(row):
            row["status"] = "paused"

        store.db.on_progress_hook = _pause_mid_slice
        res2 = catchup.run_catchup_slice(
            store, cfg, box, uv=20,
            judge_uid_fn=lambda uid, *, apply_actions, suppress_push: judged.append((uid, apply_actions, suppress_push)),
        )
        self.assertEqual(res2["status"], "paused")
        self.assertEqual([u for u, _, _ in judged], [6, 3])

        # Resume and finish remaining uid 2 -> transitions to awaiting_choice because uid 1 is older
        store.db.on_progress_hook = None
        store.db.rows["alice@example.com"]["status"] = "running"
        res3 = catchup.run_catchup_slice(
            store, cfg, box, uv=20,
            judge_uid_fn=lambda uid, *, apply_actions, suppress_push: judged.append((uid, apply_actions, suppress_push)),
        )
        self.assertEqual(res3["status"], "awaiting_choice")
        self.assertEqual([u for u, _, _ in judged], [6, 3, 2])
        self.assertEqual(catchup.get_state(store, "alice@example.com")["remaining_older_n"], 1)

        # UIDVALIDITY mismatch transitions running state to error
        store.db.rows["alice@example.com"]["status"] = "running"
        res_err = catchup.run_catchup_slice(store, cfg, box, uv=999, judge_uid_fn=lambda *a, **k: None)
        self.assertEqual(res_err["status"], "error")
        self.assertEqual(catchup.get_state(store, "alice@example.com")["last_error"], "uidvalidity_changed")

    def test_idle_policy(self):
        store = _FakeCatchupStore("alice@example.com")
        # Live backlog always skips IDLE
        self.assertEqual(
            catchup.idle_policy(store, "alice@example.com", default_idle=1500, has_live_backlog=True, has_inv_work=False),
            (True, 0),
        )
        store.db.rows["alice@example.com"] = {"status": "running", "pending_command": None}
        self.assertEqual(
            catchup.idle_policy(store, "alice@example.com", default_idle=1500, has_live_backlog=False, has_inv_work=False),
            (True, 0),
        )
        store.db.rows["alice@example.com"] = {"status": "awaiting_choice", "pending_command": None}
        self.assertEqual(
            catchup.idle_policy(store, "alice@example.com", default_idle=1500, has_live_backlog=False, has_inv_work=False),
            (False, 15),
        )
        store.db.rows["alice@example.com"] = {"status": "complete", "pending_command": None}
        self.assertEqual(
            catchup.idle_policy(store, "alice@example.com", default_idle=1500, has_live_backlog=False, has_inv_work=False),
            (False, 1500),
        )


class ProcessUidCatchupTests(unittest.TestCase):
    def test_catchup_observe_only_skips_flood_and_imap_mutations(self):
        import json
        from tests._fake_store import Store as MemStore
        from tests.gap_fixtures import Box, FrozenBaseline
        import dokimasia.campaign_metadata as campaign_meta

        cfg = _cfg_from_toml('[actions]\nmode = "move"\n')
        raw = (
            b"From: Alert Notice <notice@partner.example>\r\n"
            b"To: Alice <Alice@Example.COM>\r\n"
            b"Subject: Old invoice check\r\n"
            b"Message-ID: <old-99@partner.example>\r\n"
            b"Date: Tue, 10 Mar 2026 09:30:00 +0000\r\n"
            b"Authentication-Results: mx.example.org; dmarc=pass; spf=pass\r\n\r\n"
            b"Please pay invoice 123.\r\n"
        )
        store = MemStore(":memory:")
        store.mailbox = cfg.imap.mailbox
        store.set_uidvalidity(cfg.imap.mailbox, 1)
        box = Box(raw)
        verdict_obj = classify.Verdict(
            verdict="phishing",
            confidence=0.95,
            category="bill",
            reasons=["unusual invoice payment"],
        )
        with (
            mock.patch.object(classify, "api_key_from_env", return_value="test-key"),
            mock.patch.object(classify, "call", return_value=verdict_obj),
            mock.patch.object(campaign_meta, "evaluate_mailbox_flood") as m_flood,
            mock.patch.object(main.actions, "apply_decision") as m_apply,
        ):
            out = main.process_uid(
                cfg, store, box, 42, dry_run=False, baseline=FrozenBaseline({}),
                catchup=True, catchup_apply_actions=False, suppress_push=True,
            )

        self.assertEqual(out, "flag_and_move")
        m_flood.assert_not_called()
        m_apply.assert_not_called()
        ev = json.loads(store._rows("SELECT decision_evidence FROM mail WHERE uid=42")[0]["decision_evidence"])
        self.assertTrue(ev["catchup"])
        self.assertTrue(ev["catchup_observe_only"])
        self.assertEqual(ev["result"]["mode"], "catchup_observe")
        # Only read-only IMAP operations (FETCH / HISTORY / SENT) — zero COPY/FLAG/EXPUNGE
        self.assertFalse(any(c[0] in ("COPY", "FLAG", "GUARDED_EXPUNGE") for c in box.calls))


class ColdStartAlignmentTests(unittest.TestCase):
    def test_backfill_outbound_outside_90d_records_contacts_only(self):
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
        cutoff_90d = now - timedelta(days=90)
        msg = EmailMessage()
        msg["From"] = "Alice <alice@example.org>"
        msg["To"] = "partner@vendor.example"
        msg["Cc"] = "cfo@vendor.example"
        msg["Subject"] = "Old Q1 thread"
        msg["Message-ID"] = "<old-sent-120d@example.org>"
        msg["Date"] = (now - timedelta(days=120)).strftime("%a, %d %b %Y %H:%M:%S +0000")
        msg.set_content("Hello team")

        with (
            mock.patch.object(backfill.conversation, "record_outbound_contacts", return_value=2) as m_rec,
            mock.patch.object(backfill.conversation, "record_thread_turn") as m_thread,
            mock.patch.object(backfill.conversation, "record_contact_display_name") as m_dn,
        ):
            res = backfill.process_backfill_message(
                object(), bytes(msg), mailbox="alice@example.org", folder="Sent", is_sent=True,
                msg_date=None, thread_cutoff=cutoff_90d,
            )
        self.assertEqual(res["status"], "processed")
        self.assertEqual(res["reason"], "outbound_contact_only")
        self.assertTrue(res["updated_contacts"])
        self.assertFalse(res["updated_thread"])
        m_rec.assert_called_once()
        m_thread.assert_not_called()
        m_dn.assert_not_called()

    def test_sent_watch_initial_seed_uses_7d_200_cap(self):
        self.assertEqual(sent_watch.INITIAL_SEED_LOOKBACK_HOURS, 168)
        self.assertEqual(sent_watch.MAX_INITIAL_SEED, 200)
        all_uids = list(range(1, 351))
        recent_uids = list(range(101, 351))  # 250 UIDs inside 7d -> capped to newest 200 (151..350)

        saved_state: dict = {}

        class _SentCursor:
            def __init__(self):
                self._one = None
                self.rowcount = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql: str, params=None):
                s = " ".join(sql.split())
                if "to_regclass(" in s:
                    self._one = (True,)
                elif s.startswith("SELECT sent_folder, uidvalidity, last_uid"):
                    self._one = None
                elif s.startswith("INSERT INTO dokimasia.sent_watch_state"):
                    saved_state["last_uid"] = int(params[3])
                    self._one = None
                else:
                    self._one = None

            def fetchone(self):
                return self._one

        class _SentDB:
            def cursor(self):
                return _SentCursor()

            def commit(self):
                pass

            def rollback(self):
                pass

        class _SentStore:
            db = _SentDB()

        class _Box:
            conn = object()
            selected = "INBOX"

            def select(self, folder, readonly=True):
                return 7

        seen_fetched: list[int] = []
        cfg = _cfg_from_toml('[folders]\nsent = "Sent"\n')

        with (
            mock.patch.object(sent_watch, "discover_sent_folder", return_value="Sent"),
            mock.patch.object(sent_watch, "_search_uids_since", return_value=all_uids),
            mock.patch.object(sent_watch, "_search_uids_since_date", return_value=recent_uids),
            mock.patch.object(
                sent_watch, "_fetch_sent_headers",
                side_effect=lambda box, uid: seen_fetched.append(uid) or b"",
            ),
            mock.patch.object(sent_watch, "evaluate_ato_burst", return_value={"triggered": False}),
        ):
            sent_watch.poll_sent(_SentStore(), cfg, _Box())

        self.assertEqual(len(seen_fetched), 200)
        self.assertEqual(seen_fetched[0], 151)
        self.assertEqual(seen_fetched[-1], 350)
        self.assertEqual(saved_state["last_uid"], 350)

    def test_baseline_update_trims_cursorless_seed_but_fails_anchored_cap(self):
        class _FakeConnObj:
            untagged_responses = {"UIDVALIDITY": [b"17"]}

        class _FakeSrc:
            session_revision = "rev-1"
            conn = _FakeConnObj()

            def fetch_uids(self, chunk, relation=None):
                return []

        class _FakeWriter:
            def __init__(self, cursor):
                self._cursor = cursor

            def get_cursor(self, mailbox, folder):
                return self._cursor

            def reset_cursor(self, mailbox, folder):
                pass

            def known_mids(self, mids):
                return set()

            def copy_bucket_classes(self, mailbox, mids):
                return {}

            def ensure_mailbox(self, mailbox, local):
                pass

            def write_batch(self, **kw):
                pass

        today = datetime(2026, 6, 1, tzinfo=timezone.utc).date()
        window = today - timedelta(days=180)

        with mock.patch.object(baseline_update, "folder_candidates", return_value=(list(range(1, 701)), "floor", True)):
            fl_cold = baseline_update.update_folder(
                _FakeSrc(), "alice@example.org", "INBOX", _FakeWriter(None),
                window=window, today=today, floor_days=7, folder_cap=500, quiet=True,
            )
        self.assertEqual(fl_cold["cap_hits"], 0)
        self.assertEqual(fl_cold["candidates"], 500)

        with mock.patch.object(baseline_update, "folder_candidates", return_value=(list(range(1, 701)), "uid", False)):
            fl_warm = baseline_update.update_folder(
                _FakeSrc(), "alice@example.org", "INBOX", _FakeWriter((17, 10)),
                window=window, today=today, floor_days=7, folder_cap=500, quiet=True,
            )
        self.assertEqual(fl_warm["cap_hits"], 1)


if __name__ == "__main__":
    unittest.main()
