"""Unit tests for Phase 2 WS2A (`dokimasia.backfill` and `scripts/backfill_conversation_profiles.py`)."""
from __future__ import annotations

from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
import io
import os
import sys
from pathlib import Path
import unittest
from unittest import mock

from dokimasia import backfill, features

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
import backfill_conversation_profiles as backfill_cli  # noqa: E402


MB_A = "alice@example.org"


def _make_raw_mail(
    *,
    from_hdr: str,
    to_hdr: str = MB_A,
    cc_hdr: str = "",
    subject: str = "Quarterly planning",
    body: str = (
        "Geachte heer,\n\n"
        "Wij hebben het voorstel van deze week nog niet op de planning staan, "
        "maar wij kunnen uw document morgen verder bekijken.\n\n"
        "Met vriendelijke groet,\n"
        "Jan de Vries\n"
    ),
    message_id: str = "<msg-1@partner.example>",
    in_reply_to: str = "",
    references: str = "",
    date_dt: datetime | None = None,
    auth_results: str = "",
    rspamd_result: str = "",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = to_hdr
    if cc_hdr:
        msg["Cc"] = cc_hdr
    msg["Subject"] = subject
    msg["Message-ID"] = message_id
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
    if references:
        msg["References"] = references
    dt = date_dt or datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    msg["Date"] = format_datetime(dt)
    if auth_results:
        msg["Authentication-Results"] = auth_results
    if rspamd_result:
        msg["X-Spamd-Result"] = rspamd_result
    msg.set_content(body)
    return msg.as_bytes()


class _FakeReadOnlyConn:
    """Strict read-only IMAP conn mock: asserts zero write commands and BODY.PEEK[] only."""

    def __init__(self, folders: dict[str, dict]):
        # folders: {name: {"flags": str, "uidvalidity": int, "messages": {uid: bytes}}}
        self.folders = folders
        self.selected: str | None = None
        self.calls: list[tuple] = []
        self.seen_uids: set[tuple[str, int]] = set()

    def list(self):
        self.calls.append(("LIST",))
        rows = []
        for name, meta in self.folders.items():
            flags = meta.get("flags", r"\HasNoChildren")
            rows.append(f'({flags}) "/" "{name}"'.encode("utf-8"))
        return "OK", rows

    def uid(self, command: str, *args):
        cmd_up = command.upper()
        self.calls.append(("UID", cmd_up, args))
        if cmd_up in ("STORE", "COPY", "MOVE", "EXPUNGE"):
            raise AssertionError(f"forbidden write IMAP command: UID {cmd_up}")
        assert self.selected is not None, "UID command before SELECT/EXAMINE"
        meta = self.folders[self.selected]
        if cmd_up == "SEARCH":
            uids = sorted(meta["messages"].keys())
            return "OK", [" ".join(str(u) for u in uids).encode("ascii")]
        if cmd_up == "FETCH":
            uid = int(args[0])
            spec = str(args[1]).upper()
            if "BODY.PEEK[]" not in spec:
                raise AssertionError(f"non-PEEK fetch would set \\Seen: {spec}")
            raw = meta["messages"][uid]
            return "OK", [(f"{uid} (BODY[] {{{len(raw)}}})".encode("ascii"), raw), b")"]
        raise AssertionError(f"unexpected UID command: {cmd_up}")


class _FakeReadOnlyBox:
    """Strict read-only Mailbox wrapper verifying EXAMINE (`readonly=True`) + BODY.PEEK[]."""

    def __init__(self, folders: dict[str, dict]):
        self.conn = _FakeReadOnlyConn(folders)
        self.selected: str | None = None
        self.select_calls: list[tuple[str, bool]] = []
        self.fetch_calls: list[tuple[str, int]] = []
        self.closed = False

    def select(self, folder: str, readonly: bool = False) -> int:
        self.select_calls.append((folder, readonly))
        if not readonly:
            raise AssertionError(f"writable SELECT forbidden during backfill: {folder}")
        if folder not in self.conn.folders:
            raise RuntimeError(f"unknown folder: {folder}")
        self.selected = folder
        self.conn.selected = folder
        return int(self.conn.folders[folder]["uidvalidity"])

    def fetch_raw(self, uid: int) -> bytes:
        assert self.selected is not None
        self.fetch_calls.append((self.selected, uid))
        typ, data = self.conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
        assert typ == "OK"
        return data[0][1]

    def close(self) -> None:
        self.closed = True


class _InMemoryStateStore:
    """In-memory stand-in for checkpoint DB (`profile_backfill_state`) used in unit tests."""

    def __init__(self):
        self.db = object()
        self.rows: dict[tuple[str, str, str], dict] = {}


class BackfillUnitTests(unittest.TestCase):
    def test_select_backfill_folders_filters_noselect_and_forbidden(self):
        listed = [
            (r"\HasNoChildren", "INBOX"),
            (r"\Noselect \HasChildren", "Archive"),
            (r"\HasNoChildren", "Archive/2025"),
            (r"\HasNoChildren", "Archief/Facturen"),
            (r"\HasNoChildren \Sent", "Sent"),
            (r"\HasNoChildren", "Verzonden items"),
            (r"\HasNoChildren \Trash", "Trash"),
            (r"\HasNoChildren \Junk", "Junk"),
            (r"\HasNoChildren", "Spam"),
            (r"\HasNoChildren", "Deleted Items"),
            (r"\HasNoChildren", "Prullenbak"),
            (r"\HasNoChildren", "Archive/Trash"),
            (r"\HasNoChildren", "INBOX/Junk"),
            (r"\HasNoChildren", "Drafts"),
            (r"\HasNoChildren", "AI Reviewed"),
        ]
        selected = backfill.select_backfill_folders(listed)
        self.assertEqual(
            selected,
            ["Sent", "Verzonden items", "INBOX", "Archief/Facturen", "Archive/2025"],
        )
        for forbidden in ("Trash", "Junk", "Spam", "Deleted Items", "Prullenbak", "Archive/Trash", "INBOX/Junk"):
            self.assertNotIn(forbidden, selected)
        self.assertNotIn("Archive", selected)  # \Noselect skipped
        self.assertNotIn("Drafts", selected)
        self.assertNotIn("AI Reviewed", selected)

    def test_backfill_mailbox_hard_refuses_trash_junk_spam(self):
        box = _FakeReadOnlyBox({"INBOX": {"uidvalidity": 1, "messages": {}}})
        store = _InMemoryStateStore()
        for bad in (["Trash"], ["Junk"], ["INBOX", "Spam"], ["Deleted Items"], ["Prullenbak"]):
            with self.assertRaises(ValueError):
                backfill.backfill_mailbox(store, box, mailbox=MB_A, folders=bad)
        self.assertEqual(box.select_calls, [])
        self.assertEqual(box.conn.calls, [])

    def test_should_skip_inbound_dmarc_fail_and_rspamd_threshold(self):
        dmarc_fail_raw = _make_raw_mail(
            from_hdr="Spoof <spoof@partner.example>",
            auth_results="mx.example.org; dkim=fail; spf=fail; dmarc=fail header.from=partner.example",
        )
        msg_df = features.parse_message(dmarc_fail_raw)
        self.assertEqual(
            backfill.should_skip_inbound(msg_df, authserv_id="mx.example.org"),
            (True, "dmarc_fail"),
        )
        # Even without explicit authserv_id, top Authentication-Results dmarc=fail is caught.
        self.assertEqual(
            backfill.should_skip_inbound(msg_df, authserv_id=""),
            (True, "dmarc_fail"),
        )
        quoted_fail = features.parse_message(_make_raw_mail(
            from_hdr="Spoof <spoof@partner.example>",
            auth_results='strato.com; dmarc/1=fail header.from="partner.example"',
        ))
        self.assertEqual(backfill.should_skip_inbound(quoted_fail, authserv_id=""), (True, "dmarc_fail"))
        for benign_ar in (
            'mx.example.org; spf=pass smtp.mailfrom="; dmarc=fail"',
            'mx.example.org (comment; dmarc=fail); dmarc=pass header.from="partner.example"',
        ):
            with self.subTest(benign_ar=benign_ar):
                msg_ok = features.parse_message(_make_raw_mail(
                    from_hdr="Partner <info@partner.example>",
                    auth_results=benign_ar,
                ))
                self.assertEqual(backfill.should_skip_inbound(msg_ok, authserv_id=""), (False, ""))

        # Rspamd >= 8.0 skipped; 7.99 allowed
        spam_raw = _make_raw_mail(
            from_hdr="Spammer <spam@bad.example>",
            auth_results="mx.example.org; dmarc=pass",
            rspamd_result="default: False [8.00 / 15.00]; BAYES_SPAM(4.00);",
        )
        skip_spam, reason_spam = backfill.should_skip_inbound(
            features.parse_message(spam_raw), authserv_id="mx.example.org"
        )
        self.assertTrue(skip_spam)
        self.assertTrue(reason_spam.startswith("rspamd_score:"))

        clean_raw = _make_raw_mail(
            from_hdr="Dr. Jan de Vries <jan@partner.example>",
            auth_results="mx.example.org; spf=pass; dkim=pass; dmarc=pass",
            rspamd_result="default: False [7.99 / 15.00]; BAYES_HAM(-2.00);",
        )
        self.assertEqual(
            backfill.should_skip_inbound(
                features.parse_message(clean_raw), authserv_id="mx.example.org"
            ),
            (False, ""),
        )

    def test_process_backfill_message_anti_poisoning_and_sent_user_root(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        cutoff = now - timedelta(days=90)
        store = mock.MagicMock()
        store.db = None

        # 1. Poisoned inbound (dmarc=fail) makes ZERO conversation writes
        bad_raw = _make_raw_mail(
            from_hdr="CEO <ceo@partner.example>",
            auth_results="mx.example.org; dmarc=fail",
            date_dt=now - timedelta(days=2),
        )
        with (
            mock.patch.object(backfill.conversation, "record_contact_display_name") as m_dn,
            mock.patch.object(backfill.conversation, "check_and_update_sender_style") as m_style,
            mock.patch.object(backfill.conversation, "record_thread_turn") as m_thread,
        ):
            res = backfill.process_backfill_message(
                store, bad_raw, mailbox=MB_A, folder="INBOX", is_sent=False,
                msg_date=None, thread_cutoff=cutoff, authserv_id="mx.example.org",
            )
            self.assertEqual(res["status"], "skipped")
            self.assertEqual(res["reason"], "dmarc_fail")
            m_dn.assert_not_called()
            m_style.assert_not_called()
            m_thread.assert_not_called()

        # 2. Sent root message -> initiated_by='user_sent', no inbound display/style writes
        sent_root_raw = _make_raw_mail(
            from_hdr=f"Alice <{MB_A}>",
            to_hdr="Jan de Vries <jan@partner.example>",
            cc_hdr="finance@partner.example",
            subject="Contract renewal",
            message_id="<sent-root-1@example.org>",
            date_dt=now - timedelta(days=5),
        )
        with (
            mock.patch.object(backfill.conversation, "record_contact_display_name") as m_dn,
            mock.patch.object(backfill.conversation, "check_and_update_sender_style") as m_style,
            mock.patch.object(backfill.conversation, "record_thread_turn") as m_thread,
        ):
            res = backfill.process_backfill_message(
                store, sent_root_raw, mailbox=MB_A, folder="Sent", is_sent=True,
                msg_date=None, thread_cutoff=cutoff,
            )
            self.assertEqual(res["status"], "processed")
            self.assertTrue(res["updated_thread"])
            self.assertFalse(res["updated_display"])
            self.assertFalse(res["updated_style"])
            m_dn.assert_not_called()
            m_style.assert_not_called()
            m_thread.assert_called_once()
            kwargs = m_thread.call_args.kwargs
            self.assertEqual(kwargs["initiated_by"], "user_sent")
            self.assertEqual(kwargs["from_addr"], "jan@partner.example")
            self.assertEqual(kwargs["cc_addrs"], ["finance@partner.example"])

        # 3. Sent reply (In-Reply-To present) -> initiated_by='external'
        sent_reply_raw = _make_raw_mail(
            from_hdr=f"Alice <{MB_A}>",
            to_hdr="jan@partner.example",
            subject="Re: External pitch",
            message_id="<sent-reply-2@example.org>",
            in_reply_to="<ext-root-1@partner.example>",
            references="<ext-root-1@partner.example>",
            date_dt=now - timedelta(days=3),
        )
        with mock.patch.object(backfill.conversation, "record_thread_turn") as m_thread:
            res = backfill.process_backfill_message(
                store, sent_reply_raw, mailbox=MB_A, folder="Sent", is_sent=True,
                msg_date=None, thread_cutoff=cutoff,
            )
            self.assertEqual(res["status"], "processed")
            self.assertEqual(m_thread.call_args.kwargs["initiated_by"], "external")

        # 4. Malformed/empty bytes never raise
        res_empty = backfill.process_backfill_message(
            store, b"", mailbox=MB_A, folder="INBOX", is_sent=False,
            msg_date=None, thread_cutoff=cutoff,
        )
        self.assertEqual(res_empty["status"], "skipped")
        self.assertEqual(res_empty["reason"], "empty_message")

    def test_resumable_chunking_readonly_peek_and_uidvalidity_reset(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        msgs = {
            uid: _make_raw_mail(
                from_hdr=f"Sender {uid} <s{uid}@partner.example>",
                message_id=f"<m-{uid}@partner.example>",
                date_dt=now - timedelta(days=10),
                auth_results="mx.example.org; dmarc=pass",
            )
            for uid in (101, 102, 103, 104, 105)
        }
        box = _FakeReadOnlyBox({
            "INBOX": {"uidvalidity": 77, "messages": msgs},
            "Trash": {"uidvalidity": 99, "messages": {999: b"From: x@y.example\r\n\r\nhi"}},
        })
        state_store = _InMemoryStateStore()

        def fake_get(db, mailbox, folder, version=backfill.BACKFILL_VERSION):
            return state_store.rows.get((mailbox.lower(), folder, version))

        def fake_upsert(
            db, *, mailbox, folder, uidvalidity, last_uid, target_days,
            processed_delta, skipped_delta, status, last_error=None,
            version=backfill.BACKFILL_VERSION, reset_counts=False,
        ):
            key = (mailbox.lower(), folder, version)
            prev = state_store.rows.get(key)
            if prev is None or reset_counts:
                proc_n = processed_delta
                skip_n = skipped_delta
            else:
                proc_n = prev["processed_n"] + processed_delta
                skip_n = prev["skipped_n"] + skipped_delta
            state_store.rows[key] = {
                "mailbox": mailbox.lower(),
                "folder": folder,
                "backfill_version": version,
                "uidvalidity": uidvalidity,
                "last_uid": last_uid,
                "target_days": target_days,
                "processed_n": proc_n,
                "skipped_n": skip_n,
                "status": status,
                "last_error": last_error,
            }

        with (
            mock.patch.object(backfill, "get_backfill_state", side_effect=fake_get),
            mock.patch.object(backfill, "upsert_backfill_state", side_effect=fake_upsert),
            mock.patch.object(backfill.conversation, "record_contact_display_name"),
            mock.patch.object(backfill.conversation, "check_and_update_sender_style"),
            mock.patch.object(backfill.conversation, "record_thread_turn"),
        ):
            # Chunk 1: processes 101, 102 -> status='running'
            r1 = backfill.backfill_mailbox(
                state_store, box, mailbox=MB_A, max_messages=2, rate_limit=0,
                authserv_id="mx.example.org", now=now,
            )
            self.assertTrue(r1["budget_exhausted"])
            self.assertFalse(r1["all_complete"])
            self.assertEqual(r1["processed"], 2)
            st1 = state_store.rows[(MB_A, "INBOX", backfill.BACKFILL_VERSION)]
            self.assertEqual((st1["last_uid"], st1["status"], st1["processed_n"]), (102, "running", 2))

            # Chunk 2: resumes at >102 -> 103, 104
            r2 = backfill.backfill_mailbox(
                state_store, box, mailbox=MB_A, max_messages=2, rate_limit=0,
                authserv_id="mx.example.org", now=now,
            )
            self.assertTrue(r2["budget_exhausted"])
            st2 = state_store.rows[(MB_A, "INBOX", backfill.BACKFILL_VERSION)]
            self.assertEqual((st2["last_uid"], st2["status"], st2["processed_n"]), (104, "running", 4))

            # Chunk 3: resumes at >104 -> 105 -> status='complete'
            r3 = backfill.backfill_mailbox(
                state_store, box, mailbox=MB_A, max_messages=2, rate_limit=0,
                authserv_id="mx.example.org", now=now,
            )
            self.assertFalse(r3["budget_exhausted"])
            self.assertTrue(r3["all_complete"])
            st3 = state_store.rows[(MB_A, "INBOX", backfill.BACKFILL_VERSION)]
            self.assertEqual((st3["last_uid"], st3["status"], st3["processed_n"]), (105, "complete", 5))

            # Chunk 4: already complete with same UIDVALIDITY -> 0 fetches!
            fetches_before = len(box.fetch_calls)
            r4 = backfill.backfill_mailbox(
                state_store, box, mailbox=MB_A, max_messages=10, rate_limit=0,
                authserv_id="mx.example.org", now=now,
            )
            self.assertTrue(r4["all_complete"])
            self.assertEqual(r4["fetched"], 0)
            self.assertEqual(len(box.fetch_calls), fetches_before)

            # UIDVALIDITY changes (77 -> 88) with new UIDs 1, 2 -> resets last_uid=0 and processes new space!
            box.conn.folders["INBOX"] = {
                "uidvalidity": 88,
                "messages": {
                    1: _make_raw_mail(from_hdr="New A <a@partner.example>", message_id="<n1@partner.example>", date_dt=now),
                    2: _make_raw_mail(from_hdr="New B <b@partner.example>", message_id="<n2@partner.example>", date_dt=now),
                },
            }
            r5 = backfill.backfill_mailbox(
                state_store, box, mailbox=MB_A, max_messages=10, rate_limit=0,
                authserv_id="mx.example.org", now=now,
            )
            self.assertTrue(r5["all_complete"])
            self.assertEqual(r5["processed"], 2)
            st5 = state_store.rows[(MB_A, "INBOX", backfill.BACKFILL_VERSION)]
            self.assertEqual((st5["uidvalidity"], st5["last_uid"], st5["processed_n"], st5["status"]), (88, 2, 2, "complete"))

        # Verify strict read-only invariants across the entire run
        self.assertTrue(all(ro is True for _folder, ro in box.select_calls))
        self.assertTrue(all(folder != "Trash" for folder, _ro in box.select_calls))
        self.assertEqual(box.fetch_calls, [
            ("INBOX", 101), ("INBOX", 102), ("INBOX", 103), ("INBOX", 104), ("INBOX", 105),
            ("INBOX", 1), ("INBOX", 2),
        ])

    def test_cli_quiet_fast_zero_imap_exit_and_force(self):
        fake_conn = mock.MagicMock()
        imap_opened = []

        def fake_open_imap(settings):
            imap_opened.append(settings)
            return _FakeReadOnlyBox({"INBOX": {"uidvalidity": 1, "messages": {}}})

        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with (
            mock.patch.object(backfill, "is_mailbox_backfill_complete", return_value=True),
            redirect_stdout(buf_out),
            redirect_stderr(buf_err),
        ):
            rc = backfill_cli.main(
                ["--mailbox", MB_A, "--quiet"],
                resolve_dsn_fn=lambda _env: "postgresql://test/db",
                connect_pg=lambda _dsn: fake_conn,
                open_imap=fake_open_imap,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(buf_out.getvalue(), "")
        self.assertEqual(buf_err.getvalue(), "")
        self.assertEqual(imap_opened, [])
        fake_conn.close.assert_called_once()

        # With --force, bypasses fast exit and opens IMAP cleanly
        fake_conn2 = mock.MagicMock()
        buf_out2 = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"DOKIMASIA_ALICE_KEY": "test-app-secret"}, clear=False),
            mock.patch.object(backfill, "is_mailbox_backfill_complete", return_value=True),
            mock.patch.object(backfill, "backfill_mailbox", return_value={
                "mailbox": MB_A, "folders": ["INBOX"], "processed": 0, "skipped": 0,
                "fetched": 0, "completed_folders": ["INBOX"], "partial_folders": [],
                "failed_folders": [], "budget_exhausted": False, "all_complete": True,
                "elapsed_seconds": 0.01,
            }) as m_run,
            redirect_stdout(buf_out2),
        ):
            rc2 = backfill_cli.main(
                ["--mailbox", MB_A, "--imap-host", "imap.example.org", "--force", "--quiet"],
                resolve_dsn_fn=lambda _env: "postgresql://test/db",
                connect_pg=lambda _dsn: fake_conn2,
                open_imap=fake_open_imap,
            )
        self.assertEqual(rc2, 0)
        self.assertEqual(len(imap_opened), 1)
        m_run.assert_called_once()
        self.assertEqual(buf_out2.getvalue(), "")

        # Missing DSN returns exit code 2 without touching DB/IMAP
        buf_err3 = io.StringIO()
        with redirect_stderr(buf_err3):
            rc3 = backfill_cli.main(
                ["--mailbox", MB_A, "--quiet"],
                resolve_dsn_fn=lambda _env: "",
                connect_pg=lambda _dsn: (_ for _ in ()).throw(AssertionError("should not connect")),
                open_imap=fake_open_imap,
            )
        self.assertEqual(rc3, 2)
        self.assertIn("DOKIMASIA_DSN", buf_err3.getvalue())

    def test_select_backfill_folders_uses_all_mail_only_without_dedicated_archive(self):
        gmail_listed = [
            (r"\Noselect \HasChildren", "[Gmail]"),
            (r"\HasNoChildren", "INBOX"),
            (r"\HasNoChildren \Sent", "[Gmail]/Verzonden berichten"),
            (r"\HasNoChildren \All", "[Gmail]/Alle berichten"),
            (r"\HasNoChildren \Drafts", "[Gmail]/Concepten"),
            (r"\HasNoChildren \Junk", "[Gmail]/Spam"),
            (r"\HasNoChildren \Trash", "[Gmail]/Prullenbak"),
        ]
        self.assertEqual(
            backfill.select_backfill_folders(gmail_listed),
            ["[Gmail]/Verzonden berichten", "INBOX", "[Gmail]/Alle berichten"],
        )
        # When dedicated \Archive exists, \All is NOT included in backfill folders.
        mixed_listed = gmail_listed + [(r"\HasNoChildren \Archive", "Archive")]
        self.assertEqual(
            backfill.select_backfill_folders(mixed_listed),
            ["[Gmail]/Verzonden berichten", "INBOX", "Archive"],
        )

    def test_gmail_all_mail_backfill_skips_drafts_duplicates_self_sent_and_flagged(self):
        class _GmailAllConn(_FakeReadOnlyConn):
            def uid(self, command: str, *args):
                if command.upper() == "SEARCH" and "DRAFT" in args:
                    draft_uids = meta_drafts = self.folders[self.selected].get("draft_uids", [])
                    return "OK", [" ".join(str(u) for u in meta_drafts).encode("ascii")]
                return super().uid(command, *args)

        sent_mail = _make_raw_mail(
            from_hdr="alice@gmail.com",
            to_hdr="partner@partner.example",
            message_id="<sent-dup@gmail.com>",
        )
        self_sent_extra = _make_raw_mail(
            from_hdr="alice@gmail.com",
            to_hdr="other@partner.example",
            message_id="<self-in-all@gmail.com>",
        )
        draft_mail = _make_raw_mail(
            from_hdr="partner@partner.example",
            message_id="<draft-in-all@partner.example>",
        )
        flagged_quarantine_mail = _make_raw_mail(
            from_hdr="phisher@evil.example",
            message_id="<phish-in-quarantine@evil.example>",
            auth_results="mx.google.com; dmarc=pass",
        )
        clean_archived_mail = _make_raw_mail(
            from_hdr="Jan de Vries <jan@partner.example>",
            to_hdr="alice@gmail.com",
            message_id="<clean-archived@partner.example>",
            auth_results="mx.google.com; dmarc=pass",
        )

        folders = {
            "[Gmail]/Sent Mail": {
                "flags": r"\HasNoChildren \Sent",
                "uidvalidity": 10,
                "messages": {1: sent_mail},
            },
            "INBOX": {
                "flags": r"\HasNoChildren",
                "uidvalidity": 11,
                "messages": {},
            },
            "[Gmail]/All Mail": {
                "flags": r"\HasNoChildren \All",
                "uidvalidity": 12,
                "draft_uids": [202],
                "messages": {
                    201: sent_mail,               # duplicate of Sent -> skipped
                    202: draft_mail,              # \Draft -> skipped before fetch
                    203: self_sent_extra,         # From == mailbox -> skipped
                    204: flagged_quarantine_mail, # blocked by ledger -> skipped
                    205: clean_archived_mail,     # clean historical inbound -> processed!
                },
            },
        }
        box = _FakeReadOnlyBox(folders)
        box.conn = _GmailAllConn(folders)
        store = _InMemoryStateStore()

        processed_mids: list[str] = []
        orig_proc = backfill.process_backfill_message

        def _capture_proc(*args, **kwargs):
            res = orig_proc(*args, **kwargs)
            if res.get("status") == "processed":
                processed_mids.append(res.get("message_id", ""))
            return res

        with (
            mock.patch.object(
                backfill, "_load_flagged_mail_mids", return_value={"<phish-in-quarantine@evil.example>"}
            ),
            mock.patch.object(backfill, "process_backfill_message", side_effect=_capture_proc),
            mock.patch.object(backfill, "get_backfill_state", return_value=None),
            mock.patch.object(backfill, "upsert_backfill_state"),
        ):
            summary = backfill.backfill_mailbox(store, box, mailbox="alice@gmail.com")

        self.assertEqual(summary["folders"], ["[Gmail]/Sent Mail", "INBOX", "[Gmail]/All Mail"])
        self.assertEqual(processed_mids, ["<sent-dup@gmail.com>", "<clean-archived@partner.example>"])
        # Draft uid 202 was never fetched at all
        self.assertNotIn(("[Gmail]/All Mail", 202), box.fetch_calls)


if __name__ == "__main__":
    unittest.main()
