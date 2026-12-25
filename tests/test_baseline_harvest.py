"""Synthetic-IMAP tests for the Fase B1 header-only baseline harvest.

scripts/baseline_harvest.py is driven through a FakeConn that answers with the same response
shapes imaplib produces (LIST lines, SELECT untagged responses, UID SEARCH/UID FETCH replies,
RFC2047-encoded and folded headers) — no sockets anywhere. The privacy guard has two layers:
an AST walk over the module source (no body fetch, no server-mutation op, RFC822 always
followed by .SIZE) and a runtime check that no full subject and no canary body/header text
ever reaches a SQL parameter. The DB-backed class at the bottom follows the suite's
convention (per-class t_<uuid> schema; skips loudly when DOKIMASIA_DSN is not set).

CLOCK: every expectation here is built for TODAY (2026-11-14) and its 12-month window, and
the harvest is always given that date explicitly (`today=TODAY`, the same seam the CLI reads
once per mailbox). Nothing in this file may read the wall clock — run it with `frozen_clock()`
at any other date and it must stay green, which is how the midnight "date bomb" was retired.
"""
import ast
import datetime as dt
import hashlib
import importlib.util
import io
import contextlib
import os
import pathlib
import re
import tempfile
import unittest
import uuid
from unittest import mock

import imaplib
import psycopg2
import psycopg2.extensions

_HERE = pathlib.Path(__file__).resolve().parent
_MODULE_PATH = _HERE.parent / "scripts" / "baseline_harvest.py"
_SPEC = importlib.util.spec_from_file_location("baseline_harvest", _MODULE_PATH)
MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(MODULE)

TODAY = dt.date(2026, 11, 14)
WINDOW = MODULE.months_back(12, TODAY)                    # 2025-11-14, the measured window
MID_47 = "<factuur-47@abn-amro.example.nl>"
MID_REPLY = "<reply-1@example.com>"
SUBJECT_47 = "Uw factuur 2026éé nr. 47 (herhaald)"   # RFC2047: fold-whitespace inside the
ROBIN = "robin@example.com"                             # encoded words is discarded per RFC 2047
UV_INBOX, UV_SENT, UV_SUB = 1741996007, 1741996009, 1741996029


class _ClockModule:
    """Stands in for the module's `import datetime as dt`: `date` is the frozen one, every
    other attribute (datetime, timedelta, timezone) passes through untouched."""

    def __init__(self, date_cls):
        self.date = date_cls

    def __getattr__(self, name):
        return getattr(dt, name)


def frozen_clock(day):
    """Pin the harvester's ONE clock read (`months_back`'s default `today`) to `day`.

    Every fixture in this file is built for TODAY; this makes that pinning verifiable by
    running the suite with a totally different wall clock (see the module docstring) instead
    of trusting that no assertion secretly reads `date.today()`.
    """
    fixed = type("FixedDate", (dt.date,), {"today": classmethod(lambda cls: day)})
    return mock.patch.object(MODULE, "dt", _ClockModule(fixed))


def raw(*lines: str) -> bytes:
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def msg_47() -> bytes:                                    # RFC2047, folded over two lines
    return raw(
        "From: ABN AMRO <info@abn-amro.example.nl>",
        "To: Robin <robin@example.com>",
        "Subject: =?utf-8?Q?Uw_factuur_2026?=",
        " =?utf-8?Q?=C3=A9=C3=A9_nr=2E_47?= (herhaald)",
        "Date: Fri, 01 May 2026 10:00:00 +0200",
        f"Message-ID: {MID_47}",
        'Content-Type: multipart/mixed; boundary="xyz"; name="KANAARIE-BIJLAGE.pdf"',
        "X-Not-Fetched-Canary: KANAARIE-BODY-geheim",     # must never reach any SQL parameter
    )


def msg_reply() -> bytes:                                 # plain folded headers + References
    return raw(
        "From: Robin <robin@example.com>",
        "To: ABN AMRO <info@abn-amro.example.nl>,",
        "  Partner <partner@example.com>",
        f"Subject: Re: {SUBJECT_47}",
        "Date: Sat, 02 May 2026 09:30:00 +0200",
        "In-Reply-To: <parent-0@x>",
        f"References: <parent-0@x> {MID_47}",
        f"Message-ID: {MID_REPLY}",
    )


def msg_no_mid() -> bytes:
    return raw(
        "From: CBR <verzend@cbr.example.nl>",
        "To: robin@example.com",
        "Subject: Uitslag praktijkexamen B1",
        "Date: Sun, 03 May 2026 14:12:00 +0200",
    )


def msg_old() -> bytes:                                   # the import case: recent UID, 2020 Date
    return raw(
        "From: Oud Netje <oud@kpnmail.example.nl>",
        "To: robin@example.com",
        "Subject: Archief 2020",
        "Date: Wed, 01 Jan 2020 12:00:00 +0100",
        "Message-ID: <ancient-1@kpnmail.example.nl>",
    )


def msg_nodate() -> bytes:                                # List-Id present, no Date header
    return raw(
        "From: Lijst <list@demo.example.org>",
        "To: robin@example.com",
        "Subject: Demo lijst loop 12",
        "List-Id: <demo.demo.example.org>",
        "Message-ID: <nodate-1@demo.example.org>",
    )


def msg_sent() -> bytes:
    return raw(
        "From: Robin <robin@example.com>",
        "To: ABN AMRO <info@abn-amro.example.nl>",
        "Cc: partner@example.com",
        f"Subject: Re: {SUBJECT_47}",
        "Date: Tue, 05 May 2026 17:45:00 +0200",
        "Message-ID: <sent-1@example.com>",
    )


class FakeFolder:
    def __init__(self, name: str, uidvalidity: int, items: dict[int, tuple[bytes, int]]):
        self.name = name
        self.uidvalidity = uidvalidity
        self.items = dict(items)                          # uid -> (raw header literal, size)


def standard_folders() -> dict[str, FakeFolder]:
    """1..5 in INBOX (an RFC2047 mail, a reply with References, a no-MID mail, a 2020-Date
    imported mail, a no-Date list mail); 101..103 in Sent (outbound + two copies of msg 47);
    one empty subfolder."""
    return {
        "INBOX": FakeFolder("INBOX", UV_INBOX, {
            1: (msg_47(), 2048),
            2: (msg_reply(), 1024),
            3: (msg_no_mid(), 512),
            4: (msg_old(), 256),
            5: (msg_nodate(), 128),
        }),
        "Sent": FakeFolder("Sent", UV_SENT, {
            101: (msg_sent(), 900),
            102: (msg_47(), 2048),                        # duplicate copy of INBOX uid 1
            103: (msg_47(), 2048),                        # and a second one, same folder
        }),
        "Archive/Sent_Archive": FakeFolder("Archive/Sent_Archive", UV_SUB, {}),
    }


class FakeConn:
    """The imaplib surface the harvest uses: list / select / close / logout / uid(SEARCH|FETCH).

    `window` is the day the harvester is expected to put in `UID SEARCH SINCE` — every
    expectation here comes from that fixed date, never from the wall clock.
    """

    def __init__(self, folders, fail_fetch_once: int = 0, window: dt.date = WINDOW):
        self.folders = folders
        self.window = window
        self.selected = None
        self.untagged_responses: dict[str, list[bytes]] = {}
        self.select_log: list[str] = []
        self.search_log: list[str] = []
        self.fetch_log: list[tuple[str, str]] = []
        self.fail_fetch_once = fail_fetch_once

    def list(self):
        lines = []
        for f in self.folders.values():
            name = f'"{f.name}"' if (" " in f.name or "/" in f.name) else f.name
            lines.append(f'(\\HasNoChildren \\UnMarked) "/" {name}'.encode())
        return ("OK", lines)

    def select(self, mailbox, readonly=False):
        assert readonly, "the harvest must never open a folder read-write"
        f = self.folders[str(mailbox).strip('"')]
        self.selected = f
        self.untagged_responses = {"UIDVALIDITY": [b"%d" % f.uidvalidity],
                                   "EXISTS": [b"%d" % len(f.items)]}
        self.select_log.append(f.name)
        return ("OK", [b"1"])

    def close(self):
        self.selected = None
        return ("OK", [b""])

    def logout(self):
        return ("BYE", [b""])

    def uid(self, command, *args):
        if command == "SEARCH":
            self.search_log.append(args[-1])
            assert args == (None, "SINCE", MODULE.imap_date(self.window)), args
            out = b" ".join(str(u).encode() for u in sorted(self.selected.items))
            return ("OK", [out])
        assert command == "FETCH", command
        self.fetch_log.append((args[0], args[1]))
        assert args[1] == MODULE.FETCH_ITEMS, f"fetch spec changed: {args[1]!r}"
        if self.fail_fetch_once:
            self.fail_fetch_once -= 1
            raise imaplib.IMAP4.abort("socket EOF")
        data = []
        fields = " ".join(MODULE.HEADER_FIELDS)
        for token in args[0].split(","):
            uid = int(token)
            item = self.selected.items.get(uid)
            if item is None:                              # vanished between SEARCH and FETCH
                continue
            literal, size = item
            prefix = (f"{uid} (UID {uid} RFC822.SIZE {size} "
                      f"BODY[HEADER.FIELDS ({fields})] {{{len(literal)}}}").encode()
            data.append((prefix, literal))
            data.append(b")")
        return ("OK", data)


class FakeImapSource(MODULE.ImapSource):
    """ImapSource with start() faked: FakeConns instead of sockets."""

    def __init__(self, folders, conns=None, window: dt.date = WINDOW):
        super().__init__(host="fake.invalid", port=993, user=ROBIN, password="never-used")
        self.folders = folders
        self.conns = list(conns) if conns is not None else None
        self.window = window

    def start(self):
        if self.conn is not None:
            return
        if self.conns:
            self.conn = self.conns.pop(0)
        else:
            self.conn = FakeConn(self.folders, window=self.window)


class FakeWriter:
    """Records exactly what BaselineWriter would bind into SQL, with the upsert PK semantics."""

    def __init__(self):
        self.msg: dict[str, dict] = {}
        self.copies: dict[tuple, tuple] = {}          # (mailbox, folder, uv, uid) -> (mid, class)
        self.recips: dict[tuple, tuple] = {}          # (mid, addr, kind) -> stored row
        self.contact: dict[tuple, dict] = {}          # (mailbox, addr) -> raw counters
        self.mailboxes: dict[str, str] = {}
        self.cursors: dict[tuple[str, str], tuple[int, int]] = {}
        self.dom: dict[str, int] = {}
        self.bound_params: list = []

    def known_mids(self, mids):
        self.bound_params.append(list(mids))
        return set(mids) & set(self.msg)

    def copy_bucket_classes(self, mailbox, mids):
        """The buckets already credited in THIS mailbox, mirrored from the stored copies."""
        self.bound_params.append((mailbox, list(mids)))
        out: dict[str, set] = {}
        for (box, _folder, _uv, _uid), (_mid, folder_class) in self.copies.items():
            if box == mailbox and _mid in set(mids):
                out.setdefault(_mid, set()).add(MODULE.bucket_of(folder_class))
        return out

    def parent_threads(self, mids):
        self.bound_params.append(list(mids))
        return {m: self.msg[m]["thread"] for m in mids
                if m in self.msg and self.msg[m]["thread"]}

    def get_cursor(self, mailbox, folder):
        self.bound_params.append((mailbox, folder))
        return self.cursors.get((mailbox, folder))

    def copies_for_backfill(self, mailbox, only_classes=None):
        """The msg_copy-driven re-fetch plan, mirrored from the stored copies."""
        self.bound_params.append(("backfill-plan", mailbox, list(only_classes or ())))
        out = []
        for (box, folder, uv, uid), (mid, folder_class) in self.copies.items():
            if box != mailbox or (only_classes and folder_class not in only_classes):
                continue
            out.append({"mailbox": box, "folder": folder, "uidvalidity": uv, "uid": uid,
                        "mid": mid, "folder_class": folder_class})
        return sorted(out, key=lambda r: (r["folder"], r["uidvalidity"], r["uid"]))

    def write_recip_batch(self, rows, *, mailbox):
        self.bound_params.append(("recip-batch", len(rows)))
        self.bound_params.extend(tuple(row) for row in rows)
        new = 0
        for mid, addr, kind in rows:                   # mirror ON CONFLICT DO NOTHING
            if (mid, addr, kind) not in self.recips:
                self.recips[(mid, addr, kind)] = (mid, addr, kind)
                new += 1
        return new

    def reset_cursor(self, mailbox, folder):
        self.cursors[(mailbox, folder)] = (0, 0)

    def ensure_mailbox(self, addr, owner):
        self.bound_params.append((addr, owner))
        self.mailboxes[addr] = owner

    def write_batch(self, *, mailbox, folder, uidvalidity, last_uid, msgs, copies, contacts,
                    recips=()):
        self.bound_params.append(("batch", mailbox, folder, uidvalidity, last_uid))
        self.bound_params.extend(dict(row) for row in msgs)
        self.bound_params.extend(tuple(copy) for copy in copies)
        self.bound_params.extend(tuple(row) for row in recips)
        self.bound_params.extend({**dict(rec), "mailbox": mailbox}
                                 for rec in contacts.values())
        for row in msgs:
            old = self.msg.get(row["mid"])
            if old:                                    # mirror COALESCE(msg.direction, …)
                row = {**row, "direction": old.get("direction") or row["direction"]}
            self.msg[row["mid"]] = dict(row)
        for copy in copies:
            self.copies[(copy[0], copy[1], copy[2], copy[3])] = (copy[4], copy[5])
        for recip in recips:                           # mirror ON CONFLICT (mid, addr, kind)
            self.recips[(recip[0], recip[1], recip[2])] = (recip[0], recip[1], recip[2])
        for rec in contacts.values():
            # mirror the real upsert: per-(mailbox, addr) PK, fresh rows start at 0/None,
            # existing ones accumulate their own bucket — another mailbox never mutes them
            cur = self.contact.setdefault((mailbox, rec["addr"]), {
                "mailbox": mailbox, "addr": rec["addr"], "dom": None,
                "first_seen": None, "last_seen": None,
                "in_n": 0, "out_n": 0, "in_junk": 0, "in_trash": 0})
            for key in ("in_n", "out_n", "in_junk", "in_trash"):
                cur[key] = cur[key] + rec[key]
            cur["dom"] = cur["dom"] or rec["dom"]      # COALESCE(contact.dom, EXCLUDED.dom)
            if rec["first_seen"]:
                cur["first_seen"] = (rec["first_seen"] if cur["first_seen"] is None
                                     else min(cur["first_seen"], rec["first_seen"]))
            if rec["last_seen"]:
                cur["last_seen"] = (rec["last_seen"] if cur["last_seen"] is None
                                    else max(cur["last_seen"], rec["last_seen"]))
        old = self.cursors.get((mailbox, folder))
        self.cursors[(mailbox, folder)] = (uidvalidity,
                                           last_uid if not old else max(old[1], last_uid))

    def recompute_dom(self, *_args, **_kwargs):
        self.dom = {}
        for row in self.msg.values():
            if row["from_dom"]:
                self.dom[row["from_dom"]] = self.dom.get(row["from_dom"], 0) + 1
        return len(self.dom)

    def close(self):
        pass


# ===========================================================================
# pure helpers
# ===========================================================================
class PureHelpersTest(unittest.TestCase):
    def test_window_is_day_aligned_and_locale_free(self):
        self.assertEqual(MODULE.months_back(12, TODAY), dt.date(2025, 11, 14))
        self.assertEqual(MODULE.imap_date(dt.date(2025, 11, 14)), "14-Nov-2025")
        self.assertEqual(MODULE.months_back(12, dt.date(2026, 3, 31)), dt.date(2025, 3, 31))
        self.assertEqual(MODULE.months_back(12, dt.date(2024, 2, 29)), dt.date(2023, 2, 28))

    def test_subject_key_normalisation(self):
        self.assertEqual(MODULE.normalise_subject_key(f"Re: Re[2]: Fwd: {SUBJECT_47}!!!"),
                         "uw factuur éé nr herhaald")      # digits/punct gone, accents intact
        self.assertEqual(MODULE.normalise_subject_key("Re: FWD: verlengd"), "verlengd")
        self.assertEqual(MODULE.normalise_subject_key("Счёт 2026 на оплату"),
                         "счёт на оплату")                  # Cyrillic survives, digits not
        self.assertEqual(
            MODULE.normalise_subject_key(
                "Aansprakelijkheid werkgever veiligheidsrisico overwegingen"),
            "aansprakelijkheid werkgever veiligheidsrisico overwegingen")  # 4 tokens intact
        self.assertEqual(MODULE.normalise_subject_key("one two three four five six seven "
                                                      "eight"),
                         "one two three four five six")     # capped at 6 tokens
        self.assertEqual(MODULE.normalise_subject_key(""), "")
        self.assertEqual(MODULE.normalise_subject_key("12345 !@#"), "")

    def test_rfc2047_and_folded_headers_parse(self):
        header = MODULE.parse_headers(msg_47())
        self.assertEqual(header["subject"], SUBJECT_47)
        self.assertEqual(header["from_addr"], "info@abn-amro.example.nl")
        self.assertEqual(header["to"], ["robin@example.com"])
        self.assertEqual(header["message_id"], MID_47)
        self.assertIn("multipart/mixed", header["content_type"])   # has_attach hint (resolved)
        self.assertFalse(header["list_id"])
        self.assertEqual(header["date"].utcoffset(), dt.timedelta(0))   # stored as UTC
        self.assertEqual(header["date"].date(), dt.date(2026, 5, 1))
        sent = MODULE.parse_headers(msg_sent())
        self.assertEqual(sent["to"], ["info@abn-amro.example.nl"])
        self.assertEqual(sent["cc"], ["partner@example.com"])
        self.assertEqual(sent["subject"], f"Re: {SUBJECT_47}")

    def test_folded_recipient_list_and_thread_refs(self):
        header = MODULE.parse_headers(msg_reply())
        self.assertEqual(header["to"], ["info@abn-amro.example.nl", "partner@example.com"])
        self.assertEqual(header["refs"], ["<parent-0@x>", MID_47])  # In-Reply-To first
        self.assertEqual(MODULE.parse_headers(b"")["message_id"], "")
        self.assertFalse(MODULE.parse_headers(b"")["date_present"])

    def test_date_header_variants(self):
        when, present = MODULE.parse_date_header("Fri, 01 May 2026 10:00:00 +0200")
        self.assertTrue(present)
        self.assertEqual((when.date(), when.utcoffset()), (dt.date(2026, 5, 1), dt.timedelta(0)))
        when, present = MODULE.parse_date_header("Fri, 01 May 2026 10:00:00")   # naive
        self.assertTrue(present)
        self.assertEqual(when.utcoffset(), dt.timedelta(0))
        when, present = MODULE.parse_date_header("dat is geen datum")
        self.assertIsNone(when)
        self.assertTrue(present)                           # existed but unparseable
        self.assertEqual(MODULE.parse_date_header(""), (None, False))

    def test_missing_message_id_gets_a_stable_synthetic_id(self):
        key = MODULE.synthetic_mid(ROBIN, "INBOX", UV_INBOX, 3)
        self.assertEqual(key, MODULE.synthetic_mid(ROBIN, "INBOX", UV_INBOX, 3))
        self.assertNotEqual(key, MODULE.synthetic_mid(ROBIN, "INBOX", UV_INBOX, 4))
        self.assertEqual(len(key), 32)
        self.assertEqual(MODULE.mid_hash(MID_47),
                         hashlib.sha256(MID_47.encode()).hexdigest()[:32])

    def test_folder_direction(self):
        for name, want in (("INBOX", "i"), ("Junk", "i"), ("Archive/ProjectNL", "i"),
                           ("VVE/Gebreken Hout", "i"), ("Archive/Sweden_Archive", "i"),
                           ("Sent", "o"), ("Sent_Archive", "o"),
                           ("Archive/Sent_Archive", "o"), ("Verzonden items", "o")):
            self.assertEqual(MODULE.folder_direction(name), want, name)

    def test_folder_class_is_the_policy_bucket(self):
        # the seven real folders of the harvested baseline ...
        for name, want in (("INBOX", "inbox"), ("Sent", "sent"), ("Archive", "archive"),
                           ("Trash", "trash"), ("VVE", "other"), ("Junk", "junk"),
                           ("Drafts", "draft"),
                           # ... and Robin's spec, incl. subtree and variant spellings:
                           ("Spam", "junk"), ("Junk E-mail", "junk"), ("Junk/2026", "junk"),
                           ("Deleted Items", "trash"), ("Trash/2026", "trash"),
                           ("Concepten", "draft"), ("Archive/2024", "archive"),
                           ("Sent Items", "sent"), ("AI Reviewed", "other")):
            self.assertEqual(MODULE.folder_class(name), want, name)
        # direction follows the class, not a folder name: 'Archive/Sent_Archive' stays sent
        # (its received-mail sibling 'Archive/2025' stays archive), junk beats sent
        for name, want in (("Sent_Archive", "sent"), ("Archive/Sent_Archive", "sent"),
                           ("Archive/2025", "archive"), ("Sent/Junk-mapping", "junk")):
            self.assertEqual(MODULE.folder_class(name), want, name)
        for cls, want in (("sent", "o"), ("draft", "o"), ("junk", "i"), ("trash", "i"),
                          ("archive", "i"), ("inbox", "i"), ("other", "i")):
            self.assertEqual(MODULE.direction_of_class(cls), want, cls)

    def test_bucket_of_and_junk_trash_never_relation_buckets(self):
        # inbox/archive/other = in ('other' folders are genuine inbound); sent/draft = sent;
        # junk and trash pass through as their own, never-relation buckets
        for cls, want in (("inbox", "in"), ("archive", "in"), ("other", "in"),
                          ("sent", "sent"), ("draft", "sent"), ("junk", "junk"),
                          ("trash", "trash")):
            self.assertEqual(MODULE.bucket_of(cls), want, cls)

    def test_contact_buckets_are_message_scoped_per_mailbox(self):
        # one mid, one mailbox: each bucket credits exactly once, even with duplicate copies
        mid = MODULE.mid_hash("<dup@x>")
        when = dt.datetime(2026, 6, 1, 12, 0, tzinfo=dt.timezone.utc)
        base = {"mid": mid, "sent_at": when, "recipients": ["me@example.com"],
                "recips": [("me@example.com", "to")]}
        sender = "abn@abn.example.nl"
        for first, second, want in (
                # junk copy first, inbox copy later: BOTH buckets counted (the junk copy is
                # behavioural evidence, the inbox copy is the relation) — no double in_n
                ({"folder_class": "junk", "from_addr": sender},
                 {"folder_class": "inbox", "from_addr": sender},
                 (1, 0, 1, 0)),                       # in_n, out_n, in_junk, in_trash
                # a second inbox copy of the same mid adds nothing
                ({"folder_class": "inbox", "from_addr": sender},
                 {"folder_class": "inbox", "from_addr": sender},
                 (1, 0, 0, 0)),
                # the same mid seen ALSO in Sent (client duplicate of a received mail):
                # no outbound credit once an 'in' bucket exists
                ({"folder_class": "inbox", "from_addr": sender},
                 {"folder_class": "sent", "from_addr": "me@example.com",
                  "recipients": [sender], "recips": [(sender, "to")]},
                 (1, 0, 0, 0)),
                # trash twice: one in_trash, two folder copies
                ({"folder_class": "trash", "from_addr": sender},
                 {"folder_class": "trash", "from_addr": sender},
                 (0, 0, 0, 1))):
            deltas = MODULE.contact_deltas([dict(base, **first), dict(base, **second)], {})
            rec = deltas[sender]
            self.assertEqual((rec["in_n"], rec["out_n"], rec["in_junk"], rec["in_trash"]),
                             want, (first["folder_class"], second["folder_class"]))

    def test_contact_deltas_per_mailbox_isolation(self):
        # THE defect this port fixes: the same address meeting two mailboxes yields two
        # independent delta sets; the recipient mailbox's first-contact sighting survives
        mid = MODULE.mid_hash("<family-1@example.com>")
        when = dt.datetime(2026, 6, 2, 10, 0, tzinfo=dt.timezone.utc)
        robin_copy = {"mid": mid, "sent_at": when, "from_addr": ROBIN,
                      "recipients": ["partner@example.com"],
                      "recips": [("partner@example.com", "to")],
                      "folder_class": "sent"}
        partner_copy = {"mid": mid, "sent_at": when, "from_addr": ROBIN,
                        "recipients": ["partner@example.com"],
                        "recips": [("partner@example.com", "to")],
                        "folder_class": "inbox"}
        # robin's own mailbox: the copy sits in Sent -> an outbound credit for partner
        # (harvest-only, from the fetched headers), a 0/0 row for herself
        robin = MODULE.contact_deltas([robin_copy], {})
        self.assertEqual((robin[ROBIN]["in_n"], robin[ROBIN]["out_n"]), (0, 0))
        self.assertEqual(robin["partner@example.com"]["out_n"], 1)
        partner = MODULE.contact_deltas([partner_copy], {})
        # partner's container credits the SENDER: first contact from robin, in HER mailbox —
        # under the old global-keying this sighting was muted by 'mid already known'
        self.assertEqual(partner["robin@example.com"]["in_n"], 1)
        self.assertEqual(partner["partner@example.com"]["in_n"], 0)
        # the buckets are independent per mailbox: a replay into the credited state is a no-op
        again = MODULE.contact_deltas([partner_copy], {mid: {"in"}})
        self.assertEqual(again, {})

    def test_list_response_parsing(self):
        lines = [b'(\\HasNoChildren \\UnMarked) "/" "AI Reviewed"',
                 b'(\\HasChildren) "/" VVE',
                 b'(\\HasNoChildren) "/" "VVE/Gebreken Hout"',
                 b'(\\NoInferiors \\Sent) "/" Sent',
                 b'']
        self.assertEqual(MODULE.parse_list_response(lines),
                         ["AI Reviewed", "VVE", "VVE/Gebreken Hout", "Sent"])

    def test_fetch_response_parsing(self):
        fields = " ".join(MODULE.HEADER_FIELDS)
        prefix = f"7 (UID 7 RFC822.SIZE 222 BODY[HEADER.FIELDS ({fields})] {{12}}".encode()
        data = [(prefix, b"Subject: x\r\n"), b")", (prefix, b"Subject: y\r\n"), b")"]
        entries = MODULE.parse_fetch_response(data)
        self.assertEqual([e["uid"] for e in entries], [7, 7])
        self.assertEqual(entries[0]["size"], 222)
        self.assertEqual(entries[0]["headers"], b"Subject: x\r\n")

    def test_batching(self):
        self.assertEqual(MODULE.batch_uids(list(range(1, 251))),
                         [list(range(1, 101)), list(range(101, 201)), list(range(201, 251))])


# ===========================================================================
# Fase B3: recipients of every copy, stored plaintext in msg_recip
# ===========================================================================
class RecipientParsingTest(unittest.TestCase):
    """`parse_recipient_values` — raw header values -> (bare addresses, skipped count).
    Plaintext addresses are DELIBERATE (owner-approved): lowercased, display names dropped,
    quoted local parts kept whole; a skipped entry is a header entry with no usable address."""

    def test_single_and_folding(self):
        self.assertEqual(MODULE.parse_recipient_values(["robin@example.com"]), (["robin@example.com"], 0))
        self.assertEqual(MODULE.parse_recipient_values(
            ["ABN AMRO <info@abn-amro.example.nl>, Partner <partner@example.com>"]),
            (["info@abn-amro.example.nl", "partner@example.com"], 0))

    def test_display_names_with_commas_stay_one_address(self):
        addrs, skipped = MODULE.parse_recipient_values(
            ['"Doe, Jan" <jan@voorbeeld.example.nl>, info@abn-amro.example.nl'])
        self.assertEqual(addrs, ["info@abn-amro.example.nl", "jan@voorbeeld.example.nl"])
        self.assertEqual(skipped, 0)                      # the comma lived inside the name

    def test_quoted_local_part_is_never_split(self):
        addrs, skipped = MODULE.parse_recipient_values(['"a,b"@quoted.example.org'])
        self.assertEqual(addrs, ["a,b@quoted.example.org"])     # ONE address with its quotes
        self.assertEqual(skipped, 0)

    def test_duplicates_across_fields_collapse_per_field(self):
        addrs, skipped = MODULE.parse_recipient_values(
            ["a@x.example, B@X.EXAMPLE", "b@x.example"])
        self.assertEqual(addrs, ["a@x.example", "b@x.example"])
        self.assertEqual(skipped, 0)

    def test_skipped_entries_are_counted(self):
        self.assertEqual(MODULE.parse_recipient_values(["undisclosed-recipients:;"]), ([], 1))
        self.assertEqual(MODULE.parse_recipient_values(["John Doe"]), ([], 1))
        self.assertEqual(MODULE.parse_recipient_values(["a@x.example, ;, b@y.example"]),
                         (["a@x.example", "b@y.example"], 1))
        self.assertEqual(MODULE.parse_recipient_values(
            ["Mail Delivery Subsystem <a@x.example>, <>"]), (["a@x.example"], 1))
        # salvage: a token the stdlib parser loses is still credited, not skipped
        self.assertEqual(MODULE.parse_recipient_values(["weird ; a@x.example"]),
                         (["a@x.example"], 0))

    def test_empty_values_neither_parse_nor_skip(self):
        self.assertEqual(MODULE.parse_recipient_values([]), ([], 0))
        self.assertEqual(MODULE.parse_recipient_values([""]), ([], 0))
        self.assertEqual(MODULE.parse_recipient_values(["  "]), ([], 0))
        self.assertEqual(MODULE.parse_recipient_values(None), ([], 0))

    def test_parse_headers_counts_skips_per_field(self):
        header = MODULE.parse_headers(raw(
            "From: x@from.example", "To: undisclosed-recipients:;",
            "Cc: John Doe", "Subject: no addresses here",
            "Message-ID: <skips-1@x.example>"))
        self.assertEqual((header["to"], header["to_skipped"]), ([], 1))
        self.assertEqual((header["cc"], header["cc_skipped"]), ([], 1))


class RecipientStorageTest(unittest.TestCase):
    """The harvest stores To/Cc/Bcc rows for EVERY in-window copy (sent and inbound alike;
    the relation credit stays on the sent/draft side). No display names, no Bcc unless the
    header carries addresses."""

    def store_harvest(self, *, folders=None, writer=None):
        writer = writer or FakeWriter()
        src = FakeImapSource(standard_folders() if folders is None else folders)
        stats = MODULE.harvest_mailbox(src, ROBIN,
                                       ["INBOX", "Sent"], WINDOW, writer,
                                       months=12, rate=0, thread_map={}, today=TODAY)
        return writer, stats

    def test_every_copy_stores_bare_recipient_rows(self):
        writer, stats = self.store_harvest()
        m47 = MODULE.mid_hash(MID_47)
        reply = MODULE.mid_hash(MID_REPLY)
        sent = MODULE.mid_hash("<sent-1@example.com>")
        # kind survives: the reply went to ABN and partner (folded To), the Sent copy Cc'd
        self.assertEqual(writer.recips[(m47, ROBIN, "to")], (m47, ROBIN, "to"))
        self.assertEqual(writer.recips[(reply, "info@abn-amro.example.nl", "to")],
                         (reply, "info@abn-amro.example.nl", "to"))
        self.assertEqual(writer.recips[(sent, "partner@example.com", "cc")],
                         (sent, "partner@example.com", "cc"))
        self.assertNotIn((sent, "partner@example.com", "to"), writer.recips)
        self.assertEqual(stats["recip_rows"], 8)          # per batch; cross-batch m47 dedupes
        self.assertEqual(len(writer.recips), 7)           # ...into one (mid, addr, kind) row
        for _mid, addr, kind in writer.recips:
            self.assertFalse(re.search(r"\s|,", addr), addr)   # bare only: names are gone
            self.assertIn(kind, ("to", "cc", "bcc"))           # kinds present, nothing else
        self.assertEqual(stats["recip_skipped"], 0)       # every fixture address parses

    def test_inbound_copies_store_recipients_as_context(self):
        writer, _stats = self.store_harvest()
        m47 = MODULE.mid_hash(MID_47)
        # the INBOX copy's To row exists (your own address as the addressee) even though
        # this copy carries NO relation credit: the copy's class decides, not the row
        self.assertIn((m47, ROBIN, "to"), writer.recips)
        # the no-MID mail also has its To row (synthetic mid, deterministic)
        nomid = MODULE.synthetic_mid(ROBIN, "INBOX", UV_INBOX, 3)
        self.assertEqual(writer.recips[(nomid, ROBIN, "to")],
                         (nomid, ROBIN, "to"))

    def test_duplicate_copies_collapse_to_one_row_per_kind(self):
        writer, _stats = self.store_harvest()
        m47 = MODULE.mid_hash(MID_47)
        rows = [k for k in writer.recips if k[0] == m47]
        self.assertEqual(rows, [(m47, ROBIN, "to")])      # 3 physical copies, 1 row

    def test_rerun_yields_identical_recipient_state(self):
        writer, _stats = self.store_harvest()
        before = dict(writer.recips)
        self.store_harvest(writer=writer)
        self.assertEqual(dict(writer.recips), before)

    def test_private_bcc_does_not_change_shared_recipient_or_thread_metadata(self):
        headers = ["From: sender@example.test", "To: receiver@example.test", "Subject: Test",
                   "Message-ID: <shared@example.test>"]
        def resolve(box, folder, *extra):
            parsed = MODULE.parse_headers(raw(*headers, *extra))
            return MODULE.resolve_message({"uid": 1, "size": 200}, parsed, box, folder, 1,
                                          direction=MODULE.folder_direction(folder))
        sent = resolve("sender@example.test", "Sent", "Bcc: hidden@example.test")
        delivered = resolve("receiver@example.test", "INBOX")
        self.assertIn(("hidden@example.test", "bcc"), sent["recips"])
        self.assertNotIn(("hidden@example.test", "bcc"), delivered["recips"])
        for key in ("to_hash", "participants"):
            self.assertEqual(sent[key], delivered[key])

    def test_bcc_rows_only_when_header_carries_addresses(self):
        folders = {
            "INBOX": FakeFolder("INBOX", UV_INBOX, {}),
            "Sent": FakeFolder("Sent", UV_SENT, {
                11: (raw("From: Robin <robin@example.com>",
                         "To: plain@example.net",
                         "Bcc: hidden@example.org, Other <other@example.org>",
                         "Subject: vertrouwelijk",
                         "Date: Sat, 02 May 2026 09:00:00 +0200",
                         "Message-ID: <bcc-1@example.com>"), 800),
                12: (raw("From: Robin <robin@example.com>",
                         "To: plain@example.net",
                         "Subject: zonder bcc",
                         "Date: Sat, 02 May 2026 09:05:00 +0200",
                         "Message-ID: <bcc-2@example.com>"), 400),
            }),
        }
        writer, stats = self.store_harvest(folders=folders)
        bcc1 = MODULE.mid_hash("<bcc-1@example.com>")
        bcc2 = MODULE.mid_hash("<bcc-2@example.com>")
        self.assertEqual(writer.recips[(bcc1, "hidden@example.org", "bcc")],
                         (bcc1, "hidden@example.org", "bcc"))
        self.assertEqual(writer.recips[(bcc1, "other@example.org", "bcc")],
                         (bcc1, "other@example.org", "bcc"))
        self.assertEqual([k for k in writer.recips if k[0] == bcc2],
                         [(bcc2, "plain@example.net", "to")])   # no Bcc header, no bcc rows
        self.assertEqual(stats["recip_rows"], 4)                # 1 to + 2 bcc + 1 to


class BackfillFlowTest(unittest.TestCase):
    """--backfill-recipients: msg_copy drives the re-fetch; msg/msg_copy untouched;
    mid-mismatch / vanished / stale-uid copies are skipped and COUNTED, never guessed."""

    def run_backfill(self, writer, *, only_classes=None):
        src = FakeImapSource(standard_folders())
        stats = MODULE.backfill_mailbox_recipients(src, ROBIN, writer,
                                                   only_classes=only_classes, rate=0)
        return src, stats

    def test_fills_msg_recip_without_touching_msg_or_copies(self):
        writer = FakeWriter()
        MODULE.harvest_mailbox(FakeImapSource(standard_folders()), ROBIN,
                               ["INBOX", "Sent"], WINDOW, writer, months=12, rate=0,
                               thread_map={}, today=TODAY)
        expected = (dict(writer.msg), dict(writer.copies), dict(writer.recips))
        writer.recips = {}                                # simulate the pre-B3 store
        _src, stats = self.run_backfill(writer)
        self.assertEqual(dict(writer.msg), expected[0])   # no msg row created/touched
        self.assertEqual(dict(writer.copies), expected[1])  # no copy row created/touched
        self.assertEqual(dict(writer.recips), expected[2])  # exactly the harvested rows back
        self.assertEqual((stats["copies"], stats["fetched"], stats["matched"]), (7, 7, 7))
        self.assertEqual(stats["recip_rows"], 8)          # 5 inbox rows + 3 sent rows
        self.assertEqual(stats["recip_new"], 7)           # cross-batch m47 dedupes on the PK
        self.assertEqual((stats["mid_mismatch"], stats["vanished"], stats["uid_dead"],
                          stats["folder_missing"], stats["parse_fail"],
                          stats["no_recip"], stats["addrs_skipped"]), (0,) * 7)

    def test_second_run_persists_nothing(self):
        writer = FakeWriter()
        MODULE.harvest_mailbox(FakeImapSource(standard_folders()), ROBIN,
                               ["INBOX", "Sent"], WINDOW, writer, months=12, rate=0,
                               thread_map={}, today=TODAY)
        _src, stats = self.run_backfill(writer)
        self.assertEqual(stats["recip_new"], 0)           # every row already stored
        self.assertEqual(stats["matched"], 7)

    def test_only_classes_narrows_the_plan(self):
        writer = FakeWriter()
        MODULE.harvest_mailbox(FakeImapSource(standard_folders()), ROBIN,
                               ["INBOX", "Sent"], WINDOW, writer, months=12, rate=0,
                               thread_map={}, today=TODAY)
        writer.recips = {}
        _src, stats = self.run_backfill(writer, only_classes=["sent"])
        self.assertEqual(stats["copies"], 3)              # only the Sent copies re-fetched
        self.assertEqual(stats["matched"], 3)
        self.assertEqual(stats["recip_rows"], 3)          # sent: abn-to + partner-cc + m47-to
        self.assertEqual(stats["recip_new"], 3)
        m47 = MODULE.mid_hash(MID_47)
        self.assertEqual([k for k in writer.recips if k[1] == "verzend@cbr.example.nl"], [])

    def test_mid_mismatch_is_counted_and_never_written(self):
        writer = FakeWriter()
        MODULE.harvest_mailbox(FakeImapSource(standard_folders()), ROBIN,
                               ["INBOX", "Sent"], WINDOW, writer, months=12, rate=0,
                               thread_map={}, today=TODAY)
        m47 = MODULE.mid_hash(MID_47)
        reply = MODULE.mid_hash(MID_REPLY)
        # lie about uid 2's mid: the copy claims the invoice, the fetch returns the reply
        writer.copies[(ROBIN, "INBOX", UV_INBOX, 2)] = (m47, "inbox")
        writer.recips = {}
        _src, stats = self.run_backfill(writer)
        self.assertEqual(stats["mid_mismatch"], 1)        # uid 2 re-fetched the reply, not 47
        self.assertEqual(stats["matched"], 6)
        # nothing may land on the wrong mid: the reply's To-rows (incl. partner, unique to
        # the reply) stay absent, even though a naive writer would have coupled them to 47
        self.assertNotIn((reply, "partner@example.com", "to"), writer.recips)
        self.assertNotIn((reply, "info@abn-amro.example.nl", "to"), writer.recips)
        self.assertEqual(len(writer.recips), 5)           # the reply's two rows are NOT in

    def test_vanished_uid_is_counted_as_skipped(self):
        folders = standard_folders()
        inbox = {uid: it for uid, it in folders["INBOX"].items.items() if uid != 2}
        folders = dict(folders)
        folders["INBOX"] = FakeFolder("INBOX", UV_INBOX, inbox)
        writer = FakeWriter()
        MODULE.harvest_mailbox(FakeImapSource(standard_folders()), ROBIN,
                               ["INBOX", "Sent"], WINDOW, writer, months=12, rate=0,
                               thread_map={}, today=TODAY)   # 7 copies stored
        writer.recips = {}
        src = FakeImapSource(folders)
        stats = MODULE.backfill_mailbox_recipients(src, ROBIN, writer, rate=0)
        self.assertEqual(stats["copies"], 7)              # the plan covers the stored copies
        self.assertEqual(stats["vanished"], 1)            # uid 2 gave no fetch response
        self.assertEqual((stats["fetched"], stats["matched"]), (6, 6))
        # the vanished copy's rows are NOT invented: the reply's To-rows stay absent
        self.assertNotIn((MODULE.mid_hash(MID_REPLY), "info@abn-amro.example.nl", "to"),
                         writer.recips)
        self.assertEqual(stats["recip_rows"], 6)          # 7 minus the reply's two To rows

    def test_copies_without_any_address_are_counted(self):
        # a header-only mail with no To at all: the copy exists, msg_recip stays empty for it
        folders = dict(standard_folders())
        m = raw("From: silent@x.example", "Subject: geen ontvanger",
                "Date: Mon, 04 May 2026 12:00:00 +0200", "Message-ID: <noto-1@x.example>")
        folders["INBOX"] = FakeFolder("INBOX", UV_INBOX, dict(
            {**folders["INBOX"].items, 9: (m, 50)}))
        writer = FakeWriter()
        MODULE.harvest_mailbox(FakeImapSource(folders), ROBIN, ["INBOX", "Sent"],
                               WINDOW, writer, months=12, rate=0, thread_map={}, today=TODAY)
        noto = MODULE.mid_hash("<noto-1@x.example>")
        src2 = FakeImapSource(folders)
        stats = MODULE.backfill_mailbox_recipients(src2, ROBIN, writer, rate=0)
        self.assertEqual(stats["no_recip"], 1)            # honestly counted, nothing fabricated
        self.assertEqual([k for k in writer.recips if k[0] == noto], [])
        self.assertEqual(stats["matched"], 8)             # the copy itself did match


# ===========================================================================
# the harvest flow (FakeConn + FakeWriter; no sockets, no database)
# ===========================================================================
class HarvestFlowTest(unittest.TestCase):
    def harvest(self, *, writer, folders=None, folders_list=None, resume=False, limit=0,
                thread_map=None):
        src = FakeImapSource(standard_folders() if folders is None else folders)
        stats = MODULE.harvest_mailbox(
            src, ROBIN, folders_list or ["INBOX", "Sent", "Archive/Sent_Archive"], WINDOW,
            writer, months=12, limit=limit, rate=0, resume=resume,
            thread_map=thread_map if thread_map is not None else {}, today=TODAY)
        return src, stats

    def test_counts_dedupe_and_directions(self):
        writer = FakeWriter()
        src, stats = self.harvest(writer=writer)
        # window filter: the 2020-Date imported mail falls out via the Date header, not UID
        self.assertEqual((stats["candidates"], stats["in_window"], stats["out_window"]),
                         (8, 7, 1))
        self.assertEqual(stats["no_mid"], 1)
        self.assertEqual(stats["no_date"], 1)
        self.assertEqual(len(writer.msg), 5)               # 47 + reply + no-mid + nodate + sent
        self.assertEqual(len(writer.copies), 7)            # one per in-window physical copy (the
        # 2020-Date import copy is dropped by the Date filter BEFORE any baseline write)
        m47 = MODULE.mid_hash(MID_47)
        self.assertEqual(sorted(k[3] for k in writer.copies if writer.copies[k][0] == m47),
                         [1, 102, 103])                    # where the 3 copies physically sit
        # per-copy truth (Fase B2): each copy carries its folder's class and derived direction
        self.assertEqual(
            {k[1]: (writer.copies[k][1], 'o' if writer.copies[k][1] == 'sent' else 'i')
             for k in writer.copies},
            {"INBOX": ("inbox", "i"), "Sent": ("sent", "o")})
        self.assertEqual(stats["dupe_mids"], 1)            # 47 appears twice within Sent
        self.assertEqual(stats["extra_copies"], 1)
        self.assertEqual(writer.msg[m47]["direction"], "i")            # first copy wins (hint)
        self.assertEqual(writer.msg[MODULE.mid_hash("<sent-1@example.com>")]["direction"], "o")
        self.assertEqual(writer.mailboxes[ROBIN], "robin")
        self.assertEqual(writer.cursors[(ROBIN, "INBOX")], (UV_INBOX, 5))
        self.assertEqual(writer.cursors[(ROBIN, "Sent")], (UV_SENT, 103))
        self.assertNotIn((ROBIN, "Archive/Sent_Archive"), writer.cursors)  # empty: no cursor
        self.assertIn("Archive/Sent_Archive", src.conn.select_log)
        self.assertEqual([args0 for args0, _spec in src.conn.fetch_log], ["1,2,3,4,5",
                                                                          "101,102,103"])

    def test_contact_skeleton_counters(self):
        writer = FakeWriter()
        self.harvest(writer=writer)
        contact = writer.contact
        self.assertEqual(set(contact), {(ROBIN, addr) for addr in (
            "info@abn-amro.example.nl", "robin@example.com", "partner@example.com",
            "verzend@cbr.example.nl", "list@demo.example.org")})
        abn = contact[(ROBIN, "info@abn-amro.example.nl")]   # came in once, written to once
        self.assertEqual((abn["in_n"], abn["out_n"]), (1, 1))
        self.assertEqual(contact[(ROBIN, "robin@example.com")]["in_n"], 1)   # folder-based direction
        self.assertEqual(contact[(ROBIN, "partner@example.com")]["out_n"], 1)  # cc'd on the sent reply
        self.assertEqual(contact[(ROBIN, "verzend@cbr.example.nl")]["in_n"], 1)
        self.assertEqual(contact[(ROBIN, "list@demo.example.org")]["in_n"], 1)
        for (_mbox, addr), rec in contact.items():
            self.assertEqual(rec["dom"],
                             MODULE.registrable_domain(addr.rsplit("@")[-1]))
            self.assertEqual((rec["in_junk"], rec["in_trash"]), (0, 0))   # no policy folders here
        # the classification columns stay fixed literals in the SQL: Fase C decides kind
        self.assertIn("'onbekend'", MODULE_SOURCE)
        self.assertIn("'harvest'", MODULE_SOURCE)
        self.assertEqual(contact[(ROBIN, "list@demo.example.org")]["first_seen"], None)  # no Date
        self.assertEqual(contact[(ROBIN, "robin@example.com")]["first_seen"],  # sightings span roles
                         MODULE.parse_headers(msg_47())["date"])
        self.assertEqual(contact[(ROBIN, "info@abn-amro.example.nl")]["last_seen"],
                         MODULE.parse_headers(msg_sent())["date"])

    def test_thread_links_via_references_then_subject_participants(self):
        writer = FakeWriter()
        self.harvest(writer=writer)
        m47, reply = MODULE.mid_hash(MID_47), MODULE.mid_hash(MID_REPLY)
        self.assertEqual(writer.msg[reply]["thread"], writer.msg[m47]["thread"])
        self.assertEqual(writer.msg[reply]["in_reply_to"], m47)
        sent = MODULE.mid_hash("<sent-1@example.com>")
        self.assertIsNotNone(writer.msg[sent]["thread"])
        self.assertEqual(writer.msg[sent]["in_reply_to"], "")   # no References: no lineage
        self.assertNotEqual(writer.msg[sent]["thread"], writer.msg[m47]["thread"])
        fake_writer = FakeWriter()
        MODULE.link_threads([], {}, fake_writer)           # empty input is a no-op
        self.assertEqual(fake_writer.bound_params, [])

    def test_idempotent_rerun_changes_nothing(self):
        writer = FakeWriter()
        self.harvest(writer=writer)
        before = (dict(writer.msg), dict(writer.copies),
                  {k: dict(v) for k, v in writer.contact.items()},
                  dict(writer.cursors))
        self.harvest(writer=writer)                        # same data again, no --resume
        self.assertEqual(dict(writer.msg), before[0])
        self.assertEqual(writer.copies, before[1])
        self.assertEqual({k: dict(v) for k, v in writer.contact.items()}, before[2])
        self.assertEqual(writer.cursors, before[3])

    def test_dry_run_writes_nothing(self):
        writer = FakeWriter()
        src, stats = self.harvest(writer=None)
        self.assertEqual((stats["candidates"], stats["in_window"], stats["out_window"]),
                         (8, 7, 1))
        self.assertEqual(writer.bound_params, [])          # the mock writer is fully untouched

    def test_resume_skips_completed_uids(self):
        writer = FakeWriter()
        writer.cursors[(ROBIN, "INBOX")] = (UV_INBOX, 1)   # a killed run's cursor
        src, stats = self.harvest(writer=writer, resume=True)
        fetched = [args0 for args0, _spec in src.conn.fetch_log]
        self.assertEqual(fetched, ["2,3,4,5", "101,102,103"])   # uid 1 never re-fetched
        self.assertEqual({k[3] for k in writer.copies if k[1] == "INBOX"}, {2, 3, 5})
        self.assertEqual(stats["in_window"], 6)            # 3 remaining inbox + 3 sent
        self.assertNotIn((ROBIN, "INBOX", UV_INBOX, 1), writer.copies)

    def test_limit_is_a_hard_cap(self):
        writer = FakeWriter()
        src, stats = self.harvest(writer=writer, limit=3)
        self.assertEqual(stats["fetched"], 3)
        self.assertEqual(len(src.conn.fetch_log), 1)
        self.assertEqual(src.conn.fetch_log[0][0], "1,2,3")
        self.assertEqual(len(writer.copies), 3)
        self.assertNotIn("Sent", src.conn.select_log)      # folder walk stopped

    def test_transient_abort_retries_with_backoff(self):
        conn_a = FakeConn(standard_folders(), fail_fetch_once=1)
        conn_b = FakeConn(standard_folders())
        with mock.patch.object(MODULE.time, "sleep", lambda _s: None), \
             mock.patch("time.sleep", lambda _s: None):
            src = FakeImapSource(standard_folders(), conns=[conn_a, conn_b])
            stats = MODULE.harvest_mailbox(src, ROBIN, ["INBOX"], WINDOW, FakeWriter(),
                                           months=12, rate=0, thread_map={}, today=TODAY)
        self.assertEqual(stats["fetched"], 4)              # complete despite the abort
        self.assertIs(src.conn, conn_b)                    # the reconnected conn served

    def test_uidvalidity_change_resets_cursor(self):
        writer = FakeWriter()
        writer.cursors[(ROBIN, "INBOX")] = (4711, 100)     # cursor from a dead uidvalidity
        self.harvest(writer=writer, resume=True)
        self.assertTrue(all(k[2] == UV_INBOX for k in writer.copies if k[1] == "INBOX"))
        self.assertEqual(writer.cursors[(ROBIN, "INBOX")], (UV_INBOX, 5))

    def test_search_cutoff_follows_the_injected_clock_not_the_wall_clock(self):
        """`today` is the only clock the SEARCH cutoff may come from: the same fixtures repeat
        identically at a month end and on a leap day, whatever the real date is."""
        for today, want in ((dt.date(2026, 3, 31), "31-Mar-2025"),
                            (dt.date(2024, 2, 29), "28-Feb-2023")):
            window = MODULE.months_back(12, today)
            self.assertEqual(MODULE.imap_date(window), want)
            src = FakeImapSource(standard_folders(), window=window)
            stats = MODULE.harvest_mailbox(src, ROBIN, ["INBOX"], window, FakeWriter(),
                                           months=12, rate=0, thread_map={}, today=today)
            self.assertEqual(src.conn.search_log, [want], today)
            self.assertEqual(stats["in_window"], 4, today)   # 5 inbox minus the 2020 import


# ===========================================================================
# privacy: static (AST) + dynamic (SQL parameters)
# ===========================================================================
MODULE_SOURCE = _MODULE_PATH.read_text(encoding="utf-8")
READONLY_OPS = {"list", "select", "uid", "noop", "status"}


class PrivacyAstTest(unittest.TestCase):
    """Same spirit as tests/test_no_link_fetching.py: erosion must fail loudly."""

    def test_only_the_peek_header_fetch_exists(self):
        # the constructed fetch item must be exactly the agreed header-fields peek
        self.assertEqual(MODULE.FETCH_ITEMS, "(RFC822.SIZE BODY.PEEK[HEADER.FIELDS ("
                         + " ".join(MODULE.HEADER_FIELDS) + ")])")
        # and no STRING CONSTANT anywhere in the module fetches anything else
        offenders = []
        for node in ast.walk(ast.parse(MODULE_SOURCE)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for pattern in (r"BODY\.(?!PEEK\[HEADER\.FIELDS)", r"BODY\[",    # body sections
                                r"RFC822(?!\.SIZE)", r"RFC822.TEXT"):
                    for hit in re.findall(pattern, node.value):
                        offenders.append((hit, node.value[:60]))
        self.assertEqual(offenders, [], offenders)
        self.assertNotIn("BODY.PEEK[]", MODULE_SOURCE)     # full-body section fetch (raw scan)

    def test_imap_is_touched_read_only(self):
        tree = ast.parse(MODULE_SOURCE)
        mutations, uid_args, call_ops = set(), [], []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            receiver = node.func.value                 # only IMAP conn objects count
            receiver_is_conn = (isinstance(receiver, ast.Attribute)
                                and receiver.attr == "conn")
            if receiver_is_conn and node.func.attr in {
                    "store", "append", "expunge", "uid_expunge", "delete", "copy", "move",
                    "create", "setacl", "rename"}:
                mutations.add(node.func.attr)
            if node.func.attr == "_call" and node.args:  # the harvester's only IMAP gateway
                first = node.args[0]
                if isinstance(first, ast.Constant):
                    call_ops.append(first.value)
                    # every spelled IMAP sub-command must be a read
                    if (first.value == "uid" and len(node.args) > 1
                            and isinstance(node.args[1], ast.Constant)):
                        uid_args.append(node.args[1].value)
        self.assertEqual(mutations, set(), mutations)
        self.assertEqual(sorted(set(uid_args)), ["FETCH", "SEARCH"])
        self.assertTrue(set(call_ops) <= READONLY_OPS, call_ops)

    def test_no_mutation_verb_as_plain_string_constant(self):
        verbs = {"store", "expunge", "append", "delete", "copy", "move", "create",
                 "setacl", "rename"}
        found = []
        for node in ast.walk(ast.parse(MODULE_SOURCE)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.strip() in verbs:
                    found.append(node.value)
        self.assertEqual(found, [], found)


class PrivacyRuntimeTest(unittest.TestCase):
    def test_full_subject_and_canary_never_reach_sql_parameters(self):
        writer = FakeWriter()
        src = FakeImapSource(standard_folders())
        MODULE.harvest_mailbox(src, ROBIN, ["INBOX", "Sent"], WINDOW, writer,
                               months=12, rate=0, thread_map={}, today=TODAY)
        blob = repr(writer.bound_params)
        for needle in (SUBJECT_47,                       # the full subject, never stored
                       "KANAARIE-BODY-geheim",          # body/header canary, never read
                       "KANAARIE-BIJLAGE",              # attachment filename: never stored
                       "multipart/mixed; boundary="):   # content type value
            self.assertNotIn(needle, blob, f"leaked into SQL parameters: {needle!r}")
        rows = [row for row in writer.bound_params
                if isinstance(row, dict) and "subj_key" in row]
        self.assertTrue(rows)
        for row in rows:
            self.assertFalse(re.search(r"\d", row["subj_key"]), row["subj_key"])
            self.assertLessEqual(len(row["subj_key"].split()), 6, row["subj_key"])
        # real recipient addresses ARE allowed in SQL parameters (Fase B3, owner-approved)
        recips = [row for row in writer.bound_params
                  if isinstance(row, tuple) and len(row) == 3 and row[2] in ("to", "cc", "bcc")]
        self.assertTrue(recips)
        for _mid, addr, kind in recips:
            self.assertFalse(re.search(r"\s|,", addr), addr)      # bare address, no display name
        for _uids, spec in src.conn.fetch_log:
            self.assertEqual(spec, MODULE.FETCH_ITEMS)   # the wire command stayed header-only


# ===========================================================================
# the CLI wiring (still socket-free via the fake source)
# ===========================================================================
class KeyResolutionTest(unittest.TestCase):
    """Resolve per-mailbox credentials without logging values or source paths."""

    def test_all_four_mailboxes_map_to_their_env_var(self):
        for name in ("robin", "partner", "child1", "child2"):
            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch.object(MODULE, "KEY_FILES", (pathlib.Path("/tmp/absent"),)):
                with self.assertRaises(MODULE.MissingCredentials) as caught:
                    MODULE.resolve_imap_key(name)
            self.assertIn(f"DOKIMASIA_{name.upper()}_KEY", str(caught.exception))

    def test_env_precedence_then_house_files(self):
        env = {"DOKIMASIA_PARTNER_KEY": "from-the-environment"}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(MODULE, "KEY_FILES", (pathlib.Path("/tmp/absent"),)):
            value, source = MODULE.resolve_imap_key("partner")
        self.assertEqual((value, source),
                         ("from-the-environment", "environment (DOKIMASIA_PARTNER_KEY)"))
        with tempfile.TemporaryDirectory() as tmp:
            house = pathlib.Path(tmp) / "dokimasia.env"
            house.write_text("PGPASSWORD=not-a-key\n"
                             '# comment\nDOKIMASIA_CHILD1_KEY="file-value-42"\n'
                             "DOKIMASIA_CHILD2_KEY = spaced-key\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch.object(MODULE, "KEY_FILES", (pathlib.Path(tmp) / "absent.env",
                                                         house)):
                value, source = MODULE.resolve_imap_key("child1")
                self.assertEqual(value, "file-value-42")
                self.assertEqual(source, f"DOKIMASIA_CHILD1_KEY ({house})")
                value, _ = MODULE.resolve_imap_key("child2")   # spaces tolerated
                self.assertEqual(value, "spaced-key")
                with self.assertRaises(MODULE.MissingCredentials) as caught:
                    MODULE.resolve_imap_key("robin")              # a different name, missing
            self.assertIn("DOKIMASIA_ROBIN_KEY is not set", str(caught.exception))
            self.assertIn("the environment", str(caught.exception))
            self.assertNotIn("file-value-42", str(caught.exception))

    def test_run_keeps_key_name_path_and_value_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            house = pathlib.Path(tmp) / "dokimasia.env"
            house.write_text("DOKIMASIA_PARTNER_KEY=very-secret-kanaarie-99\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"DOKIMASIA_DSN": "postgresql://synthetic/x"},
                                 clear=True), \
                 mock.patch.object(MODULE, "KEY_FILES", (house,)), \
                 mock.patch.object(MODULE, "ImapSource",
                                   lambda **_kw: FakeImapSource(standard_folders())), \
                 frozen_clock(TODAY), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                stats = MODULE.run_mailbox(
                    mock.Mock(months=12, folders="INBOX", imap_host="x", imap_port=993,
                              imap_domain="example.com", limit=0, rate=0, resume=False),
                    "partner", FakeWriter(), {})
            self.assertEqual(stats["in_window"], 4)
            out_text = out.getvalue()
            self.assertNotIn("DOKIMASIA_PARTNER_KEY", out_text)
            self.assertNotIn(str(house), out_text)
            self.assertNotIn("very-secret-kanaarie-99", out_text)   # never the value


class MainCliTest(unittest.TestCase):
    def run_main(self, argv, *, key=True):
        env = {"DOKIMASIA_ROBIN_KEY": "synthetic-key-for-tests-only",
               "DOKIMASIA_DSN": "postgresql://synthetic/db-not-really-used"}
        if not key:
            env.pop("DOKIMASIA_ROBIN_KEY")
        # clear=True: the runner's own environment (which exports DOKIMASIA_* vars) must not
        # leak in — the CLI contract is that creds come from exactly these names. The two
        # house key files are also neutralised, so tests never touch real credentials.
        # frozen_clock: the CLI reads the clock once per mailbox; pin it to the fixture date.
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(MODULE, "KEY_FILES", (pathlib.Path("/tmp/definitely-absent-env"),
                                                     pathlib.Path("/tmp/definitely-absent-env2"))), \
             mock.patch.object(MODULE, "ImapSource",
                               lambda **_kw: FakeImapSource(standard_folders())), \
             mock.patch.object(MODULE, "BaselineWriter", lambda *a, **kw: FakeWriter()), \
             frozen_clock(TODAY), \
             contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            code = MODULE.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_prints_and_never_opens_a_database(self):
        with mock.patch.dict(os.environ, {"DOKIMASIA_ROBIN_KEY": "synthetic"}, clear=True), \
             mock.patch.object(MODULE, "ImapSource",
                               lambda **_kw: FakeImapSource(standard_folders())), \
             frozen_clock(TODAY), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            code = MODULE.main(["--mailbox", "robin", "--months", "12", "--folders",
                                "INBOX,Sent", "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("DRY-RUN: nothing will be written", out.getvalue())
        self.assertIn("counted (dry-run)", out.getvalue())
        self.assertIn("run complete", out.getvalue())

    def test_real_run_against_the_fake_store(self):
        code, out, err = self.run_main(["--mailbox", "robin", "--months", "12",
                                        "--folders", "INBOX,Sent"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("run complete: 7 messages", out)
        self.assertIn("dom recomputed from msg", out)

    def test_missing_credentials_for_every_requested_mailbox_is_exit_2(self):
        code, out, err = self.run_main(["--mailbox", "robin"], key=False)
        self.assertEqual(code, 2)
        self.assertIn("DOKIMASIA_ROBIN_KEY is not set", out)

    def test_multi_mailbox_run_skips_the_keyless_one(self):
        code, out, _err = self.run_main(["--mailbox", "robin,partner", "--folders", "INBOX"])
        self.assertEqual(code, 0)
        self.assertIn("skip partner: DOKIMASIA_PARTNER_KEY is not set", out)
        self.assertIn("run complete", out)

    def test_missing_dsn_without_dry_run_is_exit_2(self):
        env = {"DOKIMASIA_ROBIN_KEY": "synthetic", "DOKIMASIA_DSN": ""}
        with mock.patch.dict(os.environ, env, clear=True), \
             contextlib.redirect_stderr(io.StringIO()) as err:
            code = MODULE.main(["--mailbox", "robin", "--folders", "INBOX"])
        self.assertEqual(code, 2)
        self.assertIn("DOKIMASIA_DSN is not set", err.getvalue())

    def test_a_missing_folder_is_reported_not_crashed(self):
        code, out, _err = self.run_main(["--mailbox", "robin", "--folders",
                                         "INBOX,DoesNotExist"])
        self.assertEqual(code, 0)
        self.assertIn("requested folders not on the server: DoesNotExist", out)


# ===========================================================================
# PostgreSQL-backed (per-class t_<uuid> schema; skipped without DOKIMASIA_DSN)
# ===========================================================================
def scoped_dsn(schema: str) -> str:
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"      # space form; glued is ignored
    return psycopg2.extensions.make_dsn(**kw)


class BaselineWriterPostgresTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "needs a DSN (source /etc/dokimasia/secrets/dokimasia.env and "
                                    "export DOKIMASIA_DSN='postgresql://…' to run it)")
        cls.dsn = os.environ["DOKIMASIA_DSN"]
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(cls.dsn)
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()

    @classmethod
    def tearDownClass(cls):
        if not getattr(cls, "schema", None) or not os.environ.get("DOKIMASIA_DSN"):
            return
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass                                    # best effort: debris, not a red suite

    def counts(self):
        cur = self.writer.db.cursor()
        out = {}
        for table in ("msg", "msg_copy", "msg_recip", "contact", "cursor", "mailbox"):
            cur.execute(f'SELECT count(*) FROM "{self.schema}"."{table}"')
            out[table] = int(cur.fetchone()[0])
        cur.close()
        return out

    def test_roundtrip_idempotent_and_resume(self):
        self.writer = MODULE.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            src = FakeImapSource(standard_folders())
            MODULE.harvest_mailbox(src, ROBIN, ["INBOX", "Sent", "Archive/Sent_Archive"],
                                   WINDOW, self.writer, months=12, rate=0, thread_map={},
                                   today=TODAY)
            first = self.counts()
            self.assertEqual(first, {"msg": 5, "msg_copy": 7, "msg_recip": 7, "contact": 5,
                                     "cursor": 2, "mailbox": 1})
            self.writer.recompute_dom()
            cur = self.writer.db.cursor()
            cur.execute(f'SELECT count(*) FROM "{self.schema}"."dom"')
            dom_rows = int(cur.fetchone()[0])
            cur.execute(f'SELECT coalesce(sum(n), 0) FROM "{self.schema}"."dom"')
            dom_msgs = int(cur.fetchone()[0])
            cur.execute(f'SELECT count(*) FROM "{self.schema}"."msg"')
            msg_rows = int(cur.fetchone()[0])
            cur.execute(f'SELECT DISTINCT dom FROM "{self.schema}"."dom" ORDER BY 1')
            doms = [r[0] for r in cur.fetchall()]
            # {abn,cbr} collapse to the same registrable domain: that is the point of the port
            self.assertEqual(doms, ["example.com", "example.nl", "example.org"])
            self.assertEqual((dom_rows, dom_msgs), (3, msg_rows))
            # idempotent re-harvest into the same schema: not a single row moves
            src2 = FakeImapSource(standard_folders())
            stats2 = MODULE.harvest_mailbox(src2, ROBIN, ["INBOX", "Sent"],
                                            WINDOW, self.writer, months=12, rate=0,
                                            thread_map={}, today=TODAY)
            self.assertEqual(self.counts(), first)
            self.assertEqual(stats2["new_msg"], 0)
            # resume: cursor holds the last completed uid; lowering it re-fetches exactly the tail
            self.writer.db.commit()
            cur = self.writer.db.cursor()
            cur.execute(f'UPDATE "{self.schema}"."cursor" SET last_uid=1 '
                        "WHERE folder='INBOX'")
            self.writer.db.commit()
            src3 = FakeImapSource(standard_folders())
            MODULE.harvest_mailbox(src3, ROBIN, ["INBOX"], WINDOW, self.writer,
                                   months=12, rate=0, resume=True, thread_map={}, today=TODAY)
            self.assertEqual(src3.conn.fetch_log[0][0], "2,3,4,5")
            self.assertEqual(self.counts(), first)              # no duplicates in msg_copy
            cur.execute(f'SELECT count(*), count(DISTINCT (mailbox, folder, uidvalidity, uid)) '
                        f'FROM "{self.schema}"."msg_copy"')
            rows, distinct_rows = cur.fetchone()
            self.assertEqual((rows, distinct_rows), (first["msg_copy"], first["msg_copy"]))
        finally:
            # the connection must go BEFORE tearDown's DROP SCHEMA: an open transaction keeps
            # ACCESS SHARE locks and the drop would block the whole suite
            self.writer.close()


# ===========================================================================
# Fase B2 policy + rebuild (PostgreSQL-backed; same t_<uuid> convention, skip without DSN)
# ===========================================================================
_REBUILD_SPEC = importlib.util.spec_from_file_location(
    "rebuild_derived", _HERE.parent / "scripts" / "rebuild_derived.py")
REBUILD = importlib.util.module_from_spec(_REBUILD_SPEC)
_REBUILD_SPEC.loader.exec_module(REBUILD)


def msg_family() -> bytes:                       # robin -> partner, family-internal
    return raw(
        "From: Robin <robin@example.com>",
        "To: partner@example.com",
        "Subject: Zaterdag bij papa",
        "Date: Thu, 07 May 2026 11:00:00 +0200",
        "Message-ID: <family-1@example.com>",
    )


def msg_junk_only() -> bytes:                    # sender that ONLY ever lands in Junk
    return raw(
        "From: Verkoop <junkers@promo.example.net>",
        "To: robin@example.com",
        "Subject: 90 procent korting vandaag",
        "Date: Fri, 08 May 2026 09:00:00 +0200",
        "Message-ID: <junk-1@promo.example.net>",
    )


def msg_peer() -> bytes:                         # received, replied to, and trashed
    return raw(
        "From: Peer <peer@shop.example.net>",
        "To: robin@example.com",
        "Subject: Uw aanvraag is ontvangen",
        "Date: Sat, 09 May 2026 10:00:00 +0200",
        "Message-ID: <peer-1@shop.example.net>",
    )


def msg_peer_no_reply() -> bytes:                # received, NOT replied, trashed
    return raw(
        "From: Stiller <quieter@shop.example.net>",
        "To: robin@example.com",
        "Subject: Nog eens iets anders",
        "Date: Sat, 09 May 2026 10:30:00 +0200",
        "Message-ID: <peer-2@shop.example.net>",
    )


def msg_peer_reply() -> bytes:                   # the reply, which lives in Sent
    return raw(
        "From: Robin <robin@example.com>",
        "To: peer@shop.example.net",
        "Subject: Re: Uw aanvraag is ontvangen",
        "Date: Sat, 09 May 2026 12:00:00 +0200",
        "Message-ID: <peer-reply-1@example.com>",
    )


def msg_dup() -> bytes:                          # one mid in Junk AND in INBOX
    return raw(
        "From: Tweepers <both@dup.example.net>",
        "To: robin@example.com",
        "Subject: Dubbel gestuurd hallo",
        "Date: Sun, 10 May 2026 08:00:00 +0200",
        "Message-ID: <dup-1@dup.example.net>",
    )


def msg_friend() -> bytes:                       # one sender that mails two mailboxes
    return raw(
        "From: Buurvrouw <friend@neighbours.example.org>",
        "To: robin@example.com, partner@example.com",
        "Subject: De sleutel ligt klaar",
        "Date: Mon, 11 May 2026 19:00:00 +0200",
        "Message-ID: <friend-1@neighbours.example.org>",
    )


def msg_friend_reply() -> bytes:                 # robin's own reply to the friend, in Sent
    return raw(
        "From: Robin <robin@example.com>",
        "To: friend@neighbours.example.org",
        "Subject: Re: De sleutel ligt klaar",
        "Date: Tue, 12 May 2026 20:00:00 +0200",
        "Message-ID: <friend-reply-1@example.com>",
    )


PARTNER = "partner@example.com"
CONSUMER_JUNK = "junkers@promo.example.net"
CONSUMER_PEER = "peer@shop.example.net"
CONSUMER_QUIET = "quieter@shop.example.net"
CONSUMER_DUP = "both@dup.example.net"
UV_JUNK, UV_TRASH, UV_SENT2, UV_NAT = 1741996040, 1741996041, 1741996042, 1741996043


def policy_folders() -> dict[str, FakeFolder]:
    """robin: a junk-only sender, a trashed+replied mail, a trashed unanswered mail,
    one mid in BOTH Junk and INBOX (plus a stray Trash copy — pure behavioural evidence),
    and her replies in Sent; partner: the family mail and the same friend's mail in her
    INBOX, so per-mailbox isolation becomes visible."""
    return {
        "INBOX": FakeFolder("INBOX", UV_INBOX, {1: (msg_47(), 2048), 2: (msg_dup(), 300),
                                                3: (msg_friend(), 300)}),
        "Sent": FakeFolder("Sent", UV_SENT2, {11: (msg_peer_reply(), 900),
                                              12: (msg_friend_reply(), 900),
                                              13: (msg_family(), 300)}),
        "Junk": FakeFolder("Junk", UV_JUNK, {21: (msg_junk_only(), 300),
                                             22: (msg_dup(), 300)}),
        "Trash": FakeFolder("Trash", UV_TRASH, {31: (msg_peer(), 400),
                                                32: (msg_peer_no_reply(), 400),
                                                33: (msg_dup(), 300)}),
        "PARTNER/INBOX": FakeFolder("PARTNER/INBOX", UV_NAT, {
            41: (msg_family(), 300), 42: (msg_friend(), 300)}),
    }


class MailboxPolicyPostgresTest(unittest.TestCase):
    """The B2 contract end-to-end on real SQL: per-mailbox isolation, the per-copy
    direction, the junk/trash policy in rel_effective and the idempotent rebuild."""

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "needs a DSN (source /etc/dokimasia/secrets/dokimasia.env and "
                                    "export DOKIMASIA_DSN='postgresql://…' to run it)")
        cls.dsn = os.environ["DOKIMASIA_DSN"]
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(cls.dsn)
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()

    @classmethod
    def tearDownClass(cls):
        if not getattr(cls, "schema", None) or not os.environ.get("DOKIMASIA_DSN"):
            return
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass                                    # best effort: debris, not a red suite

    def harvest_all(self, writer):
        """Both mailboxes over their own connections; one writer (one shared Postgres)."""
        for mailbox, folders in ((ROBIN, ["INBOX", "Sent", "Junk", "Trash"]),
                                 (PARTNER, ["PARTNER/INBOX"])):
            MODULE.harvest_mailbox(FakeImapSource(policy_folders()), mailbox, folders,
                                   WINDOW, writer, months=12, rate=0, thread_map={}, today=TODAY)

    def rows(self, table, columns="*", where=""):
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT {columns} FROM "{self.schema}"."{table}" {where}')
        out = list(cur.fetchall())
        cur.close()
        return out

    def view(self, addr):
        return self.rows("rel_effective", "in_n, out_n, in_junk, in_trash, replied",
                         f"WHERE addr = '{addr}'")

    def test_family_internal_mail_directions_per_mailbox(self):
        self.writer = MODULE.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            self.harvest_all(self.writer)
            self.writer.db.commit()
            family = MODULE.mid_hash("<family-1@example.com>")
            copies = {m: d for m, d in self.rows(
                "msg_copy", "mailbox, direction", f"WHERE mid = '{family}'")}
            # the SAME Message-ID is outbound in the sender's mailbox, inbound in hers:
            self.assertEqual(copies, {ROBIN: "o", PARTNER: "i"})
            # msg.direction stays the message-level hint (first write wins), documented as such
            hint = self.rows("msg", "direction", f"WHERE mid = '{family}'")
            self.assertIn(hint[0][0], ("i", "o"))
        finally:
            self.writer.close()

    def test_per_mailbox_contact_isolation_and_rebuild_idempotency(self):
        self.writer = MODULE.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            self.harvest_all(self.writer)
            self.writer.db.commit()
            friend = "friend@neighbours.example.org"
            contact = self.rows("contact", "mailbox, in_n, out_n",
                                f"WHERE addr = '{friend}'")
            # ONE address, TWO independent containers — the old (addr)-keyed table merged
            # them; robin replied to the friend (out credit from her Sent headers), so her
            # counters differ from partner's
            self.assertEqual({(c[0], c[1], c[2]) for c in contact},
                             {(ROBIN, 1, 1), (PARTNER, 1, 0)})
            self.assertEqual(sorted(self.view(friend)),
                             [(1, 0, 0, 0, False), (1, 1, 0, 0, True)])
            rebuilt = REBUILD.rebuild_derived(self.writer)
            again = REBUILD.rebuild_derived(self.writer)
            self.assertEqual(rebuilt, again)             # idempotent: the second run changes 0 rows
            # the rebuild re-derived contact from msg_copy and left msg/msg_copy untouched
            self.assertEqual(rebuilt["msg_copy"], 13)    # 11 robin copies + 2 partner copies
            self.assertEqual(rebuilt["msg"], 9)          # 9 distinct Message-IDs
            self.assertEqual(rebuilt["contact"], again["contact"])
            # same sender, same mailbox scope, rebuilt counters identical to the harvest's
            friends = self.rows("contact", "mailbox, in_n, out_n", f"WHERE addr = '{friend}'")
            self.assertEqual(sorted(friends), [(PARTNER, 1, 0), (ROBIN, 1, 1)])
            split: dict = {}
            for mailbox, folder_class in self.rows("msg_copy", "mailbox, folder_class"):
                split[(mailbox, folder_class)] = split.get((mailbox, folder_class), 0) + 1
            self.assertEqual(split, {(ROBIN, "inbox"): 3, (ROBIN, "sent"): 3,
                                     (ROBIN, "junk"): 2, (ROBIN, "trash"): 3,
                                     (PARTNER, "inbox"): 2})
        finally:
            self.writer.close()

    def test_junk_trash_policy_in_rel_effective(self):
        self.writer = MODULE.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            self.harvest_all(self.writer)
            self.writer.db.commit()
            junker, peer, quiet, dup = (CONSUMER_JUNK, CONSUMER_PEER, CONSUMER_QUIET,
                                        CONSUMER_DUP)
            # (a) junk-only sender: never a relation, but the behavioural fact stays
            self.assertEqual(self.rows("contact", "in_n, in_junk", f"WHERE addr = '{junker}'"),
                             [(0, 1)])
            self.assertEqual(self.view(junker), [(0, 0, 1, 0, False)])
            # (b)+(e) received + replied + trashed: the relation lives in out_n (the reply
            # in Sent); the trashed copy is behavioural evidence, never an inbound relation
            self.assertEqual(self.rows("contact", "in_n, out_n, in_trash",
                                       f"WHERE addr = '{peer}'"), [(0, 1, 1)])
            self.assertEqual(self.view(peer), [(0, 1, 0, 1, True)])
            # (c) received + trashed, no reply: no relation at all
            self.assertEqual(self.view(quiet), [(0, 0, 0, 1, False)])
            # (d) the same mid in Junk AND INBOX: counts once, via the INBOX copy; the junk
            # and trash copies stay visible as behavioural evidence
            self.assertEqual(self.rows("contact", "in_n, in_junk, in_trash",
                                       f"WHERE addr = '{dup}'"), [(1, 1, 1)])
            self.assertEqual(self.view(dup), [(1, 0, 1, 1, False)])
            # the rebuild must reproduce exactly this shape (it re-derives the in-side and
            # preserves the harvest's out_n credit per (mailbox, addr))
            REBUILD.rebuild_derived(self.writer)
            self.assertEqual(self.view(junker), [(0, 0, 1, 0, False)])
            self.assertEqual(self.view(peer), [(0, 1, 0, 1, True)])
            self.assertEqual(self.view(quiet), [(0, 0, 0, 1, False)])
            self.assertEqual(self.view(dup), [(1, 0, 1, 1, False)])
        finally:
            self.writer.close()


# ===========================================================================
# Fase B3: msg_recip backfill + derived out_n (PostgreSQL-backed; same convention)
# ===========================================================================
FRIEND = "friend@neighbours.example.org"


class RecipientsBackfillPostgresTest(unittest.TestCase):
    """The pre-B3 -> B3 transition on real SQL: msg_recip rows are restored from the stored
    copies' headers (nothing re-harvested, msg/msg_copy untouched) and the rebuild derives
    per-mailbox out_n / replied from them — no inbox-only, sent-only or hash-only half-truths."""

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "needs a DSN (source /etc/dokimasia/secrets/dokimasia.env and "
                                    "export DOKIMASIA_DSN='postgresql://…' to run it)")
        cls.dsn = os.environ["DOKIMASIA_DSN"]
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(cls.dsn)
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()

    @classmethod
    def tearDownClass(cls):
        if not getattr(cls, "schema", None) or not os.environ.get("DOKIMASIA_DSN"):
            return
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass                                    # best effort: debris, not a red suite

    def harvest_all(self, writer):
        """Both mailboxes over their own connections; one writer (one shared Postgres)."""
        for mailbox, folders in ((ROBIN, ["INBOX", "Sent", "Junk", "Trash"]),
                                 (PARTNER, ["PARTNER/INBOX"])):
            MODULE.harvest_mailbox(FakeImapSource(policy_folders()), mailbox, folders,
                                   WINDOW, writer, months=12, rate=0, thread_map={}, today=TODAY)

    def rows(self, table, columns="*", where="", args=()):
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT {columns} FROM "{self.schema}".'
                    f'"{table}" {where}', args)
        out = list(cur.fetchall())
        cur.close()
        return out

    def contact_dump(self):
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT mailbox, addr, dom, first_seen, last_seen, in_n, out_n, '
                    f'in_junk, in_trash FROM "{self.schema}"."contact" ORDER BY 1, 2')
        rows = list(cur.fetchall())
        cur.close()
        return rows

    def view(self, addr, mailbox):
        return self.rows("rel_effective", "in_n, out_n, in_junk, in_trash, replied",
                         f"WHERE addr = %s AND mailbox = %s", (addr, mailbox))

    def test_backfill_restores_rows_and_rebuild_makes_replied_real(self):
        self.writer = MODULE.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            self.harvest_all(self.writer)
            self.writer.db.commit()
            recip_harvest = REBUILD.snapshot(self.writer)["msg_recip"]
            # the family mail went to partner; her own inbox copy carries the same To row
            family = MODULE.mid_hash("<family-1@example.com>")
            family_rows = self.rows("msg_recip", "mailbox, addr, kind", "WHERE mid = %s", (family,))
            self.assertCountEqual(family_rows, [(box, PARTNER, "to") for box in (ROBIN, PARTNER)])
            # the friend mail's copy has BOTH family addressees on To
            friend_rows = self.rows(
                "msg_recip", "mailbox, addr, kind", "WHERE mid = %s",
                (MODULE.mid_hash("<friend-1@neighbours.example.org>"),))
            self.assertCountEqual(friend_rows, [(box, addr, "to") for box in (ROBIN, PARTNER)
                                                for addr in (ROBIN, PARTNER)])
            # simulate the pre-B3 store (B2 shipped with out_n=0 everywhere)
            cur = self.writer.db.cursor()
            cur.execute(f'DELETE FROM "{self.schema}"."msg_recip"')
            self.writer.db.commit()
            rebuilt = REBUILD.rebuild_derived(self.writer)
            self.assertEqual(rebuilt["msg_recip"], 0)
            self.assertEqual(self.view(FRIEND, ROBIN), [(1, 0, 0, 0, False)])
            # the backfill reads folder+uid from msg_copy and refetches only headers
            for mailbox, folders in ((ROBIN, ["INBOX", "Sent", "Junk", "Trash"]),
                                     (PARTNER, ["PARTNER/INBOX"])):
                stats = MODULE.backfill_mailbox_recipients(
                    FakeImapSource(policy_folders()), mailbox, self.writer, rate=0)
                self.assertEqual(stats["mid_mismatch"], 0)
                self.assertEqual(stats["vanished"], 0)
            self.writer.db.commit()
            shape = REBUILD.snapshot(self.writer)
            # msg/msg_copy exactly as the B1/B2 harvest left them; rows fully restored
            self.assertEqual((shape["msg"], shape["msg_copy"]),
                             (rebuilt["msg"], rebuilt["msg_copy"]))
            self.assertEqual(shape["msg_recip"], recip_harvest)
            # the rebuild derives out_n from the stored rows: the reply in Sent is the proof
            again = REBUILD.rebuild_derived(self.writer)
            self.assertEqual(sorted(self.rows("contact", "in_n, out_n",
                                              "WHERE addr = %s", (FRIEND,))),
                             [(1, 0), (1, 1)])
            self.assertEqual(self.view(FRIEND, ROBIN), [(1, 1, 0, 0, True)])
            self.assertEqual(self.view(FRIEND, PARTNER), [(1, 0, 0, 0, False)])
            # THE partner-in-robin shape the B2 gap produced: she writes, robin writes back
            self.assertEqual(self.view(PARTNER, ROBIN), [(0, 1, 0, 0, True)])
            # ... and the policy cases survive the derive unchanged
            self.assertEqual(self.view(CONSUMER_JUNK, ROBIN), [(0, 0, 1, 0, False)])
            self.assertEqual(self.view(CONSUMER_PEER, ROBIN), [(0, 1, 0, 1, True)])
            self.assertEqual(self.view(CONSUMER_QUIET, ROBIN), [(0, 0, 0, 1, False)])
            self.assertEqual(self.view(CONSUMER_DUP, ROBIN), [(1, 0, 1, 1, False)])
            # idempotent: a second rebuild changes nothing anywhere
            dump = self.contact_dump()
            thrice = REBUILD.rebuild_derived(self.writer)
            self.assertEqual(thrice["contact"], again["contact"])
            self.assertEqual(self.contact_dump(), dump)
        finally:
            self.writer.close()

    def test_kind_check_and_cascade(self):
        self.writer = MODULE.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            self.harvest_all(self.writer)
            self.writer.db.commit()
            family = MODULE.mid_hash("<family-1@example.com>")
            cur = self.writer.db.cursor()
            with self.assertRaises(psycopg2.errors.CheckViolation):
                cur.execute(f'INSERT INTO "{self.schema}"."msg_recip"(mailbox, mid, addr, kind) '
                            "VALUES (%s, %s, %s, %s)", (ROBIN, family, "x@y.example", "secret"))
            self.writer.db.rollback()
            # FK cascade: delete the msg row, its recipient rows go with it
            cur.execute(f'SELECT count(*) FROM "{self.schema}"."msg_recip" WHERE mid = %s',
                        (family,))
            self.assertGreater(int(cur.fetchone()[0]), 0)
            cur.execute(f'DELETE FROM "{self.schema}"."msg" WHERE mid = %s', (family,))
            cur.execute(f'SELECT count(*) FROM "{self.schema}"."msg_recip" WHERE mid = %s',
                        (family,))
            self.assertEqual(int(cur.fetchone()[0]), 0)
            self.writer.db.rollback()                 # leave the schema as the harvest built it
        finally:
            self.writer.close()


if __name__ == "__main__":
    unittest.main()
