"""Tests for scripts/replay_compare.py — the offline two-path replay instrument.

No sockets anywhere: the IMAP transport is a fake folder-dict connection and the
replay runs against synthetic ledger rows. Two hard guarantees are tested the way
they matter:

1. the replay may never write: the script's IMAP vocabulary is limited to LIST /
   readonly SELECT / SEARCH / BODY.PEEK[], enforced by an AST guard over the source
   (whole-word verbs like append/copy/move/store, IMAP attribute names, SQL write
   keywords, and any import of the ledger/machinery modules);
2. the floor rule is enforceable, not decorative: a lowered floor is a release
   blocker, so a forced lowered case must exit non-zero.
"""
import ast
import datetime
import importlib
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

rc = importlib.import_module("replay_compare")

from dokimasia.config import (ActionsCfg, BillsCfg, BrandsCfg, Config, DeliveryCfg,
                              FoldersCfg, ImapCfg, LimitsCfg, LlmCfg)

SCRIPT = ROOT / "scripts" / "replay_compare.py"

VERB_RE = re.compile(r"\b(STORE|EXPUNGE|APPEND|COPY|MOVE|INSERT|UPDATE|DELETE)\b", re.I)
FORBIDDEN_ATTRS = {"store", "expunge", "add_flag", "remove_flag", "copy_to",
                   "safe_expunge", "set_flags"}
FORBIDDEN_MODULES = {"dokimasia.store", "dokimasia.store_sqlite", "dokimasia.actions",
                     "dokimasia.main"}


def make_cfg(**imap_over) -> Config:
    return Config(
        imap=ImapCfg(host="imap.test.invalid", port=993, mailbox="robin@example.test",
                     password="not-a-secret", **imap_over),
        folders=FoldersCfg(), delivery=DeliveryCfg(),
        llm=LlmCfg(max_body_chars=6000), limits=LimitsCfg(), actions=ActionsCfg(),
        bills=BillsCfg(), brands=BrandsCfg(names=("DHL",), domains=("dhl.com",)))


def make_raw(mid: str, from_addr: str, subject: str, body: str,
             extra: str = "") -> bytes:
    head = (f"Message-ID: {mid}\n"
            f"Date: Sat, 14 Nov 2026 10:00:00 +0100\n"
            f"From: {from_addr}\n"
            f"To: robin@example.test\n"
            f"Subject: {subject}\n"
            f"{extra}\n")
    return (head + body + "\n").encode("utf-8")


def make_relation(**over) -> dict:
    base = {"kind": "leverancier", "in_n": 5, "out_n": 2, "reply_rate": 0.4,
            "reply_latency_h": 3.0, "initiations": 0,
            "first_seen": datetime.date(2026, 1, 5),
            "last_seen": datetime.date(2026, 11, 1), "days_since": 14.0,
            "dormant": False,
            "n_shapes": 2, "shapes_top": [("factuur|a1l0|att|in", 4)], "dev_kinds": [],
            "twin": None}
    base.update(over)
    return base


# ------------------------------------------------------------------ fake IMAP
class FakeConn:
    """Folder dict in, imaplib-shaped calls out. Records every call for assertions."""

    def __init__(self, folders: dict[str, list[tuple[int, bytes]]]):
        self.folders = folders
        self._cur = ""
        self.selects: list[tuple[str, bool]] = []
        self.uid_calls: list[tuple[str, tuple]] = []
        self.untagged_responses: dict = {}

    def list(self):
        out = []
        for name in self.folders:
            out.append(f'(\\HasNoChildren) "/" "{name}"'.encode())
        return "OK", out

    def select(self, folder, readonly=False):
        self.selects.append((folder, readonly))
        name = folder.strip('"')
        if name not in self.folders:
            return "NO", [b"no such mailbox"]
        self._cur = name
        self.untagged_responses["UIDVALIDITY"] = [b"1"]
        return "OK", [str(len(self.folders[name])).encode()]

    def _hdr(self, raw: bytes, name: str):
        m = re.search((name + r":\s*(.+)").encode(), raw, re.I)
        return m.group(1).strip() if m else b""

    def uid(self, command, *args):
        self.uid_calls.append((command, args))
        assert command == "SEARCH" or command == "FETCH"
        if command == "SEARCH":
            msgs = self.folders.get(getattr(self, "_cur", ""), [])
            mode, needle = self._search_args(args)
            hits = []
            for uid, raw in msgs:
                hay = self._hdr(raw, mode)
                if needle.encode() in hay:
                    hits.append(uid)
            return "OK", [b" ".join(str(u).encode() for u in hits)]
        if command == "FETCH":
            uid, body_part = args
            for u, raw in self.folders[self._cur]:
                if str(u) == str(uid):
                    return "OK", [(f"{uid} {body_part}".encode(), raw), b")"]
            return "NO", [b"no message"]

    @staticmethod
    def _search_args(args):
        # args excludes the leading command: ("None", "HEADER", "Message-ID", '"<mid>"')
        if "HEADER" in args:
            return args[2], args[3].strip('"')
        return args[1], args[2].strip('"')

    def logout(self):
        return "OK", [b"bye"]


def fake_roimap(folders) -> rc.RoImap:
    conn = FakeConn(folders)
    box = rc.RoImap(conn)
    box._conn_test_hook = conn
    return box


# ------------------------------------------------------------------ two paths
class TwoPathComparisonTest(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.raw = make_raw("<replay-a@x>", "supplier@vliegservice.test",
                            "jaaroverzicht 2026", "In de bijlage het overzicht.")

    def test_a_deviation_raises_and_the_old_path_stays(self):
        rel = make_relation(dev_kinds=["nieuwe_vorm"])
        both = rc.judge_both(self.cfg, self.raw, relation=rel,
                             history_hits=5, sent_to=2, thread_level=0)
        self.assertEqual(both["old"]["floor"], "safe")
        self.assertEqual(both["new"]["floor"], "review")
        self.assertEqual(both["delta_floor"] if "delta_floor" in both else
                         rc.delta_of(both["old"]["floor"], both["new"]["floor"]), "raised")
        self.assertIn("eerste keer deze vorm bij deze afzender", both["new"]["hits"])
        self.assertFalse(both["old"]["hard"])
        self.assertFalse(both["new"]["hard"], "no relation fact may create a hard hit")
        self.assertLess(both["old"]["prompt_len"], both["new"]["prompt_len"])

    def test_a_known_relation_without_deviation_changes_nothing(self):
        rel = make_relation(dev_kinds=[])
        both = rc.judge_both(self.cfg, self.raw, relation=rel,
                             history_hits=5, sent_to=2, thread_level=0)
        self.assertEqual(rc.delta_of(both["old"]["floor"], both["new"]["floor"]),
                         "unchanged")
        self.assertEqual(both["old"]["floor"], both["new"]["floor"])
        self.assertEqual(both["dev"], [])

    def test_a_deviation_on_a_thin_relation_is_an_observation_not_a_raise(self):
        """Fase G, the ONVZ sibling case: 1 in / 0 uit is the baseline itself, so the
        deviation the replay measured on that mail cannot lift the floor."""
        rel = make_relation(dev_kinds=["nieuwe_vorm", "intentie_verschuiving"],
                            in_n=1, out_n=0)
        both = rc.judge_both(self.cfg, self.raw, relation=rel,
                             history_hits=1, sent_to=0, thread_level=0)
        self.assertEqual(both["old"]["floor"], "safe")
        self.assertEqual(both["new"]["floor"], "safe")
        self.assertEqual(rc.delta_of(both["old"]["floor"], both["new"]["floor"]),
                         "unchanged")
        self.assertIn("eerste keer deze vorm bij deze afzender", both["new"]["hits"],
                      "the deviation stays visible for the model and the dossier")

    def test_the_new_prompt_carries_the_verified_brand_family(self):
        """Fase G: a verified brand domain is a config FACT both paths render, so the
        model never has to re-derive 'domein wijkt af van het merkdomein' on a genuine
        sibling (the ONVZ case)."""
        raw = make_raw("<brand-a@x>", "DHL <service@dhl.com>", "uw zending",
                       "Track and trace van uw pakket.")
        rel = make_relation(dev_kinds=[])
        both = rc.judge_both(self.cfg, raw, relation=rel,
                             history_hits=5, sent_to=2, thread_level=0)
        self.assertIn("Merkdomein: dhl.com", both["new"]["prompt"])
        self.assertIn("Merkdomein: dhl.com", both["old"]["prompt"],
                      "the family fact is path-independent: it comes from the config")

    def test_escalation_probe_runs_on_both_paths(self):
        rel = make_relation(dev_kinds=["intentie_verschuiving"], days_since=200.0,
                            dormant=True, in_n=9, out_n=1)
        both = rc.judge_both(self.cfg, self.raw, relation=rel,
                             history_hits=9, sent_to=1, thread_level=0)
        for tag in ("old", "new"):
            self.assertIn("escalate", both[tag])
            self.assertIsInstance(both[tag]["escalate"], bool)
        self.assertFalse(both["old"]["escalate"])
        self.assertFalse(both["new"]["escalate"],
                         "a dormant relation stays reachable, not escalatable without a channel")


# ------------------------------------------------------------------- summary
class FloorGateTest(unittest.TestCase):
    """The floor rule as exit code: a lowered row is a release blocker."""

    @staticmethod
    def row(**over) -> dict:
        base = {"uid": 17366, "uidvalidity": 1, "message_id": "<m@x>",
                "from_addr": "a@x", "verdict_ledger": "safe", "status_ledger": "classified",
                "missing_from_imap": False, "floor_old": "safe", "floor_new": "safe",
                "hard_old": False, "hard_new": False, "dev": [], "delta": "unchanged",
                "delta_hits": [], "no_baseline_row": False}
        base.update(over)
        if over.get("floor_old") and over.get("floor_new"):
            base["delta"] = rc.delta_of(over["floor_old"], over["floor_new"])
        return base

    def test_forced_lowered_row_exits_non_zero(self):
        rows = [self.row(floor_old="review", floor_new="safe"),
                self.row(uid=2, message_id="<m2@x>", floor_old="safe", floor_new="review")]
        summary = rc.summarize(rows)
        self.assertEqual(summary["lowered"], 1)
        self.assertEqual(summary["raised"], 1)
        self.assertEqual(summary["unchanged"], 0)
        self.assertEqual(rc.exit_code(summary), 1)

    def test_missing_rows_never_count_as_delta(self):
        rows = [self.row(missing_from_imap=True, floor_old=None, floor_new=None,
                         delta="unbekend")]
        summary = rc.summarize(rows)
        self.assertEqual(summary["missing_from_imap"], 1)
        self.assertEqual(summary["unchanged"], 0)
        self.assertEqual(rc.exit_code(summary), 0)

    def test_no_baseline_row_is_counted_inside_unchanged(self):
        rows = [self.row(no_baseline_row=True)]
        summary = rc.summarize(rows)
        self.assertEqual(summary["unchanged"], 1)
        self.assertEqual(summary["no_baseline_row"], 1)
        self.assertEqual(rc.exit_code(summary), 0)


# ------------------------------------------------------------ IMAP + pipeline
class SyntheticImapTest(unittest.TestCase):
    LEDGER = [{"mailbox": "robin@example.test", "uidvalidity": 7, "uid": 17366,
               "message_id": "<replay-a@x>", "first_seen": 1763100000.0,
               "from_addr": "supplier@vliegservice.test", "subject": "jaaroverzicht 2026",
               "verdict": "safe", "category": "overig", "reasons": "r1\nr2",
               "status": "classified", "confidence": 0.9},
              {"mailbox": "robin@example.test", "uidvalidity": 7, "uid": 17400,
               "message_id": "<gone@x>", "first_seen": 1763101000.0,
               "from_addr": "verdwenen@x.test", "subject": "weg",
               "verdict": "review", "category": "overig", "reasons": "",
               "status": "classified", "confidence": 0.5}]

    def test_found_across_folders_and_never_written(self):
        raw = make_raw("<replay-a@x>", "supplier@vliegservice.test",
                       "jaaroverzicht 2026", "In de bijlage het overzicht.",
                       extra="Authentication-Results: mail.example.com; dmarc=pass")
        box = fake_roimap({"INBOX": [(1, make_raw("<unrelated@x>", "nieuws@x.test",
                                                  "wat anders", "hi"))],
                           "AI Reviewed": [(7, raw)],
                           "Archive": [], "Junk": []})
        rec = box.find_by_mid("<replay-a@x>", ["INBOX", "AI Reviewed", "Archive", "Junk"])
        self.assertIsNotNone(rec)
        self.assertEqual(rec["folder"], "AI Reviewed")
        self.assertIn(b"jaaroverzicht", rec["raw"])
        conn = box._conn_test_hook
        for folder, readonly in conn.selects:
            self.assertTrue(readonly, f"SELECT {folder} must be readonly")
        for command, args in conn.uid_calls:
            if command == "FETCH":
                self.assertIn("(BODY.PEEK[])", args,
                              "no plain BODY[] anywhere: that would set \\Seen")
            self.assertNotIn(command, ("STORE", "EXPUNGE", "APPEND", "COPY"))

    def test_missing_mail_is_reported_not_invented(self):
        cfg = make_cfg()
        raw = make_raw("<replay-a@x>", "supplier@vliegservice.test",
                       "jaaroverzicht 2026", "In de bijlage het overzicht.")
        box = fake_roimap({"INBOX": [(7, raw)], "AI Reviewed": [], "Archive": []})
        relation = make_relation(dev_kinds=["nieuwe_vorm"])

        class Base:
            def lookup(self, *a, **k):
                return dict(relation)
            def close(self):
                pass

        rows = rc.run_replay(cfg, self.LEDGER, box, baseline=Base(),
                             folders=["INBOX", "AI Reviewed", "Archive"])
        rec = [r for r in rows if r["message_id"] == "<gone@x>"][0]
        self.assertTrue(rec["missing_from_imap"])
        self.assertIsNone(rec["floor_old"])
        self.assertEqual(rec["delta"], "unbekend")
        summary = rc.summarize(rows)
        self.assertEqual(summary["missing_from_imap"], 1)
        self.assertEqual(rc.exit_code(summary), 0)

    def test_full_pipeline_shape_and_delta(self):
        raw = make_raw("<replay-a@x>", "supplier@vliegservice.test",
                       "jaaroverzicht 2026", "In de bijlage het overzicht.")
        box = fake_roimap({"INBOX": [(7, raw)], "AI Reviewed": [], "Archive": [],
                           "Junk": []})
        relation = make_relation(dev_kinds=["nieuwe_vorm"])

        class Base:
            def lookup(self, *a, **k):
                return dict(relation)
            def close(self):
                pass

        rows = rc.run_replay(cfg := make_cfg(), self.LEDGER, box, baseline=Base(),
                             folders=["INBOX", "AI Reviewed", "Archive", "Junk"])
        rec = [r for r in rows if r["message_id"] == "<replay-a@x>"][0]
        self.assertEqual((rec["floor_old"], rec["floor_new"]), ("safe", "review"))
        self.assertEqual(rec["delta"], "raised")
        self.assertEqual(rec["dev"], ["nieuwe_vorm"])
        self.assertEqual(rec["verdict_ledger"], "safe")
        self.assertFalse(rec["hard_old"])
        self.assertFalse(rec["hard_new"])
        self.assertGreater(rec["prompt_len_new"], rec["prompt_len_old"])
        self.assertIn("eerste keer deze vorm bij deze afzender", rec["delta_hits"])

        out = pathlib.Path("/tmp") / f"replay_test_{id(self)}.json"
        rc._write_json(out, {"mailbox": "robin@example.test", "ledger": "test",
                             "folders_searched": ["INBOX"]},
                       rows, rc.summarize(rows), [])
        data = json.loads(out.read_text())
        out.unlink(missing_ok=True)
        self.assertEqual(set(data["summary"]), {"n", "unchanged", "raised", "lowered",
                                                "missing_from_imap", "no_baseline_row"})
        self.assertEqual(data["summary"]["raised"], 1)
        r0 = data["rows"][0]
        for key in ("uid", "message_id", "from_addr", "floor_old", "floor_new",
                    "hard_old", "hard_new", "dev", "verdict_ledger", "delta"):
            self.assertIn(key, r0)
        self.assertEqual(data["rows"][0]["delta"], "raised")


class DedupAndHistoryTest(unittest.TestCase):
    def test_duplicate_mid_is_judged_once(self):
        dup = dict(DedupAndHistoryTest._row_one(),
                   uid=17401, verdict="duplicate", status="duplicate",
                   first_seen=1763200000.0)
        rows = rc.dedupe_by_mid([DedupAndHistoryTest._row_one(), dup])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["uid"], 17366)
        self.assertEqual(rows[0]["verdict"], "safe")

    @staticmethod
    def _row_one():
        return {"mailbox": "robin@example.test", "uidvalidity": 7, "uid": 17366,
                "message_id": "<d@x>", "first_seen": 1763100000.0,
                "from_addr": "a@x", "subject": "s", "verdict": "safe",
                "category": "overig", "reasons": "", "status": "classified",
                "confidence": 0.9}


class FolderOrderTest(unittest.TestCase):
    def test_genuine_homes_first_bins_last(self):
        listed = ["Trash", "Junk", "Archive/2025", "AI Reviewed", "Archive", "INBOX",
                  "Notes"]
        self.assertEqual(
            rc.candidate_folders(listed, "AI Reviewed", "Junk"),
            ["INBOX", "AI Reviewed", "Archive", "Archive/2025", "Junk", "Trash",
             "Notes"])


class ThreadLevelReplayTest(unittest.TestCase):
    def test_uses_only_rows_that_existed_at_judgement_time(self):
        ledger = [{"message_id": "<thread-1@x>", "verdict": "review", "first_seen": 1e9,
                   "from_addr": "a@x", "subject": None},
                  {"message_id": "<thread-2@x>", "verdict": "phishing",
                   "first_seen": 1e9 + 5_000},           # judged AFTER this mail
                  {"message_id": "<thread-3@x>", "verdict": "suspicious",
                   "first_seen": 1e9 - 5_000, "from_addr": "a@x",
                   "subject": "zelfde onderwerp"}]
        at = 1e9 + 1.0
        lvl = rc.replay_thread_level(ledger, ["<thread-1@x>", "<thread-2@x>"],
                                     "onderwerp verschilt", "a@x", "<self@x>", at)
        self.assertEqual(lvl, 1)          # later harsher mail is invisible
        lvl2 = rc.replay_thread_level(ledger, [], "zelfde onderwerp", "a@x",
                                      "<self@x>", at)
        self.assertEqual(lvl2, 2)


# ------------------------------------------------------------ the AST guard
class NoWriteToolingGuardTest(unittest.TestCase):
    """AST guard, in the test_healthcheck style: parse the source, walk it, refuse."""

    def test_source_has_no_mutation_vocabulary(self):
        src = SCRIPT.read_text()
        tree = ast.parse(src)
        problems: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if VERB_RE.search(node.value):
                    problems.append(f"line {node.lineno}: verb inside a string "
                                    f"{node.value[:60]!r}")
            if isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRS:
                problems.append(f"line {node.lineno}: attribute .{node.attr}()")
            if isinstance(node, ast.ImportFrom):
                if (node.module or "") in FORBIDDEN_MODULES:
                    problems.append(f"line {node.lineno}: import of {node.module}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in {"dokimasia.store", "dokimasia.store_sqlite",
                                      "dokimasia.actions", "dokimasia.main"}:
                        problems.append(f"line {node.lineno}: import of {alias.name}")
        self.assertEqual(problems, [], "de replay mag niets schrijven of verplaatsen")

    def test_the_ledger_readers_are_readonly_by_construction(self):
        src = SCRIPT.read_text()
        self.assertIn("mode=ro", src, "sqlite wordt alleen via URI mode=ro geopend")
        self.assertIn("set_session(readonly=True", src,
                      "psycopg2-sessies zijn structurally readonly")

    def test_the_pipeline_runs_green_on_the_green_path(self):
        # Sanity: the happy path of the exit code is reachable from main-grade pieces.
        rows = [{"missing_from_imap": False, "delta": "unchanged", "no_baseline_row": True},
                {"missing_from_imap": True, "delta": "unbekend", "no_baseline_row": None},
                {"missing_from_imap": False, "delta": "raised", "no_baseline_row": False}]
        self.assertEqual(rc.exit_code(rc.summarize(rows)), 0)
        self.assertEqual(rc.summarize(rows),
                         {"n": 3, "unchanged": 1, "raised": 1, "lowered": 0,
                          "missing_from_imap": 1, "no_baseline_row": 1})


if __name__ == "__main__":
    unittest.main()
