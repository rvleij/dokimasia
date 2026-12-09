"""Fase D2: the four baseline lines in the tier-3 dossier — and its graceful degradation.

The dossier script is DEPLOYED, not vendored: `/etc/dokimasia/scripts/dokimasia-tier3-queue.py` is
the only copy and the 15-minute cron runs it. These tests therefore import that exact file by
absolute path (importlib) instead of a repo copy, so they fail when the deployed script drifts
from what this phase promised.

What is pinned here:
* four lines for a known relation, from the ONE `dokimasia.baseline.lookup` (no query of its
  own — asserted on the source as well as at runtime),
* exactly one `Baseline: niet beschikbaar (<reden>)` line for a missing DSN, an exception or a
  2-second overrun, with the rest of the dossier untouched,
* a dossier that is byte-identical to the pre-D2 text when the baseline is switched off,
* the 2-second budget actually enforced (a sleeping lookup must not hang the run).
"""
import datetime
import importlib.machinery
import importlib.util
import io
import contextlib
import os
import pathlib
import re
import sys
import time
import types
import unittest
from typing import Any
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SCRIPT = ROOT / "scripts/dokimasia-tier3-queue.py"

FOUR = ("Relatie: ", "Gedrag: ", "Gespreksvorm: ", "Laatste mails: ")
UNAVAILABLE = re.compile(r"^Baseline: niet beschikbaar \([^()]+\)$")

REL = {
    "mailbox": "robin@example.com",
    "addr": "jane@example.com",
    "kind": "collega",
    "in_n": 111,
    "out_n": 78,
    "in_junk": 0,
    "in_trash": 10,
    "replied": True,
    "reply_rate": 0.2,
    "reply_latency_h": 0.20916666666666667,
    "initiations": 42,
    "first_seen": datetime.date(2026, 5, 27),
    "last_seen": datetime.date(2026, 11, 14),
    "days_since": 0.59,
    "dormant": False,
    "n_shapes": 18,
    "shapes_top": [("melding/notificatie|a1l0|att|rp", 36),
                   ("afspraak|a1l0|att|rp", 15),
                   ("werk/vacature|a1l0|att|rp", 14)],
    "dev_kinds": ["antwoordpatroon_gebroken", "eerste_contact",
                  "intentie_verschuiving", "nieuwe_vorm"],
    "last_in": {"at": datetime.date(2026, 11, 14), "intent": "werk/vacature"},
    "last_out": {"at": datetime.date(2026, 11, 14), "intent": "persoonlijk"},
    "twin": None,
    "dom_first_seen": datetime.date(2025, 11, 14),
}

# One real escalation row (id 2 of the live ledger, copied read-only on 2026-11-15) with the
# sender swapped for a real baseline contact so the baseline block has something to say.
ROW = {
    "mailbox": "robin@example.com",
    "id": 99,
    "campaign": "d2proef",
    "campaign_label": "D2 proefdossier",
    "from_addr": "jane@example.com",
    "from_domain": "example.com",
    "subject": "Philips Company | VP of Global IT & Digital Transformation | "
               "\u20ac180K\u2013\u20ac240K+ Total Compensation",
    "category": "recruiter",
    "model_verdict": "review",
    "confidence": 0.70,
    "model_reasons": "Backfill: campagne uit fase 0 zonder reputation-regel.",
    "trigger_reasons": "backfill fase 0: Hire Axis / Racheal B, bevestigde scam, "
                       "campagne nog onbekend",
    "uid": 16999,
    "message_id": "<d2-proof-jane@example.com>",
}

# The dossier exactly as the PRE-D2 script printed it (captured from the deployed copy on
# 2026-11-15 before the change, with `_save_message` finding nothing). Byte-for-byte, because
# "--no-baseline" is a promise about output, not about code paths.
PRE_D2_DOSSIER = (
    "QUEUE: 1 escalatie (id 99, campagne d2proef)\n"
    "  afzender  : jane@example.com  (domein example.com)\n"
    "  onderwerp : Philips Company | VP of Global IT & Digital Transformation | "
    "\u20ac180K\u2013\u20ac240K+ Total Compensation\n"
    "  categorie : recruiter\n"
    "  model     : review 0.70 \u2014 Backfill: campagne uit fase 0 zonder reputation-regel.\n"
    "  trigger   : backfill fase 0: Hire Axis / Racheal B, bevestigde scam, "
    "campagne nog onbekend\n"
    "  patroon   : D2 proefdossier\n"
    "  bericht   : NIET GEVONDEN\n"
    "  message-id: <d2-proof-jane@example.com>\n"
)


def _load_script():
    """Import the DEPLOYED script by absolute path — there is no repo copy to fall back on."""
    loader = importlib.machinery.SourceFileLoader("dokimasia_tier3_queue", str(SCRIPT))
    spec = importlib.util.spec_from_loader("dokimasia_tier3_queue", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@unittest.skipUnless(SCRIPT.exists(), f"deployed script missing: {SCRIPT}")
class Tier3DossierTest(unittest.TestCase):
    module: Any = None

    @classmethod
    def setUpClass(cls):
        cls.module = _load_script()

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _cfg(mailbox="robin@example.com"):
        return types.SimpleNamespace(imap=types.SimpleNamespace(mailbox=mailbox))

    def _baseline_module(self):
        return importlib.import_module("dokimasia.baseline")

    def _with_stub(self, **kwargs):
        """A Baseline stand-in: `lookup` described by kwargs (return_value/side_effect)."""
        calls = []

        class Stub:
            def __init__(self, dsn=None, schema="dokimasia", *, with_recent=False):
                self.dsn = dsn
                self.with_recent = with_recent

            def lookup(self, mailbox, addr, dom="", **kw):
                calls.append({"mailbox": mailbox, "addr": addr, "dom": dom,
                              "with_recent": self.with_recent, **kw})
                effect = kwargs.get("side_effect")
                if effect is not None:
                    return effect()
                return kwargs.get("return_value")

            def close(self):
                return None

        return self._patch_baseline(Stub, calls)

    def _patch_baseline(self, stub_cls, calls, dsn="postgresql://stub/db"):
        """Patch the module's Baseline AND the DSN resolver the script calls."""
        baseline = self._baseline_module()
        for patcher in (mock.patch.object(baseline, "Baseline", stub_cls),
                        mock.patch.object(baseline, "resolve_dsn", lambda *a, **k: dsn)):
            patcher.start()
            self.addCleanup(patcher.stop)
        return calls

    def _dossier(self, *, with_baseline, baseline_lines=None, mailbox='robin@example.com'):
        """`_dossier_lines` with the IMAP fetch stubbed out (it is not what this phase tests)."""
        cfg = self._cfg(mailbox)
        row = dict(ROW, mailbox=mailbox)
        with mock.patch.object(self.module, "_save_message", return_value=""):
            if baseline_lines is None:
                return self.module._dossier_lines(cfg, row, with_baseline=with_baseline)
            with mock.patch.object(self.module, "_baseline_lines", return_value=baseline_lines):
                return self.module._dossier_lines(cfg, row, with_baseline=with_baseline)

    # --- (a) four lines from the one lookup -------------------------------
    def test_four_lines_for_a_known_relation(self):
        calls = self._with_stub(return_value=dict(REL))
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertEqual(len(lines), 4, lines)
        for line, prefix in zip(lines, FOUR):
            self.assertTrue(line.startswith(prefix), f"{line!r} does not start with {prefix!r}")
        self.assertEqual(lines[0],
                         "Relatie: collega, bekend sinds 2026-05 \u2014 111 in / 78 uit, "
                         "antwoordt 20% (mediaan 0.2u)")
        self.assertEqual(lines[1], "Gedrag: 0x junk, 10x trash, 42 gesprekken zelf gestart")
        self.assertEqual(
            lines[2],
            "Gespreksvorm: melding/notificatie|a1l0|att|rp (36), afspraak|a1l0|att|rp (15), "
            "werk/vacature|a1l0|att|rp (14) \u2014 afwijking: antwoordpatroon_gebroken, "
            "eerste_contact, intentie_verschuiving, nieuwe_vorm")
        self.assertEqual(lines[3],
                         "Laatste mails: in 2026-11-14 (werk/vacature) / "
                         "uit 2026-11-14 (persoonlijk)")
        # Exactly ONE lookup, with the relation's own address and the extension asked for.
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0]["addr"], "jane@example.com")
        self.assertEqual(calls[0]["dom"], "example.com")

    def test_the_lookup_is_asked_for_the_recent_mail_extension(self):
        """`with_recent=True`: the dossier needs the last-mail-per-direction columns."""
        seen = {}

        class Stub:
            def __init__(self, dsn=None, schema="dokimasia", *, with_recent=False):
                seen["dsn"] = dsn
                seen["with_recent"] = with_recent

            def lookup(self, *a, **k):
                return dict(REL)

            def close(self):
                return None

        self._patch_baseline(Stub, [], dsn="postgresql://resolved/db")
        self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertTrue(seen["with_recent"], "the dossier must request last_in/last_out")
        self.assertEqual(seen["dsn"], "postgresql://resolved/db",
                         "the DSN the resolver found is the one used — no second source")

    def test_empty_parts_are_named_not_invented(self):
        """No shapes, no deviations, one direction only: three/four lines, never a guess."""
        rel = dict(REL, shapes_top=[], dev_kinds=[], last_out=None, in_junk=0, in_trash=0,
                   initiations=0, reply_latency_h=None)
        self._with_stub(return_value=rel)
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertIn("Gespreksvorm: geen \u2014 afwijking: geen", lines)
        self.assertEqual(lines[3], "Laatste mails: in 2026-11-14 (werk/vacature)")
        self.assertEqual(lines[1], "Gedrag: 0x junk, 0x trash, 0 gesprekken zelf gestart")
        self.assertIn("(mediaan ?u)", lines[0])

    def test_no_direction_means_no_last_mails_line(self):
        rel = dict(REL, last_in=None, last_out=None)
        self._with_stub(return_value=rel)
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertEqual(len(lines), 3)
        self.assertFalse(any(line.startswith("Laatste mails:") for line in lines))

    # --- (b) one line on every failure ------------------------------------
    def test_exception_becomes_one_line(self):
        def boom():
            raise ValueError("database said no")

        self._with_stub(side_effect=boom)
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertEqual(lines, ["Baseline: niet beschikbaar (ValueError)"])

    def test_none_becomes_one_line(self):
        self._with_stub(return_value=None)
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], UNAVAILABLE)

    def test_missing_dsn_becomes_one_line(self):
        """No DSN anywhere: one line naming the reason, no lookup attempted."""
        class Unreachable:
            def __init__(self, *a, **k):
                raise AssertionError("no DSN must mean no lookup")

        self._patch_baseline(Unreachable, [], dsn=None)
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertEqual(lines, ["Baseline: niet beschikbaar (geen DSN geconfigureerd)"])

    def test_the_lookups_own_absence_reason_is_quoted(self):
        """An empty relation keeps the module's own wording (it logs it once, in Dutch)."""
        baseline = self._baseline_module()
        def absent(*args, **kwargs):
            import logging
            logging.getLogger('dokimasia.baseline').warning('relatie-baseline niet beschikbaar (geen relatie bekend)')
            return None
        self._with_stub(side_effect=absent)
        lines = self.module._baseline_lines("partner@example.com", "niemand@nergens.example", "x")
        self.assertEqual(lines, ["Baseline: niet beschikbaar (geen relatie bekend)"])

    def test_the_absence_line_never_leaks_the_dsn(self):
        """The exception TYPE only: psycopg2 echoes a malformed DSN inside its error text."""
        def boom():
            raise RuntimeError("connection to server at host=127.0.0.1 password=s3cret failed")

        self._with_stub(side_effect=boom)
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        self.assertEqual(lines, ["Baseline: niet beschikbaar (RuntimeError)"])
        self.assertNotIn("s3cret", "\n".join(lines))

    def test_the_dossier_is_otherwise_unchanged_by_an_unavailable_baseline(self):
        lines = self._dossier(with_baseline=True,
                              baseline_lines=["Baseline: niet beschikbaar (OperationalError)"])
        self.assertEqual(len(lines), len(self._dossier(with_baseline=False)) + 1)
        self.assertIn("  Baseline: niet beschikbaar (OperationalError)", lines)
        rest = [line for line in lines if "Baseline:" not in line]
        self.assertEqual(rest, self._dossier(with_baseline=False))

    def test_the_baseline_lines_are_indented_like_the_rest(self):
        self._with_stub(return_value=dict(REL))
        lines = self._dossier(with_baseline=True, mailbox='partner@example.com')
        block = lines[7:11]
        self.assertEqual(block[0], "  Relatie: collega, bekend sinds 2026-05 \u2014 "
                                   "111 in / 78 uit, antwoordt 20% (mediaan 0.2u)")

    # --- (c) byte-identical with the baseline off -------------------------
    def test_no_baseline_is_byte_identical_to_the_pre_d2_dossier(self):
        with mock.patch.object(self.module, "_save_message", return_value=""):
            text = "\n".join(self.module._dossier_lines(self._cfg(), ROW,
                                                        with_baseline=False)) + "\n"
        self.assertEqual(text.encode(), PRE_D2_DOSSIER.encode())

    def test_no_baseline_never_calls_the_lookup(self):
        def forbidden(*a, **k):
            raise AssertionError("--no-baseline must not touch the baseline at all")

        with mock.patch.object(self.module, "_baseline_lines", forbidden), \
                mock.patch.object(self.module, "_save_message", return_value=""):
            lines = self.module._dossier_lines(self._cfg(), ROW, with_baseline=False)
        self.assertEqual("\n".join(lines) + "\n", PRE_D2_DOSSIER)

    def test_the_flag_and_the_env_switch(self):
        self.assertFalse(self.module.baseline_enabled(argv=[], env={"DOKIMASIA_BASELINE": "off"}))
        self.assertFalse(self.module.baseline_enabled(argv=[], env={"DOKIMASIA_BASELINE": "0"}))
        self.assertTrue(self.module.baseline_enabled(argv=[], env={}))
        self.assertTrue(self.module.baseline_enabled(argv=[], env={"DOKIMASIA_BASELINE": "on"}))
        self.assertFalse(self.module.baseline_enabled(argv=["--no-baseline"], env={}))

    # --- (d) the 2-second budget is real ----------------------------------
    def test_a_sleeping_lookup_cannot_hang_the_dossier(self):
        sleep_s = 5.0
        self.assertLess(self.module.BASELINE_BUDGET_S, sleep_s)

        def slow():
            time.sleep(sleep_s)
            return dict(REL)

        self._with_stub(side_effect=slow)
        started = time.monotonic()
        lines = self.module._baseline_lines("partner@example.com", "jane@example.com", "example.com")
        elapsed = time.monotonic() - started
        self.assertEqual(lines, [f"Baseline: niet beschikbaar (timeout na "
                                 f"{self.module.BASELINE_BUDGET_S:.0f}s)"])
        self.assertLess(elapsed, self.module.BASELINE_BUDGET_S + 1.0,
                        f"the budget did not bite: {elapsed:.2f}s")

    # --- (e) no second query in the script --------------------------------
    def test_the_script_owns_no_baseline_query(self):
        source = SCRIPT.read_text(encoding="utf-8")
        body = "\n".join(line for line in source.splitlines()
                         if not line.lstrip().startswith("#"))
        self.assertEqual(body.count(".lookup("), 1,
                         "one call site for the one lookup")
        self.assertNotIn("import psycopg2", body,
                         "the database driver belongs to dokimasia.baseline, not to this script")
        self.assertNotIn("psycopg2.connect", body,
                         "the script must not open a database connection of its own")
        self.assertEqual(body.count("Baseline("), 1,
                         "one construction site — the DSN comes from resolve_dsn()")
        for table in ("contact", "shape_seen", "rel_dev", "msg_copy", "msg_recip",
                      "rel_effective"):
            self.assertNotIn(f"FROM {table}", body, f"the script queries {table} itself")
            self.assertNotIn(f"JOIN {table}", body, f"the script queries {table} itself")
        self.assertEqual(body.count(".execute("), 0,
                         "this script owns no raw SQL; queue reads go through lane_source.read_queue")

    def test_the_queue_uses_lane_source_without_sqlite(self):
        """Queue reads go through lane_source.read_queue; no direct sqlite3 connection exists."""
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("read_queue(", source)
        self.assertNotIn("import sqlite3", source)
        self.assertNotIn("sqlite3.connect", source)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
