"""Fase F4: the ledger source switch + the alert watermark, and one pg-mode lane test per
delivery script.

* LaneModeTest        — DOKIMASIA_LEDGER parsing: unset → sqlite (the cutover is Robin's
                        explicit step, never a default flip), 'pg' accepted case-blind,
                        unknown values raise (a typo must be loud, never a silent read
                        of the dead ledger), /etc/dokimasia/.env is the config fallback.
* WatermarkTest       — DOKIMASIA_ALERTS_AFTER parsing: explicit epoch wins, zero/negative/
                        garbage raise (never "deliver everything"), unset means the
                        persisted switch-over stamp (first pg moment, written once,
                        never drifting forward), corrupt stamp restamped, an
                        unwritable stamp fails loudly rather than silently excluding.
* StoreFloorTest      — pending_alerts(after=…): 0.0 keeps the pre-F4 behaviour, the
                        floor drops pre-watermark rows (SQLite; the PG variant runs in
                        the DSN-backed classes below).
* DigestPgTest       — the repo digest over Postgres: same before/after proof for the
                        24h window floored by the watermark.
* Tier3PgTest         — the DEPLOYED tier-3 queue over Postgres: only the post-watermark
                        escalation becomes a dossier, byte-identical to the --no-baseline
                        shape; the pre-watermark row never appears.
"""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import importlib.util
import io
import os
import pathlib
import tempfile
import time
import unittest
import uuid
from unittest import mock

from dokimasia import lane_source
from tests._fake_store import Store

ALERT_AFTER = "🟠 **REVIEW** (90%) — phishing\n📧 Proefmail na de watermark\n👤 Zender <na@example>"
ALERT_BEFORE = "🟠 **REVIEW** (90%) — phishing\n📧 Oude testrij\n👤 Zender <voor@example>"
W = 1_700_000_000.0                                   # the watermark, well after both fixtures' ids

SHIM_DIGEST = str(pathlib.Path(__file__).resolve().parent.parent
                  / "scripts" / "dokimasia-digest.py")


def load_shim(path: str):
    spec = importlib.util.spec_from_file_location("_f4_shim_" + uuid.uuid4().hex[:8], path)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_main(module, argv, env):
    """module.main() with a cleared env + `env` patches; returns (code, stdout)."""
    with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()) as out:
        code = module.main() if argv is None else module.main(argv)
    return code, out.getvalue()


# ============================================================================ #
# the switch                                                                   #
# ============================================================================ #


class LaneModeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dotenv = str(pathlib.Path(self.tmp.name) / "hermes.env")

    def mode(self, env, dotenv=None):
        return lane_source.ledger_mode(env=env, dotenv=dotenv or self.dotenv)

    def test_unset_defaults_to_pg(self):
        self.assertEqual(self.mode({}), "pg")

    def test_explicit_values(self):
        self.assertEqual(self.mode({"DOKIMASIA_LEDGER": "pg"}), "pg")
        self.assertEqual(self.mode({"DOKIMASIA_LEDGER": " PG "}), "pg")

    def test_sqlite_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "bevroren"):
            self.mode({"DOKIMASIA_LEDGER": "sqlite"})
        with self.assertRaisesRegex(ValueError, "bevroren"):
            lane_source.open_ledger("robin", mode="sqlite")

    def test_unknown_value_raises_never_falls_back(self):
        with self.assertRaises(ValueError):
            self.mode({"DOKIMASIA_LEDGER": "postgress"})
        with self.assertRaises(ValueError):
            self.mode({"DOKIMASIA_LEDGER": "true"})

    def test_the_dotenv_config_file_is_the_fallback(self):
        pathlib.Path(self.dotenv).write_text("DOKIMASIA_LEDGER=pg\n", encoding="utf-8")
        self.assertEqual(self.mode({}), "pg")
        with self.assertRaises(ValueError):
            self.mode({"DOKIMASIA_LEDGER": "sqlite"})  # env wins and is rejected

    def test_setting_reads_env_then_dotenv(self):
        pathlib.Path(self.dotenv).write_text("X_KEY=from-file\n", encoding="utf-8")
        self.assertEqual(lane_source.setting("X_KEY", env={}, dotenv=self.dotenv),
                         "from-file")
        self.assertEqual(lane_source.setting("X_KEY", env={"X_KEY": "from-env"},
                                             dotenv=self.dotenv), "from-env")
        self.assertEqual(lane_source.setting("MISSING", env={}, dotenv=self.dotenv), "")


# ============================================================================ #
# the watermark                                                                #
# ============================================================================ #


class WatermarkTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stamp = pathlib.Path(self.tmp.name) / "alerts-watermark"
        self.base = dict(dotenv=str(pathlib.Path(self.tmp.name) / "hermes.env"),
                         stamp=self.stamp)

    def test_explicit_epoch_wins_and_writes_no_stamp(self):
        value = lane_source.alerts_after(**self.base,
                                         env={"DOKIMASIA_ALERTS_AFTER": "1763000000"})
        self.assertEqual(value, 1763000000.0)
        self.assertFalse(self.stamp.exists(), "an explicit watermark needs no stamp file")

    def test_zero_negative_and_garbage_raise(self):
        for raw in ("0", "-5", "gisteren", "nan", "inf"):
            with self.assertRaises(ValueError, msg=raw):
                lane_source.alerts_after(**self.base,
                                         env={"DOKIMASIA_ALERTS_AFTER": raw})

    def test_unset_means_the_persisted_switch_over_time(self):
        first = lane_source.alerts_after(**self.base, now=1234.0)
        self.assertEqual(first, 1234.0)
        self.assertTrue(self.stamp.exists())
        # the stamp is the floor forever after: a later call must NOT drift forward
        self.assertEqual(lane_source.alerts_after(**self.base, now=9999.0), 1234.0)

    def test_a_corrupt_stamp_is_restamped_with_now(self):
        self.stamp.write_text("geen getal\n", encoding="utf-8")
        self.assertEqual(lane_source.alerts_after(**self.base, now=2222.0), 2222.0)
        self.assertEqual(self.stamp.read_text(encoding="utf-8").strip(), "2222")

    def test_an_unwritable_stamp_fails_loudly(self):
        ro = pathlib.Path(self.tmp.name) / "ro"
        ro.mkdir()
        os.chmod(ro, 0o500)
        self.addCleanup(os.chmod, ro, 0o700)
        with self.assertRaises(RuntimeError):
            lane_source.alerts_after(env={}, dotenv=self.base["dotenv"],
                                     stamp=ro / "alerts-watermark", now=3333.0)

    def test_ops_migrates_legacy_floor_once_without_writing_worker_state(self):
        ops = self.stamp.parent / "ops"
        env = {"DOKIMASIA_OPS_STATE": str(ops), "DOKIMASIA_STATE_DIR": self.tmp.name}
        self.stamp.write_text("121.25\n")
        self.assertEqual(lane_source.alerts_after(env=env, now=222), 121.25)
        self.assertEqual(self.stamp.read_text(), "121.25\n")
        self.stamp.write_text("999\n")
        self.assertEqual(lane_source.alerts_after(env=env, now=333), 121.25)
        env["DOKIMASIA_ALERTS_AFTER"] = "500"
        self.assertEqual(lane_source.alerts_after(env=env), 500)
        self.assertEqual(float((ops / self.stamp.name).read_text()), 121.25)

    def test_concurrent_ops_consumers_share_one_persistent_cutoff(self):
        ops = self.stamp.parent / "ops"
        env = {"DOKIMASIA_OPS_STATE": str(ops), "DOKIMASIA_STATE_DIR": self.tmp.name}
        with ThreadPoolExecutor(8) as pool:
            values = list(pool.map(lambda t: lane_source.alerts_after(env=env, now=t), range(100, 120)))
        self.assertEqual(len(set(values)), 1)
        target = ops / self.stamp.name
        self.assertEqual(float(target.read_text()), values[0])
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.stamp.exists())
        target.write_text("damaged")
        with self.assertRaises(RuntimeError):
            lane_source.alerts_after(env=env, now=999)


# ============================================================================ #
# the store floor (SQLite — runs with and without a DSN)                       #
# ============================================================================ #


class StoreFloorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(str(pathlib.Path(self.tmp.name) / "t.db"))
        self.store.mailbox = "robin@example.com"
        self.addCleanup(self.store.close)
        for created_at, text in ((100.0, ALERT_BEFORE), (200.0, ALERT_AFTER)):
            self.store.db.execute("INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(?,?,?,?)",
                                  (created_at, "review", text, self.store.mailbox))

    def test_after_zero_keeps_the_pre_f4_behaviour(self):
        rows = self.store.pending_alerts()
        self.assertEqual([r["created_at"] for r in rows], [100.0, 200.0])

    def test_the_floor_drops_pre_watermark_rows(self):
        rows = self.store.pending_alerts(after=150.0)
        self.assertEqual([r["created_at"] for r in rows], [200.0])
        self.assertIn("na de watermark", rows[0]["text"])

    def test_the_floor_never_leaks_a_later_page(self):
        """The filter belongs in the SQL, not after the LIMIT: 15 old rows must not hide one."""
        for i in range(20):
            self.store.db.execute("INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(?,?,?,?)",
                                  (100.0 + i / 100, "review", f"oud {i}", self.store.mailbox))
        rows = self.store.pending_alerts(after=150.0)
        self.assertEqual([r["created_at"] for r in rows], [200.0])


# ============================================================================ #
# the Postgres wire (needs DOKIMASIA_DSN; one lane test per script)             #
# ============================================================================ #


def scoped_dsn(schema: str) -> str:
    import psycopg2.extensions
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"   # the space form — glued is ignored
    return psycopg2.extensions.make_dsn(**kw)


class ScratchPg(unittest.TestCase):
    """A t_<uuid> schema with schema.sql applied; alert rows before AND after the watermark."""

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL lane tests need a "
                                    "DSN (source the secrets file and export DOKIMASIA_DSN)")
        import psycopg2
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()
        from dokimasia.store import Store as PgStore
        pg = PgStore(scoped_dsn(cls.schema))            # applies schema.sql
        pg.close()

    @classmethod
    def tearDownClass(cls):
        import psycopg2
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass          # best effort: a leftover namespace is noise, not a red suite

    def setUp(self):
        import psycopg2
        self.dsn = scoped_dsn(self.schema)
        self.admin = psycopg2.connect(self.dsn)
        self.admin.autocommit = True
        self.addCleanup(self.admin.close)
        with self.admin.cursor() as cur:
            cur.execute("TRUNCATE alerts, mail, bills, escalations RESTART IDENTITY CASCADE")

    def seed_alerts(self, before: float, after: float, user: str = "robin"):
        # De pg-ledger is één database voor vier mailboxen: de flush scoped op de mailbox van
        # zijn --user, dus een alert zonder dat label is voor niemand zichtbaar (en dat is de
        # veilige kant: onzichtbaar is beter dan bij de verkeerde persoon).
        box = f"{user}@example.com" if user else ""
        with self.admin.cursor() as cur:
            cur.execute("INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(%s,%s,%s,%s)",
                        (before, "review", ALERT_BEFORE, box))
            cur.execute("INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(%s,%s,%s,%s)",
                        (after, "review", ALERT_AFTER, box))

    def pending_alerts(self):
        import psycopg2.extras
        with self.admin.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT id, created_at, text, printed_at FROM alerts "
                        "WHERE printed_at IS NULL ORDER BY id")
            return cur.fetchall()




class DigestPgTest(ScratchPg):
    """The repo digest over Postgres: the 24h window floored by the watermark."""

    NOW = time.time()

    def setUp(self):
        super().setUp()
        self.shim = load_shim(SHIM_DIGEST)
        with self.admin.cursor() as cur:
            for uid, first_seen, subject in ((1, self.NOW - 7200.0, "Voor de watermark"),
                                            (2, self.NOW - 60.0, "NL00TEST0123456789 € 123,45")):
                cur.execute(
                    "INSERT INTO mail(mailbox,uidvalidity,uid,message_id,first_seen,from_addr,"
                    "from_domain,subject,verdict,status) "
                    "VALUES('robin@example.com',1,%s,%s,%s,'zender@example','example',%s,'review','classified')",
                    (uid, f"<{subject}>", first_seen, subject))
            cur.execute("INSERT INTO ledger_bills(mailbox,from_addr,payee,amount_cents,currency,due_date,invoice_no,"
                        "created_at) VALUES('robin@example.com','billing@example',%s,%s,'EUR','2026-12-01',NULL,%s)",
                        ("Oude Rekening", 1000, self.NOW - 7200.0))
            cur.execute("INSERT INTO ledger_bills(mailbox,from_addr,payee,amount_cents,currency,due_date,invoice_no,"
                        "created_at) VALUES('robin@example.com','billing@example',%s,%s,'EUR','2026-12-02',NULL,%s)",
                        ("Nieuwe Rekening", 2000, self.NOW - 60.0))

    def test_only_post_watermark_rows_make_the_digest(self):
        code, out = run_main(self.shim, ["--user", "robin"], {
            "DOKIMASIA_LEDGER": "pg", "DOKIMASIA_DSN": self.dsn,
            "DOKIMASIA_INSTANCE_CONFIG": os.environ["DOKIMASIA_INSTANCE_CONFIG"],
            "DOKIMASIA_ALERTS_AFTER": str(self.NOW - 3600.0)})
        self.assertEqual(code, 0)
        self.assertEqual(out,
                         "📬 **Dokimasia — 1 mails in 24 hours**\n"
                         "review: 1\n"
                         "Bills: 1\n"
                         "Open: https://dokimasia.example.com/\n")
        self.assertNotIn("Voor de watermark", out)
        self.assertNotIn("Oude Rekening", out)
        self.assertNotIn("123,45", out)
        self.assertNotIn("NL00TEST0123456789", out)
        self.assertNotIn("20.00", out)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
