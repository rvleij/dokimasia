"""Fase C2 tests: bge-m3 shape embeddings (shape_vec, pending queue, HNSW, similarity).

No test ever touches the DeepInfra network: the DB-backed class injects a deterministic
fake provider (intent one-hot + tiny hash noise, so same-intent texts cluster at ~1.0 and
cross-intent texts sit near 0 — which lets the --similarity-check verdicts be asserted
mechanically). The provider transport itself (retry, backoff, 4xx-no-retry) is tested
against a patched urlopen. Pending-queue behaviour on provider failure gets its own DB
test, as does the drain on a later healthy run.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import pathlib
import re
import tempfile
import unittest
import urllib.error
import uuid
from unittest import mock

import psycopg2
import psycopg2.extensions

_HERE = pathlib.Path(__file__).resolve().parent
_ES_PATH = _HERE.parent / "scripts" / "embed_shapes.py"
_SPEC = importlib.util.spec_from_file_location("embed_shapes", _ES_PATH)
ES = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ES)


def t(days, hours=0.0):
    import datetime as dt
    return dt.datetime(2026, 1, 5, 0, 0, tzinfo=dt.timezone.utc) + dt.timedelta(
        days=days, hours=hours)


class ComposeTest(unittest.TestCase):
    """The privacy lock: the HTTP input is composed from approved store fields only."""

    def test_text_is_the_agreed_thin_tuple(self):
        text = ES.compose_embedding_text("re: gezellig weekend", "persoonlijk",
                                         "persoonlijk|a0l0|txt|rp", "familie", "example.com")
        self.assertEqual(text, "re: gezellig weekend | intent=persoonlijk | "
                               "shape=persoonlijk|a0l0|txt|rp | kind=familie | "
                               "first=example.com")

    def test_builder_only_accepts_derived_fields(self):
        import inspect
        params = list(inspect.signature(ES.compose_embedding_text).parameters)
        self.assertEqual(params, ["subj_key", "intent", "shape", "kind", "first_dom"])
        # no full-subject or body parameter can be smuggled in by position
        with self.assertRaises(TypeError):
            ES.compose_embedding_text("a", "b", "c", "d", "e", "full subject here")

    def test_full_subject_cary_never_reaches_the_text(self, canary="KANAARIE"):
        # even a canary-shaped subject_key stays a normalised store field; there is no
        # path from a raw subject to the text (no such column exists in the store)
        self.assertNotIn("Subject", ES.compose_embedding_text("re: factuur 47", "factuur",
                                                             "factuur|a1l0|att|in",
                                                             "financieel", "abn-amro.nl"))
        self.assertIn("factuur 47", ES.compose_embedding_text("re: factuur 47", "factuur",
                                                             "factuur|a1l0|att|in",
                                                             "financieel", "abn-amro.nl"))

    def test_module_has_no_body_or_fetch_path(self):
        src = _ES_PATH.read_text(encoding="utf-8")
        for forbidden in ("imaplib", "BODY[", "RFC822", ".subject", "PEEK", "fetch("):
            self.assertNotIn(forbidden, src, forbidden)
        self.assertIn("subj_key", src)             # the approved store field, and only it


class FakeHTTPError(urllib.error.URLError):
    """A close-free stand-in for HTTPError: same .code semantics, no ResourceWarning."""

    def __init__(self, code: int):
        super().__init__(f"fake HTTP {code}")
        self.code = code


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload, self.status = payload, status

    def read(self):
        if self.status != 200:
            raise FakeHTTPError(self.status)
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_urlopen(payload, status=200):
    """A patched urlopen returning a fixed payload/status."""
    def opener(_req, timeout=0):
        return FakeResponse(payload, status)
    return opener


class ProviderTransportTest(unittest.TestCase):
    """Retry/backoff/4xx policy of the DeepInfra transport (no network)."""

    def setUp(self):
        # the transport tests patch the dimension contract: this class only exercises
        # plumbing (retry, backoff, code classes), not the bge-m3 geometry
        dims = mock.patch.object(ES, "DIMS", 2)
        dims.start()
        self.addCleanup(dims.stop)
        self.sleeps = []
        sleep_mock = mock.patch.object(ES.time, "sleep",
                                       side_effect=lambda s: self.sleeps.append(s))
        sleep_mock.start()
        self.addCleanup(sleep_mock.stop)

    @staticmethod
    def ok_payload():
        return (b'{"data":[{"embedding":[1.0,0.0]},{"embedding":[0.0,1.0]}],'
                b'"usage":{"prompt_tokens":11,"total_tokens":11}}')

    def test_success_returns_vectors_and_counts_tokens(self):
        provider = ES.EmbeddingProvider("k")
        with mock.patch.object(ES.urllib.request, "urlopen",
                               fake_urlopen(self.ok_payload())):
            vectors = provider.post(["a", "b"])
        self.assertEqual(vectors, [[1.0, 0.0], [0.0, 1.0]])
        self.assertEqual((provider.calls, provider.tokens), (1, 11))

    def test_5xx_is_retried_with_backoff_then_succeeds(self):
        provider = ES.EmbeddingProvider("k")
        responses = [FakeResponse(b"nope", status=500),
                     FakeResponse(b"nope", status=500),
                     FakeResponse(self.ok_payload())]
        with mock.patch.object(ES.urllib.request, "urlopen", side_effect=responses):
            vectors = provider.post(["a", "b"])
        self.assertEqual(len(vectors), 2)
        self.assertEqual(provider.calls, 3)
        self.assertEqual([s for s in self.sleeps], [1, 2])

    def test_4xx_terminates_immediately(self):
        provider = ES.EmbeddingProvider("k")
        with mock.patch.object(ES.urllib.request, "urlopen",
                               side_effect=lambda *a, **k:
                               FakeResponse(b"nope", status=401)):
            with self.assertRaises(ES.ProviderError):
                provider.post(["a"])
        self.assertEqual(provider.calls, 1)        # no retry on 4xx: it cannot help

    def test_persistent_5xx_raises_after_retries(self):
        provider = ES.EmbeddingProvider("k")
        with mock.patch.object(ES.urllib.request, "urlopen",
                               side_effect=lambda *a, **k:
                               FakeResponse(b"nope", status=503)):
            with self.assertRaises(ES.ProviderError):
                provider.post(["a"])
        self.assertEqual(provider.calls, 4)        # 1 attempt + 3 retries
        self.assertEqual([s for s in self.sleeps], [1, 2, 4])


class FakeEmbedder:
    """Deterministic provider: intent one-hot + tiny hash noise on bge-m3's 1024 dims.
    Records the exact texts it saw (the runtime privacy canary)."""

    def __init__(self, fail=False):
        self.calls, self.tokens = 0, 0
        self.fail = fail
        self.texts: list[str] = []

    def post(self, batch):
        self.calls += 1
        self.texts.extend(batch)
        if self.fail:
            raise ES.ProviderError("provider failing (fake)")
        vecs = []
        for text in batch:
            m = re.search(r"intent=([^\s|]+)", text)
            anchor = (int(hashlib.sha256(m.group(1).encode()).hexdigest()[:8], 16)
                      % 1000) + 12 if m else 1000
            vec = [0.0] * 1024
            vec[anchor] = 1.0
            seed = hashlib.sha256(text.encode()).digest()
            for j in range(1024):
                vec[j] += (seed[j % 32] / 25.5) * 1e-3   # ≤1e-3 noise: intent dominates
            vecs.append(vec)
        self.tokens += len(batch) * 8
        return vecs


def scoped_dsn(schema: str) -> str:
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"
    return psycopg2.extensions.make_dsn(**kw)


class EmbedShapesPostgresTest(unittest.TestCase):
    """run_embeddings/similarity_check against a per-class t_<uuid> schema."""

    MAIL = "robin@c2t.example"

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "needs a DSN")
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
            admin = psycopg2.connect(cls.dsn)
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass

    def setUp(self):
        self.writer = None

    def tearDown(self):
        if self.writer is not None:
            self.writer.close()
            self.writer = None

    def open_writer(self):
        self.writer = ES.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        return self.writer

    def rows(self, table, columns="*", where="", args=()):
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT {columns} FROM "{self.schema}"."{table}" {where}', args)
        out = cur.fetchall()
        cur.close()
        return out

    def seed_pairs(self):
        cur = self.writer.db.cursor()
        cur.execute(f'TRUNCATE "{self.schema}"."contact", "{self.schema}"."msg", '
                    f'"{self.schema}"."msg_copy", "{self.schema}"."msg_recip", '
                    f'"{self.schema}"."shape_vec", "{self.schema}"."shape_vec_pending" '
                    "CASCADE")
        self.writer.db.commit()
        cur.close()
        msgs = [
            # (mid, from, dom, intent, shape, subj_key, recip, recip_kind)
            ("n1", "hello@mailer-a.example", "mailer-a.example", "newsletter/marketing"),
            ("n2", "news@mailer-a.example", "mailer-a.example", "newsletter/marketing"),
            ("n3", "brief@mailer-b.example", "mailer-b.example", "newsletter/marketing"),
            ("b1", "payments@bank-c.example", "bank-c.example", "payment_request"),
            ("b2", "incasso@collector-d.example", "collector-d.example", "payment_request"),
            ("p1", "mama@familie-e.example", "familie-e.example", "personal"),
        ]
        shape = "newsletter/marketing|a0l1|txt|in"
        self.subj_keys = {"n1": "vve nieuws week 45", "n2": "vve nieuws week 46",
                          "n3": "product nieuws november", "b1": "betaalverzoek 47 euro",
                          "b2": "betaalverzoek openstaande termijn", "p1": "re: gezellig"}
        for uid, (mid, from_addr, _dom, intent) in enumerate(msgs):
            cur = self.writer.db.cursor()
            cur.execute(f'INSERT INTO "{self.schema}"."msg" (mid, sent_at, from_addr, '
                        "from_dom, subj_key, thread, has_attach, is_list, intent, shape, "
                        "to_hash, direction) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'i')",
                        (mid, t(0), from_addr, _dom, self.subj_keys[mid], mid, False, True,
                         intent, shape, "deprecated"))
            cur.execute(f'INSERT INTO "{self.schema}"."msg_copy" (mailbox, folder, '
                        "uidvalidity, uid, mid, folder_class, direction) "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        (self.MAIL, "INBOX", 42, uid, mid, "inbox", "i"))
            cur.execute(f'INSERT INTO "{self.schema}"."msg_recip" (mailbox, mid, addr, kind) '
                        "VALUES (%s,%s,%s,%s)", (self.MAIL, mid, self.MAIL, "to"))
            cur.close()
        cur = self.writer.db.cursor()
        for addr, kind in (("hello@mailer-a.example", "nieuwsbrief"),
                           ("payments@bank-c.example", "financieel")):
            cur.execute(f'INSERT INTO "{self.schema}"."contact" (mailbox, addr, dom, kind, '
                        "kind_source, in_n) VALUES (%s,%s,%s,%s,'rule',1)",
                        (self.MAIL, addr, addr.rsplit("@", 1)[-1], kind))
        self.writer.db.commit()
        cur.close()

    def test_run_embeddings_loads_every_pair_and_is_idempotent(self):
        self.open_writer()
        self.seed_pairs()
        fake = FakeEmbedder()
        ES.run_embeddings(self.writer, self.schema, fake, batch_size=2)
        pairs = self.rows("shape_vec", "mailbox, mid", "ORDER BY mailbox, mid")
        self.assertEqual(len(pairs), 6)
        addrs = {mid: addr for (_m, addr, mid) in self.rows(
            "shape_vec", "mailbox, addr, mid")}
        self.assertEqual(addrs["n1"], "hello@mailer-a.example")   # inbound pair: its sender
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT count(*) FROM "{self.schema}"."shape_vec" '
                    "WHERE vector_dims(vec) = 1024")
        self.assertEqual(int(cur.fetchone()[0]), 6)
        cur.close()
        # the pending queue is empty and the runtime privacy canary holds: the provider
        # only ever saw the composed texts, i.e. subject_key + labels, never a full subject
        self.assertEqual(self.rows("shape_vec_pending"), [])
        firsts = {text.split(" | ")[0] for text in fake.texts}
        self.assertTrue(firsts and set(firsts) <= set(self.subj_keys.values()), fake.texts)
        second = FakeEmbedder()
        stats = ES.run_embeddings(self.writer, self.schema, second, batch_size=2)
        self.assertEqual(second.calls, 0, "already-embedded pairs embed no second time")
        self.assertEqual((stats["to_embed"], stats["embedded"]), (0, 0))
        self.assertEqual(stats["pairs"], 6)

    def test_provider_failure_queues_pending_without_failing_the_run(self):
        self.open_writer()
        self.seed_pairs()
        stats = ES.run_embeddings(self.writer, self.schema, FakeEmbedder(fail=True),
                                  batch_size=2)
        self.assertEqual(stats["failed_batches"], 3)         # 6 pairs / batch 2
        self.assertEqual(stats["embedded"], 0)
        self.assertEqual(len(self.rows("shape_vec")), 0)
        pending = self.rows("shape_vec_pending", "mailbox, mid", "ORDER BY mid")
        self.assertEqual(len(pending), 6)
        self.assertEqual([mid for (_m, mid) in pending],
                         ["b1", "b2", "n1", "n2", "n3", "p1"])   # deterministic order

    def test_healthy_run_drains_the_pending_queue_first(self):
        self.open_writer()
        self.seed_pairs()
        ES.run_embeddings(self.writer, self.schema, FakeEmbedder(fail=True), batch_size=2)
        # two drain situations: n3's pair VANISHED (its copy is gone) and p1 already
        # holds a vector from before the failure — both must clear out of pending
        cur = self.writer.db.cursor()
        cur.execute(f'DELETE FROM "{self.schema}"."msg" WHERE mid = %s', ("n3",))
        cur.execute(f'INSERT INTO "{self.schema}"."shape_vec" (mailbox, addr, mid, vec) '
                    "VALUES (%s,%s,%s,%s::vector)", (self.MAIL, "p1", "p1", "[" + ",".join(
                        "0.5" for _ in range(1024)) + "]"))
        self.writer.db.commit()
        stats = ES.run_embeddings(self.writer, self.schema, FakeEmbedder(), batch_size=64)
        self.assertEqual(stats["pending_before"], 6, "the failed batch waits in pending")
        self.assertEqual(stats["embedded"], 4)     # p1 already holds its vector: skip
        self.assertEqual(stats["resolved_cleared"], 1, "p1 was meanwhile embedded")
        self.assertEqual(stats["orphans_cleared"], 1, "n3 vanished: its row clears")
        self.assertEqual(self.rows("shape_vec_pending"), [])
        self.assertEqual(len(self.rows("shape_vec")), 5)

    def test_dry_run_makes_no_http_call_and_needs_no_key(self):
        self.open_writer()
        self.seed_pairs()
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"DOKIMASIA_DSN": scoped_dsn(self.schema)}):
            with contextlib.redirect_stdout(out):
                code = ES.main(["--schema", self.schema, "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("6 (mailbox, mid) pairs -> 1 batches", out.getvalue())
        self.assertIn("no HTTP call, nothing written", out.getvalue())
        self.assertIn("'betaalverzoek 47 euro |", out.getvalue())  # sample input printed
        self.assertEqual(len(self.rows("shape_vec")), 0)          # nothing written

    def test_similarity_check_reports_the_claimed_cluster(self):
        self.open_writer()
        self.seed_pairs()
        ES.run_embeddings(self.writer, self.schema, FakeEmbedder(), batch_size=64)
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"DOKIMASIA_DSN": scoped_dsn(self.schema)}):
            with contextlib.redirect_stdout(out):
                code = ES.main(["--schema", self.schema, "--similarity-check"])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("nieuwsbrief, two different sender domains", text)
        self.assertIn("betaalverzoek, two different sender domains", text)
        self.assertIn("persoonlijk", text)
        self.assertIn("verdict (computed from the printed numbers above)", text)
        # the fake's intent one-hot makes cross-sender same-intent pairs land ~1.0 while
        # the personal mail's nearest neighbour sits near 0: the check must SEE that
        mutual = re.search(r"mutual cosine of the two: ([\d.]+)", text)
        self.assertIsNotNone(mutual)
        self.assertGreaterEqual(float(mutual.group(1)), 0.99)
        self.assertIn("precision@20 = 2/5 neighbours share intent newsletter/marketing "
                      "(base rate 50.0%)", text)      # 5 other mails in this small fixture
        verdict = re.search(r"nieuwsbrief-cluster: the cross-sender pair sits ABOVE", text)
        self.assertIsNotNone(verdict, text)

    def test_similarity_check_honestly_reports_missing_two_party_cases(self):
        self.open_writer()
        self.seed_pairs()
        # drop the collector: betaalverzoek has a single sender domain left
        cur = self.writer.db.cursor()
        cur.execute(f'UPDATE "{self.schema}"."msg" SET from_dom = %s WHERE mid = %s',
                    ("bank-c.example", "b2"))
        self.writer.db.commit()
        cur.close()
        ES.run_embeddings(self.writer, self.schema, FakeEmbedder(), batch_size=64)
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"DOKIMASIA_DSN": scoped_dsn(self.schema)}):
            with contextlib.redirect_stdout(out):
                code = ES.main(["--schema", self.schema, "--similarity-check"])
        self.assertEqual(code, 0)
        self.assertIn("no two-party case in the data (1 pick(s))", out.getvalue())
        self.assertIn("betaalverzoek cross-sender: NOT EVALUATED", out.getvalue())


class ResolveKeyTest(unittest.TestCase):
    def test_env_wins_and_value_never_printed(self):
        with mock.patch.dict(os.environ, {"DEEPINFRA_API_KEY": "supersecret"}):
            key, source = ES.resolve_api_key()
        self.assertEqual(key, "supersecret")
        self.assertIn("environment", source)
        self.assertNotIn("supersecret", source)

    def test_only_the_name_is_reported_when_no_key_exists(self):
        with mock.patch.dict(os.environ, {"DEEPINFRA_API_KEY": ""}):
            with mock.patch.object(ES, "KEY_FILES",
                                   [pathlib.Path(tempfile.mkdtemp()) / "missing.env"]):
                with self.assertRaises(SystemExit) as ctx:
                    ES.resolve_api_key()
        self.assertIn("DEEPINFRA_API_KEY", str(ctx.exception))
        self.assertNotIn("supersecret", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
