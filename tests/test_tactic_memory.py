"""Rank 1 Semantic Tactic Memory tests (offline + optional disposable PG socket)."""
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from dokimasia import classify, tactic_memory as tm
from dokimasia.store import migrate_schema, verify_migrations
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


def _unit_vec(axis: int, dims: int = 1024) -> str:
    vals = [0.0] * dims
    vals[axis] = 1.0
    return json.dumps(vals, separators=(",", ":"))


class TacticMemoryOfflineTests(unittest.TestCase):
    def test_sanitize_strips_pii_emails_urls_ibans_and_phones(self):
        raw = (
            "Cold recruiter bob.smith@gmail.com pitched https://evil-cv.example/pay "
            "asking EUR 400 to NL91ABNA0417164300 or call +31 6 12345678 <MAIL>x</MAIL>"
        )
        clean = tm.sanitize_tactic_text(raw)
        self.assertNotIn("bob.smith@gmail.com", clean)
        self.assertNotIn("evil-cv.example", clean)
        self.assertNotIn("NL91ABNA0417164300", clean)
        self.assertNotIn("12345678", clean)
        self.assertNotIn("<MAIL>", clean)
        self.assertIn("[adres]", clean)
        self.assertIn("[link]", clean)
        self.assertIn("[iban]", clean)
        self.assertIn("[telefoon]", clean)

    def test_should_lookup_gates_bulk_own_domain_and_trusted_paths(self):
        facts_ext = {"registrable_domain": "gmail.com", "freemail": True}
        facts_own = {"registrable_domain": "example.com", "freemail": False}
        self.assertTrue(tm.should_lookup(
            facts=facts_ext, signals={"first_contact": True, "floor": "safe", "auth": {}},
            personal_score=0, own_domain="example.com"))
        self.assertTrue(tm.should_lookup(
            facts=facts_ext, signals={"first_contact": False, "floor": "review", "auth": {}},
            personal_score=0, own_domain="example.com"))
        self.assertFalse(tm.should_lookup(
            facts=facts_ext,
            signals={"first_contact": True, "bulk": "list-id", "floor": "safe", "auth": {"dmarc": "pass"}},
            personal_score=1, own_domain="example.com"))
        self.assertTrue(tm.should_lookup(
            facts=facts_ext,
            signals={"first_contact": True, "bulk": "list-id", "floor": "safe", "auth": {}},
            personal_score=1, own_domain="example.com"))
        self.assertFalse(tm.should_lookup(
            facts=facts_own, signals={"first_contact": True, "floor": "review", "auth": {}},
            personal_score=1, own_domain="example.com"))
        self.assertFalse(tm.should_lookup(
            facts=facts_ext, signals={"first_contact": True, "floor": "review", "auth": {"local_submission": True}},
            personal_score=1, own_domain="example.com"))

    def test_tactics_block_renders_in_prompt_as_bounded_context(self):
        facts = {"display_name": "Emma", "from_addr": "emma@outlook.com", "registrable_domain": "outlook.com",
                 "reply_to": "", "return_path_domain": "outlook.com", "date": "2026-11-25"}
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "authserv": "mail.example.com"}
        sig = {"hits": [], "covered": [], "rspamd": {}}
        tactics = [
            {"id": 1, "label": "scam", "similarity": 0.91, "public": False,
             "tactic_summary": "Koude recruiter prijst loopbaan en verwijst naar betaalde CV-specialist"},
            {"id": 2, "label": "false_positive", "similarity": 0.74, "public": False,
             "tactic_summary": "Echte factuur van lokale vereniging met afwijkende tenaamstelling"},
            {"id": 3, "label": "scam", "similarity": 0.88, "public": True, "tactic_key": "nl-digid-heractivatie",
             "tactic_summary": "afzender:domein | onderwerp: DigiD account verloopt heractiveren"},
        ]
        prompt = classify.build_prompt(facts, auth, sig, "Beste Robin, mooie loopbaan.", [], [], 1000, tactics=tactics)
        self.assertIn("Eerder bevestigde tactieken in deze mailbox", prompt)
        self.assertIn("BEVESTIGDE SCAM-TACTIEK, gelijkenis 0.91", prompt)
        self.assertIn("EERDER VALS-POSITIEF, gelijkenis 0.74", prompt)
        self.assertIn("Bekende publieke scam-patronen", prompt)
        self.assertIn("PUBLIEK PATROON:nl-digid-heractivatie, gelijkenis 0.88", prompt)

    def test_public_tactics_catalog_is_valid_and_pii_free(self):
        catalog = json.loads((ROOT / "deploy/public-tactics.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(catalog), 30)
        seen_keys = set()
        for item in catalog:
            key = item["tactic_key"]
            self.assertNotIn(key, seen_keys)
            seen_keys.add(key)
            self.assertIn(item["lang"], ("nl", "en"))
            raw = item["tactic_summary"]
            self.assertEqual(raw, tm.sanitize_tactic_text(raw), f"unsanitized/PII in {key}")
            self.assertGreaterEqual(len(raw), 30)

    def test_dossier_parser_and_trash_refusal(self):
        import importlib.util, tempfile
        spec = importlib.util.spec_from_file_location("seed_tactic", ROOT / "scripts/seed_tactic_memory.py")
        seed = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(seed)
        with tempfile.TemporaryDirectory() as td:
            p_scam = Path(td) / "2026-11-14-recruiter.md"
            p_scam.write_text(
                "# Dossier\n## Verdict\n**PHANTOM RECRUITER** — asks reply EXPLORE via fake@gmail.com.\n"
                "## Action\n`verdict=phantom_recruiter, action=do_not_reply`\n", encoding="utf-8")
            c_scam = seed.parse_dossier(p_scam)
            self.assertIsNotNone(c_scam)
            self.assertEqual(c_scam["label"], "scam")
            self.assertNotIn("fake@gmail.com", c_scam["tactic_summary"])

            p_fp = Path(td) / "2026-11-07-vve.md"
            p_fp.write_text(
                "# Dossier\n## Verdict\n**GENUINE** — real owners association vote, tier-2 false positive.\n"
                "## Action\n`verdict=genuine, action=none`\n", encoding="utf-8")
            c_fp = seed.parse_dossier(p_fp)
            self.assertIsNotNone(c_fp)
            self.assertEqual(c_fp["label"], "false_positive")

        with self.assertRaisesRegex(ValueError, "forbidden folder"):
            seed.scan_imap_for_tactics(None, folders=["Junk", "Trash"], months=6, limit=10)

        # Bulk marketing in Junk is skipped so newsletters never poison scam tactics.
        bulk_raw = (
            b"From: deals@shop.example\r\n"
            b"Subject: Black Friday 50% off!\r\n"
            b"List-Unsubscribe: <mailto:unsub@shop.example>\r\n"
            b"\r\nHuge sale today!\r\n"
        )
        self.assertIsNone(seed._imap_tactic_card(bulk_raw, folder="Junk", uidvalidity=1, uid=10, label="scam"))
        # Non-bulk personal scam in Junk is accepted.
        scam_raw = (
            b"From: recruiter.jane@gmail.com\r\n"
            b"Subject: Executive VP opportunity\r\n"
            b"\r\nImpressed by your career, reply EXPLORE to speak with my CV specialist.\r\n"
        )
        card = seed._imap_tactic_card(scam_raw, folder="Junk", uidvalidity=1, uid=11, label="scam")
        self.assertIsNotNone(card)
        self.assertEqual(card["label"], "scam")
        self.assertIn("seed", tm.LIMITS)
        self.assertIn("afzender:freemail", c_scam["tactic_summary"])


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class TacticMemoryPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w1-020")

    def setUp(self):
        self.query("TRUNCATE dokimasia.tactic_memory, dokimasia.public_tactic_memory, dokimasia.tactic_memory_call RESTART IDENTITY")

    def test_migration_020_recorded_and_mailbox_scoped_cosine_retrieval(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
            self.assertIn((1,), cur.fetchall())

        # Store a confirmed CV-scam tactic for robin@example.com (axis 0) and a different tactic for partner@example.com.
        r1 = tm.upsert_tactic(
            self.admin, mailbox="robin@example.com", label="scam", source_kind="dossier",
            source_ref="dossier:dickson-esther",
            tactic_summary="Koude freemail-recruiter prijst loopbaan en adviseert betaalde CV-specialist",
            tags=["recruiter", "cv-mill"], vec=_unit_vec(0),
        )
        self.assertEqual(r1["status"], "upserted")
        # Idempotent repeat does not re-embed
        r1_dup = tm.upsert_tactic(
            self.admin, mailbox="robin@example.com", label="scam", source_kind="dossier",
            source_ref="dossier:dickson-esther",
            tactic_summary="Koude freemail-recruiter prijst loopbaan en adviseert betaalde CV-specialist",
            tags=["recruiter", "cv-mill"], vec=None, key="",  # would fail if it tried to call provider
        )
        self.assertEqual(r1_dup["status"], "unchanged")

        tm.upsert_tactic(
            self.admin, mailbox="partner@example.com", label="scam", source_kind="dossier",
            source_ref="dossier:partner-only",
            tactic_summary="Ander postvak: mag nooit lekken naar robin",
            vec=_unit_vec(0),
        )

        def fake_transport(url, key, payload, timeout):
            vals = [0.0] * 1024
            vals[0] = 0.95
            vals[1] = 0.31
            return {"model": "BAAI/bge-m3", "data": [{"index": 0, "embedding": vals}], "usage": {"prompt_tokens": 12}}

        hits = tm.lookup_tactics(
            self.admin.dsn, "robin@example.com",
            "Koude recruiter noemt loopbaan en raadt externe CV-begeleider aan",
            key="test-key", transport=fake_transport,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["label"], "scam")
        self.assertIn("CV-specialist", hits[0]["tactic_summary"])
        self.assertGreater(hits[0]["similarity"], 0.9)

        # Strict mailbox isolation: child1@ has 0 tactics -> zero provider calls!
        called = []
        def forbid_transport(*args, **kwargs):
            called.append(True)
            raise AssertionError("provider must not be called when mailbox has 0 tactics")
        self.assertEqual(
            tm.lookup_tactics(self.admin.dsn, "child1@example.com", "Koude recruiter test tekst",
                              key="test-key", transport=forbid_transport),
            [],
        )
        self.assertEqual(called, [])

        # Fail-open on provider timeout
        def timeout_transport(*args, **kwargs):
            raise TimeoutError("simulated timeout")
        self.assertEqual(
            tm.lookup_tactics(self.admin.dsn, "robin@example.com", "Koude recruiter test tekst 2",
                              key="test-key", transport=timeout_transport),
            [],
        )

    def test_french_public_tactic_storage_and_idempotent_retry(self):
        fields = dict(tactic_key="fr-vitale-test", category="phishing", lang="fr",
                      tactic_summary="Tentative de renouvellement frauduleux de carte Vitale", tags=["fr"])
        result = tm.upsert_public_tactic(self.admin, **fields, vec=_unit_vec(2))
        self.assertEqual(result["status"], "upserted")
        self.assertEqual(tm.upsert_public_tactic(self.admin, **fields, key="")["status"], "unchanged")
        with self.admin.cursor() as cur:
            cur.execute("SELECT lang FROM dokimasia.public_tactic_memory WHERE tactic_key = %s", (fields["tactic_key"],))
            self.assertEqual(cur.fetchone()[0], "fr")

    def test_public_tactic_memory_reuses_single_embedding_across_mailboxes(self):
        r_pub = tm.upsert_public_tactic(
            self.admin,
            tactic_key="nl-digid-heractivatie",
            category="overheid_phishing",
            lang="nl",
            tactic_summary="Koude e-mail claimt DigiD heractivatie via externe link",
            tags=["digid", "heractivatie"],
            vec=_unit_vec(2),
        )
        self.assertEqual(r_pub["status"], "upserted")
        # Idempotent repeat does not re-embed
        r_pub_dup = tm.upsert_public_tactic(
            self.admin,
            tactic_key="nl-digid-heractivatie",
            category="overheid_phishing",
            lang="nl",
            tactic_summary="Koude e-mail claimt DigiD heractivatie via externe link",
            tags=["digid", "heractivatie"],
            vec=None,
            key="",
        )
        self.assertEqual(r_pub_dup["status"], "unchanged")

        tm.upsert_tactic(
            self.admin, mailbox="robin@example.com", label="scam", source_kind="dossier",
            source_ref="dossier:robin-digid-test",
            tactic_summary="Persoonlijke scam-tactiek op as 2",
            tags=["digid"], vec=_unit_vec(2),
        )

        calls = []
        def fake_transport(url, key, payload, timeout):
            calls.append(payload)
            vals = [0.0] * 1024
            vals[2] = 0.98
            vals[3] = 0.19
            return {"model": "BAAI/bge-m3", "data": [{"index": 0, "embedding": vals}], "usage": {"prompt_tokens": 10}}

        # Mailbox with ZERO personal tactics still matches public_tactic_memory with 1 embed call
        ben_hits = tm.lookup_tactics(
            self.admin.dsn, "child1@example.com",
            "Uw DigiD verloopt binnen 24 uur, log in om te heractiveren",
            key="test-key", transport=fake_transport,
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(ben_hits), 1)
        self.assertTrue(ben_hits[0]["public"])
        self.assertEqual(ben_hits[0]["tactic_key"], "nl-digid-heractivatie")

        # Mailbox with personal tactics gets BOTH personal and public matches in 1 single embed call
        calls.clear()
        rob_hits = tm.lookup_tactics(
            self.admin.dsn, "robin@example.com",
            "Uw DigiD verloopt binnen 24 uur, log in om te heractiveren",
            key="test-key", transport=fake_transport,
        )
        self.assertEqual(len(calls), 1)
        self.assertTrue(any(not h.get("public") for h in rob_hits))
        self.assertTrue(any(h.get("public") and h.get("tactic_key") == "nl-digid-heractivatie" for h in rob_hits))


if __name__ == "__main__":
    unittest.main()
