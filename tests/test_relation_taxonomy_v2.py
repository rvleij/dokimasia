"""Comprehensive unit & disposable-PG tests for Relation v2 universal taxonomy,
declarative regional/custom rule packs, configurable rate limits, multilingual ALLOW
privacy bounds, and idempotent SQL migration 002.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import (  # noqa: E402
    config as cfg_mod,
    detection_packs,
    instance,
    integrity,
    relation_embeddings as emb,
    relation_facts as rf,
    taxonomy,
)
from dokimasia.store import discover_migrations, verify_migrations  # noqa: E402
from tests.test_decisions_pg import DecisionFixture, SOCKET  # noqa: E402


class RelationRateLimitConfigTests(unittest.TestCase):
    def test_defaults_and_recipe_version_and_embedding_model_invariants(self):
        self.assertEqual(emb.MODEL, "BAAI/bge-m3")
        self.assertEqual(emb.DIMS, 1024)
        self.assertEqual(emb.RECIPE, "bge-m3:relation-form-v2.2")
        self.assertEqual(emb.LIMITS["label"], (4, 48))
        self.assertEqual(emb.LIMITS["embed"], (2, 24))
        self.assertEqual(emb.LIMITS["live"], (4, 24))
        self.assertEqual(emb.resolved_limits(env={}), {
            "label": (4, 48),
            "embed": (2, 24),
            "live": (4, 24),
        })

    def test_valid_env_overrides_for_all_lanes(self):
        env = {
            "DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "10",
            "DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "120",
            "DOKIMASIA_RELATION_EMBED_LIMIT_HOUR": "6",
            "DOKIMASIA_RELATION_EMBED_LIMIT_DAY": "60",
            "DOKIMASIA_RELATION_LIVE_LIMIT_HOUR": "8",
            "DOKIMASIA_RELATION_LIVE_LIMIT_DAY": "40",
        }
        self.assertEqual(emb.lane_limits("label", env=env), (10, 120))
        self.assertEqual(emb.lane_limits("embed", env=env), (6, 60))
        self.assertEqual(emb.lane_limits("live", env=env), (8, 40))

    def test_invalid_env_overrides_fail_closed(self):
        bad_envs = [
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "0"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "-5"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "501", "DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "501"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "501"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "abc"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "2.5"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "٢"},
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "²"},
            # per_hour > per_day
            {"DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "60", "DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "48"},
            {"DOKIMASIA_RELATION_EMBED_LIMIT_HOUR": "30"},  # > default day 24
            {"DOKIMASIA_RELATION_LIVE_LIMIT_DAY": "2"},     # < default hour 4
        ]
        for env in bad_envs:
            lane = (
                "embed" if any("EMBED" in k for k in env)
                else "live" if any("LIVE" in k for k in env)
                else "label"
            )
            with self.subTest(lane=lane, env=env):
                with self.assertRaises(ValueError):
                    emb.lane_limits(lane, env=env)

        with self.assertRaises(ValueError):
            emb.lane_limits("unknown_lane", env={})


class DeclarativeTaxonomyPackTests(unittest.TestCase):
    def tearDown(self):
        taxonomy.clear_pack_cache()

    def test_builtin_packs_and_core_python_have_zero_personal_domains(self):
        import re
        forbidden_domains = (
            "spaarnegasthuis", "aeroclub", "aviatize",
            "picnic", "onvz", "borstkanker", "ezorg",
        )
        pack_files = (
            ROOT / "dokimasia" / "packs" / "taxonomy_global.json",
            ROOT / "dokimasia" / "packs" / "taxonomy_nl.json",
            ROOT / "dokimasia" / "packs" / "taxonomy_de.json",
            ROOT / "dokimasia" / "packs" / "taxonomy_fr.json",
        )
        tax_text = (ROOT / "dokimasia" / "taxonomy.py").read_text(encoding="utf-8").lower()
        for token in forbidden_domains:
            self.assertIsNone(
                re.search(rf"\b{re.escape(token)}\b", tax_text),
                f"personal token {token!r} leaked into taxonomy.py",
            )
        # 'vliegclub' may exist only as the historical key in LEGACY_INTENT_MAP, never in built-in packs
        self.assertEqual(tax_text.count("vliegclub"), 1)
        for path in pack_files:
            text = path.read_text(encoding="utf-8").lower()
            for token in (*forbidden_domains, "vliegclub"):
                self.assertIsNone(
                    re.search(rf"\b{re.escape(token)}\b", text),
                    f"personal token {token!r} leaked into {path.name}",
                )

    def test_builtin_packs_registered_in_integrity_manifest(self):
        for rel in (
            "dokimasia/packs/taxonomy_global.json",
            "dokimasia/packs/taxonomy_nl.json",
            "dokimasia/packs/taxonomy_de.json",
            "dokimasia/packs/taxonomy_fr.json",
            "deploy/sql/002-universal-taxonomy-intents.sql",
        ):
            self.assertIn(rel, integrity.COMPONENTS["daemon"]["files"])
            self.assertIn(rel, integrity.COMPONENTS["plumbing"]["files"])

    def test_custom_toml_and_json_operator_packs_load_and_match(self):
        with tempfile.TemporaryDirectory() as td:
            custom_toml = Path(td) / "custom-taxonomy.toml"
            custom_toml.write_text(
                """
pack_version = 1
pack_type = "taxonomy"
name = "operator_local"
description = "Operator local hospital and hobby club rules"

[[intent_rules]]
name = "local-glider-club"
intent = "club/association"
stage = "domain"
priority = 10
domain_contains = ["gliderclub-example"]

[[intent_rules]]
name = "legacy-intent-alias-rule"
intent = "zorg"
stage = "domain"
priority = 15
domain_exact = ["my-local-clinic.example"]

[kind_domain_hints.association]
domain_contains = ["gliderclub-example"]

[kind_domain_hints.healthcare]
domain_exact = ["my-local-clinic.example"]
""",
                encoding="utf-8",
            )
            hit = taxonomy.rule_intent({
                "subj_key": "weekend schedule",
                "from_local": "info",
                "from_dom": "gliderclub-example.org",
                "custom_taxonomy_file": str(custom_toml),
            })
            self.assertEqual(hit, ("club/association", "local-glider-club"))

            hit_legacy = taxonomy.rule_intent({
                "subj_key": "checkup",
                "from_local": "desk",
                "from_dom": "my-local-clinic.example",
                "custom_taxonomy_file": str(custom_toml),
            })
            self.assertEqual(hit_legacy, ("healthcare", "legacy-intent-alias-rule"))

            kind = taxonomy.kind_from_rules({
                "addr": "info@gliderclub-example.org",
                "dom": "gliderclub-example.org",
                "vol": 1,
                "intent_mix": {},
                "custom_taxonomy_file": str(custom_toml),
            })
            self.assertEqual(kind, ("vereniging", "association-domain"))

            # CLI validator accepts valid custom taxonomy pack
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "validate_detection_packs.py"),
                 "--custom-taxonomy", str(custom_toml), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertTrue(any(p.get("custom") and p["name"] == "operator_local"
                                for p in payload["taxonomy_packs"]))

    def test_instance_and_mailbox_config_parse_taxonomy_packs(self):
        with tempfile.TemporaryDirectory() as td:
            inst_path = Path(td) / "instance.toml"
            inst_path.write_text(
                """
[instance]
name = "Test"
timezone = "UTC"
language = "en"

[mailboxes.primary]
address = "alice@example.com"
role = "operator"

[detection_packs]
taxonomy_packs = ["taxonomy_global"]
custom_taxonomy_file = "custom-tax.json"
""",
                encoding="utf-8",
            )
            inst = instance.load_instance(inst_path)
            self.assertEqual(inst.detection_packs.taxonomy_packs, ("taxonomy_global",))
            self.assertEqual(inst.detection_packs.custom_taxonomy_file, "custom-tax.json")

            dp = cfg_mod._detection_packs({
                "taxonomy_packs": ["taxonomy_global", "taxonomy_de"],
                "custom_taxonomy_file": "/tmp/custom.toml",
            })
            self.assertEqual(dp.taxonomy_packs, ("taxonomy_global", "taxonomy_de"))
            self.assertEqual(dp.custom_taxonomy_file, "/tmp/custom.toml")

    def test_fail_closed_validation_rejects_unknown_intents_secrets_regex_and_bad_keys(self):
        base = {
            "pack_version": 1,
            "pack_type": "taxonomy",
            "name": "bad_pack",
            "description": "Invalid test pack",
            "intent_rules": [
                {
                    "name": "valid-rule",
                    "intent": "invoice",
                    "stage": "subject",
                    "subject_any": ["custom bill"],
                }
            ],
        }
        # Baseline valid
        parsed = detection_packs.validate_taxonomy_pack(base)
        self.assertEqual(parsed["intent_rules"][0]["intent"], "invoice")

        # 1. Unknown intent
        bad_intent = json.loads(json.dumps(base))
        bad_intent["intent_rules"][0]["intent"] = "crypto_wallet"
        with self.assertRaisesRegex(ValueError, "unknown intent"):
            detection_packs.validate_taxonomy_pack(bad_intent)

        # 2. Inline secret key
        bad_secret = json.loads(json.dumps(base))
        bad_secret["api_key"] = "sk-not-allowed"
        with self.assertRaisesRegex(ValueError, "forbidden inline secret"):
            detection_packs.validate_taxonomy_pack(bad_secret)

        # 3. Regex / ReDoS syntax
        for regex_pat in ("invoice.*urgent", r"\binvoice\b", "(?:foo|bar)", "/invoice/i", "[0-9]+"):
            bad_rx = json.loads(json.dumps(base))
            bad_rx["intent_rules"][0]["subject_any"] = [regex_pat]
            with self.subTest(regex_pat=regex_pat):
                with self.assertRaisesRegex(ValueError, "regex-like"):
                    detection_packs.validate_taxonomy_pack(bad_rx)

        # 4. Forbidden/unknown rule field
        bad_field = json.loads(json.dumps(base))
        bad_field["intent_rules"][0]["regex"] = "foo"
        with self.assertRaisesRegex(ValueError, "forbidden/unexpected"):
            detection_packs.validate_taxonomy_pack(bad_field)

        # 5. Empty matcher rule
        bad_empty = json.loads(json.dumps(base))
        bad_empty["intent_rules"][0]["subject_any"] = []
        with self.assertRaisesRegex(ValueError, "at least one"):
            detection_packs.validate_taxonomy_pack(bad_empty)

        # 6. Unknown kind_domain_hints category
        bad_hint = json.loads(json.dumps(base))
        bad_hint["kind_domain_hints"] = {"vip": {"domain_exact": ["vip.example"]}}
        with self.assertRaisesRegex(ValueError, "unknown category"):
            detection_packs.validate_taxonomy_pack(bad_hint)


class MultilingualAllowPrivacyTests(unittest.TestCase):
    def test_allow_strips_addresses_urls_personal_names_and_non_allowlisted_tokens(self):
        subject = (
            "RE: Rechnung JohnDoe https://evil.example/invoice "
            "billing@acme.example payment.corp c\\order/secret "
            "appointment NL91ABNA0417164300 EUR500"
        )
        features, _ = rf.header_form(
            subject, "sender@example.test", "example.test",
            "text/plain", False, False, "i",
        )
        self.assertEqual(features["terms"], ["appointment", "rechnung"])
        for leaked in ("johndoe", "evil", "billing", "acme", "corp", "secret", "nl91", "eur500"):
            self.assertNotIn(leaked, " ".join(features["terms"]))

    def test_french_terms_exclude_addresses_urls_and_names(self):
        features, _ = rf.header_form(
            "TR: Rép: facture de Zoé paiement@example.org https://example.org/colis échéance",
            "sender@example.test", "example.test", "text/plain", False, False, "i",
        )
        self.assertEqual(features["terms"], ["facture", "échéance"])

    def test_allow_covers_en_nl_de_fr_tokens_and_respects_embedding_and_label_byte_bounds(self):
        for token in (
            "invoice", "factuur", "rechnung",
            "payment", "betaling", "zahlung",
            "order", "bestelling", "bestellung",
            "appointment", "afspraak", "termin",
            "policy", "polis", "versicherung",
            "tax", "belasting", "steuer",
            "school", "schule",
            "vacancy", "vacature", "bewerbung",
            "membership", "lidmaatschap", "mitgliedschaft",
            "rent", "huur", "miete",
            "hospital", "ziekenhuis", "krankenhaus",
            "notification", "melding", "benachrichtigung",
            "newsletter", "nieuwsbrief", "rabatt",
            "facture", "paiement", "livraison", "échéance", "hôpital", "sécurité",
        ):
            self.assertIn(token, rf.ALLOW)

        # Even the 6 longest distinct ALLOW tokens + longest canonical shape stay <= 120 bytes
        longest_6 = sorted(rf.ALLOW, key=lambda w: (-len(w.encode("utf-8")), w))[:6]
        text, digest = emb.embedding_input(
            "newsletter/marketing",
            {"terms": longest_6, "attach": True, "listed": True, "reply": True},
        )
        self.assertLessEqual(len(text.encode("utf-8")), 120)
        self.assertEqual(len(digest), 64)

        # 16-item label batch stays within conservative 1800-byte bound
        batch = [{"attach": False, "listed": False, "reply": False, "terms": ["invoice", "payment"]}] * 16
        codes, payload = emb.label_payload(batch)
        self.assertEqual(len(codes), 16)
        total_bytes = sum(len(m["content"].encode("utf-8")) for m in payload["messages"])
        self.assertLessEqual(total_bytes, 1800)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class RelationTaxonomyMigrationAndLimitsPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def test_reserve_enforces_env_var_overrides_in_postgres(self):
        self.query("TRUNCATE dokimasia.relation_call_v2 RESTART IDENTITY")
        with mock.patch.dict(os.environ, {
            "DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "1",
            "DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "2",
        }):
            with self.admin.cursor() as cur:
                b1: list[int] = []
                self.assertIsNone(emb.reserve(cur, "label", booking=b1))
                self.assertEqual(len(b1), 1)
                self.assertEqual(emb.reserve(cur, "label"), "labelbudget_op")

        # Raising per-hour limit to 2 allows the 2nd call, then day limit 2 blocks the 3rd
        with mock.patch.dict(os.environ, {
            "DOKIMASIA_RELATION_LABEL_LIMIT_HOUR": "2",
            "DOKIMASIA_RELATION_LABEL_LIMIT_DAY": "2",
        }):
            with self.admin.cursor() as cur:
                b2: list[int] = []
                self.assertIsNone(emb.reserve(cur, "label", booking=b2))
                self.assertEqual(len(b2), 1)
                self.assertEqual(emb.reserve(cur, "label"), "labelbudget_op")

    def test_sql_002_migrates_legacy_dutch_intents_and_shapes_idempotently_with_pk_collision_merge(self):
        migs = {m["version"]: m for m in discover_migrations()}
        self.assertIn(2, migs)
        self.assertEqual(migs[2]["name"], "002-universal-taxonomy-intents.sql")
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])

        sql_002 = migs[2]["path"].read_text(encoding="utf-8")
        t1 = dt.datetime(2026, 1, 10, 12, 0, tzinfo=dt.timezone.utc)
        t2 = dt.datetime(2026, 2, 10, 12, 0, tzinfo=dt.timezone.utc)
        t3 = dt.datetime(2026, 3, 10, 12, 0, tzinfo=dt.timezone.utc)
        t4 = dt.datetime(2026, 4, 10, 12, 0, tzinfo=dt.timezone.utc)

        mb = "mig002@example.com"
        self.query(
            "TRUNCATE dokimasia.msg, dokimasia.shape_seen, dokimasia.relation_scope_v2, "
            "dokimasia.relation_run_v2, dokimasia.relation_msg_v2, dokimasia.relation_work_v2, "
            "dokimasia.relation_corpus_v2, dokimasia.relation_corpus_item_v2, dokimasia.shape_vec_v2 CASCADE"
        )
        # Seed legacy rows in msg
        self.query(
            "INSERT INTO dokimasia.msg(mid, intent, shape) VALUES "
            "('<m-inv@x>', 'factuur', 'factuur|a1l0|att|in'),"
            "('<m-vve@x>', 'vve', 'vve|a0l0|txt|rp'),"
            "('<m-club@x>', 'vliegclub', 'vliegclub|a0l1|txt|in'),"
            "('<m-canon@x>', 'invoice', 'invoice|a1l0|att|in')"
        )
        # Seed colliding legacy + canonical rows in shape_seen for same (mailbox, addr)
        self.query(
            "INSERT INTO dokimasia.shape_seen(mailbox, addr, shape, first_at, last_at, n) VALUES "
            "(%s, 'billing@vendor.example', 'factuur|a1l0|att|in', %s, %s, 5),"
            "(%s, 'billing@vendor.example', 'invoice|a1l0|att|in', %s, %s, 3),"
            "(%s, 'board@hoa.example', 'vve|a0l0|txt|in', %s, %s, 4)",
            (mb, t1, t3, mb, t2, t4, mb, t1, t2),
        )
        # Seed relation_v2 tables with legacy Dutch intent & shape
        self.query(
            "INSERT INTO dokimasia.relation_scope_v2(mailbox, sent_folder, collect) VALUES (%s, 'Sent', true)",
            (mb,),
        )
        run_id = self.query(
            "INSERT INTO dokimasia.relation_run_v2(mailbox, folder, source, period, uidvalidity, "
            "floor_uid, ceiling_uid, scan_start, measure_start, ended_at, state, candidates, candidate_uids) "
            "VALUES (%s, 'INBOX', 'inbox', 1, 1, 0, 10, now(), now(), now(), 'complete', 1, ARRAY[1]) RETURNING id",
            (mb,),
        )[0][0]
        self.query(
            "INSERT INTO dokimasia.relation_msg_v2(mailbox, folder, uidvalidity, uid, run_id, mid, "
            "copy_at, peer, root, fingerprint, features, label_state, intent, shape, provenance) "
            "VALUES (%s, 'INBOX', 1, 1, %s, 'mid-1', now(), 'peer@example.test', true, 'fp1', "
            "'{\"attach\":true,\"listed\":false,\"reply\":false,\"terms\":[\"factuur\"]}'::jsonb, "
            "'labeled', 'factuur', 'factuur|a1l0|att|in', 'rule:factuur-bijlage')",
            (mb, run_id),
        )
        self.query(
            "INSERT INTO dokimasia.relation_work_v2(mailbox, lane, item, revision, done_revision) "
            "VALUES (%s, 'embed', 'mid-1', 1, 1), (%s, 'recompute', 'peer@example.test', 1, 1)",
            (mb, mb),
        )
        vec = "[" + ",".join(["1.0"] + ["0.0"] * 1023) + "]"
        self.query(
            "INSERT INTO dokimasia.shape_vec_v2(mailbox, recipe_version, mid, input_digest, embedding) "
            "VALUES (%s, 'bge-m3:relation-form-v2.1', 'mid-1', 'dig1', %s::vector)",
            (mb, vec),
        )
        self.query(
            "INSERT INTO dokimasia.relation_corpus_v2(run_id, recipe_version, coverage) "
            "VALUES (%s, 'bge-m3:relation-form-v2.1', '{}'::jsonb)",
            (run_id,),
        )
        self.query(
            "INSERT INTO dokimasia.relation_corpus_item_v2(run_id, mailbox, recipe_version, mid, input_digest, shape) "
            "VALUES (%s, %s, 'bge-m3:relation-form-v2.1', 'mid-1', 'dig1', 'factuur|a1l0|att|in')",
            (run_id, mb),
        )

        # First execution of migration 002
        self.query(sql_002)

        msg_rows = dict(self.query("SELECT mid, (intent, shape) FROM dokimasia.msg"))
        self.assertEqual(msg_rows["<m-inv@x>"], "(invoice,invoice|a1l0|att|in)")
        self.assertEqual(msg_rows["<m-vve@x>"], "(housing/property,housing/property|a0l0|txt|rp)")
        self.assertEqual(msg_rows["<m-club@x>"], "(club/association,club/association|a0l1|txt|in)")
        self.assertEqual(msg_rows["<m-canon@x>"], "(invoice,invoice|a1l0|att|in)")

        # shape_seen merged the colliding invoice row cleanly (5 + 3 = 8, min=t1, max=t4)
        seen_rows = {
            (r[0], r[1]): (r[2], r[3], r[4])
            for r in self.query("SELECT addr, shape, first_at, last_at, n FROM dokimasia.shape_seen WHERE mailbox=%s", (mb,))
        }
        self.assertEqual(set(seen_rows.keys()), {
            ("billing@vendor.example", "invoice|a1l0|att|in"),
            ("board@hoa.example", "housing/property|a0l0|txt|in"),
        })
        self.assertEqual(seen_rows[("billing@vendor.example", "invoice|a1l0|att|in")], (t1, t4, 8))
        self.assertEqual(seen_rows[("board@hoa.example", "housing/property|a0l0|txt|in")], (t1, t2, 4))

        # relation_msg_v2 + relation_corpus_item_v2 migrated, work revisions bumped to 2
        self.assertEqual(
            self.query("SELECT intent, shape FROM dokimasia.relation_msg_v2 WHERE mailbox=%s", (mb,)),
            [("invoice", "invoice|a1l0|att|in")],
        )
        self.assertEqual(
            self.query("SELECT shape FROM dokimasia.relation_corpus_item_v2 WHERE mailbox=%s", (mb,)),
            [("invoice|a1l0|att|in",)],
        )
        revs_after_first = dict(self.query(
            "SELECT lane, revision FROM dokimasia.relation_work_v2 WHERE mailbox=%s", (mb,)
        ))
        self.assertEqual(revs_after_first, {"embed": 2, "recompute": 2})

        # Second execution must be a complete no-op (idempotent!)
        self.query(sql_002)
        seen_after_second = {
            (r[0], r[1]): (r[2], r[3], r[4])
            for r in self.query("SELECT addr, shape, first_at, last_at, n FROM dokimasia.shape_seen WHERE mailbox=%s", (mb,))
        }
        self.assertEqual(seen_after_second, seen_rows)
        revs_after_second = dict(self.query(
            "SELECT lane, revision FROM dokimasia.relation_work_v2 WHERE mailbox=%s", (mb,)
        ))
        self.assertEqual(revs_after_second, {"embed": 2, "recompute": 2})


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks  # noqa: E402
setUpModule, tearDownModule = _inst_hooks()
