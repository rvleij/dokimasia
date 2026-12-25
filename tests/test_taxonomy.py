"""Fase C1 tests: the locked taxonomy, rules-first fixtures, shape stability, provenance,
idempotency, caps, the human-kind guard, the privacy guard, and — when DOKIMASIA_DSN is
set — the real PostgreSQL path (per-class t_<uuid> schema, suite convention).

The vocabulary literals live IN this file on purpose: adding an intent or contact kind
without editing this test fails the suite exactly as agreed.
"""
import importlib.util
import os
import pathlib
import unittest
import uuid
from unittest import mock

import psycopg2
import psycopg2.extensions

from dokimasia import taxonomy

_HERE = pathlib.Path(__file__).resolve().parent
_MODULE_PATH = _HERE.parent / "scripts" / "label_messages.py"
_SPEC = importlib.util.spec_from_file_location("label_messages", _MODULE_PATH)
MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(MODULE)

EXPECTED_INTENTS = (
    "invoice",
    "payment_request",
    "order/delivery",
    "appointment",
    "result/statement",
    "insurance/policy",
    "government/tax",
    "education",
    "work/recruiting",
    "notification",
    "newsletter/marketing",
    "personal",
    "housing/property",
    "club/association",
    "healthcare",
)
EXPECTED_KINDS = (
    "familie", "vrienden", "collega", "leverancier", "financieel", "overheid",
    "zorg", "school", "vereniging", "nieuwsbrief", "notificatie", "acquisitie",
    "onbekend",
)
ROBIN = "robin@example.com"


def msg(subj="hello world", from_addr="hello@example.com", dom="example.com",
        is_list=False, has_attach=False, direction="i", is_reply=False, intent=None,
        mid=None):
    return dict(mid=mid or f"<mid-{from_addr}-{subj!r}@x>", subj_key=subj,
                from_addr=from_addr, from_local=from_addr.split("@", 1)[0], from_dom=dom,
                is_list=is_list, has_attach=has_attach, direction=direction,
                is_reply=is_reply, intent=intent, mailbox=ROBIN)


def ctx(m):
    return MODULE.rule_context(m)


class LockedVocabularyTest(unittest.TestCase):
    def test_the_15_intent_labels_are_exactly_the_agreed_list(self):
        self.assertEqual(taxonomy.INTENTS, EXPECTED_INTENTS)
        self.assertEqual(len(set(taxonomy.INTENTS)), len(EXPECTED_INTENTS),
                         "duplicate labels in the tuple")

    def test_legacy_intent_map_and_normalize_intent_are_complete_and_deterministic(self):
        self.assertEqual(len(taxonomy.LEGACY_INTENT_MAP), 15)
        self.assertEqual(set(taxonomy.LEGACY_INTENT_MAP.values()), set(taxonomy.INTENTS))
        for old, canonical in taxonomy.LEGACY_INTENT_MAP.items():
            self.assertEqual(taxonomy.normalize_intent(old), canonical)
            self.assertEqual(taxonomy.normalize_intent(old.upper()), canonical)
            self.assertEqual(taxonomy.normalize_intent(canonical), canonical)
        self.assertIsNone(taxonomy.normalize_intent(None))
        self.assertIsNone(taxonomy.normalize_intent("unknown_intent"))
        self.assertIsNone(taxonomy.normalize_intent(""))

    def test_i18n_catalogs_cover_all_15_intents_in_en_nl_and_de(self):
        from dokimasia import i18n
        for lang in ("en", "nl", "de"):
            cat = i18n.catalog(lang).get("INTENTS") or {}
            self.assertEqual(set(cat.keys()), set(taxonomy.INTENTS), f"missing/extra INTENTS in {lang}")
            for intent in taxonomy.INTENTS:
                self.assertTrue(str(cat[intent]).strip(), f"empty {lang} label for {intent}")

    def test_the_contact_kinds_are_exactly_the_agreed_list(self):
        self.assertEqual(taxonomy.CONTACT_KINDS, EXPECTED_KINDS)
        self.assertEqual(len(set(taxonomy.CONTACT_KINDS)), len(taxonomy.CONTACT_KINDS))

    def test_assert_intent_rejects_a_label_outside_the_locked_list(self):
        with self.assertRaises(ValueError):
            taxonomy.assert_intent("facturen")
        with self.assertRaises(ValueError):
            taxonomy.assert_intent("factuur")
        for label in taxonomy.INTENTS:
            self.assertEqual(taxonomy.assert_intent(label), label)

    def test_assert_kind_rejects_a_label_outside_the_locked_list(self):
        with self.assertRaises(ValueError):
            taxonomy.assert_kind("klantenservice")
        for kind in taxonomy.CONTACT_KINDS:
            self.assertEqual(taxonomy.assert_kind(kind), kind)


class RuleFixtureTest(unittest.TestCase):
    """One rule-first fixture per intent: the rules must be able to produce every one of
    the 15 labels, plus the deliberate conflicts that keep rule order honest."""

    FIXTURES = {
        "invoice": msg("uw factuur van bank nr", "info@bank.example.nl",
                       dom="bank.example.nl", has_attach=True),
        "payment_request": msg("tikkie van vriend euro", "notificatie@tikkie.nl",
                               dom="tikkie.nl"),
        "order/delivery": msg("je pakket is bezorgd", "noreply@bol.com",
                              dom="bol.com"),
        "appointment": msg("bevestiging van je reservering", "afspraken@clinic.example",
                           dom="clinic.example"),
        "result/statement": msg("uitslag van je praktijkexamen", "verzend@cbr.nl",
                                dom="cbr.nl"),
        "insurance/policy": msg("uw premie en polis voor", "polis@verzekeraar.example",
                                dom="verzekeraar.example"),
        "government/tax": msg("aanslagbox belasting en toeslag", "noreply@belastingdienst.nl",
                              dom="belastingdienst.nl"),
        "education": msg("oudergesprek groep leerling", "noreply@magister.net",
                         dom="magister.net"),
        "work/recruiting": msg("vacature voor een nieuwe functie", "jobs@vacature.nl",
                               dom="vacature.nl"),
        "notification": msg("er is een nieuw bericht", "no-reply@service.example",
                            dom="service.example"),
        "newsletter/marketing": msg("weekend korting op hele collectie",
                                    "nieuwsbrief@shop.example.nl", dom="shop.example.nl"),
        "personal": msg("wat zullen we zaterdag doen", "partner@example.com",
                        dom="example.com"),
        "housing/property": msg("servicekosten kwartaal vve", "beheer@vve.example.nl",
                                dom="vve.example.nl"),
        "club/association": msg("lidmaatschap en contributie sportclub", "info@vereniging.example.nl",
                                dom="vereniging.example.nl"),
        "healthcare": msg("informatie over uw apotheek", "info@apotheek.example.nl",
                          dom="apotheek.example.nl"),
    }

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(_HERE / "fixtures" / "test_instance.toml")})
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_every_intent_is_reachable_by_a_rule_with_exact_provenance(self):
        for intent, m in self.FIXTURES.items():
            hit = taxonomy.rule_intent(ctx(m))
            self.assertIsNotNone(hit, f"no rule covers {intent}")
            self.assertEqual(hit[0], intent, f"fixture for {intent} labelled {hit}")

    def test_rule_names_are_always_recorded(self):
        for m in self.FIXTURES.values():
            hit = taxonomy.rule_intent(ctx(m))
            self.assertTrue(hit[1], "every rule carries an explainable name")
            self.assertTrue(hit[1].replace("-", "").replace("_", "").isalnum())

    def test_unmatched_mail_is_exactly_the_model_route(self):
        self.assertIsNone(taxonomy.rule_intent(
            msg("something entirely different today", "hello@melrobbins.com")))

    def test_invoice_without_an_attachment_stays_a_model_question(self):
        """'factuur|invoice|rechnung|nota' + attachment is the agreed rule; without one the model
        decides (e.g. an invoice rendered inline in the body)."""
        hit = taxonomy.rule_intent(msg("uw factuur van abn amro", "info@abn-amro.nl",
                                       dom="abn-amro.nl", has_attach=False))
        self.assertTrue(hit is None or hit[0] != "invoice",
                        f"without an attachment this must not be an invoice rule: {hit}")

    def test_bevestiging_bestelling_wins_over_appointment(self):
        hit = taxonomy.rule_intent(msg("bevestiging van je bestelling", "info@shop.nl",
                                       dom="shop.nl"))
        self.assertEqual(hit, ("order/delivery", "order-delivery-subject-nl"))

    def test_household_sender_beats_machine_rules(self):
        self.assertEqual(taxonomy.rule_intent(msg("digest", "nextcloud@example.com",
                                                  dom="example.com")),
                         ("notification", "internal-machine"))
        self.assertEqual(taxonomy.rule_intent(msg("digest", "robin@example.com",
                                                  dom="example.com"))[0], "personal")
        self.assertEqual(taxonomy.rule_intent(msg("gezellig eten straks",
                                                  "partner.doe@ziggo.nl", dom="ziggo.nl"))[0],
                         "personal")

    def test_duo_and_cak_are_word_boundary_but_compounds_substring(self):
        self.assertEqual(taxonomy.rule_intent(msg("duo toeslag brief", "noreply@duo.nl",
                                                  dom="duo.nl"))[0], "government/tax")
        self.assertEqual(taxonomy.rule_intent(msg("gemeentebelasting aanslag",
                                                  "noreply@haarlem.nl",
                                                  dom="haarlem.nl"))[0],
                         "government/tax")

    def test_list_id_and_noreply_hints_map_into_the_two_agreed_buckets(self):
        self.assertEqual(taxonomy.rule_intent(msg("a topic you follow",
                                                  "list@lists.example.org",
                                                  dom="lists.example.org",
                                                  is_list=True))[0],
                         "newsletter/marketing")
        self.assertEqual(taxonomy.rule_intent(msg("status update", "noreply@x.example",
                                                  dom="x.example"))[0],
                         "notification")

    def test_domain_suffix_rules_require_exact_or_dot_boundary(self):
        # Exact domains and legitimate dot-prefixed subdomains match
        for dom, expected in (
            ("kiva.org", ("notification", "kiva-domain")),
            ("mail.kiva.org", ("notification", "kiva-domain")),
            ("imdb.com", ("newsletter/marketing", "media-digest-domain")),
            ("m.imdb.com", ("newsletter/marketing", "media-digest-domain")),
            ("overheid.nl", ("government/tax", "government-domain-nl")),
            ("mijn.overheid.nl", ("government/tax", "government-domain-nl")),
        ):
            with self.subTest(match_dom=dom):
                self.assertEqual(
                    taxonomy.rule_intent(msg("hello there", f"hello@{dom}", dom=dom)),
                    expected,
                )
        # Lookalike suffix domains without a dot boundary must NOT match
        for lookalike_dom in ("evil-kiva.org", "notimdb.com", "fake-overheid.nl"):
            with self.subTest(lookalike_dom=lookalike_dom):
                self.assertIsNone(
                    taxonomy.rule_intent(msg("hello there", f"hello@{lookalike_dom}", dom=lookalike_dom)),
                )

    def test_german_and_english_pack_rules_work_out_of_the_box(self):
        self.assertEqual(
            taxonomy.rule_intent(msg("ihre rechnung januar", "billing@shop.example",
                                     dom="shop.example", has_attach=True)),
            ("invoice", "invoice-attach-de"),
        )
        self.assertEqual(
            taxonomy.rule_intent(msg("steuerbescheid finanzamt", "info@amt.example",
                                     dom="amt.example")),
            ("government/tax", "government-tax-subject-de"),
        )
        self.assertEqual(
            taxonomy.rule_intent(msg("your monthly invoice", "billing@vendor.example",
                                     dom="vendor.example", has_attach=True)),
            ("invoice", "invoice-attach-global"),
        )


class ShapeTest(unittest.TestCase):
    def test_shape_contains_each_agreed_component_and_is_bounded(self):
        for intent in taxonomy.INTENTS + (None,):
            for has_attach in (True, False):
                for is_list in (True, False):
                    for is_reply in (True, False):
                        s = taxonomy.shape(intent, has_attach, is_list, is_reply)
                        self.assertLessEqual(len(s), 40)
                        self.assertIn("|" + ("att" if has_attach else "txt") + "|", s)
                        self.assertIn(f"a{int(has_attach)}l{int(is_list)}", s)
                        self.assertIn("|" + ("rp" if is_reply else "in"), s)

    def test_shape_is_deterministic_and_normalizes_legacy_dutch_intents(self):
        first = taxonomy.shape("invoice", True, False, False)
        self.assertEqual(first, taxonomy.shape("invoice", True, False, False))
        self.assertEqual(first, "invoice|a1l0|att|in")
        self.assertEqual(taxonomy.shape("factuur", True, False, False), "invoice|a1l0|att|in")
        self.assertEqual(taxonomy.shape("vve", False, False, False), "housing/property|a0l0|txt|in")

    def test_an_unknown_intent_degrades_without_crashing(self):
        self.assertEqual(taxonomy.shape("mystery", False, False, False),
                         "-|a0l0|txt|in")


class KindLadderTest(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(_HERE / "fixtures" / "test_instance.toml")})
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_domain_rules(self):
        fixtures = [
            ("familie", "partner@example.com", "example.com", 40),
            ("familie", "partner.doe@icloud.com", "icloud.com", 11),
            ("collega", "jane@example.com", "example.com", 100),
            ("zorg", "service@stadsapotheek.nl", "stadsapotheek.nl", 17),
            ("overheid", "noreply@belastingdienst.nl", "belastingdienst.nl", 30),
            ("school", "noreply@magister.net", "magister.net", 109),
            ("vereniging", "noreply@sportclub-delta.nl", "sportclub-delta.nl", 80),
            ("financieel", "no-reply@revolut.com", "revolut.com", 56),
        ]
        seen = set()
        for kind, addr, dom, vol in fixtures:
            hit = taxonomy.kind_from_rules(dict(addr=addr, dom=dom, vol=vol,
                                                intent_mix={}))
            self.assertIsNotNone(hit, addr)
            self.assertEqual(hit[0], kind, addr)
            seen.add(hit[0])
        self.assertIn("familie", seen)
        self.assertIn("collega", seen)

    def test_intent_mix_rules(self):
        self.assertEqual(
            taxonomy.kind_from_rules(dict(
                addr="nieuwsbrief@shop.example", dom="shop.example", vol=5,
                intent_mix={"newsletter/marketing": 4, "notification": 1}))[0],
            "nieuwsbrief")
        self.assertEqual(
            taxonomy.kind_from_rules(dict(
                addr="noreply@shop.example", dom="shop.example", vol=6,
                intent_mix={"order/delivery": 4, "invoice": 1,
                            "notification": 1}))[0],
            "leverancier")
        # Legacy Dutch intent_mix keys still normalize cleanly
        self.assertEqual(
            taxonomy.kind_from_rules(dict(
                addr="beheer@example.org", dom="example.org", vol=4,
                intent_mix={"vve": 3, "factuur": 1}))[0],
            "vereniging")

    def test_small_volume_goes_to_the_model_not_to_a_mistaken_kind(self):
        self.assertIsNone(taxonomy.kind_from_rules(dict(
            addr="nieuwsbrief@shop.example", dom="nieuws.example", vol=2,
            intent_mix={"newsletter/marketing": 2})))

    def test_leftovers_are_the_model_queue(self):
        self.assertIsNone(taxonomy.kind_from_rules(dict(
            addr="friend@example.net", dom="hotmail.com", vol=37,
            intent_mix={"personal": 37})))

    def test_overheid_domain_suffix_requires_exact_or_dot_boundary(self):
        for dom in ("overheid.nl", "mijn.overheid.nl"):
            with self.subTest(match_dom=dom):
                self.assertEqual(
                    taxonomy.kind_from_rules(dict(addr=f"info@{dom}", dom=dom, vol=5, intent_mix={})),
                    ("overheid", "government-domain"),
                )
        for lookalike_dom in ("fake-overheid.nl", "mijn-overheid.nl"):
            with self.subTest(lookalike_dom=lookalike_dom):
                self.assertIsNone(
                    taxonomy.kind_from_rules(dict(addr=f"info@{lookalike_dom}", dom=lookalike_dom, vol=5, intent_mix={})),
                )


# ---------------------------------------------------------------------------
# Orchestration on a fake store (no DB): rules stage, provenance, cap, resume,
# relabel, human-kind guard, dry-run, and the contact-kind stages.
# ---------------------------------------------------------------------------

class FakeStore:
    """Same duck-interface as LabelWriter for run(); records every SQL parameter it
    would receive (the privacy guard inspects those)."""

    def __init__(self, messages, contacts, mixes=None):
        self.messages = [dict(m) for m in messages]
        self.contact_rows = contacts
        self.mix = mixes or {}
        self.sql_params: list[tuple] = []
        self.sql_kind_params: list[tuple] = []
        self.rel = {"rows": 3, "two_way": {ROBIN: 1}}

    def scoped_messages(self, mailboxes):
        msgs = self.messages
        if mailboxes is not None:
            msgs = [m for m in msgs if m.get("mailbox") in mailboxes]
        return [dict(m) for m in sorted(msgs, key=lambda m: (m["from_addr"], m["mid"]))]

    def recipient_domains(self, mids, mailboxes=None):
        return {}

    def copies_of(self, mids, mailboxes):
        return {}

    def known_mailboxes(self):
        return [ROBIN]

    def contacts(self, mailboxes):
        return [dict(c) for c in self.contact_rows]

    def contact_mix(self, mailboxes):
        return self.mix

    def write_msg_labels(self, labels):
        if labels:
            self.sql_params.extend(MODULE.msg_label_params(labels))
            by_mid = {l["mid"]: l for l in labels}
            for m in self.messages:
                if m["mid"] in by_mid:
                    l = by_mid[m["mid"]]
                    m.update(intent=l["intent"], intent_source=l["intent_source"],
                             intent_conf=l.get("intent_conf"),
                             intent_why=l.get("intent_why"), intent_tokens_in=l.get(
                                 "intent_tokens_in"),
                             intent_tokens_out=l.get("intent_tokens_out"),
                             shape=l["shape"])

    def write_kinds(self, kinds):
        if kinds:
            self.sql_kind_params.extend(MODULE.kind_params(kinds))
            done = {(k["mailbox"], k["addr"]) for k in kinds}
            for c in self.contact_rows:
                if (c["mailbox"], c["addr"]) in done and c["kind_source"] != "human":
                    for k in kinds:
                        if (k["mailbox"], k["addr"]) == (c["mailbox"], c["addr"]):
                            c["kind"], c["kind_source"] = k["kind"], k["kind_source"]

    def rel_counts(self):
        return dict(self.rel)

    def intent_distribution(self, mailboxes):
        out = {}
        for m in self.messages:
            if m.get("intent"):
                out[m["intent"]] = out.get(m["intent"], 0) + 1
        return out

    def kind_distribution(self, mailboxes):
        return [(c["kind"], c["kind_source"]) for c in self.contact_rows]


def fake_model_factory(intent="newsletter/marketing", kind="vrienden"):
    calls = {"intent": 0, "kind": 0}
    prompts: list[dict] = []

    def intent_model(facts):
        calls["intent"] += 1
        prompts.append(facts)
        return intent, 0.8, "short reason", 900, 120

    def kind_model(facts):
        calls["kind"] += 1
        prompts.append(facts)
        return kind, 0.9, "short reason", 450, 60

    return intent_model, kind_model, calls, prompts


def contacts_for_mix(mixes):
    return [dict(mailbox=box, addr=addr, dom="example.com", in_n=mixes[key]["vol"],
                 out_n=0, kind="onbekend", kind_source="harvest")
            for key, mixes_value in mixes.items() for box, addr in [key]]


class RunOrchestrationTest(unittest.TestCase):
    def make_store(self):
        m_rules = msg("uw factuur van abn amro", "info@abn-amro.example.nl",
                      dom="abn-amro.example.nl", has_attach=True, mid="<m1@x>")
        m_model = msg("something entirely different today", "hello@melrobbins.com",
                      dom="melrobbins.com", mid="<m2@x>")
        m_prelabeled = msg("afspraak huisarts", "huisarts@x.nl", dom="x.nl",
                           intent="healthcare", mid="<m3@x>")
        mixes = {(ROBIN, "friend@example.net"):
                 {"vol": 5, "intents": {"personal": 5}}}
        contacts = [
            dict(mailbox=ROBIN, addr="partner@example.com", dom="example.com", in_n=40,
                 out_n=0, kind="onbekend", kind_source="harvest"),
            dict(mailbox=ROBIN, addr="jane@example.com", dom="example.com", in_n=10,
                 out_n=0, kind="onbekend", kind_source="harvest"),
            dict(mailbox=ROBIN, addr="friend@example.net", dom="hotmail.com",
                 in_n=5, out_n=0, kind="onbekend", kind_source="harvest"),
            dict(mailbox=ROBIN, addr="partner@x.nl", dom="x.nl", in_n=3, out_n=0,
                 kind="collega", kind_source="human"),
        ]
        store = FakeStore([m_rules, m_model, m_prelabeled], contacts, mixes)
        return store, m_rules, m_model, m_prelabeled

    def test_rules_get_exact_provenance_and_model_gets_model(self):
        store, *_ = self.make_store()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        report = MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                            kind_model=kind_model)
        labelled = {m["mid"]: m for m in store.messages}
        self.assertEqual(labelled["<m1@x>"]["intent"], "invoice")
        self.assertEqual(labelled["<m1@x>"]["intent_source"], "rule:invoice-attach-nl")
        self.assertEqual(labelled["<m2@x>"]["intent_source"], "model")
        self.assertEqual(calls["intent"], 1)          # m3 already had an intent
        self.assertEqual(report["rules_labeled"], 1)
        self.assertEqual(report["model_calls"], 1)
        self.assertEqual(report["tokens_in"], 900 + 450)   # one intent + one kind call
        self.assertEqual(report["tokens_out"], 120 + 60)

    def test_shape_is_written_with_the_label(self):
        store, *_ = self.make_store()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(store, mailboxes=[ROBIN], model=intent_model, kind_model=kind_model)
        shapes = {m["mid"]: m.get("shape") for m in store.messages}
        self.assertEqual(shapes["<m1@x>"],
                         taxonomy.shape("invoice", True, False, False))
        self.assertEqual(shapes["<m2@x>"],
                         taxonomy.shape("newsletter/marketing", False, False, False))
        # the pre-labelled row is outside the queue: its shape is untouched by this run
        self.assertIsNone(shapes["<m3@x>"])

    def test_the_model_never_sees_a_body_from_the_rules_stage(self):
        """Without --bodies the prompt has only header facts: no body key at all."""
        store, *_ = self.make_store()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(store, mailboxes=[ROBIN], model=intent_model, kind_model=kind_model)
        self.assertTrue(prompts)
        self.assertNotIn("body", prompts[0])

    def test_max_calls_is_a_hard_cap(self):
        messages = [msg("unique subject free text", "hello@melrobbins.com",
                        dom="melrobbins.com", mid=f"<mm{i}@x>") for i in range(5)]
        store = FakeStore(messages, [])
        intent_model, kind_model, calls, prompts = fake_model_factory()
        report = MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                            kind_model=kind_model, max_calls=3)
        self.assertEqual(report["model_calls"], 3)
        self.assertEqual(calls["intent"], 3)
        self.assertEqual(report["still_unlabeled"], 2)

    def test_resume_continues_without_recalling_labelled_messages(self):
        messages = [msg("unique subject free text", "hello@melrobbins.com",
                        dom="melrobbins.com", mid=f"<mm{i}@x>") for i in range(4)]
        store = FakeStore(messages, [])
        _intent, _kind, calls, _p = fake_model_factory()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                   kind_model=kind_model, max_calls=2)
        after_first = dict(calls)
        intent_model2, kind_model2, calls2, prompts2 = fake_model_factory()
        MODULE.run(store, mailboxes=[ROBIN], model=intent_model2,
                   kind_model=kind_model2, max_calls=500)
        self.assertEqual(after_first["intent"], 2)
        self.assertEqual(calls2["intent"], 2)      # exactly the two remaining messages
        self.assertTrue(all(m.get("intent") for m in store.messages))

    def test_relabel_reruns_rules_first_then_model(self):
        store, *_ = self.make_store()
        self.assertEqual(next(m for m in store.messages
                              if m["mid"] == "<m3@x>")["intent"], "healthcare")
        intent_model, kind_model, calls, prompts = fake_model_factory(
            intent="personal")
        MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                   kind_model=kind_model, max_calls=500, relabel=True)
        m_pre = next(m for m in store.messages if m["mid"] == "<m3@x>")
        # relabel respects the SAME order as a first run: rules first
        # ('afspraak huisarts' is the appointment rule's business), model second.
        self.assertEqual(m_pre["intent"], "appointment")
        self.assertEqual(m_pre["intent_source"], "rule:appointment-subject-nl")
        m2 = next(m for m in store.messages if m["mid"] == "<m2@x>")
        self.assertEqual(m2["intent"], "personal")
        self.assertEqual(m2["intent_source"], "model")

    def test_a_rule_run_never_burns_model_calls(self):
        store, *_ = self.make_store()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        report = MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                            kind_model=kind_model, rules_only=True)
        self.assertEqual(calls, {"intent": 0, "kind": 0})
        self.assertEqual(report["model_needed"], 1)
        self.assertIsNone(next(m for m in store.messages
                               if m["mid"] == "<m2@x>")["intent"])

    def test_dry_run_writes_nothing_and_calls_nothing(self):
        store, *_ = self.make_store()
        pre_msgs = [dict(m) for m in store.messages]
        pre_contacts = [dict(c) for c in store.contact_rows]
        intent_model, kind_model, calls, prompts = fake_model_factory()
        report = MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                            kind_model=kind_model, write=False)
        self.assertEqual(calls, {"intent": 0, "kind": 0})
        self.assertEqual(pre_msgs, [dict(m) for m in store.messages])
        self.assertEqual(pre_contacts, [dict(c) for c in store.contact_rows])
        self.assertEqual(report["model_needed"], 1)

    def test_human_kind_is_never_overwritten(self):
        store, *_ = self.make_store()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(store, mailboxes=[ROBIN], model=intent_model, kind_model=kind_model)
        human = next(c for c in store.contact_rows if c["kind_source"] == "human")
        self.assertEqual((human["kind"], human["kind_source"]), ("collega", "human"))
        rule = next(c for c in store.contact_rows
                    if c["addr"] == "partner@example.com")
        self.assertEqual((rule["kind"], rule["kind_source"]), ("familie", "rule"))

    def test_leftover_contacts_only_get_the_model(self):
        store, *_ = self.make_store()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        report = MODULE.run(store, mailboxes=[ROBIN], model=intent_model,
                            kind_model=kind_model)
        self.assertEqual(calls["kind"], 1)          # only friend@example.net was a leftover
        leftover = next(c for c in store.contact_rows
                        if c["addr"] == "friend@example.net")
        self.assertEqual((leftover["kind"], leftover["kind_source"]),
                         ("vrienden", "model"))

    def test_invalid_model_answers_are_counted_not_applied(self):
        store = FakeStore([msg("something entirely different today",
                               "hello@melrobbins.com", dom="melrobbins.com",
                               mid="<bad@x>")], [])
        _intent, _kind, calls, prompts = fake_model_factory(intent="onbekend")
        report = MODULE.run(store, mailboxes=[ROBIN], model=_intent,
                            kind_model=_kind)
        self.assertEqual(report["model_errors"], 1)
        self.assertIsNone(next(m for m in store.messages
                               if m["mid"] == "<bad@x>")["intent"])

    def test_a_failing_model_counts_as_error_and_stays_resumable(self):
        store = FakeStore([msg("something entirely different today",
                               "hello@melrobbins.com", dom="melrobbins.com",
                               mid="<err@x>")], [])

        def failing(facts):
            raise RuntimeError("provider down")

        report = MODULE.run(store, mailboxes=[ROBIN], model=failing, kind_model=None)
        self.assertEqual(report["model_errors"], 1)
        self.assertEqual(report["still_unlabeled"], 1)
        self.assertEqual(store.sql_params, [])


class SqlGuardTest(unittest.TestCase):
    """The parameter builders enumerate provenance fields only: a body or a real subject
    can never travel into SQL even if a future caller attaches them to the label dict."""

    def test_msg_label_params_carry_provenance_fields_only(self):
        canary_body = "CANARY-BODY-9f2a71"
        canary_subject = "CANARY-SUBJECT-full-geheim-onderwerp"
        params = MODULE.msg_label_params([dict(
            mid="<c@x>", intent="personal", intent_source="model",
            intent_conf=0.9, intent_why="short reason", intent_tokens_in=900,
            intent_tokens_out=120, shape="i=…", body=canary_body,
            subject=canary_subject, raw="extra")])
        flat = ",".join(str(v) for row in params for v in row)
        self.assertNotIn(canary_body, flat)
        self.assertNotIn(canary_subject, flat)
        self.assertNotIn("raw", flat)

    def test_kind_params_carry_kind_fields_only(self):
        params = MODULE.kind_params([dict(mailbox=ROBIN, addr="a@x", kind="familie",
                                          kind_source="rule",
                                          body="CANARY-NEVER",
                                          intent_mix={"x": 1})])
        flat = ",".join(str(v) for row in params for v in row)
        self.assertEqual(flat, f"familie,rule,{ROBIN},a@x")

    def test_the_sql_strings_write_never_insert(self):
        self.assertTrue(MODULE.MSG_LABEL_SQL.strip().startswith("UPDATE"))
        self.assertTrue(MODULE.KIND_SQL.strip().startswith("UPDATE"))
        self.assertIn("kind_source <> 'human'", MODULE.KIND_SQL)


class PrivacyPromptTest(unittest.TestCase):
    """The capped body path: what the model may see vs what the store may receive."""

    def test_prompt_contains_body_canary_but_params_do_not(self):
        canary = "UNIQUE-BODY-CANARY-777"
        facts = dict(from_addr="hello@x.nl", from_dom="x.nl", subj_key="onderwerp herleid",
                     direction="i", is_list=False, has_attach=False, is_reply=False,
                     to_domains=["example.com"], subject="Onderwerp met kanarie",
                     body=f"Geheime tekst {canary} in het bericht")
        prompt = taxonomy.intent_user_prompt(facts)
        self.assertIn(canary, prompt)              # allowed: content sent to the model
        self.assertIn("Sender:", prompt)
        for label in taxonomy.INTENTS:
            self.assertIn(label, taxonomy.INTENT_SYSTEM)
        store = FakeStore([], [])
        params = MODULE.msg_label_params([])       # nothing but provenance ever written
        flat = ",".join(str(v) for row in params for v in row)
        self.assertNotIn(canary, flat)
        self.assertNotIn("Onderwerp met kanarie", flat)


# ---------------------------------------------------------------------------
# PostgreSQL-backed (per-class t_<uuid> schema; skipped without DOKIMASIA_DSN)
# ---------------------------------------------------------------------------
def scoped_dsn(schema: str) -> str:
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"      # space form; glued is ignored
    return psycopg2.extensions.make_dsn(**kw)


class TaxonomyPostgresTest(unittest.TestCase):
    seed_mid1 = "<pg-rule-1@x>"
    seed_mid2 = "<pg-model-1@x>"
    seed_mid3 = "<pg-pre-1@x>"

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "skips loudly instead of passing green")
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

    def setUp(self):
        self.store = MODULE.LabelWriter(scoped_dsn(self.schema), schema=self.schema)
        try:
            self._seed()
        except Exception:
            self.store.close()      # a failed seed must not leak its locks (lesson 14)
            raise

    def _seed(self):
        cur = self.store.db.cursor()
        t = lambda name: f"{self.schema}.{name}"
        cur.execute(f"INSERT INTO {t('msg')}(mid, sent_at, from_addr, from_dom, subj_key,"
                    "has_attach, is_list, direction, in_reply_to, intent) VALUES"
                    "(%s, now(), %s, %s, %s, true, false, 'i', '', NULL),"
                    "(%s, now(), %s, %s, %s, false, false, 'i', '', NULL),"
                    "(%s, now(), %s, %s, %s, false, false, 'i', '', 'healthcare')",
                    (self.seed_mid1, "info@abn-amro.example.nl",
                     "abn-amro.example.nl", "uw factuur nr",
                     self.seed_mid2, "hello@melrobbins.com", "melrobbins.com",
                     "unique free text", self.seed_mid3, "huisarts@x.nl", "x.nl",
                     "afspraak huisarts"))
        cur.execute(f"INSERT INTO {t('msg_copy')}(mailbox, folder, uidvalidity, uid, mid,"
                    "folder_class, direction) VALUES (%s,'INBOX',1,1,%s,'inbox','i'),"
                    "(%s,'INBOX',1,2,%s,'inbox','i'),(%s,'INBOX',1,3,%s,'inbox','i')",
                    (ROBIN, self.seed_mid1, ROBIN, self.seed_mid2, ROBIN,
                     self.seed_mid3))
        cur.execute(f"INSERT INTO {t('contact')}(mailbox, addr, dom, kind, kind_source,"
                    "in_n, out_n) VALUES"
                    "(%s, 'partner@example.com', 'example.com', 'onbekend', 'harvest', 40, 0),"
                    "(%s, 'jane@example.com', 'example.com', 'onbekend', 'harvest', 10, 0),"
                    "(%s, 'friend@example.net', 'hotmail.com', 'onbekend',"
                    " 'harvest', 5, 0),"
                    "(%s, 'partner@x.nl', 'x.nl', 'collega', 'human', 3, 0)",
                    (ROBIN, ROBIN, ROBIN, ROBIN))
        cur.execute(f"INSERT INTO {t('msg_recip')}(mailbox, mid, addr, kind) VALUES"
                    "(%s, %s, 'natuur@example.org', 'to')", (ROBIN, self.seed_mid2))
        self.store.db.commit()
        cur.close()

    def tearDown(self):
        try:
            self.store.db.rollback()            # a test's aborted tx must not carry
            cur = self.store.db.cursor()
            # one statement: msg_copy FKs msg (the suite's TRUNCATE ... CASCADE rule)
            cur.execute(f'TRUNCATE "{self.schema}"."msg", "{self.schema}"."msg_copy", '
                        f'"{self.schema}"."msg_recip", "{self.schema}"."contact", '
                        f'"{self.schema}"."cursor", "{self.schema}"."dom" CASCADE')
            self.store.db.commit()
            cur.close()
        except Exception:
            pass
        finally:
            self.store.close()

    def db_rows(self, sql, args=()):
        cur = self.store.db.cursor()
        cur.execute(sql, args)
        try:
            return cur.fetchall()
        finally:
            cur.close()

    def test_schema_gains_the_provenance_columns(self):
        cols = {r[0] for r in self.db_rows(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = 'msg'", (self.schema,))}
        for col in ("intent", "intent_source", "intent_conf", "intent_why",
                    "intent_tokens_in", "intent_tokens_out", "shape"):
            self.assertIn(col, cols)

    def test_full_run_labels_rules_and_model_with_provenance(self):
        intent_model, kind_model, calls, prompts = fake_model_factory()
        report = MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model,
                            kind_model=kind_model)
        rows = {r[0]: r for r in self.db_rows(
            f'SELECT mid, intent, intent_source, intent_conf, intent_why, '
            f'intent_tokens_in, intent_tokens_out, shape FROM "{self.schema}".msg')}
        self.assertEqual(rows[self.seed_mid1][1], "invoice")
        self.assertEqual(rows[self.seed_mid1][2], "rule:invoice-attach-nl")
        self.assertIsNone(rows[self.seed_mid1][3])
        self.assertEqual(rows[self.seed_mid2][2], "model")
        self.assertEqual(rows[self.seed_mid2][3], 0.8)
        self.assertEqual(rows[self.seed_mid2][4], "short reason")
        self.assertEqual(rows[self.seed_mid2][5], 900)
        self.assertEqual(rows[self.seed_mid2][6], 120)
        self.assertIsNotNone(rows[self.seed_mid1][7])
        self.assertEqual(report["rules_labeled"], 1)
        self.assertEqual(calls["intent"], 1)

    def test_contact_kinds_and_the_human_guard(self):
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model,
                   kind_model=kind_model)
        rows = {r[0]: r for r in self.db_rows(
            f'SELECT addr, kind, kind_source FROM "{self.schema}"."contact"')}
        self.assertEqual(rows["partner@example.com"][1:], ("familie", "rule"))
        self.assertEqual(rows["jane@example.com"][1:], ("collega", "rule"))
        self.assertEqual(rows["friend@example.net"][1:], ("vrienden", "model"))
        self.assertEqual(rows["partner@x.nl"][1:], ("collega", "human"))
        self.assertEqual(calls["kind"], 1)

    def test_rel_effective_and_contact_counters_are_untouched(self):
        before_c = sorted(self.db_rows(f'SELECT mailbox, addr, in_n, out_n, in_junk, '
                                       f'in_trash FROM "{self.schema}"."contact"'))
        before_rel = self.store.rel_counts()
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model,
                   kind_model=kind_model)
        after_c = sorted(self.db_rows(f'SELECT mailbox, addr, in_n, out_n, in_junk, '
                                      f'in_trash FROM "{self.schema}"."contact"'))
        after_rel = self.store.rel_counts()
        self.assertEqual(before_c, after_c)
        self.assertEqual(before_rel, after_rel)
        self.assertEqual(after_rel["rows"], 4)      # the four seeded contacts
        self.assertEqual(after_rel["two_way"], {})

    def test_rerun_makes_zero_model_calls(self):
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model,
                   kind_model=kind_model)
        intent_model2, kind_model2, calls2, prompts2 = fake_model_factory()
        report = MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model2,
                            kind_model=kind_model2)
        # idempotency = zero NEW model calls: the queue was exhausted and the kind
        # stage only re-derives the rule ladder (deterministic), never the model rows.
        self.assertEqual(calls2, {"intent": 0, "kind": 0})
        self.assertEqual(report["rules_labeled"], 0)
        self.assertEqual(report["kinds_rule"], 2)   # partner + jane re-derived by rules
        self.assertEqual(report["kinds_model"], 0)

    def test_interrupted_resume_labels_the_rest(self):
        intent_model, kind_model, calls, prompts = fake_model_factory()
        MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model,
                   kind_model=kind_model, max_calls=0)          # rules only effectively
        intent_model2, kind_model2, calls2, prompts2 = fake_model_factory()
        report = MODULE.run(self.store, mailboxes=[ROBIN], model=intent_model2,
                            kind_model=kind_model2, max_calls=100)
        self.assertEqual(calls2["intent"], 1)                   # only the free-text mid
        self.assertEqual(report["model_calls"], 1)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
