"""Trigger v2 — the tier-3 escalation predicate, measured against the real calibration set.

Every case below is a mail Robin actually received in Sep-Nov 2026, reduced to its relevant
shape. The three negative controls are the ones phase 0 found burning dossiers: bulk advertising,
generic vendor marketing, and a mail from someone he does have a relationship with.
"""
import json
import pathlib
import tempfile
import unittest
from email.message import EmailMessage

from dokimasia import escalation as E
from dokimasia import features as F
from dokimasia import policy
from dokimasia.classify import Verdict
from dokimasia.config import EscalationCfg
from dokimasia.imap_client import Mailbox
from dokimasia.signals import rule_signals
from tests._fake_store import Store

FIX = pathlib.Path(__file__).parent / "fixtures"
BRANDS = ("ABN AMRO", "ING", "Kendrion", "DHL", "PayPal")
DOMAINS = ("abnamro.nl", "ing.nl", "kendrion.com", "dhl.com", "paypal.com")


def sig(name, **kw):
    """Rule signals for a fixture, the same way test_signals builds them."""
    message = F.parse_message((FIX / name).read_bytes())
    kwargs = dict(brands=BRANDS, brand_domains=DOMAINS, authserv="mail.example.com")
    kwargs.update(kw)
    return rule_signals(message, **kwargs)

CFG = EscalationCfg(enabled=True, first_name="Robin",
                    employers=("Kendrion", "ING", "Klarna", "SVT"),
                    reputation_path="", max_per_day=10)


def msg_from(frm, subject, body, **headers):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = "robin@example.com"
    m["Subject"] = subject
    m["Date"] = "Sat, 14 Nov 2026 05:40:03 +0100"
    m["Message-ID"] = f"<{abs(hash(frm + subject))}@test>"
    m.set_content(body)
    for key, value in headers.items():
        m[key.replace("_", "-")] = value
    return m


def escalate(m, verdict=None, category="other", history_hits=0, sent_to=0, auth=None,
             cfg=CFG, trusted=(), relation=None, dev=None):
    if verdict is None:
        verdict = Verdict()
    verdict.category = category
    facts = F.sender_facts(m, BRANDS)
    body = F.body_text(m, 6000)
    return E.should_escalate(
        msg=m, facts=facts, verdict=verdict, auth=auth or {}, history_hits=history_hits,
        sent_to=sent_to, cfg=cfg, body=body, links=F.extract_links(m, 25),
        attachments=F.attachments_summary(m), own_domain="example.com", trusted=trusted,
        relation=relation, dev=dev)


DICKSON = """Hello Robin,

My name is Dickson Esther, and I am a Professional Independent Executive Search Partner.

I came across your professional background and was particularly interested in your
progression at Kendrion NV, from Senior Enterprise Architecture to Chief Information Officer
in 2024. Your previous experience at ING, Klarna, and SVT, combined with your expertise in
enterprise architecture, demonstrates a valuable combination.

I am currently representing a confidential executive mandate.

Please reply directly with EXPLORE to engage with the opportunity.
"""

HAIMAKER = """Hi,

We want to invite you to a private beta for our next generation of dedicated GPU rentals.
If you're running models at scale you'll be able to rent GPU capacity directly from us.

Apply here (2 minutes): https://forms.gle/zPMh9RGcPvPQgN3N6
Spots are limited so apply today.
"""

TEATER = """Schoonmaken zonder moeite. Giet een zakje leeg, sluit de deksel en wacht
ongeveer 20 minuten. Spoel daarna gewoon door.
"""

VVE = """Aan alle leden VvE Lakenhof, (Allen in de BCC)

In de vergadering van afgelopen donderdag is een spoed onderwerp besproken maar de beslissing
moet echter NU per mail genomen worden. Kosten totaal circa 12.000 euro, te betalen uit de
reserves. Ik vraag dan ook aan iedereen om hier antwoord te geven: Ja of Nee.
"""


class AddressTemplateTest(unittest.TestCase):
    """The three funnels are one fingerprint: the sock account changes, the shape does not."""

    def test_the_three_known_funnels_share_one_address_class(self):
        for addr in ("dixonjane.executivesearch@gmail.com", "careerpathways78@gmail.com",
                     "career.dicksonesther@gmail.com"):
            self.assertEqual(E.address_class(addr), "roleword+name@gmail.com", addr)

    def test_a_plain_person_is_not_a_role_word(self):
        self.assertEqual(E.address_class("alex.vaneijk@me.com"), "plain@me.com")
        self.assertEqual(E.address_class("ops@example.com"), "plain@example.com")

    def test_subject_template_is_readable_and_bounded(self):
        label = E.subject_class("Confidential CIO Opportunity | Your Enterprise Architecture &"
                                " Digital Transformation Leadership")
        self.assertTrue(label.startswith("confidential cio opportunity"))
        self.assertLessEqual(len(label.split()), 6)

    def test_campaign_key_is_stable_and_shape_based(self):
        a = E.campaign_key("career.dicksonesther@gmail.com",
                           "Confidential CIO Opportunity | Your Enterprise Architecture")
        b = E.campaign_key("career.someoneelse@gmail.com",
                           "Confidential CIO Opportunity | Your Enterprise Architecture")
        c = E.campaign_key("career.dicksonesther@gmail.com", "Factuur 261206754")
        self.assertEqual(a, b, "same shape, different sock account -> same campaign")
        self.assertNotEqual(a, c, "a different subject is a different campaign")


class TriggerTest(unittest.TestCase):
    def test_the_mail_that_started_this_escalates(self):
        ok, reasons = escalate(msg_from("DICKSON ESTHER <career.dicksonesther@gmail.com>",
                                        "Confidential CIO Opportunity", DICKSON),
                               category="recruiter")
        self.assertTrue(ok)
        joined = " | ".join(reasons)
        self.assertIn("voornaam", joined)
        self.assertIn("Kendrion", joined)
        self.assertIn("roleword+name", joined)
        self.assertIn("reply", joined)

    def test_generic_vendor_marketing_does_not(self):
        """haimaker.ai: real company, real offer, no dossier. Authenticated List-Unsubscribe
        is what makes it trusted bulk; phase 0 measured that escalating this class is pure waste."""
        ok, reasons = escalate(msg_from("haimaker <support@hello.haimaker.ai>",
                                        "Early access: dedicated GPUs", HAIMAKER,
                                        List_Unsubscribe="<https://unsubscribe.resend.com/x>"),
                               auth={"dmarc": "pass"})
        self.assertFalse(ok)
        self.assertIn("bulkmail", " ".join(reasons))

    def test_bulk_advertising_without_headers_does_not(self):
        """teater-wand.lol carries no bulk headers at all — the personalisation test is the
        only thing standing between it and three dossiers on shoe inserts."""
        ok, reasons = escalate(msg_from("Fuugu <yrsawps@teater-wand.lol>",
                                        "Schoon in slechts 20 minuten", TEATER))
        self.assertFalse(ok)
        self.assertIn("geen persoonlijke benadering", reasons)

    def test_a_known_correspondent_does_not(self):
        ok, _ = escalate(msg_from("DICKSON ESTHER <career.dicksonesther@gmail.com>",
                                  "Confidential CIO Opportunity", DICKSON),
                         category="recruiter", history_hits=1)
        self.assertFalse(ok)

    def test_having_written_to_them_counts_as_a_relationship(self):
        ok, _ = escalate(msg_from("DICKSON ESTHER <career.dicksonesther@gmail.com>",
                                  "Confidential CIO Opportunity", DICKSON),
                         category="recruiter", sent_to=1)
        self.assertFalse(ok)

    def test_our_own_infrastructure_never_escalates(self):
        # Authenticated own domain: no dossier. The floor is signals' problem.
        ok, reasons = escalate(msg_from("Jane <jane@example.com>", "iets", DICKSON),
                               auth={"dmarc": "pass", "stamped": True})
        self.assertFalse(ok)
        self.assertIn("eigen domein", " ".join(reasons))
        # An authenticated local submission is ours by provenance, whatever the From domain.
        m = msg_from("Nextcloud <nextcloud@example.nl>", "iets", "Robin, je deelt iets?")
        ok, reasons = escalate(m, auth={"local_submission": True})
        self.assertFalse(ok)
        self.assertIn("eigen infrastructuur", " ".join(reasons))

    def test_an_unauthenticated_own_domain_claim_can_open_a_dossier(self):
        """Review finding 1: a spoof of jane@ is not 'eigen domein'. With a raising
        dev on an established relation the dev gate opens — not exempt at all."""
        m = msg_from("Jane <jane@example.com>", "Runbook", "Het stappenplan staat in de bijlage.")
        rel = {"kind": "collega", "in_n": 111, "out_n": 78, "days_since": 1.0,
               "dormant": False}
        ok, reasons = escalate(m, history_hits=111, sent_to=78, relation=rel,
                               dev=["nieuwe_vorm", "intentie_verschuiving"],
                               auth={"dmarc": "fail", "stamped": True})
        self.assertTrue(ok)
        self.assertNotIn("eigen domein", " ".join(reasons))
        self.assertIn("wijkt af", " ".join(reasons))

    def test_a_trusted_sender_never_escalates(self):
        ok, _ = escalate(msg_from("Someone <a@example.nl>", "Hoi Robin", "Robin, akkoord?"),
                         trusted=("a@example.nl",))
        self.assertFalse(ok)

    def test_a_newsletter_is_never_an_escalation(self):
        ok, reasons = escalate(msg_from("Kendrion <news@kendrion.com>", "Nieuws", DICKSON),
                               category="newsletter")
        self.assertFalse(ok)
        self.assertIn("categorie", " ".join(reasons))

    def test_personal_but_asking_nothing_does_not(self):
        ok, reasons = escalate(msg_from("Jan <jan@example.nl>", "Mooi nieuws",
                                        "Robin, ik zag dat Kendrion een nieuwe fabriek opent. "
                                        "Indrukwekkend."))
        self.assertFalse(ok)
        self.assertIn("vraagt niets", " ".join(reasons))

    def test_a_question_alone_is_enough_to_open_a_channel(self):
        ok, reasons = escalate(msg_from("Jan <jan@example.nl>", "Vraagje",
                                        "Robin, heb je even tijd volgende week?"))
        self.assertTrue(ok)
        self.assertIn("stelt een vraag", " ".join(reasons))

    def test_config_disabled_is_a_no(self):
        ok, _ = escalate(msg_from("DICKSON ESTHER <career.dicksonesther@gmail.com>", "x", DICKSON),
                         category="recruiter",
                         cfg=EscalationCfg(enabled=False, first_name="Robin",
                                           employers=("Kendrion",)))
        self.assertFalse(ok)


class RelationGateTest(unittest.TestCase):
    """Fase D1: the baseline's escalation gates — measurements, not vibes.

    Trigger v2's four conditions stand; the relation replaces only the FIRST one, and
    only when one is actually there:

    * `relation is None` (no baseline configured, or it is down) must be LOGICALLY
      IDENTICAL to the pre-baseline trigger — that is the path the live daemon runs
      until Fase F, and the calibration set above must keep passing unchanged.
    * a stranger is a measurement: `in_n == 0 and out_n == 0` per THIS mailbox, so a
      sender whose forty copies all sat in Junk is a stranger here whatever the folders
      hold; a dormant contact (`days_since > 180`) is reachable by the trigger again.
    * the DEV GATE: an established, active contact whose mail deviates (nieuwe_vorm /
      intentie_verschuiving / antwoordpatroon_gebroken) escalates where today's
      `history_hits` check returns False outright — the known supplier announcing a new
      IBAN, the normal shape of invoice fraud. The structural gates (own domain,
      trusted list, own infrastructure, bulk, newsletter category) bind this path too.
    """

    SUPPLIER_IBAN = "Beste Robin,\n\nHierbij de factuur voor de onderhoudsbeurt, zoals elke " \
                    "maand. Belangrijk: wij zijn overgestapt op een nieuwe bank. Stort het " \
                    "openstaande bedrag van EUR 1.284,50 voortaan op ons NIEUWE rekeningnummer " \
                    "NL42 RABO 0379 8471 62 t.n.v. Vliegservice Flevo B.V. Ons oude nummer is " \
                    "per heden gesloten. Om vertraging te voorkomen vragen wij je het bedrag " \
                    "deze week alvast over te maken.\n"

    ESTABLISHED = {"kind": "leverancier", "in_n": 40, "out_n": 0, "replied": False,
                   "reply_rate": 0.0, "reply_latency_h": None, "initiations": 0,
                   "first_seen": None, "last_seen": None, "days_since": 13.0,
                   "dormant": False, "n_shapes": 2,
                   "shapes_top": [("factuur|a1l0|att|in", 38)], "dev_kinds": [], "twin": None}

    def supplier(self, **kw):
        return dict(self.ESTABLISHED, **kw)

    def test_a_human_vertrouwd_satisfies_the_thin_gate_and_opens_no_dossier(self):
        thin = self.supplier(in_n=1, out_n=0, kind="vertrouwd", kind_source="human",
                             approved_by="card")
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        ok, reasons = escalate(m, history_hits=1, relation=thin, dev=["nieuwe_vorm"])
        self.assertFalse(ok)
        self.assertIn("vertrouwd — afwijkingen stil vanaf nu", " ".join(reasons))
        self.assertNotIn("te dun", " ".join(reasons))

    def test_relation_none_is_exactly_the_old_trigger(self):
        """The path the live daemon runs until Fase F: no baseline, no change."""
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        ok, reasons = escalate(m, history_hits=40, relation=None, dev=None)
        self.assertFalse(ok)
        self.assertEqual(reasons, [], "no relationship reason is invented without a baseline")

    def test_an_established_relation_without_deviation_is_a_no(self):
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        ok, reasons = escalate(m, history_hits=40,
                               relation=self.supplier(), dev=[])
        self.assertFalse(ok)
        self.assertIn("bekende actieve relatie: 40 in / 0 uit, geen afwijking", reasons)

    def test_the_dev_gate_opens_where_history_hits_closed_it(self):
        """THE Fase D1 case: the same mail, the same 40 priors — the baseline sees the
        deviation and a dossier is queued where the old trigger returned False."""
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        ok, reasons = escalate(m, history_hits=40,
                               relation=self.supplier(),
                               dev=["intentie_verschuiving", "nieuwe_vorm"])
        self.assertTrue(ok)
        joined = " | ".join(reasons)
        self.assertIn("gevestigde relatie (40 in / 0 uit), maar de mail wijkt af", joined)
        self.assertIn("eerste keer deze vorm bij deze afzender", joined)
        self.assertIn("intentie nieuw voor deze afzender", joined)

    def test_the_dev_gate_does_not_need_the_personalisation_test(self):
        """The deviation IS the personalisation: a supplier that always sent invoices
        and now asks for money is not made safer by not naming him."""
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Gewijzigd bankrekening", self.SUPPLIER_IBAN)
        ok, _ = escalate(m, history_hits=40, relation=self.supplier(),
                         dev=["nieuwe_vorm"])
        self.assertTrue(ok)

    def test_only_raising_devs_open_the_gate(self):
        """eerste_contact/slapend are historical sender facts, not this mail's raise."""
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        ok, reasons = escalate(m, history_hits=40, relation=self.supplier(),
                               dev=["eerste_contact", "slapend"])
        self.assertFalse(ok)
        self.assertIn("geen afwijking", " ".join(reasons))

    def test_a_single_mail_relation_is_too_thin_for_the_dev_gate(self):
        """Fase G, the ONVZ sibling case (2026-11-15): 1 in / 0 uit is the baseline
        itself, not a pattern to deviate from — no dossier until a second mail has
        been measured. The model and every mail-own rule still judge the mail."""
        m = msg_from("ONVZ <noreply@onvzzorg.nl>", "Uw zorgpolis voor 2027 van ONVZ",
                     "Geachte heer Example,\n\nUw nieuwe polis gaat vanzelf in op "
                     "1 januari 2027. Bekijk uw zorgverzekering in 2027 via MijnONVZ.\n")
        thin = self.supplier(in_n=1, out_n=0)
        ok, reasons = escalate(m, history_hits=1, relation=thin,
                               dev=["nieuwe_vorm", "intentie_verschuiving"])
        self.assertFalse(ok)
        self.assertIn("te dun", " ".join(reasons))

    def test_one_mail_each_way_reopens_the_dev_gate(self):
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        ok, _ = escalate(m, history_hits=1, sent_to=1,
                         relation=self.supplier(in_n=1, out_n=1), dev=["nieuwe_vorm"])
        self.assertTrue(ok)

    def test_the_structural_gates_bind_the_dev_gate_too(self):
        m = msg_from("Facturatie <facturatie@vliegservice-flevo.nl>",
                     "Betaalverzoek factuur VS-2026-114", self.SUPPLIER_IBAN)
        rel = self.supplier()
        ok, reasons = escalate(m, history_hits=40, relation=rel, dev=["nieuwe_vorm"],
                               category="newsletter")
        self.assertFalse(ok)
        self.assertIn("categorie", " ".join(reasons))
        ok, reasons = escalate(m, history_hits=40, relation=rel, dev=["nieuwe_vorm"],
                               auth={"local_submission": True})
        self.assertFalse(ok)
        self.assertIn("eigen infrastructuur", " ".join(reasons))
        ok, _ = escalate(m, history_hits=40, relation=rel, dev=["nieuwe_vorm"],
                         trusted=("facturatie@vliegservice-flevo.nl",))
        self.assertFalse(ok)

    def test_a_junk_only_sender_measures_as_a_stranger(self):
        """in_n == 0 and out_n == 0: forty junked copies are behaviour, never a relation."""
        m = msg_from("DICKSON ESTHER <career.dicksonesther@gmail.com>",
                     "Confidential CIO Opportunity", DICKSON)
        ok, _ = escalate(m, history_hits=0, sent_to=0,
                         relation=self.supplier(in_n=0, out_n=0, in_junk=40, kind="onbekend"))
        self.assertTrue(ok, "a junk-only sender reaches the trigger like any stranger")

    def test_a_dormant_relation_is_reachable_again(self):
        """days_since > 180: a sleeping relation that suddenly writes is exactly the
        shape a binary heard_from counter cannot express."""
        m = msg_from("Oud contact <jan@vereniging.example>", "Lange tijd niet gesproken",
                     "Robin, ik zag je weer bij Kendrion in het nieuws. Kunnen we volgende "
                     "week even bellen over het sponsorship van het clubkampioenschap?")
        ok, _ = escalate(m, history_hits=0, sent_to=0,
                         relation=self.supplier(in_n=12, days_since=227.0, dormant=True,
                                                kind="vereniging"))
        self.assertTrue(ok)

    def test_an_established_dormant_relation_without_dev_needs_the_full_trigger(self):
        m = msg_from("Oud contact <jan@vereniging.example>", "Nieuwsbrief winter",
                     "Beste leden, hierbij de wintereditie van de clubnieuwsbrief.")
        ok, reasons = escalate(m, history_hits=0, sent_to=0,
                               relation=self.supplier(in_n=12, days_since=227.0, dormant=True))
        self.assertFalse(ok)
        self.assertIn("geen persoonlijke benadering", reasons)


class PolicyTest(unittest.TestCase):
    def test_escalation_of_a_safe_mail_flags_in_place_without_a_dm(self):
        """"None" becomes a yellow marker in the INBOX; the dossier DM is the message. Two
        messages about one mail is how a useful signal becomes noise."""
        d = policy.Decision("none")
        out = policy.escalate_decision(d, ["onbekende afzender opent een gesprek"])
        self.assertEqual(out.action, "flag_only")
        self.assertEqual(out.colour, "yellow")
        self.assertFalse(out.alert)

    def test_escalation_of_a_suspicious_mail_keeps_its_route(self):
        d = policy.Decision("flag_and_move", alert=True, colour="orange", level=2, route="review")
        out = policy.escalate_decision(d, ["reden"])
        self.assertEqual(out.action, "flag_and_move")
        self.assertEqual(out.route, "review", "escalation must never re-route a mail")
        self.assertFalse(out.alert)

    def test_escalation_without_alert_suppression_keeps_alerts_enabled(self):
        d_none = policy.Decision("none")
        out_none = policy.escalate_decision(
            d_none, ["onbekende afzender opent een gesprek"], suppress_alert=False
        )
        self.assertEqual(out_none.action, "flag_only")
        self.assertEqual(out_none.colour, "yellow")
        self.assertTrue(out_none.alert)

        d_susp = policy.Decision("flag_and_move", alert=True, colour="orange", level=2, route="review")
        out_susp = policy.escalate_decision(d_susp, ["reden"], suppress_alert=False)
        self.assertEqual(out_susp.action, "flag_and_move")
        self.assertEqual(out_susp.route, "review")
        self.assertTrue(out_susp.alert)

    def test_a_known_campaign_annotates_without_changing_the_decision(self):
        d = policy.Decision("none")
        out = policy.annotate_known(d, {"verdict": "scam", "stage": "1",
                                        "dossier": "/tmp/d.md"})
        self.assertEqual(out.action, "none")
        self.assertIn("bekende campagne", out.reasons[0])
        self.assertIn("/tmp/d.md", out.reasons[0])


class CountFromTest(unittest.TestCase):
    def test_the_mail_under_judgement_is_not_prior_history(self):
        """The bug that made the first-contact rule unreachable in production."""
        class _Conn:
            def __init__(self, uids): self.uids = uids
            def uid(self, cmd, *args): return ("OK", [" ".join(self.uids).encode()])
        box = object.__new__(Mailbox)
        box.conn = _Conn(["100", "17347"])
        box.select = lambda *a, **k: ("OK", [b"1"])

        self.assertEqual(box.count_from("x@gmail.com", ("INBOX",)), 2)
        self.assertEqual(box.count_from("x@gmail.com", ("INBOX",), exclude_uid=17347), 1)
        self.assertEqual(box.count_from("x@gmail.com", ("Archive",), exclude_uid=17347), 2,
                         "exclusion is INBOX-only: the judged mail is fetched from the INBOX")

    def test_the_stale_cache_is_dropped_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(pathlib.Path(tmp) / "t.db")
            # A pre-fix database: no generation marker, a cache row carrying the self-count.
            first = Store(path)
            first.mailbox = "robin@example.com"
            first.db.execute("INSERT INTO correspondents(addr,sent_to,heard_from,checked_at) VALUES(?,0,1,?)", ("old@example.nl", __import__('time').time()))
            first.db.execute("DELETE FROM meta WHERE k='cache_generation'")
            first.close()

            second = Store(path)
            second.mailbox = "robin@example.com"
            self.assertIsNone(second.correspondent("old@example.nl", max_age_days=30),
                              "a cache filled under the broken count must not survive")
            second.close()

            # A third open must NOT wipe the cache again — that would re-run an IMAP search on
            # every correspondent at every restart.
            third = Store(path)
            third.mailbox = "robin@example.com"
            third.set_correspondent("new@example.nl", 0, 0)
            third.close()
            fourth = Store(path)
            fourth.mailbox = "robin@example.com"
            self.assertIsNotNone(fourth.correspondent("new@example.nl", max_age_days=30))
            fourth.close()


class ReputationLoopTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(pathlib.Path(self.tmp.name) / "t.db")
        self.jsonl = str(pathlib.Path(self.tmp.name) / "reputation.jsonl")
        self.store = Store(self.db)
        self.store.mailbox = "robin@example.com"

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _queue(self, campaign="abc123", message_id="<m1@test>"):
        return self.store.add_escalation(
            mailbox="robin@example.com", uidvalidity=1, uid=5, message_id=message_id,
            from_addr="a@b.c", from_domain="b.c", subject="s", category="recruiter",
            model_verdict="safe", confidence=0.74, model_reasons="r", campaign=campaign,
            campaign_label="roleword+name@gmail.com :: cio", trigger_reasons="t")

    def test_a_workers_verdict_marks_the_escalation_investigated(self):
        self._queue()
        self.assertEqual(len(self.store.pending_escalations()), 1)

        with open(self.jsonl, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"mailbox": "robin@example.com", "message_id": "<m1@test>", "campaign": "abc123", "sender": "a@b.c", "verdict": "scam",
                                 "stage": "1", "action": "do_not_reply",
                                 "dossier": "/d.md"}) + "\n")
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 1)
        self.assertEqual(len(self.store.pending_escalations()), 0)

        rep = self.store.reputation_get("campaign", "abc123")
        self.assertEqual(rep["verdict"], "scam")
        self.assertEqual(rep["dossier"], "/d.md")
        self.assertIsNotNone(self.store.reputation_get("sender", "a@b.c"))

    def test_ingesting_twice_applies_a_line_once(self):
        self._queue()
        line = json.dumps({"mailbox": "robin@example.com", "message_id": "<m1@test>", "campaign": "abc123", "sender": "a@b.c", "verdict": "genuine",
                           "dossier": "/d.md"}) + "\n"
        with open(self.jsonl, "w", encoding="utf-8") as fh:
            fh.write(line)
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 1)
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 0)

    def test_a_half_written_line_waits_for_the_next_cycle(self):
        """The worker appends while we read; a torn line must not be applied or skipped."""
        self._queue()
        good = json.dumps({"mailbox": "robin@example.com", "message_id": "<m1@test>", "dossier": "TEST/d.md", "campaign": "abc123", "sender": "a@b.c", "verdict": "scam"}) + "\n"
        with open(self.jsonl, "w", encoding="utf-8") as fh:
            fh.write(good + good[:-2])
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 1)
        self.assertEqual(self.store.reputation_get("campaign", "abc123")["stage"], "")

        with open(self.jsonl, "a", encoding="utf-8") as fh:
            fh.write('}\n')
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 0,
                         "completed duplicate conclusion cannot complete an incident twice")

    def test_the_rate_limit_counts_the_last_24_hours(self):
        for i in range(3):
            self._queue(campaign=f"c{i}", message_id=f"<m{i}@t>")
        self.assertEqual(self.store.escalations_queued_today(), 3)


class ConfigBlockTest(unittest.TestCase):
    def test_the_escalation_block_is_actually_read(self):
        """A new TOML block is silent until the loader maps it: pin the mapping."""
        from dokimasia.config import _escalation
        cfg = _escalation({"enabled": True, "first_name": "Robin",
                           "employers": ["Kendrion"], "reputation_path": "/tmp/r.jsonl",
                           "max_per_day": 4})
        self.assertTrue(cfg.enabled)
        self.assertEqual(cfg.employers, ("Kendrion",))
        self.assertEqual(cfg.max_per_day, 4)

    def test_an_absent_block_means_off(self):
        from dokimasia.config import _escalation
        self.assertFalse(_escalation({}).enabled)


class FirstContactFloorTest(unittest.TestCase):
    """The count fix made this branch reachable for the first time — it must not flood.

    Until 2026-11-14 `history_hits` was always >= 1 (count_from counted the judged mail), so
    nobody noticed that the branch alerts. Reachable-but-unfiltered it would put a yellow flag
    and a DM on every newsletter, every vendor announcement and every reply from our own agent
    addresses (~4 a day, measured).
    """

    def test_a_newsletter_from_a_stranger_does_not_alert(self):
        out = sig("newsletter.eml", history_hits=0, sent_to=0, personal_contact=False)
        self.assertNotIn("eerste contact vanaf dit adres", out["hits"])

    def test_a_stranger_who_addresses_him_is_context(self):
        out = sig("real_bill.eml", history_hits=0, sent_to=0, personal_contact=True)
        self.assertTrue(out['first_contact'])
        self.assertNotIn("eerste contact vanaf dit adres", out["hits"])

    def test_our_own_domain_is_never_a_first_contact(self):
        """Robin's reply to Jane arrives from jane@example.com — flagging and DMing that is absurd."""
        out = sig("nextcloud_local.eml", history_hits=0, sent_to=0, own_domain="example.com")
        self.assertNotIn("eerste contact vanaf dit adres", out["hits"])

    def test_a_known_correspondent_is_never_a_first_contact(self):
        out = sig("real_bill.eml", history_hits=4, sent_to=2, personal_contact=True)
        self.assertNotIn("eerste contact vanaf dit adres", out["hits"])


class AiBrandDomainMismatchTests(unittest.TestCase):
    @staticmethod
    def _base_signals(**overrides):
        base = {
            "floor": "safe",
            "hard": False,
            "hard_hits": [],
            "hits": [],
            "signal_codes": [],
            "raises": [],
            "bulk": False,
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "first_contact": True,
            "new_sender": True,
            "history_hits": 0,
            "sent_to": 0,
            "credible_link": False,
            "facts": {"freemail": False, "registrable_domain": "lookalike-sender.example"},
        }
        base.update(overrides)
        return base

    def test_cold_ai_mismatch_raises_soft_review_and_research_candidate_without_mutating_input(self):
        verdict = Verdict(
            verdict="safe",
            confidence=0.91,
            category="order",
            claimed_org="Zalando",
            sender_brand_fit="mismatch",
        )
        sig_in = self._base_signals()
        assessment = E.assess_contact(
            signals=sig_in,
            verdict=verdict,
            body="Your Zalando parcel is ready",
            links=[],
            attachments=[],
            personal_score=0,
            facts=sig_in["facts"],
        )
        self.assertTrue(assessment.get("ai_brand_mismatch"))
        self.assertTrue(assessment["research_candidate"])
        self.assertEqual(assessment["evidence"], ["afzenderdomein past niet bij geclaimd merk 'Zalando'"])

        sig_out, decision = E.contact_decision(verdict, sig_in, assessment)
        self.assertEqual(sig_in["signal_codes"], [])
        self.assertIn("ai_brand_domain_mismatch", sig_out["signal_codes"])
        self.assertEqual(sig_out["floor"], "review")
        self.assertGreaterEqual(decision.level, 1)
        self.assertEqual(decision.action, "flag_only")

    def test_intermediary_matches_and_unknown_never_trigger(self):
        sig_in = self._base_signals()
        for fit in ("matches", "intermediary", "unknown"):
            verdict = Verdict(verdict="safe", confidence=0.91, category="order",
                              claimed_org="Zalando", sender_brand_fit=fit)
            assessment = E.assess_contact(
                signals=sig_in, verdict=verdict, body="Invoice via Mollie",
                links=[], attachments=[], personal_score=0, facts=sig_in["facts"],
            )
            self.assertFalse(assessment.get("ai_brand_mismatch"), fit)
            sig_out, decision = E.contact_decision(verdict, sig_in, assessment)
            self.assertNotIn("ai_brand_domain_mismatch", sig_out.get("signal_codes", ()))
            self.assertEqual(decision.level, 0)

    def test_suppressed_by_verified_brand_trusted_own_auth_or_established_history(self):
        verdict = Verdict(verdict="safe", confidence=0.91, category="order",
                          claimed_org="Zalando", sender_brand_fit="mismatch")
        cases = [
            ("brand_verified", self._base_signals(), {"brand_verified": True}),
            ("human_trusted", self._base_signals(), {"relation": {"kind": "vertrouwd", "kind_source": "human", "in_n": 1}}),
            ("trusted_bill", self._base_signals(trusted_bill=True), {}),
            ("own_auth", self._base_signals(own_auth=True), {}),
            ("local_submission", self._base_signals(auth={"local_submission": True}), {}),
            ("established_in_n", self._base_signals(), {"relation": {"in_n": 2, "out_n": 0, "in_junk": 0}}),
            ("established_out_n", self._base_signals(), {"relation": {"in_n": 0, "out_n": 1, "in_junk": 0}}),
            ("established_history", self._base_signals(history_hits=2), {}),
            ("established_domain", self._base_signals(), {"domain_relation": {"dom": "partner.example", "in_n": 2, "in_junk": 0}}),
            ("brand_mismatch_already_present", self._base_signals(signal_codes=["brand_mismatch"]), {}),
            ("freemail_org_claim_already_fired", self._base_signals(facts={"freemail": True, "registrable_domain": "gmail.com"}), {}),
        ]
        for label, sig_in, kwargs in cases:
            assessment = E.assess_contact(
                signals=sig_in, verdict=verdict, body="Order status",
                links=[], attachments=[], personal_score=0,
                facts=sig_in["facts"], **kwargs,
            )
            self.assertFalse(assessment.get("ai_brand_mismatch"), label)

        # Shared sender domain in domain_relation must NOT count as established domain trust.
        sig_shared = self._base_signals()
        assessment_shared = E.assess_contact(
            signals=sig_shared, verdict=verdict, body="Order status",
            links=[], attachments=[], personal_score=0, facts=sig_shared["facts"],
            domain_relation={"dom": "sendgrid.net", "in_n": 20, "in_junk": 0},
        )
        self.assertTrue(assessment_shared.get("ai_brand_mismatch"))

        # Known / static-trusted sender has first_contact=False and new_sender=False -> never fires.
        sig_known = self._base_signals(first_contact=False, new_sender=False)
        assessment_known = E.assess_contact(
            signals=sig_known, verdict=verdict, body="Order status",
            links=[], attachments=[], personal_score=0, facts=sig_known["facts"],
        )
        self.assertFalse(assessment_known.get("ai_brand_mismatch"))

        # BiDi control chars and newlines in model claimed_org are stripped before evidence formatting.
        verdict_dirty = Verdict(
            verdict="safe", confidence=0.91, category="order",
            claimed_org="Zalando\u202e\nEvil", sender_brand_fit="mismatch",
        )
        assessment_dirty = E.assess_contact(
            signals=sig_shared, verdict=verdict_dirty, body="Order status",
            links=[], attachments=[], personal_score=0, facts=sig_shared["facts"],
        )
        self.assertEqual(assessment_dirty["evidence"], ["afzenderdomein past niet bij geclaimd merk 'Zalando Evil'"])

        from dokimasia.config import _escalation
        esc, esc_reasons = E.should_escalate(
            msg={},
            facts={"from_addr": "sender@gmail.com", "freemail": True},
            verdict=verdict_dirty,
            auth={},
            history_hits=0,
            sent_to=0,
            cfg=_escalation({"enabled": True}),
            body="Reply to confirm",
            links=[],
            attachments=[],
            own_domain="example.org",
            personal_score=0,
        )
        self.assertTrue(esc)
        self.assertIn(
            "onbekende vrije-mail-afzender claimt organisatie 'Zalando Evil'",
            esc_reasons,
        )


if __name__ == "__main__":
    unittest.main()
